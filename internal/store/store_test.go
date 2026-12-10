package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dhillonsg17/agentgate/internal/event"
	"github.com/dhillonsg17/agentgate/internal/identity"
)

func openTest(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "dir with space", "events.db")) // paths like ~/Claude Code/...
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

var t0 = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

func ev(id string, phase event.Phase, d event.Decision) event.Event {
	return event.Event{
		Time: t0, Phase: phase, Agent: "claude-code", SessionID: "s1", ToolUseID: id,
		CWD: "/p", Tool: "Bash", Input: json.RawMessage(`{"command":"ls"}`),
		Verdict: event.Verdict{Decision: d},
	}
}

func TestAppendQueryRoundTrip(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	in := ev("t1", event.PhasePre, event.Deny)
	in.Rule, in.Severity, in.Reason = "r", "high", "because"
	seq, dup, err := s.Append(ctx, in, SourceServer, t0)
	if err != nil || dup || seq != 1 {
		t.Fatalf("Append = %d, %v, %v", seq, dup, err)
	}
	got, err := s.Query(ctx, Filter{})
	if err != nil || len(got) != 1 {
		t.Fatalf("Query = %v, %v", got, err)
	}
	r := got[0]
	if r.Seq != 1 || r.Source != SourceServer || !r.Time.Equal(t0) || r.Reason != "because" ||
		string(r.Input) != `{"command":"ls"}` || r.Decision != event.Deny {
		t.Fatalf("round trip mismatch: %+v", r)
	}
}

func TestDedup(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if _, dup, _ := s.Append(ctx, ev("t1", event.PhasePre, event.Allow), SourceSpool, t0); dup {
		t.Fatal("first insert reported dup")
	}
	if _, dup, err := s.Append(ctx, ev("t1", event.PhasePre, event.Allow), SourceSpool, t0); !dup || err != nil {
		t.Fatalf("second insert: dup=%v err=%v", dup, err)
	}
	// Same tool call, different phase: not a duplicate.
	if _, dup, _ := s.Append(ctx, ev("t1", event.PhasePostSuccess, ""), SourceSpool, t0); dup {
		t.Fatal("post event reported dup")
	}
	// Empty tool_use_id never dedups.
	for i := 0; i < 2; i++ {
		if _, dup, _ := s.Append(ctx, ev("", event.PhasePre, event.Allow), SourceSpool, t0); dup {
			t.Fatal("empty tool_use_id deduped")
		}
	}
}

func TestAppendOnly(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if _, _, err := s.Append(ctx, ev("t1", event.PhasePre, event.Deny), SourceServer, t0); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"UPDATE events SET decision = 'allow'", "DELETE FROM events"} {
		_, err := s.db.ExecContext(ctx, q)
		if err == nil || !strings.Contains(err.Error(), "append-only") {
			t.Errorf("%s: err = %v, want append-only error", q, err)
		}
	}
}

func TestQueryFilters(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	for i, d := range []event.Decision{event.Allow, event.Deny, event.Ask, event.Deny} {
		e := ev(string(rune('a'+i)), event.PhasePre, d)
		if i == 3 {
			e.SessionID = "s2"
		}
		if _, _, err := s.Append(ctx, e, SourceServer, t0); err != nil {
			t.Fatal(err)
		}
	}
	count := func(f Filter) int {
		r, err := s.Query(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		return len(r)
	}
	if n := count(Filter{Decision: event.Deny}); n != 2 {
		t.Errorf("deny: %d", n)
	}
	if n := count(Filter{SessionID: "s2"}); n != 1 {
		t.Errorf("session: %d", n)
	}
	if n := count(Filter{AfterSeq: 2}); n != 2 {
		t.Errorf("after: %d", n)
	}
	if n := count(Filter{Since: t0.Add(time.Second)}); n != 0 {
		t.Errorf("since: %d", n)
	}
	last2, _ := s.Query(ctx, Filter{Limit: 2})
	if len(last2) != 2 || last2[0].Seq != 3 || last2[1].Seq != 4 {
		t.Errorf("limit should return the latest records oldest-first: %+v", last2)
	}
}

func TestReopenKeepsSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _ = s.Append(context.Background(), ev("t1", event.PhasePre, event.Allow), SourceServer, t0)
	_ = s.Close()
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if r, _ := s.Query(context.Background(), Filter{}); len(r) != 1 {
		t.Fatalf("got %d records after reopen", len(r))
	}
}

func TestIdentityRoundTripAndFilter(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	e := ev("t1", event.PhasePre, event.Deny)
	e.Identity = &identity.Identity{
		Human:   identity.Principal{Issuer: "local:git-config", Subject: "dev@example.com", Attributes: map[string]string{"uid": "501"}},
		Machine: identity.Principal{Issuer: "local:os", Subject: "laptop-1"},
		Agent:   identity.Principal{Issuer: "agent:claude-code", Subject: "s1"},
	}
	if _, _, err := s.Append(ctx, e, SourceServer, t0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Append(ctx, ev("t2", event.PhasePre, event.Allow), SourceServer, t0); err != nil {
		t.Fatal(err)
	}
	got, err := s.Query(ctx, Filter{Human: "dev@example.com"})
	if err != nil || len(got) != 1 {
		t.Fatalf("human filter: %v %v", got, err)
	}
	if id := got[0].Identity; id == nil || id.Human.Attributes["uid"] != "501" || id.Machine.Subject != "laptop-1" {
		t.Fatalf("identity = %+v", got[0].Identity)
	}
	if got, _ := s.Query(ctx, Filter{Machine: "laptop-1"}); len(got) != 1 {
		t.Fatalf("machine filter: %d", len(got))
	}
	if got, _ := s.Query(ctx, Filter{SessionID: "s1"}); got[1].Identity != nil {
		t.Fatal("event without identity should decode to nil")
	}
}

// TestMigrateFromV1 opens a database created by the step-3 schema, with
// data in it, and checks the upgrade keeps the data.
func TestMigrateFromV1(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(migrations[0].sql + "; PRAGMA user_version = 1;"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO events (received_at, source, time, phase, agent, session_id, tool_use_id, cwd, tool, input)
		VALUES ('2026-12-09T12:00:00.000000000Z','server','2026-12-09T12:00:00.000000000Z','pre','claude-code','old','t0','/p','Bash','{}')`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var v int
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&v); err != nil || v != len(migrations) {
		t.Fatalf("user_version = %d, %v", v, err)
	}
	got, err := s.Query(context.Background(), Filter{})
	if err != nil || len(got) != 1 || got[0].SessionID != "old" || got[0].Identity != nil {
		t.Fatalf("after migrate: %+v %v", got, err)
	}
	// The pre-chain row was chained during the upgrade, and new rows extend it.
	if _, _, err := s.Append(context.Background(), ev("t1", event.PhasePre, event.Allow), SourceServer, t0); err != nil {
		t.Fatal(err)
	}
	if res, err := s.Verify(context.Background(), nil); err != nil || !res.OK() || res.Rows != 2 {
		t.Fatalf("verify after migrate: %+v %v", res, err)
	}
	// And the append-only triggers came back.
	if _, err := s.db.Exec("UPDATE events SET rule = 'x'"); err == nil {
		t.Fatal("update allowed after migration")
	}
}

func TestRefusesNewerSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.db")
	db, _ := sql.Open("sqlite", path)
	if _, err := db.Exec("PRAGMA user_version = 99"); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	if _, err := Open(path); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Fatalf("err = %v", err)
	}
}
