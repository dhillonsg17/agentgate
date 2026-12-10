package store

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/dhillonsg17/agentgate/internal/event"
)

// seeded returns a store with n events and a raw handle that can bypass
// the append-only triggers, the way an attacker with file access could.
func seeded(t *testing.T, n int) *Store {
	t.Helper()
	s := openTest(t)
	for i := 1; i <= n; i++ {
		if _, _, err := s.Append(context.Background(), ev(fmt.Sprintf("t%d", i), event.PhasePre, event.Allow), SourceServer, t0); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func tamper(t *testing.T, s *Store, stmts ...string) {
	t.Helper()
	all := append([]string{"DROP TRIGGER events_no_update", "DROP TRIGGER events_no_delete"}, stmts...)
	for _, q := range all {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
}

func verify(t *testing.T, s *Store, anchor *Head) VerifyResult {
	t.Helper()
	res, err := s.Verify(context.Background(), anchor)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestChainIntact(t *testing.T) {
	s := seeded(t, 5)
	res := verify(t, s, nil)
	if !res.OK() || res.Rows != 5 || res.Head.Seq != 5 {
		t.Fatalf("%+v", res)
	}
	head, _ := s.Head(context.Background())
	if head != res.Head {
		t.Fatalf("Head() = %+v, Verify head = %+v", head, res.Head)
	}
	recs, _ := s.Query(context.Background(), Filter{})
	if recs[0].PrevHash != genesisHash || recs[1].PrevHash != recs[0].Hash {
		t.Fatal("rows are not linked")
	}
	if !verify(t, s, &Head{Seq: 3, Hash: recs[2].Hash}).AnchorFound {
		t.Fatal("anchor not found")
	}
}

func TestEmptyChain(t *testing.T) {
	res := verify(t, openTest(t), nil)
	if !res.OK() || res.Rows != 0 || res.Head.Hash != genesisHash {
		t.Fatalf("%+v", res)
	}
}

func TestChainDetectsTampering(t *testing.T) {
	cases := []struct {
		name    string
		stmts   []string
		anchor  func(recs []Record) *Head
		badSeq  int64
		problem string
	}{
		{name: "modified field", stmts: []string{"UPDATE events SET decision = 'deny' WHERE seq = 3"},
			badSeq: 3, problem: "modified"},
		{name: "deleted middle row", stmts: []string{"DELETE FROM events WHERE seq = 2"},
			badSeq: 2, problem: "missing"},
		{name: "row moved", stmts: []string{"UPDATE events SET seq = 99 WHERE seq = 5"},
			badSeq: 5, problem: "missing"},
		{name: "modified and rehashed, next row catches it",
			stmts: []string{"UPDATE events SET decision = 'deny', hash = 'x' WHERE seq = 2"}, badSeq: 2, problem: "modified"},
		{name: "truncated tail, caught by anchor", stmts: []string{"DELETE FROM events WHERE seq >= 4"},
			anchor: func(recs []Record) *Head { return &Head{Seq: 5, Hash: recs[4].Hash} }, badSeq: 5, problem: "truncated"},
		{name: "rewritten history, caught by anchor", stmts: []string{"UPDATE events SET hash = 'forged' WHERE seq = 3"},
			anchor: func(recs []Record) *Head { return &Head{Seq: 3, Hash: recs[2].Hash} }, badSeq: 3, problem: "modified"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := seeded(t, 5)
			recs, _ := s.Query(context.Background(), Filter{})
			var anchor *Head
			if c.anchor != nil {
				anchor = c.anchor(recs)
			}
			tamper(t, s, c.stmts...)
			res := verify(t, s, anchor)
			if res.OK() || res.BadSeq != c.badSeq || !strings.Contains(res.Problem, c.problem) {
				t.Fatalf("got %+v, want break at %d (%s)", res, c.badSeq, c.problem)
			}
		})
	}
}

// TestKnownChainLimits documents what the chain alone cannot detect.
func TestKnownChainLimits(t *testing.T) {
	// Deleting the newest rows leaves a valid, shorter chain. Only an
	// anchor recorded elsewhere reveals it (see the truncation case above).
	s := seeded(t, 5)
	tamper(t, s, "DELETE FROM events WHERE seq >= 4")
	if res := verify(t, s, nil); !res.OK() || res.Rows != 3 {
		t.Fatalf("expected an intact 3-row chain, got %+v", res)
	}
}

// TestHashEncodingIsStable pins the canonical encoding. If this fails, the
// change would make every existing audit log fail verification: add a new
// hash version instead of editing row or computeHash.
func TestHashEncodingIsStable(t *testing.T) {
	r := row{Seq: 1, ReceivedAt: "2026-12-09T12:00:00.000000000Z", Source: "server",
		Time: "2026-12-09T12:00:00.000000000Z", Phase: "pre", Agent: "claude-code", SessionID: "s",
		ToolUseID: "t", CWD: "/p", Tool: "Bash", Input: `{"command":"rm -rf /"}`, Decision: "deny",
		Rule: "destructive-delete", Severity: "critical", Reason: "no", PrevHash: genesisHash}
	const want = "b0dc7416a674d27ada8a85fe00fb25add69f3179edaa4b2ba90afeede0d212b6"
	if got := r.computeHash(); got != want {
		t.Fatalf("hash = %s", got)
	}
}

// TestConcurrentAppendsKeepChain hammers Append from many goroutines (as
// concurrent hooks do) and checks the chain never forks.
func TestConcurrentAppendsKeepChain(t *testing.T) {
	s := openTest(t)
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, err := s.Append(context.Background(), ev(fmt.Sprintf("c%d", i), event.PhasePre, event.Allow), SourceServer, t0); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if res := verify(t, s, nil); !res.OK() || res.Rows != 64 {
		t.Fatalf("%+v", res)
	}
}

func TestOpenReadOnly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dir with space?", "events.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _ = s.Append(context.Background(), ev("t1", event.PhasePre, event.Allow), SourceServer, t0)
	_ = s.Close()

	ro, err := OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	if res := verify(t, ro, nil); !res.OK() || res.Rows != 1 {
		t.Fatalf("%+v", res)
	}
	if _, _, err := ro.Append(context.Background(), ev("t2", event.PhasePre, event.Allow), SourceServer, t0); err == nil {
		t.Fatal("read-only store accepted a write")
	}
	if _, err := OpenReadOnly(filepath.Join(t.TempDir(), "missing.db")); err == nil {
		t.Fatal("opened a missing file")
	}
}
