package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dhillonsg17/agentgate/internal/event"
	"github.com/dhillonsg17/agentgate/internal/store"
)

type denyBash struct{}

func (denyBash) Decide(ev event.Event) event.Verdict {
	if ev.Tool == "Bash" {
		return event.Verdict{Decision: event.Deny, Rule: "no-bash", Severity: "high", Reason: "no"}
	}
	return event.Verdict{Decision: event.Allow}
}

func newTest(t *testing.T) (*Server, *httptest.Server) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "events.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	s := &Server{Store: st, Policy: denyBash{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return s, ts
}

func post(t *testing.T, url string, ev any) (status int, out IngestResponse) {
	t.Helper()
	b, _ := json.Marshal(ev)
	resp, err := http.Post(url+"/v1/events", "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestIngestDecidesAndStores(t *testing.T) {
	_, ts := newTest(t)
	// A client-supplied verdict is ignored: the server decides.
	ev := event.Event{Phase: event.PhasePre, Tool: "Bash", ToolUseID: "t1", Input: json.RawMessage(`{"command":"ls"}`),
		Verdict: event.Verdict{Decision: event.Allow}}
	status, out := post(t, ts.URL, ev)
	if status != 200 || out.Verdict.Decision != event.Deny || out.Seq != 1 {
		t.Fatalf("status %d, %+v", status, out)
	}
	_, again := post(t, ts.URL, ev)
	if !again.Duplicate {
		t.Fatal("duplicate not detected")
	}

	r, err := http.Get(ts.URL + "/v1/events?decision=deny&tool=Bash")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	var q QueryResponse
	if err := json.NewDecoder(r.Body).Decode(&q); err != nil || len(q.Events) != 1 || q.Events[0].Rule != "no-bash" {
		t.Fatalf("query: %+v %v", q, err)
	}
}

func TestIngestRejectsBadInput(t *testing.T) {
	_, ts := newTest(t)
	for _, body := range []any{"not an event", event.Event{Phase: "weird", Tool: "Bash"}, event.Event{Phase: event.PhasePre}} {
		if status, _ := post(t, ts.URL, body); status != http.StatusBadRequest {
			t.Errorf("%v: status %d", body, status)
		}
	}
	for _, q := range []string{"since=yesterday", "after=x", "limit=x"} {
		r, err := http.Get(ts.URL + "/v1/events?" + q)
		if err != nil {
			t.Fatal(err)
		}
		_ = r.Body.Close()
		if r.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status %d", q, r.StatusCode)
		}
	}
}

func TestRedactInput(t *testing.T) {
	out := string(redactInput("Write", json.RawMessage(`{"file_path":"/p/a.txt","content":"API_KEY=hunter2"}`)))
	if strings.Contains(out, "hunter2") || !strings.Contains(out, "sha256:") || !strings.Contains(out, "/p/a.txt") {
		t.Fatalf("redacted = %s", out)
	}
	bash := `{"command":"ls"}`
	if got := string(redactInput("Bash", json.RawMessage(bash))); got != bash {
		t.Fatalf("Bash input changed: %s", got)
	}
}

func TestReplaySpool(t *testing.T) {
	s, _ := newTest(t)
	spool := filepath.Join(t.TempDir(), "spool.jsonl")
	lines := []string{
		`{"phase":"pre","tool":"Bash","tool_use_id":"a","decision":"allow","rule":"fail-open"}`,
		`not json`,
		`{"phase":"post_success","tool":"Bash","tool_use_id":"a"}`,
		`{"phase":"pre","tool":"Bash","tool_use_id":"a","decision":"allow"}`, // duplicate
	}
	if err := os.WriteFile(spool, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	n, err := s.ReplaySpool(context.Background(), spool)
	if err != nil || n != 2 {
		t.Fatalf("replay = %d, %v", n, err)
	}
	if _, err := os.Stat(spool); !os.IsNotExist(err) {
		t.Fatal("spool not consumed")
	}
	recs, _ := s.Store.Query(context.Background(), store.Filter{})
	if len(recs) != 2 || recs[0].Source != store.SourceSpool || recs[0].Rule != "fail-open" {
		// Spooled verdicts are kept as-is: they record what the hook decided.
		t.Fatalf("records: %+v", recs)
	}
	if n, err := s.ReplaySpool(context.Background(), spool); n != 0 || err != nil {
		t.Fatalf("empty replay = %d, %v", n, err)
	}
}
