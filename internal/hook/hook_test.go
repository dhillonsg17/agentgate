package hook

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dhillonsg17/agentgate/internal/event"
)

type fixedDecider struct {
	d      event.Decision
	reason string
}

func (f fixedDecider) Decide(event.Event) event.Verdict {
	return event.Verdict{Decision: f.d, Rule: "test-rule", Reason: f.reason}
}

type memRecorder struct {
	events []event.Event
	err    error
}

func (m *memRecorder) Record(ev event.Event) error {
	m.events = append(m.events, ev)
	return m.err
}

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "hook", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var fixedNow = func() time.Time { return time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC) }

func TestRun(t *testing.T) {
	tests := []struct {
		name       string
		fixture    string
		decider    Decider
		wantPhase  event.Phase
		wantOutput string // decoded permissionDecision; "" means no stdout
		wantReason string
	}{
		{"pre allow prints nothing", "pre_bash.json", AllowAll{}, event.PhasePre, "", ""},
		{"pre deny", "pre_bash.json", fixedDecider{event.Deny, "no rm -rf"}, event.PhasePre, "deny", "no rm -rf"},
		{"pre ask", "pre_read.json", fixedDecider{event.Ask, "secret file"}, event.PhasePre, "ask", "secret file"},
		{"post success is observe-only", "post_bash.json", fixedDecider{event.Deny, "x"}, event.PhasePostSuccess, "", ""},
		{"post failure is observe-only", "post_failure_bash.json", fixedDecider{event.Deny, "x"}, event.PhasePostFailure, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := &memRecorder{}
			var out bytes.Buffer
			h := Handler{Decider: tt.decider, Recorder: rec, Now: fixedNow}
			if err := h.Run(bytes.NewReader(fixture(t, tt.fixture)), &out); err != nil {
				t.Fatalf("Run: %v", err)
			}
			if len(rec.events) != 1 || rec.events[0].Phase != tt.wantPhase {
				t.Fatalf("recorded %+v, want one %s event", rec.events, tt.wantPhase)
			}
			if tt.wantOutput == "" {
				if out.Len() != 0 {
					t.Fatalf("stdout = %q, want empty", out.String())
				}
				return
			}
			var got claudeOutput
			if err := json.Unmarshal(out.Bytes(), &got); err != nil {
				t.Fatalf("stdout is not one JSON object: %q", out.String())
			}
			hs := got.HookSpecificOutput
			if hs.HookEventName != "PreToolUse" || hs.PermissionDecision != tt.wantOutput || hs.PermissionDecisionReason != tt.wantReason {
				t.Fatalf("output = %+v", hs)
			}
		})
	}
}

func TestRunMapsFields(t *testing.T) {
	rec := &memRecorder{}
	h := Handler{Decider: AllowAll{}, Recorder: rec, Now: fixedNow}
	if err := h.Run(bytes.NewReader(fixture(t, "post_failure_bash.json")), &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	ev := rec.events[0]
	if ev.SessionID != "sess-1" || ev.ToolUseID != "toolu_03" || ev.Tool != "Bash" ||
		ev.CWD != "/work/proj" || ev.Error != "Exit code 1" || ev.Agent != "claude-code" ||
		!ev.Time.Equal(fixedNow()) {
		t.Fatalf("bad mapping: %+v", ev)
	}
}

func TestRunErrors(t *testing.T) {
	tests := []struct {
		name  string
		input string
		rec   *memRecorder
	}{
		{"invalid json", "{not json", &memRecorder{}},
		{"unsupported event", `{"hook_event_name":"Stop"}`, &memRecorder{}},
		{"missing tool", `{"hook_event_name":"PreToolUse"}`, &memRecorder{}},
		{"recorder failure", string(fixture(t, "pre_bash.json")), &memRecorder{err: errors.New("disk full")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			h := Handler{Decider: fixedDecider{event.Deny, "x"}, Recorder: tt.rec}
			if err := h.Run(strings.NewReader(tt.input), &out); err == nil {
				t.Fatal("want error")
			}
			if out.Len() != 0 {
				t.Fatalf("no decision should be printed on error, got %q", out.String())
			}
		})
	}
}

func TestFileRecorderAppends(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "events.jsonl")
	r := FileRecorder{Path: path}
	for i := 0; i < 3; i++ {
		if err := r.Record(event.Event{Tool: "Bash", Phase: event.PhasePre}); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(b), "\n"); n != 3 {
		t.Fatalf("got %d lines, want 3", n)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("log perms = %v, want 0600", fi.Mode().Perm())
	}
}
