package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/dhillonsg17/agentgate/internal/event"
	"github.com/dhillonsg17/agentgate/internal/identity"
	"github.com/dhillonsg17/agentgate/internal/store"
)

func rec(seq int64, tool, input string, mod func(*store.Record)) store.Record {
	r := store.Record{Seq: seq, Event: event.Event{
		Time: time.Date(2026, 12, 9, 12, 0, 0, 0, time.Local), Phase: event.PhasePre, Tool: tool,
		Input: json.RawMessage(input), ProjectDir: "/work/proj", SessionID: "0123456789abcdef",
		Identity: &identity.Identity{Human: identity.Principal{Subject: "dev@example.com"}, Machine: identity.Principal{Subject: "laptop"}},
	}}
	if mod != nil {
		mod(&r)
	}
	return r
}

func TestPrinterTable(t *testing.T) {
	cases := []struct {
		r    store.Record
		want []string
	}{
		{rec(1, "Bash", `{"command":"rm -rf /"}`, func(r *store.Record) {
			r.Verdict = event.Verdict{Decision: event.Deny, Rule: "destructive-delete"}
		}), []string{"1", "12:00:00", "DENY", "Bash", "dev@example.com", "destructive-delete", "rm -rf /"}},
		{rec(2, "Read", `{"file_path":"/work/proj/src/main.go"}`, func(r *store.Record) { r.Decision = event.Allow }),
			[]string{"ALLOW", "src/main.go"}},
		{rec(3, "Bash", `{"command":"go test\n./..."}`, func(r *store.Record) { r.Phase, r.DurationMS = event.PhasePostSuccess, 812 }),
			[]string{"ok", "(812ms)", "go test ./..."}},
		{rec(4, "Bash", `{"command":"false"}`, func(r *store.Record) { r.Phase, r.Error = event.PhasePostFailure, "Exit code 1\nboom" }),
			[]string{"FAILED", "Exit code 1"}},
		{rec(5, "mcp__x__y", `{"a":1}`, nil), []string{`{"a":1}`}},
		{rec(6, "WebFetch", `{"url":"https://go.dev"}`, func(r *store.Record) { r.Identity = nil }), []string{" - ", "https://go.dev"}},
	}
	for _, c := range cases {
		var b bytes.Buffer
		printer{w: &b}.print(c.r)
		out := b.String()
		for _, w := range c.want {
			if !strings.Contains(out, w) {
				t.Errorf("seq %d: %q missing %q", c.r.Seq, out, w)
			}
		}
		if strings.Contains(out, "\x1b[") || strings.Count(out, "\n") != 1 {
			t.Errorf("seq %d: want one uncolored line, got %q", c.r.Seq, out)
		}
		if strings.Contains(out, "boom") {
			t.Errorf("only the first error line should print: %q", out)
		}
	}
}

func TestPrinterWideAndJSON(t *testing.T) {
	var b bytes.Buffer
	printer{w: &b, wide: true}.print(rec(1, "Bash", `{"command":"ls"}`, nil))
	if !strings.Contains(b.String(), "session 0123456…") || !strings.Contains(b.String(), "laptop") {
		t.Errorf("wide: %q", b.String())
	}
	b.Reset()
	printer{w: &b, json: true}.print(rec(7, "Bash", `{"command":"ls"}`, nil))
	var back store.Record
	if err := json.Unmarshal(b.Bytes(), &back); err != nil || back.Seq != 7 || back.Identity.Human.Subject != "dev@example.com" {
		t.Errorf("json round trip: %v %+v", err, back)
	}
}
