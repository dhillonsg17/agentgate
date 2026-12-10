package hook

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dhillonsg17/agentgate/internal/event"
	"github.com/dhillonsg17/agentgate/internal/identity"
)

type fixedDecider struct{ v event.Verdict }

func (f fixedDecider) Decide(event.Event) event.Verdict { return f.v }

// fakeServer records submissions and returns a fixed verdict or error.
type fakeServer struct {
	v    event.Verdict
	err  error
	seen []event.Event
}

func (f *fakeServer) Submit(_ context.Context, ev event.Event) (event.Verdict, error) {
	f.seen = append(f.seen, ev)
	return f.v, f.err
}

type memRecorder struct {
	events []event.Event
	err    error
}

func (m *memRecorder) Record(ev event.Event) error {
	if m.err != nil {
		return m.err
	}
	m.events = append(m.events, ev)
	return nil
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

var (
	deny     = event.Verdict{Decision: event.Deny, Rule: "r", Reason: "no rm -rf"}
	ask      = event.Verdict{Decision: event.Ask, Rule: "r", Reason: "check"}
	allow    = event.Verdict{Decision: event.Allow}
	errDown  = errors.New("connection refused")
	errSpool = errors.New("disk full")
)

func decode(t *testing.T, b []byte) claudeOutput {
	t.Helper()
	var o claudeOutput
	if len(b) == 0 {
		return o
	}
	if err := json.Unmarshal(b, &o); err != nil {
		t.Fatalf("stdout is not one JSON object: %q", b)
	}
	return o
}

func TestRun(t *testing.T) {
	localDeny := func() (Decider, error) { return fixedDecider{deny}, nil }
	localAllow := func() (Decider, error) { return fixedDecider{allow}, nil }
	localBroken := func() (Decider, error) { return nil, errors.New("bad yaml") }

	tests := []struct {
		name      string
		fixture   string
		server    *fakeServer // nil = no server configured
		spoolErr  error
		mode      FailMode
		local     func() (Decider, error)
		want      event.Decision // "" = no decision printed
		wantRule  string         // rule of the spooled pre event
		wantSpool bool
		wantWarn  bool
	}{
		// Server up: the server's verdict is printed, nothing is spooled.
		{name: "server deny", fixture: "pre_bash.json", server: &fakeServer{v: deny}, want: event.Deny},
		{name: "server ask", fixture: "pre_read.json", server: &fakeServer{v: ask}, want: event.Ask},
		{name: "server allow prints nothing", fixture: "pre_bash.json", server: &fakeServer{v: allow}},
		{name: "post is observe-only", fixture: "post_bash.json", server: &fakeServer{v: deny}},
		{name: "post failure is observe-only", fixture: "post_failure_bash.json", server: &fakeServer{v: deny}},

		// Server down: fail modes decide, and the event is always spooled.
		{name: "down, open", fixture: "pre_bash.json", server: &fakeServer{err: errDown}, mode: FailOpen,
			wantRule: "fail-open", wantSpool: true},
		{name: "down, closed", fixture: "pre_bash.json", server: &fakeServer{err: errDown}, mode: FailClosed,
			want: event.Deny, wantRule: "fail-closed", wantSpool: true},
		{name: "down, local deny", fixture: "pre_bash.json", server: &fakeServer{err: errDown}, mode: FailLocal,
			local: localDeny, want: event.Deny, wantRule: "r", wantSpool: true},
		{name: "down, local allow", fixture: "pre_bash.json", server: &fakeServer{err: errDown}, mode: FailLocal,
			local: localAllow, wantSpool: true},
		{name: "down, local policy broken", fixture: "pre_bash.json", server: &fakeServer{err: errDown}, mode: FailLocal,
			local: localBroken, want: event.Deny, wantRule: "fail-closed", wantSpool: true},
		{name: "no server configured", fixture: "pre_bash.json", mode: FailClosed,
			want: event.Deny, wantRule: "fail-closed", wantSpool: true},
		{name: "down, post spooled", fixture: "post_bash.json", server: &fakeServer{err: errDown}, mode: FailClosed, wantSpool: true},

		// Server and spool both down: the action would go unaudited.
		{name: "unauditable, closed", fixture: "pre_bash.json", server: &fakeServer{err: errDown}, spoolErr: errSpool,
			mode: FailClosed, want: event.Deny, wantWarn: true},
		{name: "unauditable, local allow warns", fixture: "pre_bash.json", server: &fakeServer{err: errDown}, spoolErr: errSpool,
			mode: FailLocal, local: localAllow, wantWarn: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spool := &memRecorder{err: tt.spoolErr}
			h := Handler{Spool: spool, FailMode: tt.mode, Local: tt.local, Now: fixedNow, ProjectDir: "/work/proj"}
			if tt.server != nil {
				h.Server = tt.server
			}
			var out bytes.Buffer
			if err := h.Run(bytes.NewReader(fixture(t, tt.fixture)), &out); err != nil {
				t.Fatalf("Run: %v", err)
			}
			o := decode(t, out.Bytes())

			var got event.Decision
			if d := o.HookSpecificOutput; d != nil {
				got = event.Decision(d.PermissionDecision)
				if d.HookEventName != "PreToolUse" || d.PermissionDecisionReason == "" {
					t.Errorf("bad decision output: %+v", d)
				}
			}
			if got != tt.want {
				t.Errorf("printed decision %q, want %q", got, tt.want)
			}
			if (o.SystemMessage != "") != tt.wantWarn {
				t.Errorf("systemMessage = %q, wantWarn %v", o.SystemMessage, tt.wantWarn)
			}
			if (len(spool.events) == 1) != tt.wantSpool {
				t.Fatalf("spooled %d events, wantSpool %v", len(spool.events), tt.wantSpool)
			}
			if tt.wantSpool && spool.events[0].Phase == event.PhasePre && spool.events[0].Rule != tt.wantRule {
				t.Errorf("spooled rule %q, want %q", spool.events[0].Rule, tt.wantRule)
			}
			if tt.server != nil && (len(tt.server.seen) != 1 || tt.server.seen[0].ProjectDir != "/work/proj") {
				t.Errorf("server saw %+v", tt.server.seen)
			}
		})
	}
}

func TestRunMapsFields(t *testing.T) {
	srv := &fakeServer{v: allow}
	h := Handler{Server: srv, Spool: &memRecorder{}, Now: fixedNow}
	if err := h.Run(bytes.NewReader(fixture(t, "post_failure_bash.json")), &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	ev := srv.seen[0]
	if ev.SessionID != "sess-1" || ev.ToolUseID != "toolu_03" || ev.Tool != "Bash" || ev.Phase != event.PhasePostFailure ||
		ev.CWD != "/work/proj" || ev.Error != "Exit code 1" || ev.Agent != "claude-code" || !ev.Time.Equal(fixedNow()) {
		t.Fatalf("bad mapping: %+v", ev)
	}
}

func TestRunErrors(t *testing.T) {
	for name, input := range map[string]string{
		"invalid json":      "{not json",
		"unsupported event": `{"hook_event_name":"Stop"}`,
		"missing tool":      `{"hook_event_name":"PreToolUse"}`,
	} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			h := Handler{Server: &fakeServer{v: deny}, Spool: &memRecorder{}}
			if err := h.Run(strings.NewReader(input), &out); err == nil {
				t.Fatal("want error")
			}
			if out.Len() != 0 {
				t.Fatalf("nothing should be printed on error, got %q", out.String())
			}
		})
	}
}

func TestErrorTruncated(t *testing.T) {
	in := claudeInput{HookEventName: "PostToolUseFailure", ToolName: "Bash", Error: "Exit code 1\n" + strings.Repeat("é", 500)}
	ev, err := in.toEvent(fixedNow())
	if err != nil {
		t.Fatal(err)
	}
	if len(ev.Error) > maxErrorLen+20 || !strings.HasPrefix(ev.Error, "Exit code 1") || !strings.HasSuffix(ev.Error, "[truncated]") {
		t.Fatalf("error = %q", ev.Error)
	}
	if body := strings.TrimSuffix(ev.Error, "...[truncated]"); !json.Valid([]byte(`"` + body[len("Exit code 1\n"):] + `"`)) {
		t.Fatal("truncation split a UTF-8 sequence")
	}
}

func TestParseFailMode(t *testing.T) {
	for in, want := range map[string]FailMode{"": FailLocal, "open": FailOpen, "closed": FailClosed, "local": FailLocal} {
		if got, err := ParseFailMode(in); err != nil || got != want {
			t.Errorf("ParseFailMode(%q) = %q, %v", in, got, err)
		}
	}
	if _, err := ParseFailMode("yolo"); err == nil {
		t.Error("want error")
	}
}

func TestSpoolAppends(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "spool.jsonl")
	r := Spool{Path: path}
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
		t.Fatalf("spool perms = %v, want 0600", fi.Mode().Perm())
	}
}

type fakeIdentity struct{ got identity.Request }

func (f *fakeIdentity) Resolve(_ context.Context, r identity.Request) identity.Identity {
	f.got = r
	return identity.Identity{Human: identity.Principal{Issuer: "test", Subject: "dev@example.com"}}
}

func TestRunAttachesIdentity(t *testing.T) {
	srv := &fakeServer{err: errDown}
	spool := &memRecorder{}
	ids := &fakeIdentity{}
	h := Handler{Server: srv, Spool: spool, Identity: ids, FailMode: FailOpen}
	if err := h.Run(bytes.NewReader(fixture(t, "pre_bash.json")), &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if ids.got.SessionID != "sess-1" || ids.got.CWD != "/work/proj" || ids.got.Agent != "claude-code" {
		t.Errorf("resolver got %+v", ids.got)
	}
	// Both the server request and the spooled copy carry the identity.
	for _, ev := range []event.Event{srv.seen[0], spool.events[0]} {
		if ev.Identity == nil || ev.Identity.Human.Subject != "dev@example.com" {
			t.Errorf("identity missing: %+v", ev.Identity)
		}
	}
}
