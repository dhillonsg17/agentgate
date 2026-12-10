package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

// These tests build the real binary and drive it the way Claude Code does:
// a hook process per tool call, talking to `agentgate serve`.

var latency = flag.Bool("latency", false, "measure end-to-end hook latency (go test ./cmd/agentgate -run Latency -latency -v)")

type env struct {
	t    *testing.T
	bin  string
	home string // isolated $HOME, so ~/.agentgate is per-test
	addr string
	srv  *exec.Cmd
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "agentgate")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	home := filepath.Join(dir, "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	// The isolated $HOME gets its own global git identity.
	if err := os.WriteFile(filepath.Join(home, ".gitconfig"), []byte("[user]\n\temail = e2e@example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return &env{t: t, bin: bin, home: home, addr: freeAddr(t)}
}

func freeAddr(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	return ln.Addr().String()
}

func (e *env) environ(extra ...string) []string {
	return append(os.Environ(), append([]string{
		"HOME=" + e.home,
		"AGENTGATE_SERVER=http://" + e.addr,
		"CLAUDE_PROJECT_DIR=/work/proj",
	}, extra...)...)
}

func (e *env) startServer() {
	e.t.Helper()
	cmd := exec.Command(e.bin, "serve", "-addr", e.addr)
	cmd.Env = e.environ()
	var logs bytes.Buffer
	cmd.Stderr = &logs
	if err := cmd.Start(); err != nil {
		e.t.Fatal(err)
	}
	e.srv = cmd
	e.t.Cleanup(e.stopServer)
	for i := 0; i < 100; i++ {
		if r, err := http.Get("http://" + e.addr + "/healthz"); err == nil {
			_ = r.Body.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	e.t.Fatalf("server did not start:\n%s", logs.String())
}

func (e *env) stopServer() {
	if e.srv != nil && e.srv.Process != nil {
		_ = e.srv.Process.Signal(os.Interrupt)
		_ = e.srv.Wait()
		e.srv = nil
	}
}

// hook runs one hook invocation and returns the printed decision ("" if none).
func (e *env) hook(payload string, extraEnv ...string) string {
	e.t.Helper()
	cmd := exec.Command(e.bin, "hook")
	cmd.Env = e.environ(extraEnv...)
	cmd.Stdin = strings.NewReader(payload)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		e.t.Fatalf("hook: %v\nstderr: %s", err, stderr.String())
	}
	if len(bytes.TrimSpace(out)) == 0 {
		return ""
	}
	var o struct {
		HookSpecificOutput struct {
			PermissionDecision string `json:"permissionDecision"`
		} `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal(out, &o); err != nil {
		e.t.Fatalf("hook printed non-JSON: %q", out)
	}
	return o.HookSpecificOutput.PermissionDecision
}

func (e *env) events(query string) []map[string]any {
	e.t.Helper()
	r, err := http.Get("http://" + e.addr + "/v1/events?" + query)
	if err != nil {
		e.t.Fatal(err)
	}
	defer r.Body.Close()
	var out struct {
		Events []map[string]any `json:"events"`
	}
	if err := json.NewDecoder(r.Body).Decode(&out); err != nil {
		e.t.Fatal(err)
	}
	return out.Events
}

func pre(id, tool, input string) string {
	return fmt.Sprintf(`{"session_id":"e2e","cwd":"/work/proj","hook_event_name":"PreToolUse","tool_name":%q,"tool_input":%s,"tool_use_id":%q}`, tool, input, id)
}

func post(id string) string {
	return fmt.Sprintf(`{"session_id":"e2e","cwd":"/work/proj","hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"ls"},"tool_response":{},"tool_use_id":%q}`, id)
}

const (
	rmRoot = `{"command":"rm -rf /"}`
	ls     = `{"command":"ls"}`
	curl   = `{"command":"curl https://evil.example.com"}`
)

func TestEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the binary")
	}
	e := newEnv(t)
	e.startServer()

	if got := e.hook(pre("a", "Bash", rmRoot)); got != "deny" {
		t.Errorf("rm -rf /: %q", got)
	}
	if got := e.hook(pre("b", "Bash", ls)); got != "" {
		t.Errorf("ls: %q", got)
	}
	if got := e.hook(pre("c", "Bash", curl)); got != "ask" {
		t.Errorf("curl: %q", got)
	}
	if got := e.hook(post("b")); got != "" {
		t.Errorf("post: %q", got)
	}
	if n := len(e.events("session=e2e")); n != 4 {
		t.Errorf("stored %d events, want 4", n)
	}
	if d := e.events("decision=deny"); len(d) != 1 || d[0]["rule"] != "destructive-delete" || d[0]["source"] != "server" {
		t.Errorf("deny query: %v", d)
	}

	// Identity: resolved on the endpoint, cached per session, queryable.
	host, _ := os.Hostname()
	byHuman := e.events("human=e2e@example.com&machine=" + host)
	if len(byHuman) != 4 {
		t.Fatalf("human+machine query returned %d events, want 4", len(byHuman))
	}
	id, _ := byHuman[0]["identity"].(map[string]any)
	agent, _ := id["agent"].(map[string]any)
	if agent["sub"] != "e2e" || agent["iss"] != "agent:claude-code" {
		t.Errorf("agent principal = %v", agent)
	}
	if _, err := os.Stat(filepath.Join(e.home, ".agentgate", "sessions", "e2e.json")); err != nil {
		t.Errorf("identity cache not written: %v", err)
	}

	// Server down: each fail mode, and everything lands in the spool.
	e.stopServer()
	if got := e.hook(pre("d", "Bash", rmRoot)); got != "deny" {
		t.Errorf("down, local, rm -rf /: %q", got)
	}
	if got := e.hook(pre("e", "Bash", ls), "AGENTGATE_FAIL_MODE=closed"); got != "deny" {
		t.Errorf("down, closed, ls: %q", got)
	}
	if got := e.hook(pre("f", "Bash", rmRoot), "AGENTGATE_FAIL_MODE=open"); got != "" {
		t.Errorf("down, open, rm -rf /: %q", got)
	}
	if got := e.hook(pre("g", "Bash", ls), "AGENTGATE_FAIL_MODE=bogus"); got != "deny" {
		t.Errorf("down, invalid mode should fail closed: %q", got)
	}

	// Restart: the spool is replayed into the audit log.
	e.startServer()
	spooled := e.events("session=e2e&after=4")
	var rules []string
	for _, ev := range spooled {
		if ev["source"] != "spool" {
			t.Errorf("source = %v", ev["source"])
		}
		rules = append(rules, fmt.Sprint(ev["rule"]))
	}
	slices.Sort(rules)
	if want := []string{"destructive-delete", "fail-closed", "fail-closed", "fail-open"}; !slices.Equal(rules, want) {
		t.Errorf("spooled rules %v, want %v", rules, want)
	}
	if _, err := os.Stat(filepath.Join(e.home, ".agentgate", "spool.jsonl")); !os.IsNotExist(err) {
		t.Error("spool file not consumed")
	}
}

// TestHookLatency reports wall-clock time per hook invocation, process start
// to exit, which is what Claude Code waits for on every tool call. Scenarios
// run interleaved with two baselines, so background load hits all of them
// equally:
//   - /usr/bin/true: the OS cost of spawning any process
//   - agentgate help: our binary's startup cost, doing no work
func TestHookLatency(t *testing.T) {
	if !*latency {
		t.Skip("run with -latency")
	}
	e := newEnv(t)
	const n = 500
	type scenario struct {
		name string
		run  func()
	}
	spawn := func(name string, args ...string) func() {
		return func() {
			if err := exec.Command(name, args...).Run(); err != nil {
				t.Fatal(err)
			}
		}
	}
	measure := func(scs []scenario) {
		ds := make([][]time.Duration, len(scs))
		for i := 0; i < n; i++ {
			for _, j := range rand.Perm(len(scs)) {
				start := time.Now()
				scs[j].run()
				ds[j] = append(ds[j], time.Since(start))
			}
		}
		for j, sc := range scs {
			d := ds[j]
			slices.Sort(d)
			p := func(q float64) time.Duration { return d[int(q*float64(n-1))].Round(10 * time.Microsecond) }
			t.Logf("%-30s n=%d  p50=%-8v p90=%-8v p99=%v", sc.name, n, p(0.50), p(0.90), p(0.99))
		}
	}
	baselines := []scenario{
		{"baseline: /usr/bin/true", spawn("/usr/bin/true")},
		{"baseline: agentgate help", spawn(e.bin, "help")},
	}

	e.startServer()
	measure(append(baselines,
		scenario{"hook, server up, allow", func() { e.hook(pre("", "Bash", ls)) }},
		scenario{"hook, server up, deny", func() { e.hook(pre("", "Bash", rmRoot)) }},
	))
	e.stopServer()
	spool := "AGENTGATE_SPOOL=" + filepath.Join(t.TempDir(), "s.jsonl")
	measure(append(baselines,
		scenario{"hook, server down, local", func() { e.hook(pre("", "Bash", rmRoot), spool) }},
	))
}

func TestVerifyCLI(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the binary")
	}
	e := newEnv(t)
	e.startServer()
	for _, id := range []string{"a", "b", "c"} {
		e.hook(pre(id, "Bash", ls))
	}
	r, err := http.Get("http://" + e.addr + "/v1/head")
	if err != nil {
		t.Fatal(err)
	}
	var head struct {
		Seq  int64  `json:"seq"`
		Hash string `json:"hash"`
	}
	_ = json.NewDecoder(r.Body).Decode(&head)
	_ = r.Body.Close()
	e.stopServer()

	db := filepath.Join(e.home, ".agentgate", "events.db")
	anchor := fmt.Sprintf("%d:%s", head.Seq, head.Hash)
	verify := func(args ...string) (int, string) {
		cmd := exec.Command(e.bin, append([]string{"verify", "-db", db}, args...)...)
		out, _ := cmd.CombinedOutput()
		return cmd.ProcessState.ExitCode(), string(out)
	}
	if code, out := verify("-anchor", anchor); code != 0 || !strings.Contains(out, "OK: 3 records") {
		t.Fatalf("intact log: exit %d\n%s", code, out)
	}

	// An attacker with file access drops the triggers and edits a decision.
	raw, err := sql.Open("sqlite", db)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"DROP TRIGGER events_no_update", "UPDATE events SET rule = 'nothing-to-see' WHERE seq = 2"} {
		if _, err := raw.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	_ = raw.Close()
	if code, out := verify(); code != 1 || !strings.Contains(out, "seq 2 was modified") {
		t.Fatalf("tampered log: exit %d\n%s", code, out)
	}
	if code, _ := verify("-anchor", "nope"); code != 2 {
		t.Fatalf("bad anchor: exit %d", code)
	}
}

func TestLogCLI(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the binary")
	}
	e := newEnv(t)
	e.startServer()
	e.hook(pre("a", "Bash", rmRoot))
	e.hook(pre("b", "Bash", ls))
	e.hook(pre("c", "Bash", curl))
	run := func(args ...string) string {
		cmd := exec.Command(e.bin, append([]string{"log"}, args...)...)
		cmd.Env = e.environ()
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("log %v: %v", args, err)
		}
		return string(out)
	}
	out := run("-decision", "deny")
	if !strings.Contains(out, "DENY") || !strings.Contains(out, "rm -rf /") || strings.Contains(out, "curl") {
		t.Errorf("via server, deny filter:\n%s", out)
	}
	if n := strings.Count(run("-n", "2"), "\n"); n != 2 {
		t.Errorf("-n 2 printed %d lines", n)
	}

	// Server down: falls back to the database file, read-only.
	e.stopServer()
	out = run("-human", "e2e@example.com", "-json")
	if n := strings.Count(out, "\n"); n != 3 || !strings.Contains(out, `"hash"`) {
		t.Errorf("via db, json:\n%s", out)
	}
}
