package identity

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestLocalResolve(t *testing.T) {
	l := Local{GitEmail: func(context.Context, string) string { return "dev@example.com" }}
	id := l.Resolve(context.Background(), Request{Agent: "claude-code", SessionID: "s1", SubagentID: "a1", CWD: "/p"})

	if id.Human.Subject != "dev@example.com" || id.Human.Issuer != "local:git-config" || id.Human.Verified {
		t.Errorf("human = %+v", id.Human)
	}
	if id.Human.Attributes["os_user"] == "" || id.Human.Attributes["uid"] == "" {
		t.Errorf("OS attributes missing: %+v", id.Human.Attributes)
	}
	if host, _ := os.Hostname(); id.Machine.Subject != host || id.Machine.Attributes["os"] == "" {
		t.Errorf("machine = %+v", id.Machine)
	}
	if id.Agent.Issuer != "agent:claude-code" || id.Agent.Subject != "s1" || id.Agent.Attributes["subagent_id"] != "a1" {
		t.Errorf("agent = %+v", id.Agent)
	}
}

func TestLocalFallsBackToOSUser(t *testing.T) {
	l := Local{GitEmail: func(context.Context, string) string { return "" }}
	id := l.Resolve(context.Background(), Request{SessionID: "s1"})
	if id.Human.Issuer != "local:os" || id.Human.Subject == "" || id.Human.Subject != id.Human.Attributes["os_user"] {
		t.Errorf("human = %+v", id.Human)
	}
}

func TestGitConfigEmail(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	run := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	run("init", "-q")
	run("config", "user.email", "repo-local@example.com")
	if got := gitConfigEmail(context.Background(), dir); got != "repo-local@example.com" {
		t.Errorf("got %q", got)
	}
}

type countingResolver struct{ calls atomic.Int32 }

func (c *countingResolver) Resolve(_ context.Context, r Request) Identity {
	c.calls.Add(1)
	return Identity{Human: Principal{Subject: "h@" + r.CWD}, Agent: Principal{Subject: r.SessionID}}
}

func TestFileCache(t *testing.T) {
	ctx := context.Background()
	next := &countingResolver{}
	c := FileCache{Dir: filepath.Join(t.TempDir(), "sessions"), Next: next}

	a := c.Resolve(ctx, Request{SessionID: "s1", CWD: "/a"})
	b := c.Resolve(ctx, Request{SessionID: "s1", CWD: "/a", SubagentID: "sub"})
	if next.calls.Load() != 1 {
		t.Fatalf("cache miss on repeat: %d calls", next.calls.Load())
	}
	if a.Human.Subject != b.Human.Subject || b.Agent.Attributes["subagent_id"] != "sub" {
		t.Errorf("cached identity wrong: %+v", b)
	}
	if c.Resolve(ctx, Request{SessionID: "s1", CWD: "/b"}).Human.Subject != "h@/b" || next.calls.Load() != 2 {
		t.Error("different cwd should resolve separately")
	}
	c.Resolve(ctx, Request{SessionID: "s2", CWD: "/a"})
	if next.calls.Load() != 3 {
		t.Error("different session should resolve separately")
	}
}

func TestFileCacheSurvivesCorruptFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "s1.json"), []byte("{garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	next := &countingResolver{}
	id := FileCache{Dir: dir, Next: next}.Resolve(context.Background(), Request{SessionID: "s1", CWD: "/a"})
	if id.Human.Subject != "h@/a" || next.calls.Load() != 1 {
		t.Fatalf("got %+v", id)
	}
}

func TestCacheNameIsSafe(t *testing.T) {
	if got := cacheName("0b9f-4c1e_ABC"); got != "0b9f-4c1e_ABC" {
		t.Errorf("plain id changed: %q", got)
	}
	for _, evil := range []string{"../../.ssh/authorized_keys", "a/b", "", strings.Repeat("x", 200), "s1\x00"} {
		got := cacheName(evil)
		if strings.ContainsAny(got, "/\\.\x00") || got == "" || len(got) > 128 {
			t.Errorf("cacheName(%q) = %q", evil, got)
		}
	}
}
