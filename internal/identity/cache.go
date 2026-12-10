package identity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
)

// FileCache wraps a Resolver with a per-session cache on disk. Each hook
// call is a new process, so an in-memory cache would never hit; a small file
// per session turns an ~8ms git lookup into a sub-millisecond read.
//
// Entries are keyed by working directory because git identity is
// per-repository. They live as long as the session: a git config change
// mid-session is picked up by the next session.
type FileCache struct {
	Dir  string // e.g. ~/.agentgate/sessions
	Next Resolver
}

type cacheFile struct {
	ByCWD map[string]Identity `json:"by_cwd"`
}

// Resolve implements Resolver.
func (c FileCache) Resolve(ctx context.Context, r Request) Identity {
	path := filepath.Join(c.Dir, cacheName(r.SessionID)+".json")
	var cf cacheFile
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &cf) // a corrupt cache is just a miss
	}
	if id, ok := cf.ByCWD[r.CWD]; ok && id.Agent.Subject == r.SessionID {
		id.Agent = c.agentFor(id.Agent, r) // subagent varies per call
		return id
	}

	id := c.Next.Resolve(ctx, r)
	if cf.ByCWD == nil {
		cf.ByCWD = map[string]Identity{}
	}
	cached := id
	cached.Agent.Attributes = nil
	cf.ByCWD[r.CWD] = cached
	_ = writeAtomic(path, cf) // best effort: a failed write is a future miss
	return id
}

func (FileCache) agentFor(p Principal, r Request) Principal {
	p.Attributes = nil
	if r.SubagentID != "" {
		p.Attributes = map[string]string{"subagent_id": r.SubagentID}
	}
	return p
}

var safeName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// cacheName turns a session id into a file name. Session ids come from the
// hook payload, so anything that isn't plainly safe is hashed: a crafted id
// like "../../.ssh/x" must not become a path.
func cacheName(session string) string {
	if safeName.MatchString(session) {
		return session
	}
	sum := sha256.Sum256([]byte(session))
	return "h-" + hex.EncodeToString(sum[:16])
}

// writeAtomic writes via a temp file and rename, so a concurrent hook never
// reads a half-written file. Two hooks racing can still drop each other's
// new entry; that only costs a later cache miss.
func writeAtomic(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	return os.Rename(tmp.Name(), path)
}
