package hook

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/dhillonsg17/agentgate/internal/event"
)

// Spool appends events as JSON lines to a local file when the server is
// unreachable. The server replays and removes it (server.ReplaySpool).
type Spool struct {
	Path string
}

// Record appends one line. Claude Code runs matching hooks in parallel, so
// several hook processes can append at once. With O_APPEND each write(2)
// lands atomically at end-of-file on a local filesystem, so we marshal the
// whole line first and issue exactly one Write to avoid interleaving.
func (f Spool) Record(ev event.Event) error {
	line, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	if err := os.MkdirAll(filepath.Dir(f.Path), 0o700); err != nil {
		return err
	}
	fh, err := os.OpenFile(f.Path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	if _, err := fh.Write(line); err != nil {
		_ = fh.Close() // the write error is the one worth reporting
		return fmt.Errorf("append %s: %w", f.Path, err)
	}
	return fh.Close()
}
