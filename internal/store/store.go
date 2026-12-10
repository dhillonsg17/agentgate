// Package store is the append-only audit log, backed by SQLite.
//
// The server is the only writer. SQLite allows one writer at a time anyway,
// and a single writer is what lets later steps hash-chain records in order.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure Go: no cgo, so the binary cross-compiles

	"github.com/dhillonsg17/agentgate/internal/event"
	"github.com/dhillonsg17/agentgate/internal/identity"
)

// Fixed-width UTC timestamps sort correctly as text.
const timeFormat = "2006-01-02T15:04:05.000000000Z"

// Source says how a record reached the store.
const (
	SourceServer = "server" // hook -> server; the server made the decision
	SourceSpool  = "spool"  // replayed from the hook's spool; decided by the hook
)

// Record is a stored event.
type Record struct {
	Seq        int64     `json:"seq"`
	ReceivedAt time.Time `json:"received_at"`
	Source     string    `json:"source"`
	event.Event
}

// Store is an open audit log.
type Store struct {
	db *sql.DB
}

// Open opens (creating if needed) the database at path and migrates it.
func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	// WAL lets readers run alongside the writer. synchronous=NORMAL in WAL
	// mode can lose the last few commits on power loss but never corrupts
	// the database; FULL would fsync every insert and cost latency on the
	// hook's critical path.
	dsn := path + "?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // one connection: writes are serialized in-process
	s := &Store{db: db}
	if err := s.migrate(context.Background()); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate %s: %w", path, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// migrations are applied in order; PRAGMA user_version records how many ran.
// Never edit one that has shipped: append a new one.
var migrations = []string{
	`CREATE TABLE events (
		seq             INTEGER PRIMARY KEY AUTOINCREMENT,
		received_at     TEXT NOT NULL,
		source          TEXT NOT NULL,
		time            TEXT NOT NULL,
		phase           TEXT NOT NULL,
		agent           TEXT NOT NULL,
		session_id      TEXT NOT NULL,
		tool_use_id     TEXT NOT NULL,
		subagent_id     TEXT NOT NULL DEFAULT '',
		cwd             TEXT NOT NULL,
		project_dir     TEXT NOT NULL DEFAULT '',
		permission_mode TEXT NOT NULL DEFAULT '',
		tool            TEXT NOT NULL,
		input           TEXT NOT NULL,
		decision        TEXT NOT NULL DEFAULT '',
		rule            TEXT NOT NULL DEFAULT '',
		severity        TEXT NOT NULL DEFAULT '',
		reason          TEXT NOT NULL DEFAULT '',
		error           TEXT NOT NULL DEFAULT '',
		duration_ms     INTEGER NOT NULL DEFAULT 0
	);
	-- Replaying the spool twice must not duplicate rows.
	CREATE UNIQUE INDEX events_dedup ON events(tool_use_id, phase) WHERE tool_use_id != '';
	CREATE INDEX events_session ON events(session_id, seq);
	CREATE INDEX events_decision ON events(decision, seq);
	-- Append-only. This stops accidents, not an attacker with file access;
	-- the hash chain is what makes tampering detectable.
	CREATE TRIGGER events_no_update BEFORE UPDATE ON events
		BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
	CREATE TRIGGER events_no_delete BEFORE DELETE ON events
		BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;`,

	// v2: identity. The full claims are kept as JSON; the subjects people
	// filter on are also columns so they can be indexed.
	`ALTER TABLE events ADD COLUMN human_sub   TEXT NOT NULL DEFAULT '';
	ALTER TABLE events ADD COLUMN human_iss   TEXT NOT NULL DEFAULT '';
	ALTER TABLE events ADD COLUMN machine_sub TEXT NOT NULL DEFAULT '';
	ALTER TABLE events ADD COLUMN identity    TEXT NOT NULL DEFAULT '';
	CREATE INDEX events_human ON events(human_sub, seq);
	CREATE INDEX events_machine ON events(machine_sub, seq);`,
}

func (s *Store) migrate(ctx context.Context) error {
	var v int
	if err := s.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return err
	}
	if v > len(migrations) {
		return fmt.Errorf("database schema v%d is newer than this binary (v%d)", v, len(migrations))
	}
	for i := v; i < len(migrations); i++ {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, migrations[i]); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("migration %d: %w", i+1, err)
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", i+1)); err != nil {
			_ = tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// Append stores ev and returns its sequence number. If an event with the
// same tool_use_id and phase already exists, it returns dup=true.
func (s *Store) Append(ctx context.Context, ev event.Event, source string, now time.Time) (seq int64, dup bool, err error) {
	input := string(ev.Input)
	if input == "" {
		input = "null"
	}
	var humanSub, humanIss, machineSub, idJSON string
	if id := ev.Identity; id != nil {
		humanSub, humanIss, machineSub = id.Human.Subject, id.Human.Issuer, id.Machine.Subject
		b, err := json.Marshal(id)
		if err != nil {
			return 0, false, err
		}
		idJSON = string(b)
	}
	err = s.db.QueryRowContext(ctx, `
		INSERT INTO events (received_at, source, time, phase, agent, session_id, tool_use_id,
			subagent_id, cwd, project_dir, permission_mode, tool, input,
			decision, rule, severity, reason, error, duration_ms,
			human_sub, human_iss, machine_sub, identity)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT DO NOTHING
		RETURNING seq`,
		now.UTC().Format(timeFormat), source, ev.Time.UTC().Format(timeFormat), ev.Phase, ev.Agent,
		ev.SessionID, ev.ToolUseID, ev.SubagentID, ev.CWD, ev.ProjectDir, ev.PermissionMode,
		ev.Tool, input, ev.Decision, ev.Rule, ev.Severity, ev.Reason, ev.Error, ev.DurationMS,
		humanSub, humanIss, machineSub, idJSON,
	).Scan(&seq)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, true, nil
	}
	return seq, false, err
}

// Filter selects records. Zero values are ignored.
type Filter struct {
	SessionID string
	Tool      string
	Phase     event.Phase
	Decision  event.Decision
	Rule      string
	Human     string // human principal subject, e.g. an email
	Machine   string // machine principal subject (hostname)
	Since     time.Time
	// AfterSeq returns records with seq > AfterSeq, oldest first (for
	// tailing). Without it, the most recent Limit records are returned,
	// still oldest first.
	AfterSeq int64
	Limit    int
}

const maxLimit = 1000

// Query returns matching records in ascending seq order.
func (s *Store) Query(ctx context.Context, f Filter) ([]Record, error) {
	var where []string
	var args []any
	add := func(cond string, v any) { where = append(where, cond); args = append(args, v) }
	if f.SessionID != "" {
		add("session_id = ?", f.SessionID)
	}
	if f.Tool != "" {
		add("tool = ?", f.Tool)
	}
	if f.Phase != "" {
		add("phase = ?", f.Phase)
	}
	if f.Decision != "" {
		add("decision = ?", f.Decision)
	}
	if f.Rule != "" {
		add("rule = ?", f.Rule)
	}
	if f.Human != "" {
		add("human_sub = ?", f.Human)
	}
	if f.Machine != "" {
		add("machine_sub = ?", f.Machine)
	}
	if !f.Since.IsZero() {
		add("time >= ?", f.Since.UTC().Format(timeFormat))
	}
	if f.AfterSeq > 0 {
		add("seq > ?", f.AfterSeq)
	}
	limit := f.Limit
	if limit <= 0 || limit > maxLimit {
		limit = maxLimit
	}
	order := "DESC"
	if f.AfterSeq > 0 {
		order = "ASC"
	}
	q := `SELECT seq, received_at, source, time, phase, agent, session_id, tool_use_id, subagent_id,
		cwd, project_dir, permission_mode, tool, input, decision, rule, severity, reason, error, duration_ms, identity
		FROM events`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += fmt.Sprintf(" ORDER BY seq %s LIMIT %d", order, limit)

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Record
	for rows.Next() {
		var r Record
		var recv, ts, input, idJSON string
		if err := rows.Scan(&r.Seq, &recv, &r.Source, &ts, &r.Phase, &r.Agent, &r.SessionID, &r.ToolUseID,
			&r.SubagentID, &r.CWD, &r.ProjectDir, &r.PermissionMode, &r.Tool, &input,
			&r.Decision, &r.Rule, &r.Severity, &r.Reason, &r.Error, &r.DurationMS, &idJSON); err != nil {
			return nil, err
		}
		r.ReceivedAt, _ = time.Parse(timeFormat, recv)
		r.Time, _ = time.Parse(timeFormat, ts)
		r.Input = json.RawMessage(input)
		if idJSON != "" {
			r.Identity = new(identity.Identity)
			if err := json.Unmarshal([]byte(idJSON), r.Identity); err != nil {
				return nil, fmt.Errorf("seq %d: decode identity: %w", r.Seq, err)
			}
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if order == "DESC" {
		for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
			out[i], out[j] = out[j], out[i]
		}
	}
	return out, nil
}
