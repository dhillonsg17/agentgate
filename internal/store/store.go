// Package store is the append-only, hash-chained audit log, backed by SQLite.
//
// The server is the only writer. Each row stores the hash of the row before
// it, so the chain can only be extended in order by one writer at a time:
// that is why the hook never writes here directly.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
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
	PrevHash   string    `json:"prev_hash"`
	Hash       string    `json:"hash"`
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
	//
	// _txlock=immediate takes the write lock when a transaction begins, so
	// reading the chain head and appending after it is atomic even if a
	// second process opens the same file.
	q := "_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)&_txlock=immediate"
	db, err := sql.Open("sqlite", fileURI(path, q))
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

// OpenReadOnly opens an existing database without migrating it, for
// verification and queries that must not change the file.
func OpenReadOnly(path string) (*Store, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", fileURI(path, "mode=ro&_pragma=busy_timeout(5000)"))
	if err != nil {
		return nil, err
	}
	s := &Store{db: db}
	var v int
	if err := db.QueryRow("PRAGMA user_version").Scan(&v); err != nil {
		_ = db.Close()
		return nil, err
	}
	if v != len(migrations) {
		_ = db.Close()
		return nil, fmt.Errorf("%s has schema v%d; this binary expects v%d (run agentgate serve to upgrade)", path, v, len(migrations))
	}
	return s, nil
}

// fileURI builds a SQLite URI, escaping paths with spaces or '?'.
func fileURI(path, query string) string {
	return (&url.URL{Scheme: "file", OmitHost: true, Path: path, RawQuery: query}).String()
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// A migration is SQL plus an optional Go step that runs in the same
// transaction. Never edit one that has shipped: append a new one.
type migration struct {
	sql   string
	after func(context.Context, *sql.Tx) error
}

// migrations are applied in order; PRAGMA user_version records how many ran.
var migrations = []migration{
	{sql: `CREATE TABLE events (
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
		BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;`},

	// v2: identity. The full claims are kept as JSON; the subjects people
	// filter on are also columns so they can be indexed.
	{sql: `ALTER TABLE events ADD COLUMN human_sub   TEXT NOT NULL DEFAULT '';
	ALTER TABLE events ADD COLUMN human_iss   TEXT NOT NULL DEFAULT '';
	ALTER TABLE events ADD COLUMN machine_sub TEXT NOT NULL DEFAULT '';
	ALTER TABLE events ADD COLUMN identity    TEXT NOT NULL DEFAULT '';
	CREATE INDEX events_human ON events(human_sub, seq);
	CREATE INDEX events_machine ON events(machine_sub, seq);`},

	// v3: hash chain. Rows written before this version are chained during
	// the upgrade, so the chain vouches for them only from the upgrade on.
	// The append-only triggers are dropped for the backfill and restored.
	{sql: `ALTER TABLE events ADD COLUMN prev_hash TEXT NOT NULL DEFAULT '';
	ALTER TABLE events ADD COLUMN hash      TEXT NOT NULL DEFAULT '';
	DROP TRIGGER events_no_update;`,
		after: func(ctx context.Context, tx *sql.Tx) error {
			if err := backfillChain(ctx, tx); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `CREATE TRIGGER events_no_update BEFORE UPDATE ON events
				BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;`)
			return err
		}},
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
		if err := s.inTx(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, migrations[i].sql); err != nil {
				return err
			}
			if f := migrations[i].after; f != nil {
				if err := f(ctx, tx); err != nil {
					return err
				}
			}
			_, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", i+1))
			return err
		}); err != nil {
			return fmt.Errorf("migration %d: %w", i+1, err)
		}
	}
	return nil
}

func (s *Store) inTx(ctx context.Context, f func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := f(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// Append stores ev at the head of the chain and returns its sequence
// number. If an event with the same tool_use_id and phase already exists,
// nothing is written and dup is true.
func (s *Store) Append(ctx context.Context, ev event.Event, source string, now time.Time) (seq int64, dup bool, err error) {
	r, err := newRow(ev, source, now)
	if err != nil {
		return 0, false, err
	}
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		if r.ToolUseID != "" {
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM events WHERE tool_use_id = ? AND phase = ?`,
				r.ToolUseID, r.Phase).Scan(&n); err != nil {
				return err
			}
			if n > 0 {
				dup = true
				return nil
			}
		}
		head, err := chainHead(ctx, tx)
		if err != nil {
			return err
		}
		r.Seq, r.PrevHash = head.Seq+1, head.Hash
		r.Hash = r.computeHash()
		_, err = tx.ExecContext(ctx, `INSERT INTO events (`+rowColumns+`) VALUES (`+placeholders+`)`, r.args()...)
		return err
	})
	if err != nil || dup {
		return 0, dup, err
	}
	return r.Seq, false, nil
}

// Head is the latest link in the chain.
type Head struct {
	Seq  int64  `json:"seq"`
	Hash string `json:"hash"`
}

// Head returns the chain head; for an empty log, seq 0 and the genesis hash.
func (s *Store) Head(ctx context.Context) (Head, error) {
	return chainHead(ctx, s.db)
}

type queryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func chainHead(ctx context.Context, q queryer) (Head, error) {
	var h Head
	err := q.QueryRowContext(ctx, `SELECT seq, hash FROM events ORDER BY seq DESC LIMIT 1`).Scan(&h.Seq, &h.Hash)
	if errors.Is(err, sql.ErrNoRows) {
		return Head{Hash: genesisHash}, nil
	}
	return h, err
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
	q := `SELECT ` + rowColumns + ` FROM events`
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
		var r row
		if err := rows.Scan(r.dest()...); err != nil {
			return nil, err
		}
		rec, err := r.record()
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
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

// record converts a stored row back to a Record.
func (r row) record() (Record, error) {
	rec := Record{Seq: r.Seq, Source: r.Source, PrevHash: r.PrevHash, Hash: r.Hash}
	rec.ReceivedAt, _ = time.Parse(timeFormat, r.ReceivedAt)
	rec.Time, _ = time.Parse(timeFormat, r.Time)
	rec.Phase = event.Phase(r.Phase)
	rec.Agent, rec.SessionID, rec.ToolUseID, rec.SubagentID = r.Agent, r.SessionID, r.ToolUseID, r.SubagentID
	rec.CWD, rec.ProjectDir, rec.PermissionMode, rec.Tool = r.CWD, r.ProjectDir, r.PermissionMode, r.Tool
	rec.Input = json.RawMessage(r.Input)
	rec.Verdict = event.Verdict{Decision: event.Decision(r.Decision), Rule: r.Rule, Severity: r.Severity, Reason: r.Reason}
	rec.Error, rec.DurationMS = r.Error, r.DurationMS
	if r.Identity != "" {
		rec.Identity = new(identity.Identity)
		if err := json.Unmarshal([]byte(r.Identity), rec.Identity); err != nil {
			return Record{}, fmt.Errorf("seq %d: decode identity: %w", r.Seq, err)
		}
	}
	return rec, nil
}
