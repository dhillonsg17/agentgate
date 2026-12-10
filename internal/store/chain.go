package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/dhillonsg17/agentgate/internal/event"
)

// Each row's hash is SHA-256 over the canonical encoding of every stored
// column, including seq and prev_hash. Changing, deleting, inserting or
// reordering any row breaks the link to every row after it.
//
// What this does NOT give you: someone who can write the database file can
// rewrite a suffix of the log and recompute every hash after it. A chain
// only proves integrity relative to a head you trust, so the head must be
// kept somewhere the attacker can't reach (printed in CI, shipped to a
// remote log, signed). `agentgate verify -anchor seq:hash` checks a head
// recorded earlier is still part of the chain.

const genesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// row is the stored form of a record: exactly the column values. It is
// both what gets hashed and what gets inserted, so the two can't drift.
// Field order is the canonical encoding order: never reorder or rename;
// append new fields only together with a migration.
type row struct {
	Seq            int64  `json:"seq"`
	ReceivedAt     string `json:"received_at"`
	Source         string `json:"source"`
	Time           string `json:"time"`
	Phase          string `json:"phase"`
	Agent          string `json:"agent"`
	SessionID      string `json:"session_id"`
	ToolUseID      string `json:"tool_use_id"`
	SubagentID     string `json:"subagent_id"`
	CWD            string `json:"cwd"`
	ProjectDir     string `json:"project_dir"`
	PermissionMode string `json:"permission_mode"`
	Tool           string `json:"tool"`
	Input          string `json:"input"`
	Decision       string `json:"decision"`
	Rule           string `json:"rule"`
	Severity       string `json:"severity"`
	Reason         string `json:"reason"`
	Error          string `json:"error"`
	DurationMS     int64  `json:"duration_ms"`
	HumanSub       string `json:"human_sub"`
	HumanIss       string `json:"human_iss"`
	MachineSub     string `json:"machine_sub"`
	Identity       string `json:"identity"`
	PrevHash       string `json:"prev_hash"`
	Hash           string `json:"-"` // the output, not an input
}

const rowColumns = `seq, received_at, source, time, phase, agent, session_id, tool_use_id,
	subagent_id, cwd, project_dir, permission_mode, tool, input, decision, rule, severity,
	reason, error, duration_ms, human_sub, human_iss, machine_sub, identity, prev_hash, hash`

var placeholders = strings.TrimSuffix(strings.Repeat("?,", strings.Count(rowColumns, ",")+1), ",")

func (r *row) args() []any {
	return []any{r.Seq, r.ReceivedAt, r.Source, r.Time, r.Phase, r.Agent, r.SessionID, r.ToolUseID,
		r.SubagentID, r.CWD, r.ProjectDir, r.PermissionMode, r.Tool, r.Input, r.Decision, r.Rule, r.Severity,
		r.Reason, r.Error, r.DurationMS, r.HumanSub, r.HumanIss, r.MachineSub, r.Identity, r.PrevHash, r.Hash}
}

func (r *row) dest() []any {
	return []any{&r.Seq, &r.ReceivedAt, &r.Source, &r.Time, &r.Phase, &r.Agent, &r.SessionID, &r.ToolUseID,
		&r.SubagentID, &r.CWD, &r.ProjectDir, &r.PermissionMode, &r.Tool, &r.Input, &r.Decision, &r.Rule, &r.Severity,
		&r.Reason, &r.Error, &r.DurationMS, &r.HumanSub, &r.HumanIss, &r.MachineSub, &r.Identity, &r.PrevHash, &r.Hash}
}

func newRow(ev event.Event, source string, now time.Time) (row, error) {
	r := row{
		ReceivedAt: now.UTC().Format(timeFormat), Source: source, Time: ev.Time.UTC().Format(timeFormat),
		Phase: string(ev.Phase), Agent: ev.Agent, SessionID: ev.SessionID, ToolUseID: ev.ToolUseID,
		SubagentID: ev.SubagentID, CWD: ev.CWD, ProjectDir: ev.ProjectDir, PermissionMode: ev.PermissionMode,
		Tool: ev.Tool, Input: string(ev.Input), Decision: string(ev.Decision), Rule: ev.Rule,
		Severity: ev.Severity, Reason: ev.Reason, Error: ev.Error, DurationMS: ev.DurationMS,
	}
	if r.Input == "" {
		r.Input = "null"
	}
	if id := ev.Identity; id != nil {
		r.HumanSub, r.HumanIss, r.MachineSub = id.Human.Subject, id.Human.Issuer, id.Machine.Subject
		b, err := json.Marshal(id)
		if err != nil {
			return row{}, err
		}
		r.Identity = string(b)
	}
	return r, nil
}

// computeHash returns hex(SHA-256(canonical JSON of the row)). encoding/json
// marshals struct fields in declaration order with fixed escaping, so the
// encoding is deterministic.
func (r *row) computeHash() string {
	b, err := json.Marshal(r)
	if err != nil {
		panic(err) // strings and ints always marshal
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// backfillChain hashes rows that predate the chain, in seq order.
func backfillChain(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `SELECT `+rowColumns+` FROM events ORDER BY seq`)
	if err != nil {
		return err
	}
	var all []row
	for rows.Next() {
		var r row
		if err := rows.Scan(r.dest()...); err != nil {
			_ = rows.Close()
			return err
		}
		all = append(all, r)
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	prev := genesisHash
	for _, r := range all {
		r.PrevHash = prev
		r.Hash = r.computeHash()
		if _, err := tx.ExecContext(ctx, `UPDATE events SET prev_hash = ?, hash = ? WHERE seq = ?`, r.PrevHash, r.Hash, r.Seq); err != nil {
			return err
		}
		prev = r.Hash
	}
	return nil
}

// VerifyResult reports on a chain check.
type VerifyResult struct {
	Rows int64 `json:"rows"`
	Head Head  `json:"head"`
	// Problem is empty when the chain is intact; otherwise it describes the
	// first break, at BadSeq.
	Problem string `json:"problem,omitempty"`
	BadSeq  int64  `json:"bad_seq,omitempty"`
	// AnchorFound reports whether the anchor passed to Verify is in the chain.
	AnchorFound bool `json:"anchor_found,omitempty"`
}

// OK reports whether the chain is intact.
func (v VerifyResult) OK() bool { return v.Problem == "" }

// Verify walks the whole chain: sequence numbers must be contiguous from 1,
// each prev_hash must equal the previous row's hash, and each stored hash
// must match a recomputation. If anchor is non-nil, the row at anchor.Seq
// must carry anchor.Hash.
func (s *Store) Verify(ctx context.Context, anchor *Head) (VerifyResult, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+rowColumns+` FROM events ORDER BY seq`)
	if err != nil {
		return VerifyResult{}, err
	}
	defer rows.Close()

	res := VerifyResult{Head: Head{Hash: genesisHash}}
	fail := func(seq int64, format string, args ...any) (VerifyResult, error) {
		res.BadSeq, res.Problem = seq, fmt.Sprintf(format, args...)
		return res, nil
	}
	for rows.Next() {
		var r row
		if err := rows.Scan(r.dest()...); err != nil {
			return VerifyResult{}, err
		}
		switch want := res.Head.Seq + 1; {
		case r.Seq != want:
			return fail(want, "seq %d is missing (next row is %d): rows were deleted", want, r.Seq)
		case r.PrevHash != res.Head.Hash:
			return fail(r.Seq, "seq %d does not link to seq %d: prev_hash mismatch", r.Seq, res.Head.Seq)
		case r.Hash != r.computeHash():
			return fail(r.Seq, "seq %d was modified: stored hash does not match its contents", r.Seq)
		}
		if anchor != nil && r.Seq == anchor.Seq {
			if r.Hash != anchor.Hash {
				return fail(r.Seq, "seq %d does not match the anchor: the log was rewritten from here", r.Seq)
			}
			res.AnchorFound = true
		}
		res.Rows++
		res.Head = Head{Seq: r.Seq, Hash: r.Hash}
	}
	if err := rows.Err(); err != nil {
		return VerifyResult{}, err
	}
	if anchor != nil && !res.AnchorFound {
		return fail(anchor.Seq, "anchor seq %d is past the end of the log (head is %d): rows were truncated", anchor.Seq, res.Head.Seq)
	}
	return res, nil
}
