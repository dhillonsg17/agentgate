// Package event defines the canonical audit record that flows from the hook
// to the server and into the store. Every other package speaks this type, so
// the wire format of a specific agent (Claude Code today) stays inside the
// hook package.
package event

import (
	"encoding/json"
	"time"

	"github.com/dhillonsg17/agentgate/internal/identity"
)

// Phase is where in a tool call's lifecycle an event was observed.
type Phase string

const (
	PhasePre         Phase = "pre"          // before the tool runs; a decision is made
	PhasePostSuccess Phase = "post_success" // tool ran and succeeded
	PhasePostFailure Phase = "post_failure" // tool ran and failed
)

// Decision is the policy verdict for a pre-phase event.
type Decision string

const (
	Allow Decision = "allow"
	Ask   Decision = "ask"
	Deny  Decision = "deny"
)

// Event is one observed agent action.
type Event struct {
	Time  time.Time `json:"time"`
	Phase Phase     `json:"phase"`

	// Agent context.
	Agent          string `json:"agent"`      // e.g. "claude-code"
	SessionID      string `json:"session_id"` // agent session
	ToolUseID      string `json:"tool_use_id"`
	SubagentID     string `json:"subagent_id,omitempty"`
	CWD            string `json:"cwd"`
	ProjectDir     string `json:"project_dir,omitempty"`
	PermissionMode string `json:"permission_mode,omitempty"`

	// Who and what performed the action.
	Identity *identity.Identity `json:"identity,omitempty"`

	// The action itself.
	Tool  string          `json:"tool"`
	Input json.RawMessage `json:"input"`

	// Verdict (pre phase only).
	Verdict

	// Outcome (post phases only). The tool's full output is deliberately not
	// stored: it can be large and may itself contain secrets.
	Error      string `json:"error,omitempty"`
	DurationMS int64  `json:"duration_ms,omitempty"`
}

// Verdict is a policy decision and why it was made.
type Verdict struct {
	Decision Decision `json:"decision,omitempty"`
	Rule     string   `json:"rule,omitempty"`     // id of the deciding rule; "" if none matched
	Severity string   `json:"severity,omitempty"` // low, medium, high, critical
	Reason   string   `json:"reason,omitempty"`
}
