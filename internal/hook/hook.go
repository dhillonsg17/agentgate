// Package hook implements the `agentgate hook` subcommand: the policy
// enforcement point that Claude Code executes around every tool call.
package hook

import (
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/dhillonsg17/agentgate/internal/event"
)

// maxInput bounds how much stdin we read. A Write tool call carries the whole
// file content, so this is generous, but a hook must never read unbounded input.
const maxInput = 16 << 20

// Decider returns a verdict for a pre-phase event.
type Decider interface {
	Decide(event.Event) event.Verdict
}

// Recorder persists an event.
type Recorder interface {
	Record(event.Event) error
}

// Handler wires a Decider and Recorder to Claude Code's hook protocol.
type Handler struct {
	Decider  Decider
	Recorder Recorder
	Now      func() time.Time
	// ProjectDir is the project root ($CLAUDE_PROJECT_DIR). The event's cwd
	// can move around inside it as the agent runs cd.
	ProjectDir string
}

// Run reads one hook payload from r and writes Claude Code's expected
// response to w. A returned error means the hook failed; the caller decides
// what that means for the tool call (see fail modes).
func (h Handler) Run(r io.Reader, w io.Writer) error {
	raw, err := io.ReadAll(io.LimitReader(r, maxInput))
	if err != nil {
		return fmt.Errorf("read stdin: %w", err)
	}
	var in claudeInput
	if err := json.Unmarshal(raw, &in); err != nil {
		return fmt.Errorf("decode hook input: %w", err)
	}
	now := time.Now
	if h.Now != nil {
		now = h.Now
	}
	ev, err := in.toEvent(now())
	if err != nil {
		return err
	}
	ev.ProjectDir = h.ProjectDir

	if ev.Phase == event.PhasePre {
		ev.Verdict = h.Decider.Decide(ev)
	}
	// Record before answering: if the audit write fails we want the caller to
	// know, rather than letting an unaudited action through silently.
	if err := h.Recorder.Record(ev); err != nil {
		return fmt.Errorf("record event: %w", err)
	}
	if ev.Phase != event.PhasePre {
		return nil // post hooks only observe
	}
	return writeDecision(w, ev.Decision, ev.Reason)
}

// writeDecision prints the PreToolUse JSON response.
//
// For Allow we print nothing. An explicit "allow" tells Claude Code to skip
// its own permission prompt, which would let AgentGate *loosen* the user's
// existing permissions. A guardrail should only ever tighten them, so "allow"
// here means "no objection": Claude Code's normal permission flow still runs.
func writeDecision(w io.Writer, d event.Decision, reason string) error {
	if d == event.Allow || d == "" {
		return nil
	}
	return json.NewEncoder(w).Encode(claudeOutput{HookSpecificOutput: claudeDecision{
		HookEventName:            "PreToolUse",
		PermissionDecision:       string(d),
		PermissionDecisionReason: reason,
	}})
}

// AllowAll is a Decider with no policy. It is the step-1 placeholder and the
// fail-open fallback.
type AllowAll struct{}

func (AllowAll) Decide(event.Event) event.Verdict {
	return event.Verdict{Decision: event.Allow}
}
