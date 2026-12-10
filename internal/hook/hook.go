// Package hook implements the `agentgate hook` subcommand: the policy
// enforcement point that Claude Code executes around every tool call.
//
// The hook asks the server for a verdict. If the server can't be reached it
// falls back according to FailMode, and spools the event to a local file
// that the server replays later, so the audit trail has no holes.
package hook

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/dhillonsg17/agentgate/internal/event"
	"github.com/dhillonsg17/agentgate/internal/identity"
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

// Submitter sends an event to the server and returns its verdict.
type Submitter interface {
	Submit(context.Context, event.Event) (event.Verdict, error)
}

// FailMode says what to do when the server is unreachable.
type FailMode string

const (
	FailOpen   FailMode = "open"   // allow without a policy check
	FailClosed FailMode = "closed" // deny every action
	FailLocal  FailMode = "local"  // evaluate the policy in the hook (default)
)

// ParseFailMode validates a fail mode string; "" means FailLocal.
func ParseFailMode(s string) (FailMode, error) {
	switch m := FailMode(s); m {
	case "":
		return FailLocal, nil
	case FailOpen, FailClosed, FailLocal:
		return m, nil
	}
	return "", fmt.Errorf("fail mode must be open, closed or local, got %q", s)
}

// Handler wires the server, the local fallback and the spool to Claude
// Code's hook protocol.
type Handler struct {
	Server Submitter
	Spool  Recorder
	// Identity attributes each event. The hook runs on the endpoint, so it
	// is where local identity can be observed; the server stores the claims
	// as asserted (see identity.Principal.Verified).
	Identity identity.Resolver
	FailMode FailMode
	// Local loads the policy for FailLocal. It is only called when the server
	// is unreachable, so the common path doesn't pay to parse the policy.
	Local func() (Decider, error)
	// ProjectDir is the project root ($CLAUDE_PROJECT_DIR). The event's cwd
	// can move around inside it as the agent runs cd.
	ProjectDir string
	Timeout    time.Duration // server round trip; default 500ms
	Now        func() time.Time
}

// Run reads one hook payload from r and writes Claude Code's expected
// response to w. An error means the payload itself was unusable.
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
	if h.Identity != nil {
		// Own budget (the git lookup has a 1s cap), so a slow lookup on a
		// cache miss doesn't eat the server round trip's timeout.
		id := h.Identity.Resolve(context.Background(), identity.Request{
			Agent: ev.Agent, SessionID: ev.SessionID, SubagentID: ev.SubagentID, CWD: ev.CWD,
		})
		ev.Identity = &id
	}

	timeout := h.Timeout
	if timeout == 0 {
		timeout = 500 * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	var warning string
	verdict, err := h.submit(ctx, ev)
	if err != nil {
		verdict = h.fallback(ev)
		if ev.Phase == event.PhasePre {
			ev.Verdict = verdict
		}
		if serr := h.Spool.Record(ev); serr != nil {
			// Neither the server nor the spool has this event: the action
			// would be unaudited. Fail closed refuses it; the other modes
			// let it through and tell the user.
			if h.FailMode == FailClosed && ev.Phase == event.PhasePre {
				verdict = closedVerdict("the audit spool is not writable either")
			}
			warning = fmt.Sprintf("AgentGate could not record this action (server: %v; spool: %v).", err, serr)
		}
	}
	if ev.Phase != event.PhasePre {
		verdict = event.Verdict{} // post hooks only observe
	}
	return writeOutput(w, verdict, warning)
}

func (h Handler) submit(ctx context.Context, ev event.Event) (event.Verdict, error) {
	if h.Server == nil {
		return event.Verdict{}, fmt.Errorf("no server configured")
	}
	return h.Server.Submit(ctx, ev)
}

// fallback decides when the server can't.
func (h Handler) fallback(ev event.Event) event.Verdict {
	if ev.Phase != event.PhasePre {
		return event.Verdict{}
	}
	switch h.FailMode {
	case FailOpen:
		return event.Verdict{Decision: event.Allow, Rule: "fail-open", Severity: "low",
			Reason: "AgentGate server unreachable; allowed without a policy check (fail-open)."}
	case FailClosed:
		return closedVerdict("the AgentGate server is unreachable")
	}
	if h.Local == nil {
		return closedVerdict("no local policy is available")
	}
	d, err := h.Local()
	if err != nil {
		return closedVerdict(fmt.Sprintf("the local policy failed to load: %v", err))
	}
	return d.Decide(ev)
}

func closedVerdict(why string) event.Verdict {
	return event.Verdict{Decision: event.Deny, Rule: "fail-closed", Severity: "high",
		Reason: fmt.Sprintf("AgentGate denied this because %s. Ask the user to run `agentgate serve`.", why)}
}

// writeOutput prints the hook's JSON response, if any.
//
// For Allow we print no decision. An explicit "allow" tells Claude Code to
// skip its own permission prompt, which would let AgentGate *loosen* the
// user's existing permissions. A guardrail should only ever tighten them, so
// "allow" here means "no objection": Claude Code's normal permission flow
// still runs. A warning goes in systemMessage, which the user sees.
func writeOutput(w io.Writer, v event.Verdict, warning string) error {
	var out claudeOutput
	if v.Decision == event.Deny || v.Decision == event.Ask {
		out.HookSpecificOutput = &claudeDecision{
			HookEventName:            "PreToolUse",
			PermissionDecision:       string(v.Decision),
			PermissionDecisionReason: v.Reason,
		}
	}
	out.SystemMessage = warning
	if out.HookSpecificOutput == nil && out.SystemMessage == "" {
		return nil
	}
	return json.NewEncoder(w).Encode(out)
}
