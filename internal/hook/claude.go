package hook

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/dhillonsg17/agentgate/internal/event"
)

// claudeInput is the JSON Claude Code writes to a command hook's stdin.
// Only the fields we use are listed; unknown fields are ignored so new Claude
// Code versions don't break the hook.
// Reference: https://code.claude.com/docs/en/hooks
type claudeInput struct {
	SessionID      string          `json:"session_id"`
	CWD            string          `json:"cwd"`
	PermissionMode string          `json:"permission_mode"`
	HookEventName  string          `json:"hook_event_name"`
	AgentID        string          `json:"agent_id"`
	ToolName       string          `json:"tool_name"`
	ToolInput      json.RawMessage `json:"tool_input"`
	ToolUseID      string          `json:"tool_use_id"`
	Error          string          `json:"error"`       // PostToolUseFailure
	DurationMS     int64           `json:"duration_ms"` // PostToolUse(Failure)
}

// claudeOutput is what the hook prints on stdout (with exit 0): an optional
// PreToolUse permission decision and an optional warning shown to the user.
type claudeOutput struct {
	HookSpecificOutput *claudeDecision `json:"hookSpecificOutput,omitempty"`
	SystemMessage      string          `json:"systemMessage,omitempty"`
}

type claudeDecision struct {
	HookEventName            string `json:"hookEventName"`
	PermissionDecision       string `json:"permissionDecision"`
	PermissionDecisionReason string `json:"permissionDecisionReason,omitempty"`
}

// toEvent maps Claude Code's hook payload onto the agent-neutral event.
func (in claudeInput) toEvent(now time.Time) (event.Event, error) {
	var phase event.Phase
	switch in.HookEventName {
	case "PreToolUse":
		phase = event.PhasePre
	case "PostToolUse":
		phase = event.PhasePostSuccess
	case "PostToolUseFailure":
		phase = event.PhasePostFailure
	default:
		return event.Event{}, fmt.Errorf("unsupported hook event %q", in.HookEventName)
	}
	if in.ToolName == "" {
		return event.Event{}, fmt.Errorf("missing tool_name")
	}
	return event.Event{
		Time:           now.UTC(),
		Phase:          phase,
		Agent:          "claude-code",
		SessionID:      in.SessionID,
		ToolUseID:      in.ToolUseID,
		SubagentID:     in.AgentID,
		CWD:            in.CWD,
		PermissionMode: in.PermissionMode,
		Tool:           in.ToolName,
		Input:          in.ToolInput,
		Error:          truncate(in.Error, maxErrorLen),
		DurationMS:     in.DurationMS,
	}, nil
}

// maxErrorLen caps the stored error. Claude Code's error string includes the
// tool's stderr, which can be long or contain secrets; the first line
// ("Exit code N") plus a short excerpt is enough for an audit trail.
const maxErrorLen = 256

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	// Don't cut a UTF-8 sequence in half.
	for n > 0 && n < len(s) && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n] + "...[truncated]"
}
