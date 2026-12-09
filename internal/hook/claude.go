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

// claudeOutput is what a PreToolUse hook prints on stdout (with exit 0) to
// make a permission decision.
type claudeOutput struct {
	HookSpecificOutput claudeDecision `json:"hookSpecificOutput"`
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
		Error:          in.Error,
		DurationMS:     in.DurationMS,
	}, nil
}
