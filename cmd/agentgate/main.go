// Command agentgate records, attributes and gates the tool calls an AI coding
// agent makes.
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/dhillonsg17/agentgate/internal/hook"
)

const usage = `agentgate: identity, policy and audit for AI agent actions

Usage:
  agentgate hook     read a Claude Code hook payload on stdin, print a decision
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "hook":
		os.Exit(runHook())
	case "-h", "--help", "help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "agentgate: unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
}

func runHook() int {
	h := hook.Handler{
		Decider:  hook.AllowAll{},
		Recorder: hook.FileRecorder{Path: logPath()},
	}
	if err := h.Run(os.Stdin, os.Stdout); err != nil {
		// Exit 1 is a non-blocking error for Claude Code: the tool call
		// proceeds and the user sees this message. Fail modes come later.
		fmt.Fprintf(os.Stderr, "agentgate: %v\n", err)
		return 1
	}
	return 0
}

// logPath is where events are appended: $AGENTGATE_LOG, or
// ~/.agentgate/events.jsonl.
func logPath() string {
	if p := os.Getenv("AGENTGATE_LOG"); p != "" {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "agentgate-events.jsonl"
	}
	return filepath.Join(home, ".agentgate", "events.jsonl")
}
