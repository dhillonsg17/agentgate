// Command agentgate records, attributes and gates the tool calls an AI coding
// agent makes.
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/dhillonsg17/agentgate/internal/hook"
	"github.com/dhillonsg17/agentgate/internal/policy"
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
	engine, err := loadEngine()
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentgate: %v\n", err)
		return 1
	}
	h := hook.Handler{
		Decider:    engine,
		Recorder:   hook.FileRecorder{Path: logPath()},
		ProjectDir: os.Getenv("CLAUDE_PROJECT_DIR"),
	}
	if err := h.Run(os.Stdin, os.Stdout); err != nil {
		// Exit 1 is a non-blocking error for Claude Code: the tool call
		// proceeds and the user sees this message. Fail modes come later.
		fmt.Fprintf(os.Stderr, "agentgate: %v\n", err)
		return 1
	}
	return 0
}

// loadEngine loads $AGENTGATE_POLICY, or the built-in default policy.
func loadEngine() (*policy.Engine, error) {
	var (
		p   *policy.Policy
		err error
	)
	if path := os.Getenv("AGENTGATE_POLICY"); path != "" {
		p, err = policy.Load(path)
	} else {
		p, err = policy.Default()
	}
	if err != nil {
		return nil, err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	return policy.NewEngine(p, home), nil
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
