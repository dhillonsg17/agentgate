// Package policy decides whether an agent action is allowed, needs a human,
// or is denied. Rules are declared in YAML; this package turns each event
// into normalized actions (shell commands, paths, domains) and matches them.
package policy

import (
	"bytes"
	_ "embed"
	"fmt"
	"os"

	"go.yaml.in/yaml/v3"

	"github.com/dhillonsg17/agentgate/internal/event"
)

//go:embed default.yaml
var defaultYAML []byte

// Policy is a parsed policy file.
type Policy struct {
	Version int    `yaml:"version"`
	Rules   []Rule `yaml:"rules"`
}

// Rule is one policy rule. Every condition set in Match must hold (AND);
// list-valued conditions match if any element matches (OR).
type Rule struct {
	ID       string         `yaml:"id"`
	Decision event.Decision `yaml:"decision"`
	Severity string         `yaml:"severity"`
	Reason   string         `yaml:"reason"`
	Match    Match          `yaml:"match"`
}

// Match holds a rule's conditions. Unset fields are ignored.
type Match struct {
	// Tools the rule applies to, e.g. Bash, Read, WebFetch, mcp__github__*.
	Tools []string `yaml:"tools"`

	// Humans restricts the rule to actions on behalf of these principals
	// (globs over the human subject, e.g. "*@contractor.example"). Local
	// identity is self-asserted, so use this to add restrictions, never to
	// grant exceptions: anyone can set their git email to an admin's.
	Humans []string `yaml:"humans"`

	// Conditions on a shell command (one simple command, after unwrapping
	// sudo/env/bash -c and friends). Setting any of these means the rule only
	// matches shell commands.
	Commands       []string `yaml:"commands"`        // program name globs; empty = any program
	Subcommands    []string `yaml:"subcommands"`     // first positional argument, e.g. push
	FlagsAny       []string `yaml:"flags_any"`       // -rf yields r, f and rf; --force yields force
	ArgsAny        []string `yaml:"args_any"`        // globs over positional arguments
	PipeTo         []string `yaml:"pipe_to"`         // output flows into one of these programs
	DynamicCommand bool     `yaml:"dynamic_command"` // program name is only known at runtime

	// Unparseable matches shell input the parser rejects.
	Unparseable bool `yaml:"unparseable"`

	// Conditions on the paths an action touches. A rule matches if at least
	// one path satisfies all of them together.
	PathsAny           []string `yaml:"paths_any"`            // globs; no "/" means match the base name
	PathsExcept        []string `yaml:"paths_except"`         // globs that exempt a path
	PathEscapesProject bool     `yaml:"path_escapes_project"` // the project root itself, or outside it
	PathUnresolved     bool     `yaml:"path_unresolved"`      // path only known at runtime

	// DomainNotIn matches when a URL's host is not one of these domains or
	// their subdomains.
	DomainNotIn []string `yaml:"domain_not_in"`
}

// Default returns the built-in policy.
func Default() (*Policy, error) { return Parse(defaultYAML) }

// Load reads a policy file.
func Load(path string) (*Policy, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	p, err := Parse(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return p, nil
}

// Parse decodes and validates a policy. Unknown fields are rejected: a typo
// like "flag_any" would otherwise be silently dropped and widen the rule.
func Parse(b []byte) (*Policy, error) {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	var p Policy
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("parse policy: %w", err)
	}
	if err := p.validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

var severities = map[string]bool{"low": true, "medium": true, "high": true, "critical": true}

func (p *Policy) validate() error {
	if p.Version != 1 {
		return fmt.Errorf("unsupported policy version %d", p.Version)
	}
	seen := map[string]bool{}
	for i, r := range p.Rules {
		switch {
		case r.ID == "":
			return fmt.Errorf("rule %d: missing id", i)
		case seen[r.ID]:
			return fmt.Errorf("rule %q: duplicate id", r.ID)
		case r.Decision != event.Allow && r.Decision != event.Ask && r.Decision != event.Deny:
			return fmt.Errorf("rule %q: decision must be allow, ask or deny", r.ID)
		case !severities[r.Severity]:
			return fmt.Errorf("rule %q: severity must be low, medium, high or critical", r.ID)
		case r.Reason == "":
			return fmt.Errorf("rule %q: missing reason", r.ID)
		}
		seen[r.ID] = true
	}
	return nil
}
