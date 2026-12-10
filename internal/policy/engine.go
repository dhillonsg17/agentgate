package policy

import (
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"path/filepath"
	"strings"

	"github.com/dhillonsg17/agentgate/internal/event"
)

// Engine evaluates events against a policy. It is safe for concurrent use.
type Engine struct {
	rules []Rule
	home  string
}

// NewEngine returns an engine for p. home is used to expand "~".
func NewEngine(p *Policy, home string) *Engine {
	return &Engine{rules: p.Rules, home: filepath.Clean(home)}
}

// action is one normalized thing an event does. A single Bash event can
// contain many actions (a && b | c).
type action struct {
	tool        string
	exec        *execCall // shell commands only
	paths       []pathRef
	domains     []string
	unparseable bool
	text        string
}

var rank = map[event.Decision]int{event.Allow: 0, event.Ask: 1, event.Deny: 2}

// Decide returns the verdict for a pre-tool-use event: the most restrictive
// matching rule wins (deny > ask > allow), ties go to the rule listed first.
func (e *Engine) Decide(ev event.Event) event.Verdict {
	project := ev.ProjectDir
	if project == "" {
		project = ev.CWD
	}
	project = filepath.Clean(project)
	acts := e.actions(ev)

	var human string
	if ev.Identity != nil {
		human = ev.Identity.Human.Subject
	}

	best := event.Verdict{Decision: event.Allow}
	for i := range e.rules {
		r := &e.rules[i]
		if best.Rule != "" && rank[r.Decision] <= rank[best.Decision] {
			continue
		}
		if len(r.Match.Humans) > 0 && (human == "" || !anyGlob(r.Match.Humans, human)) {
			continue
		}
		for _, a := range acts {
			if e.matches(&r.Match, a, project) {
				best = event.Verdict{Decision: r.Decision, Rule: r.ID, Severity: r.Severity, Reason: message(r, a)}
				break
			}
		}
	}
	return best
}

func message(r *Rule, a action) string {
	msg := fmt.Sprintf("AgentGate %s (rule %s): %s", verb(r.Decision), r.ID, strings.TrimSpace(r.Reason))
	if t := strings.TrimSpace(a.text); t != "" {
		if len(t) > 120 {
			t = t[:117] + "..."
		}
		msg += fmt.Sprintf(" Matched: %q.", t)
	}
	return msg
}

func verb(d event.Decision) string {
	switch d {
	case event.Deny:
		return "blocked this"
	case event.Ask:
		return "flagged this for review"
	}
	return "allowed this"
}

// actions normalizes an event's tool input.
func (e *Engine) actions(ev event.Event) []action {
	var in struct {
		Command      string `json:"command"`
		FilePath     string `json:"file_path"`
		NotebookPath string `json:"notebook_path"`
		Path         string `json:"path"`
		URL          string `json:"url"`
	}
	_ = json.Unmarshal(ev.Input, &in) // missing or odd input just yields fewer facts

	base := action{tool: ev.Tool}
	switch ev.Tool {
	case "Bash":
		if strings.TrimSpace(in.Command) == "" {
			return []action{base}
		}
		res := analyzeShell(in.Command, ev.CWD, e.home)
		if res.unparseable {
			return []action{{tool: ev.Tool, unparseable: true, text: in.Command}}
		}
		out := make([]action, 0, len(res.execs))
		for _, x := range res.execs {
			out = append(out, action{tool: ev.Tool, exec: x, paths: x.paths(e.home), domains: x.domains(), text: x.text})
		}
		if len(out) == 0 {
			out = append(out, base)
		}
		return out
	case "Read", "Edit", "Write", "NotebookEdit", "Grep", "Glob":
		for _, p := range []string{in.FilePath, in.NotebookPath, in.Path} {
			if p != "" {
				base.paths = append(base.paths, resolvePath(p, ev.CWD, e.home))
				base.text = p
			}
		}
	case "WebFetch":
		if u, err := url.Parse(in.URL); err == nil && u.Hostname() != "" {
			base.domains = []string{strings.ToLower(u.Hostname())}
		}
		base.text = in.URL
	}
	return []action{base}
}

func (e *Engine) matches(m *Match, a action, project string) bool {
	if len(m.Tools) > 0 && !anyGlob(m.Tools, a.tool) {
		return false
	}
	if m.Unparseable && !a.unparseable {
		return false
	}
	if len(m.Commands) > 0 || len(m.Subcommands) > 0 || len(m.FlagsAny) > 0 ||
		len(m.ArgsAny) > 0 || len(m.PipeTo) > 0 || m.DynamicCommand {
		if a.exec == nil || !matchExec(m, a.exec) {
			return false
		}
	}
	if len(m.PathsAny) > 0 || m.PathEscapesProject || m.PathUnresolved {
		if !e.anyPathMatches(m, a.paths, project) {
			return false
		}
	}
	if len(m.DomainNotIn) > 0 && !anyDomainOutside(a.domains, m.DomainNotIn) {
		return false
	}
	return true
}

func matchExec(m *Match, x *execCall) bool {
	if m.DynamicCommand && !x.dynamicName {
		return false
	}
	if len(m.Commands) > 0 && (x.dynamicName || !anyGlob(m.Commands, x.name)) {
		return false
	}
	if len(m.Subcommands) > 0 {
		if len(x.positionals) == 0 || x.positionals[0].dynamic || !anyGlob(m.Subcommands, x.positionals[0].val) {
			return false
		}
	}
	if len(m.FlagsAny) > 0 && !anyIn(m.FlagsAny, x.flags) {
		return false
	}
	if len(m.ArgsAny) > 0 {
		found := false
		for _, w := range x.positionals {
			if !w.dynamic && anyGlob(m.ArgsAny, w.val) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if len(m.PipeTo) > 0 && !anyIn(m.PipeTo, x.pipedTo) {
		return false
	}
	return true
}

// anyPathMatches reports whether one path satisfies every path condition.
func (e *Engine) anyPathMatches(m *Match, paths []pathRef, project string) bool {
	for _, p := range paths {
		// An unresolved path has no value to glob-match, so it only
		// satisfies rules that ask for unresolved paths, and vice versa.
		if p.unresolved || m.PathUnresolved {
			if p.unresolved && m.PathUnresolved {
				return true
			}
			continue
		}
		if len(m.PathsAny) > 0 && !e.anyPathGlob(m.PathsAny, p.abs) {
			continue
		}
		if e.anyPathGlob(m.PathsExcept, p.abs) {
			continue
		}
		if m.PathEscapesProject && !escapes(p.abs, project) {
			continue
		}
		return true
	}
	return false
}

// escapes reports whether p is the project root itself or outside it.
func escapes(p, project string) bool {
	rel, err := filepath.Rel(project, p)
	return err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, "../")
}

func anyDomainOutside(domains, allow []string) bool {
	for _, d := range domains {
		ok := false
		for _, a := range allow {
			if d == a || strings.HasSuffix(d, "."+a) {
				ok = true
				break
			}
		}
		if !ok {
			return true
		}
	}
	return false
}

func anyGlob(patterns []string, s string) bool {
	for _, p := range patterns {
		if ok, _ := path.Match(p, s); ok {
			return true
		}
	}
	return false
}

func anyIn(keys []string, m map[string]bool) bool {
	for _, k := range keys {
		if m[k] {
			return true
		}
	}
	return false
}

func (e *Engine) anyPathGlob(patterns []string, abs string) bool {
	for _, p := range patterns {
		if matchPath(p, abs, e.home) {
			return true
		}
	}
	return false
}

// matchPath matches an absolute path against a pattern. A pattern without
// "/" matches the base name (*.pem). Otherwise it matches the whole path,
// "~/" expands to home, and "**" matches zero or more directories.
func matchPath(pattern, abs, home string) bool {
	if !strings.Contains(pattern, "/") {
		ok, _ := path.Match(pattern, path.Base(abs))
		return ok
	}
	if strings.HasPrefix(pattern, "~/") {
		pattern = home + pattern[1:]
	}
	return matchSegments(splitPath(pattern), splitPath(abs))
}

func splitPath(p string) []string { return strings.Split(strings.Trim(p, "/"), "/") }

func matchSegments(pat, segs []string) bool {
	for len(pat) > 0 {
		if pat[0] == "**" {
			for i := 0; i <= len(segs); i++ {
				if matchSegments(pat[1:], segs[i:]) {
					return true
				}
			}
			return false
		}
		if len(segs) == 0 {
			return false
		}
		if ok, _ := path.Match(pat[0], segs[0]); !ok {
			return false
		}
		pat, segs = pat[1:], segs[1:]
	}
	return len(segs) == 0
}
