package policy

import (
	"net/url"
	"path/filepath"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// A shell command is analyzed with a real parser rather than regexes, so
// quoting ('r''m'), escaping (\rm), flag order (-fr, -r -f), chaining (&&, ;,
// ||), subshells, $(...), functions and nested `bash -c "..."` all reduce to
// the same list of simple commands.

// maxDepth bounds recursion into `bash -c` / `eval` strings.
const maxDepth = 4

// word is one shell word after quote removal. Dynamic words contain a
// parameter, command or arithmetic expansion whose value is only known at
// runtime; val then holds whatever could be resolved.
type word struct {
	val     string
	dynamic bool
}

// execCall is one simple command, after unwrapping sudo/env/timeout/etc.
type execCall struct {
	name        string          // program base name, e.g. "rm"
	dynamicName bool            // program name computed at runtime
	flags       map[string]bool // -rf => r, f, rf; --force => force
	flagVals    []word          // values of flags: -o out, --data=@x
	positionals []word
	redirects   []word // redirection targets: > file, < file
	dir         string // effective working directory; "" if unknown
	stdinArgs   bool   // arguments come from stdin (xargs)
	pipedTo     map[string]bool
	text        string // source text, for messages
}

// shellAnalysis is the result of analyzing one command string.
type shellAnalysis struct {
	execs       []*execCall
	unparseable bool
}

// analyzeShell parses src as bash, with dir as the initial working directory.
func analyzeShell(src, dir, home string) shellAnalysis {
	var out shellAnalysis
	a := analyzer{home: home, out: &out}
	a.run(src, dir, 0)
	return out
}

type analyzer struct {
	home string
	out  *shellAnalysis
}

// feed records that the output of the src calls flows into programs in dst.
type feed struct {
	src []*syntax.CallExpr
	dst []*syntax.CallExpr
}

func (a *analyzer) run(src, dir string, depth int) {
	if depth > maxDepth {
		a.out.unparseable = true
		return
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(src), "")
	if err != nil {
		a.out.unparseable = true
		return
	}

	primary := map[*syntax.CallExpr]*execCall{}
	var feeds []feed

	// Walk visits nodes in source order, so tracking `cd` across statements
	// approximates the working directory each command runs in.
	syntax.Walk(f, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.Stmt:
			if call, ok := n.Cmd.(*syntax.CallExpr); ok && len(call.Args) > 0 {
				x := a.call(src, call, n.Redirs, dir, depth)
				primary[call] = x
				dir = a.trackCD(x, dir)
				if isInterpreter(x.name) {
					// sh <(curl ...), bash -c "$(curl ...)", source <(...)
					feeds = append(feeds, feed{src: callsIn(argsAndRedirs(call, n.Redirs)...), dst: []*syntax.CallExpr{call}})
				}
			} else if len(n.Redirs) > 0 {
				// Redirections on compound commands: { ...; } > file
				a.out.execs = append(a.out.execs, &execCall{
					redirects: a.redirects(n.Redirs, dir),
					dir:       dir,
					flags:     map[string]bool{},
				})
			}
		case *syntax.BinaryCmd:
			if n.Op == syntax.Pipe || n.Op == syntax.PipeAll {
				feeds = append(feeds, feed{src: callsIn(n.X), dst: callsIn(n.Y)})
			}
		}
		return true
	})

	for _, fd := range feeds {
		for _, s := range fd.src {
			sx := primary[s]
			if sx == nil {
				continue
			}
			for _, d := range fd.dst {
				if dx := primary[d]; dx != nil && dx != sx && dx.name != "" {
					sx.pipedTo[dx.name] = true
				}
			}
		}
	}
}

// call converts one CallExpr into an execCall and appends it (and anything
// nested inside bash -c / eval) to the output.
func (a *analyzer) call(src string, call *syntax.CallExpr, redirs []*syntax.Redirect, dir string, depth int) *execCall {
	args := make([]word, len(call.Args))
	for i, w := range call.Args {
		args[i] = a.resolve(w, dir)
	}
	x := &execCall{
		flags:   map[string]bool{},
		pipedTo: map[string]bool{},
		dir:     dir,
		text:    nodeText(src, call),
	}
	x.redirects = a.redirects(redirs, dir)

	args = unwrap(args, x)
	if len(args) == 0 {
		a.out.execs = append(a.out.execs, x)
		return x
	}
	x.dynamicName = args[0].dynamic
	if x.name = args[0].val; x.name != "" && !x.dynamicName {
		x.name = filepath.Base(x.name) // /bin/rm -> rm
	}
	parseArgs(x, args[1:])
	a.out.execs = append(a.out.execs, x)

	// Recurse into code passed as a string.
	switch {
	case isShell(x.name):
		if script, ok := shellScriptArg(args[1:]); ok && !script.dynamic {
			a.run(script.val, dir, depth+1)
		}
	case x.name == "eval":
		var parts []string
		for _, w := range args[1:] {
			if w.dynamic {
				return x // eval of runtime data: the dynamic args are flagged elsewhere
			}
			parts = append(parts, w.val)
		}
		a.run(strings.Join(parts, " "), dir, depth+1)
	}
	return x
}

// trackCD returns the working directory after x runs.
func (a *analyzer) trackCD(x *execCall, dir string) string {
	if x.name != "cd" || x.dynamicName {
		return dir
	}
	switch {
	case len(x.positionals) == 0:
		return a.home
	case x.positionals[0].dynamic || x.positionals[0].val == "-":
		return "" // unknown from here on
	default:
		p := resolvePath(x.positionals[0].val, dir, a.home)
		return p.abs
	}
}

// wrapper describes a program that runs another program given in its
// arguments: sudo rm ..., env X=1 rm ..., timeout 5 rm ...
type wrapper struct {
	valueFlags  string // short flags that take a value
	skipAssigns bool   // env: skip NAME=value words
	positionals int    // positional args before the command (timeout's duration)
	stdin       bool   // remaining command gets extra args from stdin (xargs)
}

var wrappers = map[string]wrapper{
	"sudo":    {valueFlags: "ugpChDrtU"},
	"doas":    {valueFlags: "uC"},
	"env":     {valueFlags: "uCS", skipAssigns: true},
	"command": {},
	"builtin": {},
	"exec":    {valueFlags: "a"},
	"nohup":   {},
	"time":    {},
	"nice":    {valueFlags: "n"},
	"ionice":  {valueFlags: "cnp"},
	"timeout": {valueFlags: "sk", positionals: 1},
	"stdbuf":  {valueFlags: "ioe"},
	"xargs":   {valueFlags: "ILnPsdEa", stdin: true},
	"busybox": {},
	"watch":   {valueFlags: "nd"},
}

// unwrap strips wrapper programs and returns the args of the wrapped command.
func unwrap(args []word, x *execCall) []word {
	for len(args) > 0 && !args[0].dynamic {
		w, ok := wrappers[filepath.Base(args[0].val)]
		if !ok {
			return args
		}
		rest := args[1:]
		i := 0
		for i < len(rest) {
			v := rest[i]
			if v.dynamic {
				break
			}
			switch {
			case v.val == "--":
				i++
			case strings.HasPrefix(v.val, "-") && len(v.val) > 1:
				// A value flag at the end of a cluster takes the next word.
				if c := v.val[len(v.val)-1:]; !strings.HasPrefix(v.val, "--") && strings.Contains(w.valueFlags, c) {
					i++
				}
				i++
				continue
			case w.skipAssigns && strings.Contains(v.val, "=") && !strings.HasPrefix(v.val, "="):
				i++
				continue
			}
			break
		}
		rest = rest[i:]
		if w.positionals > 0 && len(rest) >= w.positionals {
			rest = rest[w.positionals:]
		}
		if len(rest) == 0 {
			return args // the wrapper is the command
		}
		if w.stdin {
			x.stdinArgs = true
		}
		args = rest
	}
	return args
}

// valueFlags lists, per program, flags whose value is the next word.
// Without this, `curl -o out.txt URL` would treat out.txt as a URL and
// `git -C dir push` would see "dir" as the subcommand.
var valueFlags = map[string]struct {
	short string
	long  map[string]bool
}{
	"git": {"Cc", set("git-dir", "work-tree", "namespace", "super-prefix", "config-env")},
	"curl": {"oHXudATFbceEKmrwxy", set("output", "data", "data-binary", "data-raw", "data-urlencode",
		"header", "request", "user", "user-agent", "referer", "upload-file", "form", "cookie",
		"cookie-jar", "max-time", "proxy", "write-out", "retry", "connect-timeout", "url", "config")},
	"wget": {"OoPUae", set("output-document", "output-file", "directory-prefix", "user-agent",
		"header", "post-data", "post-file", "body-file", "body-data", "method")},
	"rm":   {"", nil},
	"find": {"", nil},
}

func set(xs ...string) map[string]bool {
	m := make(map[string]bool, len(xs))
	for _, x := range xs {
		m[x] = true
	}
	return m
}

// parseArgs splits args into flags, flag values and positionals.
func parseArgs(x *execCall, args []word) {
	vf := valueFlags[x.name]
	endOpts := false
	for i := 0; i < len(args); i++ {
		w := args[i]
		v := w.val
		switch {
		case w.dynamic || endOpts || v == "-" || !strings.HasPrefix(v, "-"):
			x.positionals = append(x.positionals, w)
		case v == "--":
			endOpts = true
		case strings.HasPrefix(v, "--"):
			name, val, hasVal := strings.Cut(v[2:], "=")
			x.flags[name] = true
			if hasVal {
				x.flagVals = append(x.flagVals, word{val: val})
			} else if vf.long[name] && i+1 < len(args) {
				i++
				x.flagVals = append(x.flagVals, args[i])
			}
		default:
			body := v[1:]
			x.flags[body] = true
			for j, c := range body {
				x.flags[string(c)] = true
				if strings.ContainsRune(vf.short, c) {
					if rest := body[j+1:]; rest != "" {
						x.flagVals = append(x.flagVals, word{val: rest}) // -ofile
					} else if i+1 < len(args) {
						i++
						x.flagVals = append(x.flagVals, args[i]) // -o file
					}
					break
				}
			}
		}
	}
	if x.stdinArgs {
		// xargs appends words from stdin: an unknown extra argument.
		x.positionals = append(x.positionals, word{dynamic: true})
	}
}

// shellScriptArg finds the script in `bash -c SCRIPT` (also -lc, -xc, ...).
func shellScriptArg(args []word) (word, bool) {
	seenC := false
	for _, w := range args {
		if !w.dynamic && strings.HasPrefix(w.val, "-") && !strings.HasPrefix(w.val, "--") {
			if strings.Contains(w.val, "c") {
				seenC = true
			}
			continue
		}
		if seenC {
			return w, true
		}
		return word{}, false
	}
	return word{}, false
}

func isShell(name string) bool {
	switch name {
	case "sh", "bash", "zsh", "dash", "ksh":
		return true
	}
	return false
}

func isInterpreter(name string) bool {
	switch name {
	case "source", ".", "eval", "python", "python3", "perl", "ruby", "node":
		return true
	}
	return isShell(name)
}

// resolve performs quote removal on a word and resolves the few expansions
// whose value we know ($HOME, $PWD). Anything else marks the word dynamic.
func (a *analyzer) resolve(w *syntax.Word, dir string) word {
	var b strings.Builder
	dyn := false
	for _, part := range w.Parts {
		if !a.resolvePart(part, dir, &b, false) {
			dyn = true
		}
	}
	return word{val: b.String(), dynamic: dyn}
}

func (a *analyzer) resolvePart(part syntax.WordPart, dir string, b *strings.Builder, inDQ bool) bool {
	switch p := part.(type) {
	case *syntax.Lit:
		b.WriteString(unescape(p.Value, inDQ))
		return true
	case *syntax.SglQuoted:
		b.WriteString(p.Value)
		return true
	case *syntax.DblQuoted:
		ok := true
		for _, q := range p.Parts {
			if !a.resolvePart(q, dir, b, true) {
				ok = false
			}
		}
		return ok
	case *syntax.ParamExp:
		if p.Param == nil || p.Excl || p.Length || p.Index != nil || p.Slice != nil ||
			p.Repl != nil || p.Exp != nil || p.Names != 0 {
			return false
		}
		switch p.Param.Value {
		case "HOME":
			b.WriteString("~")
			return true
		case "PWD":
			if dir != "" {
				b.WriteString(dir)
				return true
			}
		}
		return false
	}
	return false // command/arithmetic/process substitution, globs, braces
}

// unescape removes backslash escapes: all of them outside quotes, and only
// before $ ` " \ inside double quotes.
func unescape(s string, inDQ bool) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && (!inDQ || strings.IndexByte("$`\"\\", s[i+1]) >= 0) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func (a *analyzer) redirects(rs []*syntax.Redirect, dir string) []word {
	var out []word
	for _, r := range rs {
		switch r.Op {
		case syntax.RdrOut, syntax.AppOut, syntax.RdrIn, syntax.RdrInOut,
			syntax.RdrClob, syntax.RdrAll, syntax.AppAll:
			if r.Word != nil {
				out = append(out, a.resolve(r.Word, dir))
			}
		}
	}
	return out
}

// callsIn returns every call expression under the given nodes.
func callsIn(nodes ...syntax.Node) []*syntax.CallExpr {
	var out []*syntax.CallExpr
	for _, n := range nodes {
		syntax.Walk(n, func(n syntax.Node) bool {
			if c, ok := n.(*syntax.CallExpr); ok {
				out = append(out, c)
			}
			return true
		})
	}
	return out
}

func argsAndRedirs(call *syntax.CallExpr, rs []*syntax.Redirect) []syntax.Node {
	var out []syntax.Node
	for _, w := range call.Args[1:] {
		out = append(out, w)
	}
	for _, r := range rs {
		if r.Word != nil {
			out = append(out, r.Word)
		}
	}
	return out
}

func nodeText(src string, n syntax.Node) string {
	s, e := int(n.Pos().Offset()), int(n.End().Offset())
	if s < 0 || e > len(src) || s > e {
		return ""
	}
	return src[s:e]
}

// pathRef is a path an action touches.
type pathRef struct {
	abs        string // cleaned absolute path; "" if unresolved
	unresolved bool
}

// resolvePath turns a shell argument into an absolute path. "~" expands to
// home; relative paths are joined to dir.
func resolvePath(p, dir, home string) pathRef {
	switch {
	case p == "~" || strings.HasPrefix(p, "~/"):
		return pathRef{abs: filepath.Join(home, p[1:])}
	case strings.HasPrefix(p, "~"):
		return pathRef{unresolved: true} // ~otheruser
	case filepath.IsAbs(p):
		return pathRef{abs: filepath.Clean(p)}
	case dir == "":
		return pathRef{unresolved: true}
	default:
		return pathRef{abs: filepath.Join(dir, p)}
	}
}

// paths returns every path-like argument of x: positionals, flag values and
// redirect targets. We can't know which arguments a program treats as files,
// so any argument is a candidate; URLs are excluded.
func (x *execCall) paths(home string) []pathRef {
	var out []pathRef
	add := func(ws []word) {
		for _, w := range ws {
			if w.dynamic {
				out = append(out, pathRef{unresolved: true})
				continue
			}
			v := strings.TrimPrefix(w.val, "@") // curl -d @file
			if v == "" || strings.Contains(v, "://") {
				continue
			}
			out = append(out, resolvePath(v, x.dir, home))
		}
	}
	add(x.positionals)
	add(x.flagVals)
	add(x.redirects)
	return out
}

// domains returns the hosts a curl/wget invocation contacts.
func (x *execCall) domains() []string {
	if x.name != "curl" && x.name != "wget" {
		return nil
	}
	var out []string
	for _, w := range x.positionals {
		if w.dynamic || w.val == "" {
			continue
		}
		raw := w.val
		if !strings.Contains(raw, "://") {
			raw = "http://" + raw // curl accepts bare hosts
		}
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		h := strings.ToLower(u.Hostname())
		if h == "localhost" || strings.Contains(h, ".") || strings.Contains(h, ":") {
			out = append(out, h)
		}
	}
	return out
}
