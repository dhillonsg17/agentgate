package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/dhillonsg17/agentgate/internal/event"
	"github.com/dhillonsg17/agentgate/internal/store"
)

// runLog queries the audit log, through the server if it's up, otherwise
// straight from the database file (read-only).
func runLog(args []string) int {
	fs := flag.NewFlagSet("log", flag.ContinueOnError)
	var f store.Filter
	var decision, phase, since string
	fs.StringVar(&f.SessionID, "session", "", "agent session id")
	fs.StringVar(&f.Human, "human", "", "human principal, e.g. an email")
	fs.StringVar(&f.Machine, "machine", "", "machine principal (hostname)")
	fs.StringVar(&f.Tool, "tool", "", "tool name, e.g. Bash")
	fs.StringVar(&f.Rule, "rule", "", "policy rule id")
	fs.StringVar(&decision, "decision", "", "allow | ask | deny")
	fs.StringVar(&phase, "phase", "", "pre | post_success | post_failure")
	fs.StringVar(&since, "since", "", "only events after this: a duration (15m, 24h) or RFC 3339 time")
	fs.IntVar(&f.Limit, "n", 20, "number of recent events to show")
	follow := fs.Bool("f", false, "keep printing new events as they arrive")
	asJSON := fs.Bool("json", false, "print JSON lines instead of a table")
	wide := fs.Bool("wide", false, "also show session and machine")
	dbPath := fs.String("db", "", "read this database file instead of asking the server")
	serverURL := fs.String("server", envOr("AGENTGATE_SERVER", "http://"+defaultAddr), "server URL")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	f.Decision, f.Phase = event.Decision(decision), event.Phase(phase)
	if since != "" {
		var err error
		if f.Since, err = parseSince(since); err != nil {
			fmt.Fprintf(os.Stderr, "agentgate log: -since: %v\n", err)
			return 2
		}
	}

	src, closeSrc, err := openSource(*dbPath, *serverURL)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentgate log: %v\n", err)
		return 2
	}
	defer closeSrc()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	p := printer{w: os.Stdout, json: *asJSON, wide: *wide, color: colorOK(os.Stdout)}
	recs, err := src(ctx, f)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentgate log: %v\n", err)
		return 2
	}
	for _, r := range recs {
		p.print(r)
	}
	if !*follow {
		return 0
	}

	// Poll for rows after the last one printed. Seq is assigned by the single
	// writer and never reused, so "seq > last" can't skip or repeat a row.
	// (With an empty log, AfterSeq 0 means "latest", which is everything.)
	f.Limit = 0
	if n := len(recs); n > 0 {
		f.AfterSeq = recs[n-1].Seq
	}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return 0
		case <-tick.C:
		}
		recs, err := src(ctx, f)
		if err != nil {
			if ctx.Err() != nil {
				return 0
			}
			fmt.Fprintf(os.Stderr, "agentgate log: %v\n", err)
			continue
		}
		for _, r := range recs {
			p.print(r)
			f.AfterSeq = r.Seq
		}
	}
}

type source func(context.Context, store.Filter) ([]store.Record, error)

// openSource prefers the server (the single writer, and the only reader in
// a multi-machine setup). If it isn't running, it falls back to the local
// database file, opened read-only.
func openSource(dbPath, serverURL string) (source, func(), error) {
	if dbPath == "" {
		c := &http.Client{Timeout: 5 * time.Second}
		if r, err := c.Get(strings.TrimRight(serverURL, "/") + "/healthz"); err == nil {
			_ = r.Body.Close()
			return httpSource(c, serverURL), func() {}, nil
		}
		dbPath = dataPath("events.db")
		fmt.Fprintf(os.Stderr, "(server not reachable; reading %s directly)\n", dbPath)
	}
	st, err := store.OpenReadOnly(dbPath)
	if err != nil {
		return nil, nil, err
	}
	return st.Query, func() { _ = st.Close() }, nil
}

func httpSource(c *http.Client, base string) source {
	return func(ctx context.Context, f store.Filter) ([]store.Record, error) {
		q := url.Values{}
		set := func(k, v string) {
			if v != "" {
				q.Set(k, v)
			}
		}
		set("session", f.SessionID)
		set("human", f.Human)
		set("machine", f.Machine)
		set("tool", f.Tool)
		set("rule", f.Rule)
		set("decision", string(f.Decision))
		set("phase", string(f.Phase))
		if !f.Since.IsZero() {
			set("since", f.Since.UTC().Format(time.RFC3339))
		}
		if f.AfterSeq > 0 {
			set("after", strconv.FormatInt(f.AfterSeq, 10))
		}
		if f.Limit > 0 {
			set("limit", strconv.Itoa(f.Limit))
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(base, "/")+"/v1/events?"+q.Encode(), nil)
		if err != nil {
			return nil, err
		}
		resp, err := c.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<10))
			return nil, fmt.Errorf("server: %s: %s", resp.Status, strings.TrimSpace(string(b)))
		}
		var out struct {
			Events []store.Record `json:"events"`
		}
		return out.Events, json.NewDecoder(resp.Body).Decode(&out)
	}
}

func parseSince(v string) (time.Time, error) {
	if d, err := time.ParseDuration(v); err == nil {
		return time.Now().Add(-d), nil
	}
	return time.Parse(time.RFC3339, v)
}

// printer renders records as a table or JSON lines.
type printer struct {
	w     io.Writer
	json  bool
	wide  bool
	color bool
}

const (
	red    = "\x1b[31m"
	yellow = "\x1b[33m"
	green  = "\x1b[32m"
	dim    = "\x1b[2m"
	reset  = "\x1b[0m"
)

func (p printer) print(r store.Record) {
	if p.json {
		_ = json.NewEncoder(p.w).Encode(r)
		return
	}
	status, color, detail := "", "", r.Rule
	switch r.Phase {
	case event.PhasePre:
		status = strings.ToUpper(string(r.Decision))
		switch r.Decision {
		case event.Deny:
			color = red
		case event.Ask:
			color = yellow
		default:
			color = green
		}
	case event.PhasePostSuccess:
		status, color, detail = "ok", dim, fmt.Sprintf("(%dms)", r.DurationMS)
	case event.PhasePostFailure:
		status, color = "FAILED", dim
		detail, _, _ = strings.Cut(r.Error, "\n")
	}
	human := "-"
	if r.Identity != nil && r.Identity.Human.Subject != "" {
		human = r.Identity.Human.Subject
	}
	line := fmt.Sprintf("%5d  %s  %s%-6s%s  %-9s %-22s %-24s %s",
		r.Seq, r.Time.Local().Format("15:04:05"), p.c(color), status, p.c(reset),
		r.Tool, clip(human, 22), clip(detail, 24), clip(summarize(r), 70))
	if p.wide {
		machine := "-"
		if r.Identity != nil {
			machine = r.Identity.Machine.Subject
		}
		line += fmt.Sprintf("  %s[session %s · %s]%s", p.c(dim), clip(r.SessionID, 8), machine, p.c(reset))
	}
	_, _ = fmt.Fprintln(p.w, strings.TrimRight(line, " "))
}

func (p printer) c(code string) string {
	if p.color {
		return code
	}
	return ""
}

// summarize renders the interesting part of a tool input on one line.
func summarize(r store.Record) string {
	var in map[string]any
	_ = json.Unmarshal(r.Input, &in)
	str := func(k string) string { s, _ := in[k].(string); return s }
	var s string
	switch r.Tool {
	case "Bash":
		s = str("command")
	case "Read", "Edit", "Write", "NotebookEdit":
		s = relPath(str("file_path")+str("notebook_path"), r.ProjectDir)
	case "Grep":
		s = strings.TrimSpace(str("pattern") + " " + relPath(str("path"), r.ProjectDir))
	case "Glob":
		s = str("pattern")
	case "WebFetch":
		s = str("url")
	case "WebSearch":
		s = str("query")
	}
	if s == "" {
		b, _ := json.Marshal(in)
		s = string(b)
	}
	return strings.Join(strings.Fields(s), " ") // one line
}

func relPath(p, project string) string {
	if project != "" {
		if rel, err := filepath.Rel(project, p); err == nil && !strings.HasPrefix(rel, "..") {
			return rel
		}
	}
	return p
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

func colorOK(f *os.File) bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}
