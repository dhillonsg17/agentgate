// Command agentgate records, attributes and gates the tool calls an AI coding
// agent makes.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/dhillonsg17/agentgate/internal/hook"
	"github.com/dhillonsg17/agentgate/internal/identity"
	"github.com/dhillonsg17/agentgate/internal/policy"
	"github.com/dhillonsg17/agentgate/internal/server"
	"github.com/dhillonsg17/agentgate/internal/store"
)

const usage = `agentgate: identity, policy and audit for AI agent actions

Usage:
  agentgate serve [flags]   run the local policy server and audit log
  agentgate hook            read a Claude Code hook payload on stdin, print a decision
  agentgate log [flags]     query or follow the audit log (-f to follow)
  agentgate verify [flags]  check the audit log's hash chain

Environment (hook):
  AGENTGATE_SERVER     server URL (default http://127.0.0.1:7777)
  AGENTGATE_FAIL_MODE  open | closed | local (default local): what to do if the server is down
  AGENTGATE_POLICY     policy file used by serve and by the local fallback (default: built-in)
  AGENTGATE_SPOOL      spool file for events the server didn't receive (default ~/.agentgate/spool.jsonl)
`

const defaultAddr = "127.0.0.1:7777"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var code int
	switch os.Args[1] {
	case "hook":
		code = runHook()
	case "serve":
		code = runServe(os.Args[2:])
	case "verify":
		code = runVerify(os.Args[2:])
	case "log":
		code = runLog(os.Args[2:])
	case "-h", "--help", "help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "agentgate: unknown command %q\n\n%s", os.Args[1], usage)
		code = 2
	}
	os.Exit(code)
}

func runHook() int {
	mode, err := hook.ParseFailMode(os.Getenv("AGENTGATE_FAIL_MODE"))
	if err != nil {
		mode = hook.FailClosed // a misconfigured gate should not silently open
	}
	h := hook.Handler{
		Server:     &hook.Client{BaseURL: envOr("AGENTGATE_SERVER", "http://"+defaultAddr)},
		Spool:      hook.Spool{Path: envOr("AGENTGATE_SPOOL", dataPath("spool.jsonl"))},
		Identity:   identity.FileCache{Dir: dataPath("sessions"), Next: identity.Local{}},
		FailMode:   mode,
		Local:      func() (hook.Decider, error) { return loadEngine(os.Getenv("AGENTGATE_POLICY")) },
		ProjectDir: os.Getenv("CLAUDE_PROJECT_DIR"),
	}
	if err := h.Run(os.Stdin, os.Stdout); err != nil {
		// The payload itself was unusable. Exit 1 is a non-blocking error in
		// Claude Code: the user sees this message and the tool call proceeds.
		// Set "onFailure": "block" on the hook to refuse instead.
		fmt.Fprintf(os.Stderr, "agentgate: %v\n", err)
		return 1
	}
	return 0
}

func runServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	addr := fs.String("addr", defaultAddr, "listen address (keep it on loopback)")
	dbPath := fs.String("db", dataPath("events.db"), "SQLite audit log")
	policyPath := fs.String("policy", os.Getenv("AGENTGATE_POLICY"), "policy file (default: built-in)")
	spoolPath := fs.String("spool", envOr("AGENTGATE_SPOOL", dataPath("spool.jsonl")), "hook spool to replay")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))

	engine, err := loadEngine(*policyPath)
	if err != nil {
		log.Error("load policy", "err", err)
		return 1
	}
	st, err := store.Open(*dbPath)
	if err != nil {
		log.Error("open store", "err", err)
		return 1
	}
	defer st.Close()

	srv := &server.Server{Store: st, Policy: engine, Log: log}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Error("listen", "err", err)
		return 1
	}
	httpSrv := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 5 * time.Second}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Replay events the hook spooled while we were down. The backlog goes in
	// before we serve, so it lands in the chain ahead of new events and a
	// healthy server is a caught-up one. Hooks that connect meanwhile wait
	// in the listen backlog or fall back to the spool. After that, replay
	// periodically: the hook also spools on a transient timeout.
	replay := func() {
		if n, err := srv.ReplaySpool(ctx, *spoolPath); err != nil {
			log.Warn("replay spool", "err", err)
		} else if n > 0 {
			log.Info("replayed spooled events", "count", n)
		}
	}
	replay()
	go func() {
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				replay()
			}
		}
	}()

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()

	log.Info("agentgate serving", "addr", ln.Addr().String(), "db", *dbPath, "policy", orDefault(*policyPath))
	if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("serve", "err", err)
		return 1
	}
	return 0
}

// loadEngine loads the policy at path, or the built-in default if path is "".
func loadEngine(path string) (*policy.Engine, error) {
	var (
		p   *policy.Policy
		err error
	)
	if path != "" {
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

// dataPath returns a file under ~/.agentgate.
func dataPath(name string) string {
	home, err := os.UserHomeDir()
	if err != nil {
		return name
	}
	return filepath.Join(home, ".agentgate", name)
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func orDefault(p string) string {
	if p == "" {
		return "built-in"
	}
	return p
}
