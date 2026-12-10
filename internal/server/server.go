// Package server is the local policy decision point and audit writer.
//
//	POST /v1/events   ingest one event; pre events get a verdict back
//	GET  /v1/events   query the audit log (session, human, machine, tool,
//	                  phase, decision, rule, since, after, limit)
//	GET  /v1/head     current hash-chain head, for anchoring elsewhere
//	GET  /healthz
package server

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/dhillonsg17/agentgate/internal/event"
	"github.com/dhillonsg17/agentgate/internal/store"
)

// Decider evaluates policy.
type Decider interface {
	Decide(event.Event) event.Verdict
}

// Server handles events from hooks.
type Server struct {
	Store  *store.Store
	Policy Decider
	Log    *slog.Logger
	Now    func() time.Time
}

// IngestResponse is the reply to POST /v1/events.
type IngestResponse struct {
	Seq       int64         `json:"seq"`
	Duplicate bool          `json:"duplicate,omitempty"`
	Verdict   event.Verdict `json:"verdict"`
}

// QueryResponse is the reply to GET /v1/events.
type QueryResponse struct {
	Events []store.Record `json:"events"`
}

const maxBody = 20 << 20

// Handler returns the HTTP routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/events", s.ingest)
	mux.HandleFunc("GET /v1/events", s.query)
	mux.HandleFunc("GET /v1/head", s.head)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok\n") })
	return mux
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Server) ingest(w http.ResponseWriter, r *http.Request) {
	var ev event.Event
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&ev); err != nil {
		httpError(w, http.StatusBadRequest, "decode event: %v", err)
		return
	}
	if ev.Tool == "" || (ev.Phase != event.PhasePre && ev.Phase != event.PhasePostSuccess && ev.Phase != event.PhasePostFailure) {
		httpError(w, http.StatusBadRequest, "event needs a tool and a valid phase")
		return
	}
	// The server, not the client, decides. Whatever verdict the request
	// carried is discarded.
	ev.Verdict = event.Verdict{}
	if ev.Phase == event.PhasePre {
		ev.Verdict = s.Policy.Decide(ev)
	}
	ev.Input = redactInput(ev.Tool, ev.Input)

	// Audit before answering: a verdict is only returned once it is durable.
	seq, dup, err := s.Store.Append(r.Context(), ev, store.SourceServer, s.now())
	if err != nil {
		s.Log.Error("append", "err", err)
		httpError(w, http.StatusInternalServerError, "store event")
		return
	}
	if ev.Phase == event.PhasePre && !dup {
		var human string
		if ev.Identity != nil {
			human = ev.Identity.Human.Subject
		}
		s.Log.Info("decision", "seq", seq, "decision", ev.Decision, "rule", ev.Rule, "tool", ev.Tool,
			"human", human, "session", ev.SessionID)
	}
	writeJSON(w, IngestResponse{Seq: seq, Duplicate: dup, Verdict: ev.Verdict})
}

func (s *Server) query(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.Filter{
		SessionID: q.Get("session"),
		Tool:      q.Get("tool"),
		Phase:     event.Phase(q.Get("phase")),
		Decision:  event.Decision(q.Get("decision")),
		Rule:      q.Get("rule"),
		Human:     q.Get("human"),
		Machine:   q.Get("machine"),
	}
	var err error
	if v := q.Get("since"); v != "" {
		if f.Since, err = parseSince(v, s.now()); err != nil {
			httpError(w, http.StatusBadRequest, "since: %v", err)
			return
		}
	}
	if v := q.Get("after"); v != "" {
		if f.AfterSeq, err = strconv.ParseInt(v, 10, 64); err != nil {
			httpError(w, http.StatusBadRequest, "after: %v", err)
			return
		}
	}
	if v := q.Get("limit"); v != "" {
		if f.Limit, err = strconv.Atoi(v); err != nil {
			httpError(w, http.StatusBadRequest, "limit: %v", err)
			return
		}
	}
	recs, err := s.Store.Query(r.Context(), f)
	if err != nil {
		s.Log.Error("query", "err", err)
		httpError(w, http.StatusInternalServerError, "query")
		return
	}
	if recs == nil {
		recs = []store.Record{}
	}
	writeJSON(w, QueryResponse{Events: recs})
}

func (s *Server) head(w http.ResponseWriter, r *http.Request) {
	h, err := s.Store.Head(r.Context())
	if err != nil {
		s.Log.Error("head", "err", err)
		httpError(w, http.StatusInternalServerError, "head")
		return
	}
	writeJSON(w, h)
}

// parseSince accepts RFC 3339 or a duration ago, like 15m or 24h.
func parseSince(v string, now time.Time) (time.Time, error) {
	if d, err := time.ParseDuration(v); err == nil {
		return now.Add(-d), nil
	}
	return time.Parse(time.RFC3339, v)
}

// redactInput replaces file contents in write-type tool inputs with a hash
// and length. The audit log needs to prove *what* was written, not keep a
// second copy of every file, which may itself contain secrets. Policy has
// already seen the full input by the time this runs.
func redactInput(tool string, in json.RawMessage) json.RawMessage {
	var fields []string
	switch tool {
	case "Write":
		fields = []string{"content"}
	case "Edit":
		fields = []string{"old_string", "new_string"}
	case "NotebookEdit":
		fields = []string{"new_source"}
	default:
		return in
	}
	var m map[string]any
	if json.Unmarshal(in, &m) != nil {
		return in
	}
	for _, f := range fields {
		if s, ok := m[f].(string); ok {
			sum := sha256.Sum256([]byte(s))
			m[f] = fmt.Sprintf("sha256:%s (%d bytes)", hex.EncodeToString(sum[:]), len(s))
		}
	}
	b, err := json.Marshal(m)
	if err != nil {
		return in
	}
	return b
}

// ReplaySpool ingests events the hook wrote to its spool file while the
// server was unreachable. The file is renamed first, so hooks appending
// during the replay start a fresh spool instead of racing with us. Inserts
// are idempotent (tool_use_id + phase), so a crash mid-replay is safe to
// retry.
func (s *Server) ReplaySpool(ctx context.Context, path string) (int, error) {
	work := path + ".replaying"
	if _, err := os.Stat(work); errors.Is(err, os.ErrNotExist) {
		if err := os.Rename(path, work); errors.Is(err, os.ErrNotExist) {
			return 0, nil
		} else if err != nil {
			return 0, err
		}
	}
	f, err := os.Open(work)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	n := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), maxBody)
	for sc.Scan() {
		var ev event.Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			s.Log.Warn("skip bad spool line", "err", err)
			continue
		}
		ev.Input = redactInput(ev.Tool, ev.Input)
		_, dup, err := s.Store.Append(ctx, ev, store.SourceSpool, s.now())
		if err != nil {
			return n, err // keep the file; retry later
		}
		if !dup {
			n++
		}
	}
	if err := sc.Err(); err != nil {
		return n, err
	}
	return n, os.Remove(work)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func httpError(w http.ResponseWriter, code int, format string, args ...any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": fmt.Sprintf(format, args...)})
}
