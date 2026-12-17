// Package guest is the agent inside a sandbox (a container on the machine-per-sandbox path, the microVM itself on the
// fast path). It serves the sandbox's data-plane HTTP API: exec, PTY, files, processes, ports and metrics. The host
// agent reaches it over a Unix socket (or vsock) and fronts it for direct clients and for the controller's relay.
package guest

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"
)

// Version is set at build time.
var Version = "dev"

type Server struct {
	procs   *Procs
	mu      sync.RWMutex
	env     map[string]string
	started time.Time
	cpu     cpuSample
	mux     *http.ServeMux
	// ptyWrite is how long one terminal write to a client may take (ptyWriteTimeout; tests shorten it), and ptys
	// counts the terminal handlers running.
	ptyWrite time.Duration
	ptys     atomic.Int32
	// terms are the terminals kept, by session id; ptyKeep is how long one outlives a cut connection (tests shorten it).
	termsMu sync.Mutex
	terms   map[string]*term
	ptyKeep time.Duration
	// initW is the guest's init socket (UseInit): each environment goes to the container's first process too.
	initMu sync.Mutex
	initW  io.Writer
}

func NewServer() *Server {
	s := &Server{env: map[string]string{}, started: time.Now(), ptyWrite: ptyWriteTimeout, terms: map[string]*term{},
		ptyKeep: ptyKeep}
	s.procs = NewProcs(s.environ)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", s.health)
	mux.HandleFunc("PUT /_env", s.setEnv)
	mux.HandleFunc("POST /exec", s.exec)
	mux.HandleFunc("GET /pty", s.pty)
	mux.HandleFunc("GET /processes", s.listProcs)
	mux.HandleFunc("GET /processes/{pid}", s.getProc)
	mux.HandleFunc("GET /processes/{pid}/output", s.procOutput)
	mux.HandleFunc("POST /processes/{pid}/stdin", s.procStdin)
	mux.HandleFunc("POST /processes/{pid}/signal", s.procSignal)
	mux.HandleFunc("DELETE /processes/{pid}", s.procKill)
	mux.HandleFunc("GET /files", s.readFile)
	mux.HandleFunc("HEAD /files", s.readFile)
	mux.HandleFunc("PUT /files", s.writeFile)
	mux.HandleFunc("DELETE /files", s.removeFile)
	mux.HandleFunc("GET /files/list", s.listDir)
	mux.HandleFunc("GET /files/stat", s.stat)
	mux.HandleFunc("POST /files/mkdir", s.mkdir)
	mux.HandleFunc("POST /files/move", s.move)
	mux.HandleFunc("GET /files/watch", s.watch)
	mux.HandleFunc("GET /files/archive", s.archiveDown)
	mux.HandleFunc("PUT /files/archive", s.archiveUp)
	mux.HandleFunc("/ports/{port}/{rest...}", s.portProxy)
	mux.HandleFunc("GET /metrics", s.metrics)
	s.mux = mux
	s.registerInternal()
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.mux.ServeHTTP(w, r) }

// environ is the process environment every command starts with: the image's, then the sandbox's env and secrets.
func (s *Server) environ() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	env := os.Environ()
	for k, v := range s.env {
		env = append(env, k+"="+v)
	}
	return env
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("content-type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{"error": map[string]string{"code": code, "message": msg}})
}

func failErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, os.ErrNotExist):
		fail(w, 404, "not_found", err.Error())
	case errors.Is(err, os.ErrPermission):
		fail(w, 403, "permission_denied", err.Error())
	case errors.Is(err, os.ErrExist):
		fail(w, 409, "already_exists", err.Error())
	default:
		fail(w, 400, "bad_request", err.Error())
	}
}

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]any{"ok": true, "version": Version, "uptimeMs": time.Since(s.started).Milliseconds()})
}

// setEnv replaces the sandbox-wide environment (env vars and secrets). Only the host agent can reach it: the direct
// listener and the relay refuse paths that start with "/_".
func (s *Server) setEnv(w http.ResponseWriter, r *http.Request) {
	var env map[string]string
	if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
		fail(w, 400, "bad_request", err.Error())
		return
	}
	s.mu.Lock()
	s.env = env
	s.mu.Unlock()
	s.initMu.Lock()
	if s.initW != nil {
		if b, err := json.Marshal(env); err == nil {
			_, _ = s.initW.Write(append(b, '\n'))
		}
	}
	s.initMu.Unlock()
	w.WriteHeader(204)
}

// UseInit takes the guest's socket to the container's first process (odr-sandboxd init, issue 1299), before the guest
// serves: it reads the environment the init holds (a restarted guest's, set before the restart; "null" for none) and
// gives the init each one set from now on, so a guest the init starts again keeps the sandbox's environment, in memory
// only. The socket is kept from the commands the guest starts.
func (s *Server) UseInit(f *os.File) {
	syscall.CloseOnExec(int(f.Fd()))
	first := make(chan []byte, 1)
	go func() {
		line, _ := bufio.NewReaderSize(f, 64<<10).ReadBytes('\n')
		first <- line
	}()
	select {
	case line := <-first:
		var env map[string]string
		if json.Unmarshal(line, &env) == nil && env != nil {
			s.mu.Lock()
			s.env = env
			s.mu.Unlock()
		}
	case <-time.After(2 * time.Second):
	}
	s.initMu.Lock()
	s.initW = f
	s.initMu.Unlock()
}

// execRequest is the body of POST /exec.
type execRequest struct {
	Cmd       json.RawMessage   `json:"cmd"`
	Cwd       string            `json:"cwd"`
	Env       map[string]string `json:"env"`
	User      string            `json:"user"`
	TimeoutMs int64             `json:"timeoutMs"`
	// LeaderTimeoutMs kills the command's own process alone (not its process group, as TimeoutMs does), as E2B's
	// envd does at a Start's deadline: its children run on.
	LeaderTimeoutMs int64             `json:"leaderTimeoutMs"`
	Stdin           *string           `json:"stdin"`
	StdinBase64     string            `json:"stdinBase64"`
	Background      bool              `json:"background"`
	Tag             string            `json:"tag"`
	Labels          map[string]string `json:"labels"`
	// CallID, chosen by the client, makes the call start its command at most once (Procs.StartOnce).
	CallID string `json:"callId"`
	// CallFirst marks a call's first send; CallAgeMs is a repeat's age, on the client's monotonic clock (callonce.go).
	CallFirst bool  `json:"callFirst"`
	CallAgeMs int64 `json:"callAgeMs"`
}

// maxLeaderTimeoutMs is the longest leaderTimeoutMs a command gets (about 31 years); a longer one is no deadline.
const maxLeaderTimeoutMs = 1_000_000_000_000

// callIDPattern is a call id: 1 to 48 of A-Z a-z 0-9 . _ - (it also names the session on a microVM host).
var callIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,48}$`)

// CallOnceHeader is on every exec answer and process list of an agent that starts a command at most once per call
// id, so a client knows a repeated call with the same id is safe.
const CallOnceHeader = "X-Call-Once"

func (req execRequest) spec() (ExecSpec, error) {
	spec := ExecSpec{Cwd: req.Cwd, Env: req.Env, User: req.User, Tag: req.Tag, Labels: req.Labels,
		CallID: req.CallID, CallFirst: req.CallFirst, CallAgeMs: req.CallAgeMs}
	if req.CallID != "" && !callIDPattern.MatchString(req.CallID) {
		return spec, errors.New("callId must be 1 to 48 of A-Z a-z 0-9 . _ -")
	}
	var str string
	if err := json.Unmarshal(req.Cmd, &str); err == nil {
		spec.Shell = str
	} else if err := json.Unmarshal(req.Cmd, &spec.Cmd); err != nil {
		return spec, errors.New("cmd must be a string (run by the shell) or a list of arguments")
	}
	if spec.Shell == "" && len(spec.Cmd) == 0 {
		return spec, errors.New("cmd is empty")
	}
	if req.TimeoutMs > 0 {
		spec.Timeout = time.Duration(req.TimeoutMs) * time.Millisecond
	}
	// One past maxLeaderTimeoutMs (it would overflow a Duration) is no deadline at all.
	if req.LeaderTimeoutMs > 0 && req.LeaderTimeoutMs <= maxLeaderTimeoutMs {
		spec.LeaderTimeout = time.Duration(req.LeaderTimeoutMs) * time.Millisecond
	}
	if req.Stdin != nil {
		spec.Stdin = []byte(*req.Stdin)
	} else if req.StdinBase64 != "" {
		b, err := base64.StdEncoding.DecodeString(req.StdinBase64)
		if err != nil {
			return spec, errors.New("stdinBase64 is not base64")
		}
		spec.Stdin = b
	}
	spec.KeepStdin = req.Background
	return spec, nil
}

// wantsStream says whether the client asked for NDJSON events instead of one JSON result.
func wantsStream(r *http.Request) bool {
	if v := r.URL.Query().Get("stream"); v == "1" || v == "true" {
		return true
	}
	return strings.Contains(r.Header.Get("accept"), "application/x-ndjson")
}

// maxCollected caps stdout and stderr in a non-streaming exec result; the rest is dropped and `truncated` set.
const maxCollected = 16 << 20

func (s *Server) exec(w http.ResponseWriter, r *http.Request) {
	var req execRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		fail(w, 400, "bad_request", "body must be JSON: "+err.Error())
		return
	}
	spec, err := req.spec()
	if err != nil {
		fail(w, 400, "bad_request", err.Error())
		return
	}
	started := time.Now()
	w.Header().Set(CallOnceHeader, "1")
	p, existing, err := s.procs.StartOnce(spec)
	if errors.Is(err, ErrCallExpired) {
		fail(w, 410, "call_expired", err.Error())
		return
	}
	if err != nil {
		fail(w, 400, "exec_failed", err.Error())
		return
	}
	if existing {
		// A repeated call: nothing new started; the answer is the process the first call started.
		w.Header().Set("X-Call-Existing", "1")
		started = p.StartedAt
	}
	if req.Background {
		res := map[string]any{"pid": p.Pid, "startedAt": p.StartedAt}
		if existing {
			res["existing"] = true
		}
		writeJSON(w, 200, res)
		return
	}
	if wantsStream(r) {
		s.streamEvents(w, r, p, 0, true)
		return
	}
	if err := p.Wait(r.Context()); err != nil {
		// The client went away: a foreground command does not outlive its request, unless it has a call id. Then the
		// client may come back for it (a repeat, or a read by pid), so it runs on and stays kept (issue 589).
		if spec.CallID == "" {
			_ = syscall.Kill(-p.Pid, syscall.SIGKILL)
		}
		return
	}
	events, _, _ := p.Since(0)
	var stdout, stderr strings.Builder
	truncated := false
	exit := 0
	sig := ""
	for _, e := range events {
		switch e.Type {
		case "stdout", "stderr":
			b := &stdout
			if e.Type == "stderr" {
				b = &stderr
			}
			if b.Len()+len(e.Data) > maxCollected {
				truncated = true
				continue
			}
			b.Write(e.Data)
		case "exit":
			exit = *e.Exit
			sig = e.Signal
		}
	}
	res := map[string]any{
		"pid":        p.Pid,
		"exitCode":   exit,
		"stdout":     stdout.String(),
		"stderr":     stderr.String(),
		"durationMs": time.Since(started).Milliseconds(),
	}
	if sig != "" {
		res["signal"] = sig
	}
	if truncated || p.dropped > 0 {
		res["truncated"] = true
	}
	writeJSON(w, 200, res)
}

// eventJSON renders one event for an NDJSON stream. Output that is valid UTF-8 goes in "data", anything else in
// "base64".
func eventJSON(pid int, e Event) []byte {
	m := map[string]any{"type": e.Type, "seq": e.Seq}
	switch e.Type {
	case "stdout", "stderr":
		if utf8.Valid(e.Data) {
			m["data"] = string(e.Data)
		} else {
			m["base64"] = base64.StdEncoding.EncodeToString(e.Data)
		}
	case "exit":
		m["exitCode"] = *e.Exit
		if e.Signal != "" {
			m["signal"] = e.Signal
		}
	}
	b, _ := json.Marshal(m)
	return append(b, '\n')
}

// streamEvents writes a process's events as NDJSON until it exits (or, with follow=false, until the buffer is drained).
func (s *Server) streamEvents(w http.ResponseWriter, r *http.Request, p *Proc, from int64, follow bool) {
	w.Header().Set("content-type", "application/x-ndjson")
	w.Header().Set("cache-control", "no-store")
	w.Header().Set("x-accel-buffering", "no")
	w.WriteHeader(200)
	fl, _ := w.(http.Flusher)
	// The start event says where the kept output begins; when `from` is older, the bytes in between were dropped.
	var lost int64
	if oldest := p.Oldest(); from < oldest {
		lost, from = oldest-from, oldest
	}
	start, _ := json.Marshal(map[string]any{"type": "start", "pid": p.Pid, "offset": from, "dropped": lost})
	_, _ = w.Write(append(start, '\n'))
	if fl != nil {
		fl.Flush()
	}
	next := from
	for {
		events, changed, exited := p.Since(next)
		for _, e := range events {
			if _, err := w.Write(eventJSON(p.Pid, e)); err != nil {
				return
			}
			next = e.Seq
			if e.Type == "exit" {
				if fl != nil {
					fl.Flush()
				}
				return
			}
		}
		if fl != nil {
			fl.Flush()
		}
		if !follow || (exited && len(events) == 0) {
			return
		}
		select {
		case <-changed:
		case <-r.Context().Done():
			return
		}
	}
}

func (s *Server) proc(w http.ResponseWriter, r *http.Request) *Proc {
	pid, err := strconv.Atoi(r.PathValue("pid"))
	if err != nil {
		fail(w, 400, "bad_request", "pid must be a number")
		return nil
	}
	p := s.procs.Get(pid)
	if p == nil {
		fail(w, 404, "not_found", fmt.Sprintf("no process %d started through the API", pid))
	}
	return p
}

func (s *Server) listProcs(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(CallOnceHeader, "1")
	// ?callId= lists only the process that call started, if the agent still keeps it. callOnce says a repeated exec
	// with the same call id starts nothing.
	if id := r.URL.Query().Get("callId"); id != "" {
		out := []map[string]any{}
		if p := s.procs.ByCall(id); p != nil {
			out = append(out, p.Snapshot())
		}
		writeJSON(w, 200, map[string]any{"processes": out, "callOnce": true})
		return
	}
	managed := map[int]map[string]any{}
	for _, p := range s.procs.List() {
		managed[p.Pid] = p.Snapshot()
	}
	out := systemProcs(managed)
	writeJSON(w, 200, map[string]any{"processes": out, "callOnce": true})
}

func (s *Server) getProc(w http.ResponseWriter, r *http.Request) {
	if p := s.proc(w, r); p != nil {
		writeJSON(w, 200, p.Snapshot())
	}
}

func (s *Server) procOutput(w http.ResponseWriter, r *http.Request) {
	p := s.proc(w, r)
	if p == nil {
		return
	}
	from, _ := strconv.ParseInt(r.URL.Query().Get("from"), 10, 64)
	follow := r.URL.Query().Get("follow") != "0" && r.URL.Query().Get("follow") != "false"
	s.streamEvents(w, r, p, from, follow)
}

func (s *Server) procStdin(w http.ResponseWriter, r *http.Request) {
	p := s.proc(w, r)
	if p == nil {
		return
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, 64<<20))
	if err != nil {
		fail(w, 400, "bad_request", err.Error())
		return
	}
	closeAfter := r.URL.Query().Get("close") == "1" || r.URL.Query().Get("close") == "true"
	if err := p.WriteStdin(b, closeAfter); err != nil {
		fail(w, 409, "stdin_closed", err.Error())
		return
	}
	w.WriteHeader(204)
}

var signals = map[string]syscall.Signal{
	"SIGTERM": syscall.SIGTERM, "SIGKILL": syscall.SIGKILL, "SIGINT": syscall.SIGINT, "SIGHUP": syscall.SIGHUP,
	"SIGQUIT": syscall.SIGQUIT, "SIGUSR1": syscall.SIGUSR1, "SIGUSR2": syscall.SIGUSR2, "SIGSTOP": syscall.SIGSTOP,
	"SIGCONT": syscall.SIGCONT,
}

func parseSignal(name string) (syscall.Signal, bool) {
	if name == "" {
		return syscall.SIGTERM, true
	}
	name = strings.ToUpper(name)
	if !strings.HasPrefix(name, "SIG") {
		name = "SIG" + name
	}
	sig, ok := signals[name]
	return sig, ok
}

// signalPid signals a process group started through the API, or any single process in the sandbox by pid.
func (s *Server) signalPid(w http.ResponseWriter, pid int, sigName string) {
	sig, ok := parseSignal(sigName)
	if !ok {
		fail(w, 400, "bad_request", "unknown signal "+sigName)
		return
	}
	var err error
	if s.procs.Get(pid) != nil {
		err = syscall.Kill(-pid, sig)
		if errors.Is(err, syscall.ESRCH) {
			err = syscall.Kill(pid, sig)
		}
	} else {
		err = syscall.Kill(pid, sig)
	}
	if errors.Is(err, syscall.ESRCH) {
		fail(w, 404, "not_found", fmt.Sprintf("no process %d", pid))
		return
	}
	if err != nil {
		fail(w, 400, "signal_failed", err.Error())
		return
	}
	w.WriteHeader(204)
}

func (s *Server) procSignal(w http.ResponseWriter, r *http.Request) {
	pid, err := strconv.Atoi(r.PathValue("pid"))
	if err != nil {
		fail(w, 400, "bad_request", "pid must be a number")
		return
	}
	var body struct {
		Signal string `json:"signal"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	s.signalPid(w, pid, body.Signal)
}

func (s *Server) procKill(w http.ResponseWriter, r *http.Request) {
	pid, err := strconv.Atoi(r.PathValue("pid"))
	if err != nil {
		fail(w, 400, "bad_request", "pid must be a number")
		return
	}
	sig := r.URL.Query().Get("signal")
	if sig == "" {
		sig = "SIGKILL"
	}
	s.signalPid(w, pid, sig)
}

// Close kills every process started through the API and hangs up every kept terminal.
func (s *Server) Close(ctx context.Context) {
	for _, p := range s.procs.List() {
		_ = syscall.Kill(-p.Pid, syscall.SIGKILL)
	}
	s.termsMu.Lock()
	terms := make([]*term, 0, len(s.terms))
	for _, t := range s.terms {
		terms = append(terms, t)
	}
	s.termsMu.Unlock()
	for _, t := range terms {
		s.hangup(t)
	}
}
