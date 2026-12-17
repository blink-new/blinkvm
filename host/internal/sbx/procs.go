package sbx

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/blink-new/blinkvm/host/internal/guestmux"
	"github.com/blink-new/blinkvm/host/internal/redact"
)

// Processes: a command the API started is a guest session; the API names it by its pid, so the host keeps the
// pid → session map it learns from each exec reply (engine/mux/SPEC.md section 8).

type procMeta struct {
	pid       int
	session   string
	cmd       any
	cwd       string
	startedAt time.Time
	// The exit, once a stream delivered it: the guest forgets a session whose exit it delivered, the API does not.
	exited   bool
	exitCode int
	signal   string
	endedAt  time.Time
	// signo is the number of the signal that ended it when the guest gave one, which the API does not show (signal is
	// its name from an older agent): for the controller's log (procexit.go).
	signo int
	// callID is the client's call id; such a process stays listed for callKeep after it ends, so a repeat of the call
	// is answered with it instead of starting again (callonce.go). outputBytes is its output's length once it ended.
	callID      string
	outputBytes int64
	// record says the guest listed it as a record (`"record": true`): an exited command whose exit the host already
	// read, kept for other readers, so not necessarily the newest process to have had its pid.
	record bool
	// background says the API started it to run on without its caller (`background: true`): its end is reported to
	// the controller whatever its exit (procexit.go). adopted says the host learned of it only from the guest's list,
	// so how it was started is not known.
	background bool
	adopted    bool
}

// procTable holds each sandbox's processes; its zero value is ready to use.
type procTable struct {
	mu sync.Mutex
	m  map[string]map[int]*procMeta
	// calls holds each sandbox's call-id records keyed by callId, mirroring sandbox/agent/internal/guest/procs.go, so
	// PID reuse in m never overwrites an unexpired call id.
	calls map[string]map[string]*procMeta
	// resets holds, per sandbox, when the processes the host knows stopped being complete: a rollback to a checkpoint,
	// or eviction of an unexpired call-id record past maxProcs.
	resets map[string]time.Time
	// now is the table's clock; nil means time.Now (tests set it).
	now func() time.Time
	// ended, when set, learns of each process the table saw running and then exited, once, after t.mu is released
	// (procexit.go). It is set before the table is used.
	ended func(sandbox string, p procMeta)
}

// reportEnded hands the processes that just ended to t.ended; the caller has released t.mu.
func (t *procTable) reportEnded(sandbox string, ps []procMeta) {
	if t.ended == nil {
		return
	}
	for _, p := range ps {
		t.ended(sandbox, p)
	}
}

func (t *procTable) clock() time.Time {
	if t.now != nil {
		return t.now()
	}
	return time.Now()
}

func (t *procTable) advanceResetLocked(sandbox string) {
	if t.resets == nil {
		t.resets = map[string]time.Time{}
	}
	if now := t.clock(); now.After(t.resets[sandbox]) {
		t.resets[sandbox] = now
	}
}

// pruneLocked drops a sandbox's call processes that ended more than callKeep ago; the caller holds t.mu.
func (t *procTable) pruneLocked(sandbox string) {
	now := t.clock()
	for pid, p := range t.m[sandbox] {
		if p.callID != "" && p.exited && now.Sub(p.endedAt) > callKeep {
			delete(t.m[sandbox], pid)
		}
	}
	for callID, p := range t.calls[sandbox] {
		if p.exited && now.Sub(p.endedAt) > callKeep {
			delete(t.calls[sandbox], callID)
		}
	}
}

// rolledBack forgets the processes a sandbox started after the checkpoint it is back at: they are not in its VM. A
// call id among them is then unknown, and a resend of it is refused by the call rule from now on.
func (t *procTable) rolledBack(sandbox string, checkpointAt time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for pid, p := range t.m[sandbox] {
		if !p.startedAt.Before(checkpointAt) {
			delete(t.m[sandbox], pid)
		}
	}
	for callID, p := range t.calls[sandbox] {
		if !p.startedAt.Before(checkpointAt) {
			delete(t.calls[sandbox], callID)
		}
	}
	t.advanceResetLocked(sandbox)
}

// resetAt is when the sandbox last lost process history (a rollback or an unexpired call eviction); zero if never.
func (t *procTable) resetAt(sandbox string) time.Time {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.resets[sandbox]
}

// maxProcs caps the processes the host remembers per sandbox; the oldest exited ones go first.
const maxProcs = 1000

// maxCmd caps the command the host keeps for a process. An exec reaches the guest in one open frame of at most 64 KiB
// (engine/mux/SPEC.md section 9), so every command a microVM host runs is kept whole; a longer one (adopted from the
// guest's list) ends with a "…" marker.
const maxCmd = 64 << 10

// cmdBudget bounds the command bytes the host keeps whole for one sandbox: once its kept commands reach it, a new one is
// kept to shortCmdMax bytes, the old cut. The pid table and the call-id table each hold up to maxProcs entries, so a
// sandbox's commands hold at most about cmdBudget + maxCmd + 2 × maxProcs × shortCmdMax (12 MiB), where the old cut
// alone held up to 8 MiB.
const (
	cmdBudget   = 4 << 20
	shortCmdMax = 4 << 10
)

func (t *procTable) put(sandbox string, pid int, p procMeta) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.putLocked(sandbox, pid, p)
}

func (t *procTable) putLocked(sandbox string, pid int, p procMeta) {
	t.insertLocked(sandbox, pid, p, true)
}

// insertLocked records a process; byPID false records it by its call id only, leaving the pid table as it is.
func (t *procTable) insertLocked(sandbox string, pid int, p procMeta, byPID bool) {
	// Prune expired call-id rows first so they never push an unexpired record out of the table.
	t.pruneLocked(sandbox)
	if t.m == nil {
		t.m = map[string]map[int]*procMeta{}
	}
	if t.m[sandbox] == nil {
		t.m[sandbox] = map[int]*procMeta{}
	}
	p.pid = pid
	limit := maxCmd
	if t.cmdBytesLocked(sandbox) >= cmdBudget {
		limit = shortCmdMax
	}
	p.cmd = shortCmd(p.cmd, limit)
	entry := &p
	procs := t.m[sandbox]
	if byPID {
		procs[pid] = entry
	}
	if entry.callID != "" {
		if t.calls == nil {
			t.calls = map[string]map[string]*procMeta{}
		}
		if t.calls[sandbox] == nil {
			t.calls[sandbox] = map[string]*procMeta{}
		}
		t.calls[sandbox][entry.callID] = entry
	}
	for byPID && len(procs) > maxProcs {
		// Evict the oldest exited process without a call id first, then exited with a call id, then oldest running.
		victim, found := 0, false
		var oldest time.Time
		for _, tier := range [][2]bool{{true, false}, {true, true}, {false, false}, {false, true}} {
			exitedOnly, allowCall := tier[0], tier[1]
			for id, q := range procs {
				if id == pid {
					continue
				}
				if exitedOnly && !q.exited {
					continue
				}
				if !allowCall && q.callID != "" {
					continue
				}
				if !found || q.startedAt.Before(oldest) {
					victim, oldest, found = id, q.startedAt, true
				}
			}
			if found {
				break
			}
		}
		if !found {
			break
		}
		delete(procs, victim)
	}
	calls := t.calls[sandbox]
	for len(calls) > maxProcs {
		// pruneLocked already ran, so every remaining entry in calls is unexpired: evict the oldest exited first,
		// else the oldest running, and advance resets[sandbox] so callMayStart fails safe instead of executing twice.
		victim, found := "", false
		var oldest time.Time
		for _, exitedOnly := range []bool{true, false} {
			for cid, q := range calls {
				if (q.exited || !exitedOnly) && cid != entry.callID && (!found || q.startedAt.Before(oldest)) {
					victim, oldest, found = cid, q.startedAt, true
				}
			}
			if found {
				break
			}
		}
		if !found {
			break
		}
		delete(calls, victim)
		t.advanceResetLocked(sandbox)
	}
}

// adopt records a process learned from the guest's session.list without overwriting an existing call-id entry; if the
// entry already exists and newly exited, it updates the exit state.
func (t *procTable) adopt(sandbox string, pid int, p procMeta) procMeta {
	var done []procMeta
	defer func() { t.reportEnded(sandbox, done) }() // after the unlock below
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pruneLocked(sandbox)
	if p.callID != "" {
		if cur := t.calls[sandbox][p.callID]; cur != nil {
			if p.exited && !cur.exited {
				ended := p.endedAt
				if ended.IsZero() {
					ended = t.clock()
				}
				cur.exited, cur.exitCode, cur.signal, cur.signo, cur.endedAt = true, p.exitCode, p.signal, p.signo, ended
				if p.outputBytes >= 0 {
					cur.outputBytes = p.outputBytes
				}
				done = append(done, *cur)
			}
			return *cur
		}
	}
	if p.exited && p.endedAt.IsZero() {
		p.endedAt = t.clock()
	}
	// A record's pid may name a newer process the host tracks by now (a guest keeps an exited command's record after
	// the host read it): a record is kept by its call id only, never in that newer process's place. Any other row is
	// the newest process to have had its pid (one running, or one that exited before the host recorded its start),
	// so whatever the table held there is older and it takes the pid, as before records.
	if cur := t.m[sandbox][pid]; p.record && cur != nil && cur.session != p.session {
		if p.callID == "" {
			p.pid = pid
			return p
		}
		t.insertLocked(sandbox, pid, p, false)
		return *t.calls[sandbox][p.callID]
	}
	prev := t.m[sandbox][pid]
	same := prev != nil && prev.session == p.session
	var was procMeta
	if same {
		// The process the host knew: how it was started stays as the host recorded it.
		was = *prev
		p.background, p.startedAt, p.cmd, p.adopted = was.background, was.startedAt, was.cmd, was.adopted
	} else {
		p.adopted = true // learned of only now: how it was started is not known, so its end is reported
	}
	t.putLocked(sandbox, pid, p)
	// An end the host had not read yet (a record's it read before): the process it knew, or one it learns of only now.
	if p.exited && !p.record && (!same || !was.exited) {
		e := p
		e.pid = pid
		if same {
			e.background, e.startedAt, e.cmd, e.adopted = was.background, was.startedAt, was.cmd, was.adopted
		}
		done = append(done, e)
	}
	if p.callID != "" {
		if cur := t.calls[sandbox][p.callID]; cur != nil {
			return *cur
		}
	}
	if cur := t.m[sandbox][pid]; cur != nil {
		return *cur
	}
	p.pid = pid
	return p
}

// cmdBytesLocked is how many command bytes the host keeps for a sandbox's processes and call records; the caller
// holds t.mu.
func (t *procTable) cmdBytesLocked(sandbox string) int {
	n := 0
	for _, p := range t.m[sandbox] {
		n += cmdLen(p.cmd)
	}
	for _, p := range t.calls[sandbox] {
		if t.m[sandbox][p.pid] != p {
			n += cmdLen(p.cmd)
		}
	}
	return n
}

func cmdLen(cmd any) int {
	switch c := cmd.(type) {
	case string:
		return len(c)
	case []string:
		n := 0
		for _, a := range c {
			n += len(a)
		}
		return n
	case []any:
		n := 0
		for _, a := range c {
			if s, ok := a.(string); ok {
				n += len(s)
			}
		}
		return n
	}
	return 0
}

// shortCmd keeps at most limit bytes of a command, as a string or a list, cut at a whole character and marked "…".
func shortCmd(cmd any, limit int) any {
	switch c := cmd.(type) {
	case string:
		if len(c) > limit {
			return cutUTF8(c, limit) + "…"
		}
	case []string:
		n, out := 0, []string{}
		for _, a := range c {
			if n+len(a) > limit {
				return append(out, "…")
			}
			n += len(a)
			out = append(out, a)
		}
		return out
	case []any:
		n, out := 0, []any{}
		for _, a := range c {
			s, _ := a.(string)
			if n+len(s) > limit {
				return append(out, "…")
			}
			n += len(s)
			out = append(out, a)
		}
		return out
	}
	return cmd
}

// cutUTF8 is the longest prefix of s of at most n bytes that ends on a character boundary.
func cutUTF8(s string, n int) string {
	for n > 0 && n < len(s) && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func (t *procTable) get(sandbox string, pid int) (procMeta, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pruneLocked(sandbox)
	p, ok := t.m[sandbox][pid]
	if !ok {
		return procMeta{}, false
	}
	return *p, true
}

func (t *procTable) byCall(sandbox, callID string) (procMeta, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pruneLocked(sandbox)
	p, ok := t.calls[sandbox][callID]
	if !ok {
		return procMeta{}, false
	}
	return *p, true
}

func (t *procTable) bySession(sandbox string) map[string]int {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pruneLocked(sandbox)
	out := map[string]int{}
	for pid, p := range t.m[sandbox] {
		out[p.session] = pid
	}
	return out
}

func (t *procTable) runningCalls(sandbox string) []procMeta {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pruneLocked(sandbox)
	var out []procMeta
	for _, p := range t.calls[sandbox] {
		if !p.exited {
			out = append(out, *p)
		}
	}
	return out
}

// exit records a process's exit, so it is answered after the guest forgot the session.
func (t *procTable) exit(sandbox string, pid int, code int, signal string) {
	t.exitSession(sandbox, pid, "", code, signal, -1)
}

// exitWith records an exit and, when it is known (>= 0), the length of the process's output.
func (t *procTable) exitWith(sandbox string, pid int, code int, signal string, outputBytes int64) {
	t.exitSession(sandbox, pid, "", code, signal, outputBytes)
}

// exitSession records an exit on both the pid table and the call-id table when session matches (or is empty), so PID
// reuse never misroutes an exit onto a newer process.
func (t *procTable) exitSession(sandbox string, pid int, session string, code int, signal string, outputBytes int64) {
	t.markExit(sandbox, pid, session, code, signal, 0, outputBytes, false)
}

// exitSessionIfRunning records an exit only when the entry is still running (used when a guest session vanished
// without delivering an exit code, so it never overwrites a real exit recorded concurrently).
func (t *procTable) exitSessionIfRunning(sandbox string, pid int, session string, code int, signal string, outputBytes int64) {
	t.markExit(sandbox, pid, session, code, signal, 0, outputBytes, true)
}

// exitResult is exitSession in the guest's own words for the exit: a stream's result or a session.list line.
func (t *procTable) exitResult(sandbox string, pid int, session string, res map[string]any, outputBytes int64) {
	t.markExit(sandbox, pid, session, exitOf(res), signalOf(res), exitSigno(res), outputBytes, false)
}

// exitResultIfRunning is exitResult for an entry still running only.
func (t *procTable) exitResultIfRunning(sandbox string, pid int, session string, res map[string]any, outputBytes int64) {
	t.markExit(sandbox, pid, session, exitOf(res), signalOf(res), exitSigno(res), outputBytes, true)
}

func (t *procTable) markExit(sandbox string, pid int, session string, code int, signal string, signo int, outputBytes int64, onlyIfRunning bool) {
	var done []procMeta
	defer func() { t.reportEnded(sandbox, done) }() // after the unlock below
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.clock()
	mark := func(p *procMeta) {
		if p == nil || (onlyIfRunning && p.exited) {
			return
		}
		ended := !p.exited
		if ended {
			p.endedAt = now
		}
		p.exited, p.exitCode, p.signal, p.signo = true, code, signal, signo
		if outputBytes >= 0 {
			p.outputBytes = outputBytes
		}
		// The pid and call-id tables may hold one process twice: it ends once.
		if ended && len(done) == 0 {
			done = append(done, *p)
		}
	}
	var byPID *procMeta
	if p := t.m[sandbox][pid]; p != nil && (session == "" || p.session == session) {
		byPID = p
		mark(p)
	}
	callID := ""
	if byPID != nil && byPID.callID != "" {
		callID = byPID.callID
	} else if c, ok := strings.CutPrefix(session, callSessionPrefix); ok {
		callID = c
	}
	if callID != "" {
		if p := t.calls[sandbox][callID]; p != nil && p != byPID && (session == "" || p.session == session) {
			mark(p)
		}
	}
}

func (t *procTable) forget(sandbox string, pid int, session string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if cur := t.m[sandbox][pid]; cur != nil && (session == "" || cur.session == session) {
		delete(t.m[sandbox], pid)
	}
}

func (t *procTable) drop(sandbox string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.m, sandbox)
	delete(t.calls, sandbox)
	delete(t.resets, sandbox)
}

func (s *Server) procRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/sandboxes/{id}/processes", s.guard("read", true, s.listProcs))
	mux.HandleFunc("GET /v1/sandboxes/{id}/processes/{pid}", s.guard("read", true, s.getProc))
	mux.HandleFunc("GET /v1/sandboxes/{id}/processes/{pid}/output", s.guard("read", true, s.procOutput))
	mux.HandleFunc("POST /v1/sandboxes/{id}/processes/{pid}/stdin", s.guard("exec", true, s.procStdin))
	mux.HandleFunc("POST /v1/sandboxes/{id}/processes/{pid}/signal", s.guard("exec", true, s.procSignal))
	mux.HandleFunc("DELETE /v1/sandboxes/{id}/processes/{pid}", s.guard("exec", true, s.procKill))
}

// execArgs turns the relay's exec body into the mux's exec arguments, with a session the host chooses.
func execArgs(w http.ResponseWriter, req execRequest, session string, keepStdin, guestLogin bool) (map[string]any, []byte, bool) {
	var cmd any
	var str string
	var argv []string
	if json.Unmarshal(req.Cmd, &str) == nil && str != "" {
		cmd = str
	} else if json.Unmarshal(req.Cmd, &argv) == nil && len(argv) > 0 {
		cmd = argv
	} else {
		badRequest(w, "cmd must be a string (run by the shell) or a list of arguments")
		return nil, nil, false
	}
	if req.Login && str == "" {
		badRequest(w, "login runs a string command, not a list of arguments")
		return nil, nil, false
	}
	if req.Login && !guestLogin {
		loginUnsupported(w)
		return nil, nil, false
	}
	var stdin []byte
	if req.Stdin != nil {
		stdin = []byte(*req.Stdin)
	} else if req.StdinBase64 != "" {
		b, err := base64.StdEncoding.DecodeString(req.StdinBase64)
		if err != nil {
			badRequest(w, "stdinBase64 is not base64")
			return nil, nil, false
		}
		stdin = b
	}
	args := map[string]any{"cmd": cmd, "session": session}
	if req.Cwd != "" {
		args["cwd"] = req.Cwd
	}
	if len(req.Env) > 0 {
		args["env"] = req.Env
	}
	if req.User != "" {
		args["user"] = req.User
	}
	if req.TimeoutMs > 0 {
		args["timeoutMs"] = req.TimeoutMs
	}
	if req.LeaderTimeoutMs > 0 {
		args["leaderTimeoutMs"] = req.LeaderTimeoutMs
	}
	if req.Tag != "" {
		args["tag"] = req.Tag
	}
	if len(req.Labels) > 0 {
		args["labels"] = req.Labels
	}
	if stdin != nil || keepStdin {
		args["stdin"] = true
	}
	if req.Login {
		args["login"] = true
	}
	return args, stdin, true
}

// muxExecStream answers exec?stream=1 as the relay does: NDJSON events, start, then stdout and stderr, then exit.
// Each event's seq is the byte offset just past its data, so a client resumes with from=<last seq>.
func (s *Server) muxExecStream(w http.ResponseWriter, r *http.Request, mc *guestmux.Client, req execRequest, t0 time.Time, woke Woke, muxDur time.Duration) {
	session := sessionFor(req)
	id := r.PathValue("id")
	unlock := s.calls.lock(id, req)
	defer unlock()
	if s.answerCall(w, r, mc, req, session, callStream, unlock) {
		return
	}
	env, err := s.mergeUserEnv(owner(r), id, req.Env, req.User)
	if err != nil {
		dpFailCtx(w, r.Context(), err)
		return
	}
	req.Env = env
	args, stdin, ok := execArgs(w, req, session, req.Background, guestRunsLogin(mc))
	if !ok {
		return
	}
	ctx := r.Context()
	// Background streaming commands keep stdin open for /processes/{pid}/stdin, matching muxExecBackground.
	var openStdin []byte
	if req.Background {
		openStdin = stdin
	}
	tGuest := time.Now()
	st, err := mc.Open("exec", args, openStdin, false)
	if err != nil {
		dpFailCtx(w, r.Context(), err)
		return
	}
	pid := 0
	finished := false
	// release is true for unkeyed foreground calls, or when the guest explicitly refused to spawn.
	// Background commands and keyed calls outlive their request on disconnect so clients can re-attach.
	release := !req.Background && req.CallID == ""
	sessionTaken := false
	// pl keeps the command's output in the runtime log; seq is how much of it was received.
	var pl *ProcessLog
	var seq int64
	defer func() {
		if finished {
			pl.Close()
			if req.Background {
				// Background processes remain listed and keep their guest output buffer for /processes/{pid}/output
				// and commands.connect(pid), matching muxExecBackground.
				st.Close()
				return
			}
			st.Abort()
			// A call with an id stays listed after it ends (callKeep), so a repeat is answered with it, not run again.
			if pid != 0 && req.CallID == "" {
				s.procs.forget(id, pid, session)
			}
			// Foreground streams already recorded the exit in s.procs and flushed the exit event; release the guest
			// session asynchronously off the HTTP finish path so "end" is never stalled behind a vsock round trip.
			go func() {
				bg, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				_, _ = mc.Unary(bg, "session.release", map[string]any{"session": session, "kill": false})
			}()
			return
		}
		if release {
			pl.Cut()
			st.Abort()
			if pid != 0 && req.CallID == "" {
				s.procs.forget(id, pid, session)
			}
			bg, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			// A foreground command without a call id does not outlive its request; a refused spawn is released for retry.
			_, _ = mc.Unary(bg, "session.release", map[string]any{"session": session, "kill": true})
			return
		}
		if (req.Background || req.CallID != "") && !sessionTaken {
			// A background or keyed call outlives its request: detach cleanly without killing, so the client
			// re-attaches via repeat or /processes/{pid}/output?from=.
			st.Close()
			if req.Background {
				if req.CallID != "" {
					s.watchCalls(id)
				}
			} else {
				s.holdUntilExit(owner(r), id, mc, session, pid, req.CallID, args["cmd"], req.Cwd)
			}
			if pid != 0 {
				// It runs on without its client: its output goes on into the runtime log from where the relay stopped.
				s.tapLogs(id, session, pid, seq, pl)
			}
			return
		}
		pl.Cut()
		st.Abort()
	}()
	rep, err := st.Reply(ctx)
	if err != nil {
		if sessionExists(err, req) {
			sessionTaken = true
			s.answerCallAfterRace(w, r, mc, req, session, callStream, unlock)
			return
		}
		if (req.Background && req.CallID == "") || (req.CallID != "" && spawnRefused(err)) {
			release = true
		}
		dpFailCtx(w, r.Context(), err)
		return
	}
	pid = int(num(rep["pid"]))
	s.procs.put(id, pid, procMeta{session: session, cmd: shownCmd(args), cwd: req.Cwd, startedAt: s.procs.clock(), callID: req.CallID, background: req.Background})
	unlock() // the process is recorded: a repeat now finds it
	pl = s.M.ProcessLog(id, pid).Async()
	if !req.Background && stdin != nil {
		go func() { _ = st.Write(ctx, stdin, true) }()
	}
	setHostServerTiming(w, woke,
		hostTimingMetric("host_mux", muxDur),
		hostTimingMetric("host_guest_start", time.Since(tGuest)),
		hostTimingMetric("host_head", time.Since(t0)),
	)
	finished, _, seq = streamSession(w, r, st, pid, 0, 0, s.M.Redactor(id), pl, func(res map[string]any, end int64) {
		s.procs.exitResult(id, pid, session, res, end)
	})
	if finished {
		s.M.NotifyFirstWork(id)
	}
}

// streamSession writes a session's output as NDJSON events from offset on, masked with red's redactor, then its exit;
// true when the exit was written, with the result it came from, and how much output was received. When onExit is set,
// it runs once the exit result arrives and before the exit event is written to the client. tee, when set, keeps the
// output in the runtime log too.
func streamSession(w http.ResponseWriter, r *http.Request, st *guestmux.Stream, pid int, offset, dropped int64, red func() *redact.Redactor, tee *ProcessLog, onExit func(res map[string]any, seq int64)) (bool, map[string]any, int64) {
	out := newNDJSON(w)
	if !out.emit(map[string]any{"type": "start", "pid": pid, "offset": offset, "dropped": dropped}) {
		return false, nil, offset
	}
	finished, res, seq, _ := relaySession(r.Context(), out, st, pid, offset, redact.NewMasker(red, offset), tee, onExit)
	return finished, res, seq
}

// ndjsonOut writes NDJSON events to a response, each flushed as it goes.
type ndjsonOut struct {
	w  http.ResponseWriter
	fl http.Flusher
}

// newNDJSON starts a 200 NDJSON response.
func newNDJSON(w http.ResponseWriter) ndjsonOut {
	h := w.Header()
	h.Set("Content-Type", "application/x-ndjson")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	fl, _ := w.(http.Flusher)
	return ndjsonOut{w, fl}
}

func (o ndjsonOut) emit(v map[string]any) bool {
	b, _ := json.Marshal(v)
	if _, err := o.w.Write(append(b, '\n')); err != nil {
		return false
	}
	if o.fl != nil {
		o.fl.Flush()
	}
	return true
}

// relaySession writes a session stream's output events from seq on, then its exit; true when the exit was written.
// The error says why a stream ended without its exit (a reset from the guest, the reader gone), and the offset is the
// guest's, where a read in the same response goes on with the same masker. The output goes through mask, which masks
// the sandbox's values from `secrets` (issue 1214) and gives stdout and stderr out in the order they came: an event's
// seq never passes bytes held back as the possible start of a value, so a client that resumes from it repeats nothing
// and gets them masked with what follows.
func relaySession(ctx context.Context, out ndjsonOut, st *guestmux.Stream, pid int, seq int64, mask *redact.Masker, tee *ProcessLog, onExit func(res map[string]any, seq int64)) (bool, map[string]any, int64, error) {
	for {
		c, err := st.Next(ctx)
		if err == io.EOF {
			break
		}
		if err != nil {
			if reason := authCancelReason(ctx); reason != "" {
				_ = out.emit(map[string]any{"type": "error", "code": reason, "message": authCancelMessage(reason)})
				return false, nil, seq, err
			}
			if ctx.Err() == nil && !recordCut(err) {
				log.Printf("sandbox API: output of pid %d ended at byte %d: %v", pid, seq, err)
			}
			return false, nil, seq, err
		}
		seq += int64(len(c.Data))
		tee.Write(c.Stderr, c.Data)
		if !emitPieces(out, mask.Push(channelOf(c.Stderr), c.Data)) {
			return false, nil, seq, nil
		}
	}
	res, err := st.Result(ctx)
	if err != nil {
		if reason := authCancelReason(ctx); reason != "" {
			_ = out.emit(map[string]any{"type": "error", "code": reason, "message": authCancelMessage(reason)})
			return false, nil, seq, err
		}
		if ctx.Err() == nil && !recordCut(err) {
			log.Printf("sandbox API: result of pid %d: %v", pid, err)
		}
		return false, nil, seq, err
	}
	if res["exitCode"] == nil && res["signal"] == nil {
		// follow=false on a running session: the kept output is all there is for now. Bytes held back as the possible
		// start of a value are not sent: the client's next read, from its last event's seq, gets them with what follows.
		return true, nil, seq, nil
	}
	// The command ended: what was held back is all of its output there is.
	if !emitPieces(out, mask.Flush()) {
		return false, nil, seq, nil
	}
	if onExit != nil {
		onExit(res, seq)
	}
	ev := map[string]any{"type": "exit", "seq": seq, "exitCode": exitOf(res)}
	if sig, ok := res["signal"].(string); ok && sig != "" {
		ev["signal"] = sig
	}
	return out.emit(ev), res, seq, nil
}

// recordCut is the guest resetting a read of an exited command's record: the record gave up output the read had not
// received (output_dropped) or ended (session_not_found). The read goes on from where it stopped.
func recordCut(err error) bool {
	var e *guestmux.Error
	return errors.As(err, &e) && (e.Code == "output_dropped" || e.Code == "session_not_found")
}

func signalOf(res map[string]any) string {
	s, _ := res["signal"].(string)
	return s
}

func exitOf(res map[string]any) int {
	if v, ok := res["exitCode"].(float64); ok {
		return int(v)
	}
	return -1
}

// muxExecBackground starts a command and answers at once with its pid; it runs until it exits or is signalled, and
// its output stays in the guest for /processes/{pid}/output.
func (s *Server) muxExecBackground(w http.ResponseWriter, r *http.Request, mc *guestmux.Client, req execRequest) {
	session := sessionFor(req)
	id := r.PathValue("id")
	unlock := s.calls.lock(id, req)
	defer unlock()
	if s.answerCall(w, r, mc, req, session, callBackground, unlock) {
		return
	}
	env, err := s.mergeUserEnv(owner(r), id, req.Env, req.User)
	if err != nil {
		dpFailCtx(w, r.Context(), err)
		return
	}
	req.Env = env
	// Standard input stays open, as the relay keeps it for a background command, for /processes/{pid}/stdin.
	args, stdin, ok := execArgs(w, req, session, true, guestRunsLogin(mc))
	if !ok {
		return
	}
	ctx := r.Context()
	st, err := mc.Open("exec", args, stdin, false)
	if err != nil {
		dpFailCtx(w, r.Context(), err)
		return
	}
	rep, err := st.Reply(ctx)
	if err != nil {
		if sessionExists(err, req) {
			st.Abort()
			s.answerCallAfterRace(w, r, mc, req, session, callBackground, unlock)
			return
		}
		if req.CallID == "" || spawnRefused(err) {
			st.Abort()
			// Only release a call-id session when the guest explicitly refused to spawn it, so retries can start again.
			bg, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_, _ = mc.Unary(bg, "session.release", map[string]any{"session": session, "kill": true})
			cancel()
		} else {
			// Client canceled/timed out or transport failed after mc.Open sent the frame: detach cleanly without
			// killing or releasing c.<callId>, so a retry re-attaches instead of executing twice.
			st.Close()
		}
		dpFailCtx(w, ctx, err)
		return
	}
	// Detach: the session keeps running after the host closes its side of the stream.
	st.Close()
	pid := int(num(rep["pid"]))
	started := s.procs.clock()
	s.procs.put(id, pid, procMeta{session: session, cmd: shownCmd(args), cwd: req.Cwd, startedAt: started, callID: req.CallID, background: true})
	if req.CallID != "" {
		s.watchCalls(id)
	}
	s.tapLogs(id, session, pid, 0, nil)
	unlock() // the process is recorded: a repeat now finds it
	reply(w, http.StatusOK, map[string]any{"pid": pid, "startedAt": started.UTC()})
}

// procOf resolves a request's {pid} to the session the API started, or answers 404.
func (s *Server) procOf(w http.ResponseWriter, r *http.Request) (procMeta, int, bool) {
	if err := s.M.Owns(owner(r), r.PathValue("id")); err != nil {
		fail(w, err)
		return procMeta{}, 0, false
	}
	pid, err := strconv.Atoi(r.PathValue("pid"))
	if err != nil {
		badRequest(w, "pid must be a number")
		return procMeta{}, 0, false
	}
	p, ok := s.procs.get(r.PathValue("id"), pid)
	if !ok {
		reply(w, http.StatusNotFound, map[string]any{"error": map[string]string{"code": "not_found",
			"message": fmt.Sprintf("no process %d started through the API", pid)}})
		return procMeta{}, 0, false
	}
	return p, pid, true
}

// sessions reads session.list: one line per session the guest keeps.
func sessions(ctx context.Context, mc *guestmux.Client) (map[string]map[string]any, error) {
	lines, err := ndjson(ctx, mc, "session.list")
	if err != nil {
		return nil, err
	}
	out := map[string]map[string]any{}
	for _, l := range lines {
		if s, ok := l["session"].(string); ok {
			out[s] = l
		}
	}
	return out, nil
}

// ndjson runs a streaming operation whose data is NDJSON and returns its lines.
func ndjson(ctx context.Context, mc *guestmux.Client, op string) ([]map[string]any, error) {
	st, err := mc.Open(op, nil, nil, false)
	if err != nil {
		return nil, err
	}
	defer st.Abort()
	if _, err := st.Reply(ctx); err != nil {
		return nil, err
	}
	var buf []byte
	for {
		c, err := st.Next(ctx)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		buf = append(buf, c.Data...)
	}
	if _, err := st.Result(ctx); err != nil {
		return nil, err
	}
	var out []map[string]any
	for _, l := range strings.Split(string(buf), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(l), &m) == nil {
			out = append(out, m)
		}
	}
	return out, nil
}

// procSnapshot is the relay's shape for a process the API started.
func procSnapshot(pid int, p procMeta, line map[string]any) map[string]any {
	m := map[string]any{"pid": pid, "cmd": p.cmd, "cwd": p.cwd, "startedAt": p.startedAt.UTC(), "running": true, "managed": true}
	if p.callID != "" {
		m["callId"] = p.callID
	}
	if line == nil {
		if p.exited {
			m["running"], m["exitCode"], m["endedAt"] = false, p.exitCode, p.endedAt.UTC()
			if p.signal != "" {
				m["signal"] = p.signal
			}
		}
		return m
	}
	if t, ok := line["tag"].(string); ok && t != "" {
		m["tag"] = t
	}
	if l, ok := line["labels"]; ok && l != nil {
		m["labels"] = l
	}
	if ended, ok := line["exitedAt"].(float64); ok && ended > 0 {
		m["running"] = false
		m["exitCode"] = exitOf(line)
		m["endedAt"] = time.Unix(0, int64(ended)).UTC()
		if sig, ok := line["signal"].(string); ok && sig != "" {
			m["signal"] = sig
		}
	}
	return m
}

func (s *Server) syncLineExit(id string, pid int, p procMeta, line map[string]any) {
	if !p.exited && line != nil && lineExited(line) {
		s.procs.exitResult(id, pid, p.session, line, outBytesOf(line))
	}
}

func (s *Server) getProc(w http.ResponseWriter, r *http.Request) {
	p, pid, ok := s.procOf(w, r)
	if !ok {
		return
	}
	mc := s.muxOf(w, r)
	if mc == nil {
		return
	}
	ss, err := sessions(r.Context(), mc)
	if err != nil {
		dpFailCtx(w, r.Context(), err)
		return
	}
	line := ss[p.session]
	s.syncLineExit(r.PathValue("id"), pid, p, line)
	reply(w, http.StatusOK, procSnapshot(pid, p, line))
}

// listProcs is every process in the VM (proc.list), with the API's own joined to their sessions.
func (s *Server) listProcs(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(callOnceHeader, "1")
	mc := s.muxOf(w, r)
	if mc == nil {
		return
	}
	ctx := r.Context()
	// ?callId= lists only the process that call started, while the host keeps it; callOnce says a repeated exec with
	// the same call id starts nothing.
	if call := r.URL.Query().Get("callId"); call != "" {
		out := []map[string]any{}
		id := r.PathValue("id")
		session := callSessionPrefix + call
		p, ok := s.procs.byCall(id, call)
		ss, err := sessions(ctx, mc)
		if err != nil {
			dpFailCtx(w, ctx, err)
			return
		}
		line := ss[session]
		if !ok && line != nil {
			// A call-id session whose first request disconnected before recording its reply (running or already exited).
			if p, ok = s.adoptCallSession(id, session, call, "", nil, line); ok && !p.exited {
				s.watchCalls(id)
			}
		}
		if ok {
			s.syncLineExit(id, p.pid, p, line)
			out = append(out, procSnapshot(p.pid, p, line))
		}
		reply(w, http.StatusOK, map[string]any{"processes": out, "callOnce": true})
		return
	}
	procs, err := ndjson(ctx, mc, "proc.list")
	if err != nil {
		dpFailCtx(w, r.Context(), err)
		return
	}
	ss, err := sessions(ctx, mc)
	if err != nil {
		dpFailCtx(w, r.Context(), err)
		return
	}
	id := r.PathValue("id")
	mine := s.procs.bySession(id)
	out := []map[string]any{}
	seen := map[int]bool{}
	for _, l := range procs {
		pid := int(num(l["pid"]))
		if sess, ok := l["session"].(string); ok {
			if apiPid, ok := mine[sess]; ok && apiPid == pid {
				if p, ok := s.procs.get(id, pid); ok {
					line := ss[sess]
					s.syncLineExit(id, pid, p, line)
					out = append(out, procSnapshot(pid, p, line))
					seen[pid] = true
					continue
				}
			}
		}
		if cmd, ok := l["cmd"].([]any); ok && len(cmd) == 0 {
			continue // a kernel thread
		}
		out = append(out, map[string]any{"pid": pid, "cmd": l["cmd"], "running": true, "managed": false})
	}
	// Commands the API started that have exited are still listed, with their exit code, until released.
	for sess, pid := range mine {
		if !seen[pid] {
			if p, ok := s.procs.get(id, pid); ok {
				line := ss[sess]
				s.syncLineExit(id, pid, p, line)
				out = append(out, procSnapshot(pid, p, line))
			}
		}
	}
	reply(w, http.StatusOK, map[string]any{"processes": out, "callOnce": true})
}

// procOutput is attach: the kept output from `from` (a byte offset), then, with follow, the rest until exit.
func (s *Server) procOutput(w http.ResponseWriter, r *http.Request) {
	p, pid, ok := s.procOf(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	from, _ := strconv.ParseInt(q.Get("from"), 10, 64)
	if from < 0 {
		from = 0
	}
	follow := q.Get("follow") != "0" && q.Get("follow") != "false"
	mc := s.muxOf(w, r)
	if mc == nil {
		return
	}
	s.attachOutput(w, r, mc, p, pid, from, follow)
}

// attachOutput streams a session's output from `from` as NDJSON events, then its exit (with follow).
func (s *Server) attachOutput(w http.ResponseWriter, r *http.Request, mc *guestmux.Client, p procMeta, pid int, from int64, follow bool) {
	ctx := r.Context()
	id := r.PathValue("id")
	// The output is read again from a little before from, as context, so a value that crosses from is masked after it
	// (issue 1214); a sandbox with no values to mask is read from from, as before.
	red := s.M.Redactor(id)
	at, end := contextFrom(ctx, mc, p.session, red, from)
	if end < from {
		// The guest has less output than the client asked for: it reads on from the guest's end, as a read with nothing
		// to mask does (the guest moves an offset past its output to its end).
		from = end
	}
	st, err := mc.Open("attach", map[string]any{"session": p.session, "offset": at, "follow": follow}, nil, false)
	if err != nil {
		dpFailCtx(w, ctx, err)
		return
	}
	// Detach cleanly if the reader disconnects, never resetting (which kills a running process on the guest).
	defer st.Close()
	rep, err := st.Reply(ctx)
	var e *guestmux.Error
	if errors.As(err, &e) && e.Code == "session_not_found" {
		if p = s.current(id, p, pid); p.exited {
			s.goneExit(newNDJSON(w), pid, p, from)
			return
		}
	}
	if err != nil {
		dpFailCtx(w, ctx, err)
		return
	}
	onExit := func(res map[string]any, end int64) {
		s.procs.exitResult(id, pid, p.session, res, end)
	}
	out := newNDJSON(w)
	guestOffset := int64(num(rep["offset"]))
	offset, dropped := guestOffset, int64(num(rep["dropped"]))
	// The client's output starts at from, after the context, unless the guest has none there: it gave up output past
	// from, or has less output than was asked for (a read past the end goes on from where its output is, as it did
	// with nothing to mask).
	emitFrom := from
	if at == from || guestOffset < at || guestOffset > from {
		emitFrom = guestOffset
	}
	if at < from {
		offset, dropped = emitFrom, max(0, guestOffset-from)
	}
	if !out.emit(map[string]any{"type": "start", "pid": pid, "offset": offset, "dropped": dropped}) {
		return
	}
	// One masker for the whole response: a read on after a record cut goes on with what the last one held back.
	mask := redact.NewMasker(red, guestOffset)
	mask.Context(emitFrom)
	if guestOffset > at {
		// The guest no longer has the output before what it sends: its first bytes may end a value begun there.
		mask.CutAtStart()
	}
	finished, _, seq, err := relaySession(ctx, out, st, pid, guestOffset, mask, nil, onExit)
	// A read of an exited command's record is reset when the record gives up output this read has not received, or
	// ends (engine/mux/SPEC.md section 5.1). It reads on from where it stopped, in the same response: a start event
	// says how much it missed, then the rest and the exit. A process gone from the guest by then answers with its exit
	// and how much was dropped, as a read after it went does. A cut never ends the response silently.
	for tries := 0; !finished && recordCut(err) && ctx.Err() == nil; tries++ {
		if p = s.current(id, p, pid); tries == 3 {
			if p.exited {
				finished = s.goneExit(out, pid, p, seq)
			}
			break
		}
		finished, seq, err = s.readOn(ctx, out, mc, id, p, pid, seq, follow, mask, onExit)
	}
	if !finished && p.callID != "" {
		s.watchCalls(id)
	}
}

// contextFrom is where to read a session's output again from for a client that resumes at from: early enough that
// each of stdout and stderr has a value's length of its own bytes before from (each is masked on its own, issue 1214),
// or as early as the guest still has. It reads the kept output before from to find that, without following or
// touching the process, and also says where the client's output goes on from: where the guest's output ends, when that
// is before from (with the context before that end), else from. A sandbox with no values to mask is read from from.
func contextFrom(ctx context.Context, mc *guestmux.Client, session string, red func() *redact.Redactor, from int64) (int64, int64) {
	r := red()
	need, span := int64(r.MaxLen()), r.ContextLen()
	if span == 0 || from == 0 {
		return from, from
	}
	for {
		at := max(0, from-span)
		start, counts, end, ok := countBefore(ctx, mc, session, at, from)
		if !ok {
			return at, from
		}
		if end < from {
			// The guest's output ends before from: the read goes on from its end, with that end's context.
			from = end
			continue
		}
		if at == 0 || start > at || span >= maxContextSpan || (counts[0] >= need && counts[1] >= need) {
			return at, from
		}
		span *= 4
	}
}

// maxContextSpan bounds how far back a resume reads its context.
const maxContextSpan = 4 << 20

// countBefore reads a session's kept output from at up to before, and says where the guest started it, how many bytes
// of each output it holds before before, and where its output ends (before, when it goes on past it).
func countBefore(ctx context.Context, mc *guestmux.Client, session string, at, before int64) (int64, [2]int64, int64, bool) {
	var counts [2]int64
	st, err := mc.Open("attach", map[string]any{"session": session, "offset": at, "follow": false}, nil, false)
	if err != nil {
		return 0, counts, before, false
	}
	// A clean detach, never a reset: a reset ends a running process on the guest.
	defer st.Close()
	rep, err := st.Reply(ctx)
	if err != nil {
		return 0, counts, before, false
	}
	start := int64(num(rep["offset"]))
	pos := start
	for pos < before {
		c, err := st.Next(ctx)
		if err == io.EOF {
			return start, counts, pos, true
		}
		if err != nil {
			return start, counts, before, true
		}
		n := min(int64(len(c.Data)), before-pos)
		counts[channelOf(c.Stderr)] += n
		pos += int64(len(c.Data))
	}
	return start, counts, before, true
}

// current re-reads a process's record: another stream may have finished and recorded its exit meanwhile.
func (s *Server) current(id string, p procMeta, pid int) procMeta {
	if p.callID != "" {
		if cur, ok := s.procs.byCall(id, p.callID); ok {
			return cur
		}
	} else if cur, ok := s.procs.get(id, pid); ok && cur.session == p.session {
		return cur
	}
	return p
}

// goneExit answers for a process the guest no longer keeps: its output is gone, its exit is not. When its output's
// length is known, a reader behind it is told how much it missed (a start event's dropped) instead of a silent end.
func (s *Server) goneExit(out ndjsonOut, pid int, p procMeta, from int64) bool {
	offset, dropped := from, int64(0)
	if p.outputBytes > from {
		offset, dropped = p.outputBytes, p.outputBytes-from
	}
	if !out.emit(map[string]any{"type": "start", "pid": pid, "offset": offset, "dropped": dropped}) {
		return false
	}
	exit := map[string]any{"type": "exit", "seq": offset, "exitCode": p.exitCode}
	if p.signal != "" {
		exit["signal"] = p.signal
	}
	return out.emit(exit)
}

// readOn attaches again from seq after a record cut and relays the rest into the same response: a start event with
// the offset the guest still has and what was dropped, then the output and the exit. A record gone by then answers
// with the exit (goneExit).
func (s *Server) readOn(ctx context.Context, out ndjsonOut, mc *guestmux.Client, id string, p procMeta, pid int, seq int64, follow bool, mask *redact.Masker, onExit func(map[string]any, int64)) (bool, int64, error) {
	st, err := mc.Open("attach", map[string]any{"session": p.session, "offset": seq, "follow": follow}, nil, false)
	if err != nil {
		return false, seq, err
	}
	defer st.Close()
	rep, err := st.Reply(ctx)
	var e *guestmux.Error
	if errors.As(err, &e) && e.Code == "session_not_found" {
		if p = s.current(id, p, pid); p.exited {
			return s.goneExit(out, pid, p, seq), seq, nil
		}
		return false, seq, nil
	}
	if err != nil {
		return false, seq, err
	}
	// The client has the output up to the masker's Done: the next it gets starts there, unless the guest gave up some of
	// it, in which case what the masker held goes with what was dropped.
	guestOffset := int64(num(rep["offset"]))
	done := mask.Done()
	if guestOffset != seq {
		mask.Gap(guestOffset)
		mask.Context(done)
	}
	if !out.emit(map[string]any{"type": "start", "pid": pid, "offset": max(guestOffset, done), "dropped": max(0, guestOffset-done)}) {
		return false, seq, nil
	}
	finished, _, seq, err := relaySession(ctx, out, st, pid, guestOffset, mask, nil, onExit)
	return finished, seq, err
}

func (s *Server) procStdin(w http.ResponseWriter, r *http.Request) {
	p, _, ok := s.procOf(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	stopBody := abortBodyOnCancel(ctx, w)
	defer stopBody()
	b, err := io.ReadAll(io.LimitReader(r.Body, 64<<20))
	if err := ctx.Err(); err != nil {
		dpFailCtx(w, ctx, err)
		return
	}
	if err != nil {
		badRequest(w, err.Error())
		return
	}
	closeAfter := truthy(r.URL.Query().Get("close"))
	mc := s.muxOf(w, r)
	if mc == nil {
		return
	}
	st, err := mc.Open("attach", map[string]any{"session": p.session, "output": false}, nil, false)
	if err != nil {
		dpFailCtx(w, r.Context(), err)
		return
	}
	defer st.Abort()
	rep, err := st.Reply(ctx)
	if err != nil {
		dpFailCtx(w, ctx, err)
		return
	}
	// Input to a process whose standard input is not open (one started without stdin, or closed) would go nowhere:
	// it is refused before it is sent (issue 1643), and a close of it sends no FIN. Either way the attach is closed,
	// never reset: the guest answers a reset by killing the process. A guest too old to say (no `stdin` in its reply)
	// decides as before.
	if open, said := rep["stdin"].(bool); said && !open {
		st.Close()
		if len(b) > 0 {
			dpFailCtx(w, ctx, &guestmux.Error{Code: "stdin_closed", Message: "standard input is not open"})
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if len(b) > 0 || closeAfter {
		if err := st.Write(ctx, b, closeAfter); err != nil {
			dpFailCtx(w, ctx, err)
			return
		}
	}
	// The host closes its side once the input (and FIN, with close=1) is sent: the guest does not close an
	// input-only attach by itself.
	st.Close()
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) signal(w http.ResponseWriter, r *http.Request, sig string) {
	pid, err := strconv.Atoi(r.PathValue("pid"))
	if err != nil {
		badRequest(w, "pid must be a number")
		return
	}
	mc := s.muxOf(w, r)
	if mc == nil {
		return
	}
	args := map[string]any{"pid": pid}
	if p, ok := s.procs.get(r.PathValue("id"), pid); ok {
		// A command the API started is signalled as a session: its whole process group.
		args = map[string]any{"session": p.session}
	}
	if sig != "" {
		args["signal"] = strings.ToUpper(sig)
		if !strings.HasPrefix(args["signal"].(string), "SIG") {
			args["signal"] = "SIG" + args["signal"].(string)
		}
	}
	if _, err := mc.Unary(r.Context(), "signal", args); err != nil {
		var e *guestmux.Error
		if errors.As(err, &e) && e.Code == "session_not_found" {
			err = &guestmux.Error{Code: "not_found", Message: fmt.Sprintf("no process %d", pid)}
		}
		dpFailCtx(w, r.Context(), err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) procSignal(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Signal string `json:"signal"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&body)
	s.signal(w, r, body.Signal)
}

func (s *Server) procKill(w http.ResponseWriter, r *http.Request) {
	sig := r.URL.Query().Get("signal")
	if sig == "" {
		sig = "SIGKILL"
	}
	s.signal(w, r, sig)
}
