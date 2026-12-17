package sbx

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sync"
	"time"

	"github.com/blink-new/blinkvm/host/internal/guestmux"
)

// A client's call id starts a command at most once (issue 589). The session the host opens for it is named after the
// id, so the guest itself refuses a second one while it keeps the session (engine/mux/SPEC.md section 5.1), and a
// repeat finds the first call's process in the process table and answers with it. The table keeps a call's process for
// callKeep after it ends, whatever became of its guest session, so a repeat of a finished call is answered with its
// exit and never runs again.
//
// An id the host does not know is new, or one it forgot: after callKeep, after its daemon restarted, or after a
// rollback took the sandbox back to before the call. The client marks a call's first send (callFirst) and sends with
// every repeat its age, how long ago it was first sent on the client's monotonic clock (callAgeMs), which no clock skew
// changes. An unknown id starts on a first send, or on a repeat whose age is under callKeep and shorter than the time
// the host has known the sandbox's processes (since its daemon started and since the sandbox's last rollback, on the
// host's clock). Otherwise it is refused with 410 call_expired: the command may already have run. The machine agent
// applies the same rule (sandbox/agent guest).

// callIDPattern is a call id: 1 to 48 of A-Z a-z 0-9 . _ -, so "c.<id>" is a valid session name.
var callIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,48}$`)

const callSessionPrefix = "c."

// callOnceHeader is on every exec answer and process list, so a client knows a repeated call with its id is safe.
const callOnceHeader = "X-Call-Once"

// callKeep is how long a call's process stays known after it ends; the machine agent keeps a finished process as long.
const callKeep = 10 * time.Minute

// daemonStarted is when this daemon started: the processes it knows go back no further.
var daemonStarted = time.Now()

// holdPoll is how often a detached call is checked for its exit while it keeps its sandbox active (tests shorten it).
var holdPoll = 2 * time.Second

// callAttachedFor is how long a call whose client left still counts as attached for the idle pause: the SDKs'
// re-attach budget. After that it is a background command under the normal idle rules (tests shorten it).
var callAttachedFor = 60 * time.Second

// callMayStart applies the call rule to an id the host does not know; since is when the host's knowledge of the
// sandbox's processes begins. A call that says neither (an older client) counts as a first send.
func callMayStart(first bool, ageMs int64, now, since time.Time) bool {
	if first || ageMs <= 0 {
		return true
	}
	age := time.Duration(ageMs) * time.Millisecond
	return age < callKeep && age < now.Sub(since)
}

// callsSince is when the host's knowledge of a sandbox's processes begins: its daemon's start, or the sandbox's last
// rollback, whichever is later.
func (s *Server) callsSince(id string) time.Time {
	since := s.started
	if since.IsZero() {
		since = daemonStarted
	}
	if at := s.procs.resetAt(id); at.After(since) {
		since = at
	}
	return since
}

// callRaceWait is how long a repeat that lost the race to the first call waits for its process to be recorded.
const callRaceWait = 2 * time.Second

type callMode int

const (
	callOneShot callMode = iota
	callStream
	callBackground
)

// callLocks holds one lock per sandbox and call id while its start is under way, so concurrent repeats wait for the
// first call's process instead of racing it to the guest. Its zero value is ready to use.
type callLocks struct {
	mu sync.Mutex
	m  map[string]*callLock
}

type callLock struct {
	mu   sync.Mutex
	refs int
}

// lock takes the call's lock and returns its release, which may be called more than once. A request without a call
// id takes nothing.
func (c *callLocks) lock(sandbox string, req execRequest) func() {
	if req.CallID == "" {
		return func() {}
	}
	key := sandbox + "/" + req.CallID
	c.mu.Lock()
	if c.m == nil {
		c.m = map[string]*callLock{}
	}
	l := c.m[key]
	if l == nil {
		l = &callLock{}
		c.m[key] = l
	}
	l.refs++
	c.mu.Unlock()
	l.mu.Lock()
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Unlock()
			c.mu.Lock()
			if l.refs--; l.refs == 0 {
				delete(c.m, key)
			}
			c.mu.Unlock()
		})
	}
}

func sessionFor(req execRequest) string {
	if req.CallID != "" {
		return callSessionPrefix + req.CallID
	}
	return newSessionID()
}

// sessionExists is the guest refusing a call's session because the call already started it.
func sessionExists(err error, req execRequest) bool {
	var e *guestmux.Error
	return req.CallID != "" && errors.As(err, &e) && e.Code == "session_exists"
}

// spawnRefused reports that the guest explicitly refused to start the command (not a duplicate session, and not a
// client cancel/timeout or connection loss): only then may a call-id session be released for retry.
func spawnRefused(err error) bool {
	var e *guestmux.Error
	if !errors.As(err, &e) {
		return false
	}
	switch e.Code {
	case "session_exists", "connection_lost", "shutdown", "cancelled":
		return false
	}
	return true
}

func lineExited(line map[string]any) bool {
	ended, _ := line["exitedAt"].(float64)
	return ended > 0
}

func outBytesOf(line map[string]any) int64 {
	if v, ok := line["end"].(float64); ok && v >= 0 {
		return int64(v)
	}
	return -1
}

// adoptCallSession records a call-id session learned from the guest's session.list (for instance after a client
// disconnected while waiting for exec's reply) without overwriting an already-tracked record.
func (s *Server) adoptCallSession(id, session, callID, cwd string, fallbackCmd any, line map[string]any) (procMeta, bool) {
	pid := int(num(line["pid"]))
	if pid <= 0 {
		return procMeta{}, false
	}
	cmd := line["cmd"]
	if cmd == nil {
		cmd = fallbackCmd
	}
	now := s.procs.clock()
	meta := procMeta{
		session:   session,
		cmd:       cmd,
		cwd:       cwd,
		startedAt: now,
		callID:    callID,
	}
	meta.record, _ = line["record"].(bool)
	if lineExited(line) {
		meta.exited = true
		meta.exitCode = exitOf(line)
		meta.signal = signalOf(line)
		meta.signo = exitSigno(line)
		meta.endedAt = now
		if n := outBytesOf(line); n >= 0 {
			meta.outputBytes = n
		}
	}
	return s.procs.adopt(id, pid, meta), true
}

func (s *Server) answerExistingCall(w http.ResponseWriter, r *http.Request, mc *guestmux.Client, req execRequest, mode callMode, p procMeta, unlock func()) {
	unlock()
	w.Header().Set("X-Call-Existing", "1")
	pid := p.pid
	switch mode {
	case callBackground:
		reply(w, http.StatusOK, map[string]any{"pid": pid, "startedAt": p.startedAt.UTC(), "existing": true})
	case callStream:
		s.attachOutput(w, r, mc, p, pid, 0, true)
	default:
		e := map[string]any{"code": "call_exists", "pid": pid,
			"message": fmt.Sprintf("call %s already started process %d; read it with /processes/%d/output", req.CallID, pid, pid)}
		if p.exited {
			e["exitCode"] = p.exitCode
		}
		reply(w, http.StatusConflict, map[string]any{"error": e})
	}
}

// answerCall answers a repeated call with the process its first call started, if the host has it: a background call
// gets its pid, a streamed one its output from the start (or, once the output is gone, how much was dropped and the
// exit), a one-shot one 409 call_exists with the pid and, once it ended, its exit code. An unknown id the call rule
// refuses gets 410 call_expired. It returns false when the call may start.
func (s *Server) answerCall(w http.ResponseWriter, r *http.Request, mc *guestmux.Client, req execRequest, session string, mode callMode, unlock func()) bool {
	if req.CallID == "" {
		return false
	}
	id := r.PathValue("id")
	if p, ok := s.procs.byCall(id, req.CallID); ok {
		s.answerExistingCall(w, r, mc, req, mode, p, unlock)
		return true
	}
	if callMayStart(req.CallFirst, req.CallAgeMs, s.procs.clock(), s.callsSince(id)) {
		return false
	}
	unlock()
	reply(w, http.StatusGone, map[string]any{"error": map[string]any{"code": "call_expired",
		"message": "call " + req.CallID + " was first sent too long ago, or before this host last lost track of the sandbox's processes (a restart or a rollback), so it cannot tell whether it already ran; it was not started again"}})
	return true
}

// holdUntilExit keeps a sandbox active, as an attached call does, for callAttachedFor after a call's client left, or
// until its command ends first (its guest session ends or is gone, or the guest cannot be asked). When it sees the
// command exit it records the exit in s.procs; if it returns early on error or the command outlives callAttachedFor it
// releases any active hold and hands off to watchCalls so the exit is still recorded under normal idle rules.
func (s *Server) holdUntilExit(o Owner, id string, mc *guestmux.Client, session string, pid int, callID string, cmd any, cwd string) {
	poll, attachedFor := holdPoll, callAttachedFor
	handoff := func() {
		if callID != "" {
			s.watchCallsWith(id, poll)
		}
	}
	if mc == nil || mc.Err() != nil {
		handoff()
		return
	}
	done, _, err := s.M.Use(context.Background(), o, id)
	if err != nil {
		handoff()
		return
	}
	go func() {
		defer done()
		end := time.Now().Add(attachedFor)
		for time.Now().Before(end) {
			time.Sleep(poll)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			ss, err := sessions(ctx, mc)
			cancel()
			if err != nil {
				handoff()
				return
			}
			l, ok := ss[session]
			if !ok {
				if callID != "" {
					if cur, found := s.procs.byCall(id, callID); found && !cur.exited {
						s.watchCallsWith(id, poll)
					}
				}
				return
			}
			if pid == 0 && callID != "" {
				if adopted, ok := s.adoptCallSession(id, session, callID, cwd, cmd, l); ok {
					pid = adopted.pid
				}
			}
			if lineExited(l) {
				p := pid
				if p == 0 {
					p = int(num(l["pid"]))
				}
				s.procs.exitResult(id, p, session, l, outBytesOf(l))
				return
			}
		}
		handoff()
	}()
}

// watchCalls runs one background exit watcher per sandbox while it has running call-id processes, without holding the
// sandbox active or waking an idle one, so finished background and detached calls get p.exited = true and are
// reclaimed after callKeep.
func (s *Server) watchCalls(id string) {
	s.watchCallsWith(id, holdPoll)
}

func (s *Server) watchCallsWith(id string, poll time.Duration) {
	if s.M == nil {
		return
	}
	s.watchMu.Lock()
	if s.watchers == nil {
		s.watchers = map[string]chan struct{}{}
	}
	if _, running := s.watchers[id]; running {
		s.watchMu.Unlock()
		return
	}
	stop := make(chan struct{})
	s.watchers[id] = stop
	s.watchMu.Unlock()

	go func() {
		defer func() {
			s.watchMu.Lock()
			if s.watchers[id] == stop {
				delete(s.watchers, id)
			}
			s.watchMu.Unlock()
		}()
		missed := map[string]int{}
		t := time.NewTicker(poll)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				select {
				case <-stop:
					return
				default:
				}
			}
			pending := s.procs.runningCalls(id)
			if len(pending) == 0 {
				s.watchMu.Lock()
				if len(s.procs.runningCalls(id)) == 0 {
					if s.watchers[id] == stop {
						delete(s.watchers, id)
					}
					s.watchMu.Unlock()
					return
				}
				s.watchMu.Unlock()
				continue
			}
			mc, alive := s.M.activeMux(id)
			if !alive {
				return
			}
			if mc == nil {
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			ss, err := sessions(ctx, mc)
			cancel()
			if err != nil {
				continue
			}
			for _, p := range pending {
				l, ok := ss[p.session]
				if !ok {
					if missed[p.session]++; missed[p.session] >= 2 {
						s.procs.exitSessionIfRunning(id, p.pid, p.session, -1, "", -1)
						delete(missed, p.session)
					}
					continue
				}
				delete(missed, p.session)
				if lineExited(l) {
					s.procs.exitResult(id, p.pid, p.session, l, outBytesOf(l))
				}
			}
		}
	}()
}

func (s *Server) stopCallWatcher(id string) {
	s.watchMu.Lock()
	if stop, ok := s.watchers[id]; ok {
		delete(s.watchers, id)
		close(stop)
	}
	s.watchMu.Unlock()
}

// answerCallAfterRace answers a call the guest refused because its session exists: the first call is recording its
// process, the first call disconnected before recording its reply (adopted from session.list), or the host no longer
// knows it (then 409 call_exists, and the command still ran only once).
func (s *Server) answerCallAfterRace(w http.ResponseWriter, r *http.Request, mc *guestmux.Client, req execRequest, session string, mode callMode, unlock func()) {
	unlock()
	id := r.PathValue("id")
	deadline := time.Now().Add(callRaceWait)
	checkedGuest := false
	for {
		if p, ok := s.procs.byCall(id, req.CallID); ok {
			s.answerExistingCall(w, r, mc, req, mode, p, func() {})
			return
		}
		if !checkedGuest {
			checkedGuest = true
			if ss, err := sessions(r.Context(), mc); err == nil {
				if l, ok := ss[session]; ok {
					if p, ok := s.adoptCallSession(id, session, req.CallID, req.Cwd, nil, l); ok {
						if !p.exited && mode != callStream {
							s.watchCalls(id)
						}
						s.answerExistingCall(w, r, mc, req, mode, p, func() {})
						return
					}
				}
			}
		}
		if time.Now().After(deadline) || r.Context().Err() != nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if r.Context().Err() != nil {
		if reason := authCancelReason(r.Context()); reason != "" {
			replyAuthCanceled(w, reason)
		}
		return
	}
	reply(w, http.StatusConflict, map[string]any{"error": map[string]any{"code": "call_exists",
		"message": "call " + req.CallID + " already started a command on this sandbox; it is not started again"}})
}
