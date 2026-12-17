package sbx

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/blink-new/blinkvm/host/internal/guestmux"
	"github.com/blink-new/blinkvm/host/internal/redact"
	"github.com/coder/websocket"
)

// hijackCapture records the hijacked net.Conn during websocket.Accept so a stalled peer
// withholding its WebSocket Close frame can still be forcefully closed after ptyCloseGrace
// even if coder/websocket's internal 5-second close handshake holds the connection.
type hijackCapture struct {
	http.ResponseWriter
	mu   sync.Mutex
	conn net.Conn
}

func (h *hijackCapture) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	c, rw, err := http.NewResponseController(h.ResponseWriter).Hijack()
	if err == nil {
		h.mu.Lock()
		h.conn = c
		h.mu.Unlock()
	}
	return c, rw, err
}

func (h *hijackCapture) Unwrap() http.ResponseWriter { return h.ResponseWriter }

func (h *hijackCapture) forceClose() {
	h.mu.Lock()
	c := h.conn
	h.mu.Unlock()
	if c != nil {
		_ = c.Close()
	}
}

const ptyWriteTimeout = 10 * time.Second

// ptyCloseGraceMs bounds how long a PTY waits for a peer to acknowledge a WebSocket close frame
// (or finish an in-flight write after auth cancellation) before tearing down the socket.
var ptyCloseGraceMs atomic.Int64

func init() {
	ptyCloseGraceMs.Store(int64((2 * time.Second) / time.Millisecond))
}

func ptyCloseGrace() time.Duration {
	if ms := ptyCloseGraceMs.Load(); ms > 0 {
		return time.Duration(ms) * time.Millisecond
	}
	return 2 * time.Second
}

// Terminals: GET /pty upgrades to a WebSocket on an exec stream with a pty (engine/mux/SPEC.md section 8), in the
// relay's protocol: binary messages are the terminal's bytes both ways; text messages from the client are JSON
// {"type": "resize", "cols", "rows"}, {"type": "input", "data"}, or {"type": "auth", "token": "<fresh grant>"}
// to extend the terminal past a 5-minute grant; the host ends with {"type": "exit", "exitCode"} (or closes with
// code 4401 when the grant expires or is revoked).
//
// The terminal outlives its connection, as at the relay (issue 589): the first message is {"type": "session", "id",
// "offset", "dropped"}, a {"type": "heartbeat"} goes out every ptyHeartbeat while a client is attached, and when the
// connection is cut before the shell exits the shell keeps running for ptyKeep. A connection to
// /pty?session=<id>&from=<bytes received> from the same team and session re-attaches to it from that byte (the guest
// keeps the newest output, engine/mux/SPEC.md section 5.1); a terminal no longer kept answers
// {"type": "error", "code": "terminal_gone"} and closes with 4404.

func (s *Server) ptyRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/sandboxes/{id}/pty", s.guard("exec", true, s.pty))
}

func (s *Server) pty(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	cols, _ := strconv.Atoi(q.Get("cols"))
	rows, _ := strconv.Atoi(q.Get("rows"))
	if cols <= 0 {
		cols = 120
	}
	if rows <= 0 {
		rows = 32
	}
	env := map[string]string{}
	if e := q.Get("env"); e != "" {
		if err := json.Unmarshal([]byte(e), &env); err != nil {
			badRequest(w, "env must be a JSON object")
			return
		}
		if env == nil {
			env = map[string]string{}
		}
	}
	env["TERM"] = "xterm-256color"
	// The image's login shell: bash when it has one, else sh.
	var cmd any = []string{"/bin/sh", "-c", `exec "$(command -v bash || echo /bin/sh)" -l`}
	if c := q.Get("cmd"); c != "" {
		cmd = c
	}
	mc := s.muxOf(w, r)
	if mc == nil {
		return
	}
	env, err := s.mergeUserEnv(owner(r), r.PathValue("id"), env, q.Get("user"))
	if err != nil {
		dpFailCtx(w, r.Context(), err)
		return
	}
	sandboxID := r.PathValue("id")
	o := owner(r)
	reattach := q.Get("session")
	from, _ := strconv.ParseInt(q.Get("from"), 10, 64)
	if from < 0 {
		from = 0
	}
	session := reattach
	if session == "" {
		// A terminal's session is named apart from commands' ("t…"): after a daemon restart its kept terminals are
		// found by name and ended (releaseOrphanTerminals).
		session = "t" + newSessionID()[1:]
	}
	args := map[string]any{"cmd": cmd, "session": session, "env": env, "stdin": true,
		"pty": map[string]any{"cols": cols, "rows": rows, "term": "xterm-256color"}}
	if v := q.Get("cwd"); v != "" {
		args["cwd"] = v
	} else if wd := s.M.Workdir(o, sandboxID); wd != "" {
		args["cwd"] = wd
	}
	if v := q.Get("user"); v != "" {
		args["user"] = v
	}
	var hc *hijackCapture
	acceptW := w
	if _, ok := w.(http.Hijacker); ok {
		hc = &hijackCapture{ResponseWriter: w}
		acceptW = hc
	}
	ws, err := websocket.Accept(acceptW, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	ws.SetReadLimit(4 << 20)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	var rejectMu sync.Mutex
	var rejectReason string
	rejectAuth := func(reason string) {
		rejectMu.Lock()
		if rejectReason == "" {
			rejectReason = reason
		}
		rejectMu.Unlock()
		cancel()
	}
	closeReason := func() string {
		if reason := authCancelReason(r.Context()); reason != "" {
			return reason
		}
		rejectMu.Lock()
		defer rejectMu.Unlock()
		return rejectReason
	}
	// Keep WebSocket I/O on a context detached from auth cancellation: coder/websocket immediately
	// closes the underlying TCP connection without sending a Close frame whenever a Read or Write
	// context cancels, which races with ws.Close(4401, reason) and normal exit closure. Instead,
	// arm a short grace timer on cancellation or close so stalled peers still disconnect promptly.
	wsCtx, cancelWS := context.WithCancel(context.Background())
	forceTearDown := func() {
		cancelWS()
		if hc != nil {
			hc.forceClose()
		}
	}
	var graceMu sync.Mutex
	var graceTimer *time.Timer
	var graceStopped bool
	armGrace := func() {
		graceMu.Lock()
		if !graceStopped && graceTimer == nil {
			graceTimer = time.AfterFunc(ptyCloseGrace(), forceTearDown)
		}
		graceMu.Unlock()
	}
	stopGrace := func() {
		graceMu.Lock()
		graceStopped = true
		if graceTimer != nil {
			graceTimer.Stop()
		}
		graceMu.Unlock()
		cancelWS()
	}
	defer stopGrace()
	stopAuthGrace := context.AfterFunc(ctx, armGrace)
	defer stopAuthGrace()

	closeWS := func(code websocket.StatusCode, reason string) {
		armGrace()
		_ = ws.Close(code, reason)
		stopGrace()
	}
	writeWS := func(typ websocket.MessageType, data []byte) error {
		wctx, wcancel := context.WithTimeout(wsCtx, ptyWriteTimeout)
		defer wcancel()
		return ws.Write(wctx, typ, data)
	}
	gone := func() {
		b, _ := json.Marshal(map[string]any{"type": "error", "code": "terminal_gone",
			"message": "the terminal's shell is gone: the sandbox keeps it " + ptyKeep().String() + " after its connection is cut"})
		_ = writeWS(websocket.MessageText, b)
		closeWS(websocket.StatusCode(4404), "terminal_gone")
	}

	var st *guestmux.Stream
	var conn uint64
	// offset is in the bytes the client counts, which are masked (issue 1214); guestOffset is where the guest's output
	// for this connection starts, and emitFrom where the client's goes on (output before it is context only).
	offset, dropped, guestOffset, emitFrom := int64(0), int64(0), int64(0), int64(0)
	// cutStart says the guest no longer had the output before what it sends on a re-attach.
	cutStart := false
	var offs *termOffsets
	red := s.M.Redactor(sandboxID)
	if reattach != "" {
		var ok bool
		if conn, ok = s.ptys.take(session, sandboxID, o, cancel); !ok {
			gone()
			return
		}
		// The client re-attaches from the bytes it received, masked (issue 1214); the guest resumes from the output they
		// stood for, read again from a little before as context so a value that crosses that point is masked after it.
		// Where the map no longer reaches (the client is further behind than it keeps), the guest gives all it still has.
		offs = s.ptys.offsets(session)
		if red().ContextLen() > 0 {
			// With values to mask, a client never resumes past what it was sent: the guest output after that is read with
			// the context before it. With none, an offset past the end goes to the guest as before.
			from = min(from, offs.sentEnd())
		}
		rawFrom, known := offs.raw(from)
		at := resumeFrom(red, rawFrom)
		if !known {
			at = 0
		}
		st, err = mc.Open("attach", map[string]any{"session": session, "offset": at}, nil, false)
		var rep map[string]any
		if err == nil {
			rep, err = st.Reply(ctx)
		}
		var e *guestmux.Error
		if errors.As(err, &e) && e.Code == "session_not_found" {
			s.ptys.forget(session)
			gone()
			return
		}
		if err == nil {
			if v, ok := rep["offset"].(float64); ok {
				guestOffset = int64(v)
			}
			if v, ok := rep["dropped"].(float64); ok {
				dropped = int64(v)
			}
			switch {
			case !known:
				// The client's offset for this output is not known: it gets the guest's output again from guestOffset.
				offset, dropped, emitFrom = from, 0, guestOffset
			case guestOffset < at:
				// The guest has less output than asked for (a client past the end): it goes on from where its output is,
				// as it did with nothing masked.
				offset, emitFrom = from-(rawFrom-guestOffset), guestOffset
			case guestOffset > rawFrom:
				// The guest gave up output the client had not got: it counts in the client's offsets as in the guest's.
				offset, dropped, emitFrom = from+guestOffset-rawFrom, guestOffset-rawFrom, guestOffset
			default:
				offset, dropped, emitFrom = from, 0, rawFrom
			}
			offs.start(offset, emitFrom)
			cutStart = guestOffset > at
		}
	} else {
		// The terminal is the keeper's before its shell starts: a sweep of terminals left from a restart
		// (releaseOrphanTerminals) never takes a new one for an old one.
		conn = s.ptys.add(session, sandboxID, o, cancel)
		offs = s.ptys.offsets(session)
		offs.start(0, 0)
		st, err = mc.Open("exec", args, nil, false)
		if err == nil {
			_, err = st.Reply(ctx)
		}
		if err != nil {
			s.ptys.forget(session)
			// The exec may have reached the guest with its answer lost: its shell, if it started, is ended.
			if st != nil {
				go s.releaseKept(sandboxID, session, true, 0)
			}
		}
	}
	if err != nil {
		if st != nil {
			st.Close()
		}
		if reattach != "" {
			s.ptys.detach(session, conn, func() { s.releaseKept(sandboxID, session, true, 0) })
		}
		if reason := closeReason(); reason != "" {
			closeWS(websocket.StatusCode(4401), reason)
			return
		}
		closeWS(websocket.StatusInternalError, err.Error())
		return
	}
	// exited: the exit message went out; hangup: the client said {"type":"close"}. Only the connection that still
	// holds the terminal ends it: one a re-attach took over leaves it to the newer one.
	exited := false
	var hangup atomic.Bool
	defer func() {
		switch {
		case exited:
			// A written exit does not prove the client has it: through the controller the write lands in the link's
			// bridge, and the link can drop before it reaches the SDK. So the exit is never acknowledged here: the
			// session keeps it and its output for the re-attach window (ptyKeep), where a client cut before the exit
			// re-attaches and gets it again, and is released (its shell already gone) once the window ends.
			st.Close()
			s.ptys.detach(session, conn, func() { s.releaseKept(sandboxID, session, false, 0) })
		case hangup.Load() && s.ptys.end(session, conn):
			st.Close()
			_ = releasePty(mc, session, true)
		default:
			// A cut before the shell exited (or before its exit reached the client): the shell, or its exit, is kept
			// unacknowledged for a re-attach (ptyKeep), unless a newer connection already holds it.
			st.Close()
			s.ptys.detach(session, conn, func() { s.releaseKept(sandboxID, session, true, 0) })
		}
	}()
	hello, _ := json.Marshal(map[string]any{"type": "session", "id": session, "offset": offset, "dropped": dropped})
	if writeWS(websocket.MessageText, hello) != nil {
		return
	}
	// While attached, a heartbeat shows the client a quiet shell from a dead connection.
	go func() {
		t := time.NewTicker(ptyHeartbeat)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if writeWS(websocket.MessageText, []byte(`{"type":"heartbeat"}`)) != nil {
					cancel()
					return
				}
			}
		}
	}()

	// Client → terminal.
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		for {
			typ, data, err := ws.Read(wsCtx)
			if err != nil {
				cancel()
				return
			}
			// Halt all guest input and resize calls as soon as auth is revoked/expired or the session
			// ends, while keeping ws.Read(wsCtx) active so the peer's close frame (or the grace
			// timeout) finishes the close handshake without racing TCP teardown against ws.Close.
			if ctx.Err() != nil || closeReason() != "" {
				continue
			}
			if typ == websocket.MessageBinary {
				_ = st.Write(ctx, data, false)
				continue
			}
			var msg struct {
				Type  string `json:"type"`
				Cols  int    `json:"cols"`
				Rows  int    `json:"rows"`
				Data  string `json:"data"`
				Token string `json:"token"`
			}
			if json.Unmarshal(data, &msg) != nil {
				continue
			}
			switch msg.Type {
			case "resize":
				if msg.Cols > 0 && msg.Rows > 0 {
					_, _ = mc.Unary(ctx, "resize", map[string]any{"session": session, "cols": msg.Cols, "rows": msg.Rows})
				}
			case "input":
				_ = st.Write(ctx, []byte(msg.Data), false)
			case "close":
				// The client is done with the terminal: it hangs up at once, as at the relay; no re-attach will come.
				hangup.Store(true)
				cancel()
				continue
			case "auth":
				// A terminal the controller carries is renewed only by the controller's own frame on the link (LinkAuth):
				// a token in the socket's data could make a different credential govern its revocation.
				if carried(r) {
					continue
				}
				// Re-check a fresh grant before the current 5-minute grant expires; any failure closes with 4401.
				if reason := s.renewStreamGrant(r, msg.Token); reason != "" {
					rejectAuth(reason)
					continue
				}
			}
		}
	}()
	defer func() {
		cancel()
		stopGrace()
		_ = ws.CloseNow()
		<-readDone
	}()

	// Terminal → client, then the exit. The sandbox's values from `secrets` are masked as the relay masks a terminal's
	// output (issue 1214): bytes that may begin one wait for the next output, and each frame sent is noted in the
	// terminal's offsets, so a re-attach resumes from the guest's output the client's bytes stood for.
	mask := redact.NewMasker(red, guestOffset)
	mask.Context(emitFrom)
	if cutStart {
		mask.CutAtStart()
	}
	sentMasked := offset
	send := func(ps []redact.Piece) error {
		for _, p := range ps {
			if err := writeWS(websocket.MessageBinary, p.Data); err != nil {
				return err
			}
			sentMasked += int64(len(p.Data))
			offs.sent(sentMasked, p.End)
		}
		return nil
	}
	for {
		c, err := st.Next(ctx)
		if err == io.EOF {
			break
		}
		if err != nil {
			if reason := closeReason(); reason != "" {
				closeWS(websocket.StatusCode(4401), reason)
				return
			}
			closeWS(websocket.StatusGoingAway, "terminal ended")
			return
		}
		if ctx.Err() != nil {
			if reason := closeReason(); reason != "" {
				closeWS(websocket.StatusCode(4401), reason)
				return
			}
			closeWS(websocket.StatusGoingAway, "terminal ended")
			return
		}
		if send(mask.Push(0, c.Data)) != nil {
			if reason := closeReason(); reason != "" {
				closeWS(websocket.StatusCode(4401), reason)
				return
			}
			closeWS(websocket.StatusGoingAway, "terminal ended")
			return
		}
	}
	res, err := st.Peek(ctx)
	if err != nil {
		if reason := closeReason(); reason != "" {
			closeWS(websocket.StatusCode(4401), reason)
			return
		}
		closeWS(websocket.StatusGoingAway, "terminal ended")
		return
	}
	if reason := closeReason(); reason != "" {
		closeWS(websocket.StatusCode(4401), reason)
		return
	}
	// The shell exited: what was held back is the end of its output.
	if send(mask.Flush()) != nil {
		closeWS(websocket.StatusGoingAway, "terminal ended")
		return
	}
	b, _ := json.Marshal(map[string]any{"type": "exit", "exitCode": exitOf(res)})
	if writeWS(websocket.MessageText, b) != nil {
		// The exit did not reach the client: the session keeps it (and the output) for a re-attach, as a cut does.
		closeWS(websocket.StatusGoingAway, "terminal ended")
		return
	}
	exited = true
	closeWS(websocket.StatusNormalClosure, "exited")
}
