package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

// TCP tunnels (issue 1086): GET /v1/sandboxes/{id}/tcp/{port} upgrades to a WebSocket whose binary messages are the
// bytes of one TCP connection to that port on the guest's own loopback, a port.connect stream (dialPort), both ways.
// It is what an SSH ProxyCommand (`blinkvm tcp <id> 22`), a database client or a debugger rides: no host port and no
// guest port is published, the route is the only door. It takes the `exec` scope, as a terminal does (a token that may
// run any process in the sandbox may already open any connection inside it), and the same grant rules: the sandbox
// list, a 5-minute grant a client renews with a text message {"type": "auth", "token": "<fresh grant>"} (the
// controller renews a carried one on the link), and a close with 4401 the moment the grant expires or is revoked.
// A text message {"type": "eof"} half-closes the connection toward the guest's server. The guest's side ending closes
// the socket with 1000; a port nothing listens on answers 502 port_unreachable before any upgrade.

// tcpDialTimeout bounds the connect to the guest's port (a loopback connect answers at once).
const tcpDialTimeout = 10 * time.Second

func (s *Server) tcpRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/sandboxes/{id}/tcp/{port}", s.guard("exec", true, s.tcp))
}

func (s *Server) tcp(w http.ResponseWriter, r *http.Request) {
	port, err := strconv.Atoi(r.PathValue("port"))
	if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != r.PathValue("port") {
		badRequest(w, "port must be a whole number from 1 to 65535")
		return
	}
	mc := s.muxOf(w, r)
	if mc == nil {
		return
	}
	// The connection lives as long as the request's grant: a revocation or expiry cancels r.Context() (guard), and
	// with it the stream (dialPort's connCtx).
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	dctx, dcancel := context.WithTimeout(ctx, tcpDialTimeout)
	conn, err := dialPort(dctx, ctx, mc, port)
	dcancel()
	if err != nil {
		if reason := authCancelReason(r.Context()); reason != "" {
			replyAuthCanceled(w, reason)
			return
		}
		reply(w, http.StatusBadGateway, map[string]any{"error": map[string]any{
			"code":      "port_unreachable",
			"message":   "nothing in the sandbox accepted a connection on port " + strconv.Itoa(port) + ": " + err.Error(),
			"fix":       "Start a server that listens on 127.0.0.1:" + strconv.Itoa(port) + " in the sandbox, then connect again.",
			"retryable": true,
		}})
		return
	}
	defer conn.Close()
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	ws.SetReadLimit(4 << 20)
	// WebSocket I/O runs on a context apart from the grant's: cancelling a Read or Write context makes coder/websocket
	// drop the TCP connection without a close frame, which would race the 4401 close below.
	wsCtx, cancelWS := context.WithCancel(context.Background())
	defer cancelWS()
	var mu sync.Mutex
	rejected := ""
	reject := func(reason string) {
		mu.Lock()
		if rejected == "" {
			rejected = reason
		}
		mu.Unlock()
		cancel()
	}
	closeReason := func() string {
		if reason := authCancelReason(r.Context()); reason != "" {
			return reason
		}
		mu.Lock()
		defer mu.Unlock()
		return rejected
	}
	var closeOnce sync.Once
	closeWS := func(code websocket.StatusCode, reason string) {
		closeOnce.Do(func() {
			// A peer that never answers the close handshake is cut after a short grace.
			t := time.AfterFunc(ptyCloseGrace(), cancelWS)
			_ = ws.Close(code, reason)
			t.Stop()
		})
	}
	finish := func(code websocket.StatusCode, why string) {
		if reason := closeReason(); reason != "" {
			closeWS(websocket.StatusCode(4401), reason)
			return
		}
		closeWS(code, why)
	}
	// Once the grant ends (expiry, revocation) or the tunnel otherwise ends, the socket is gone within a short grace,
	// even when a write to it is stalled on a client that stopped reading: cancelling the WebSocket's own context makes
	// that write return and drops the connection. The guest's side was cut at once, with ctx.
	stopGrace := context.AfterFunc(ctx, func() { time.AfterFunc(ptyCloseGrace(), cancelWS) })
	defer stopGrace()

	// lost says the connection in the guest failed (a write or a read the guest's side refused, the guest's mux lost
	// mid-transfer): the tunnel then closes 1011 whichever side saw it first, never as a clean end.
	var lost atomic.Bool

	// Client → guest.
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		for {
			typ, data, err := ws.Read(wsCtx)
			if err != nil {
				cancel()
				return
			}
			if ctx.Err() != nil {
				// Ended (by the grant or the guest): the peer's close frame still finishes the handshake.
				continue
			}
			if typ == websocket.MessageBinary {
				if _, err := conn.Write(data); err != nil {
					if ctx.Err() == nil {
						lost.Store(true)
					}
					cancel()
				}
				continue
			}
			var msg struct {
				Type  string `json:"type"`
				Token string `json:"token"`
			}
			if json.Unmarshal(data, &msg) != nil {
				continue
			}
			switch msg.Type {
			case "eof":
				if cw, ok := conn.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
			case "auth":
				// A carried tunnel is renewed only by the controller's frame on the link (LinkAuth), as a terminal is.
				if carried(r) {
					continue
				}
				if reason := s.renewStreamGrant(r, msg.Token); reason != "" {
					reject(reason)
				}
			}
		}
	}()

	// Guest → client. Only the guest's server closing its side (EOF) is a clean end (1000); a stream that failed (the
	// guest's mux reset mid-transfer: port.connect does not resume) closes 1011, so a client never takes a cut
	// transfer for a whole one.
	buf := make([]byte, 32<<10)
	code, why := websocket.StatusNormalClosure, "closed"
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			wctx, wcancel := context.WithTimeout(wsCtx, ptyWriteTimeout)
			werr := ws.Write(wctx, websocket.MessageBinary, buf[:n])
			wcancel()
			if werr != nil {
				cancel()
				break
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) && ctx.Err() == nil {
				lost.Store(true)
			}
			cancel()
			break
		}
	}
	if lost.Load() {
		code, why = websocket.StatusInternalError, "the connection in the sandbox was lost"
	}
	finish(code, why)
	cancelWS()
	<-readDone
}

// renewStreamGrant checks a fresh grant a client sent on a long stream (a terminal, a tunnel) against the one the
// stream was opened with: the same team and session, the `exec` scope and this sandbox, and renews the stream's grant
// with it. It answers "" when it holds, else why it does not ("token_revoked", "token_expired" or "unauthorized"),
// with which the stream closes 4401.
func (s *Server) renewStreamGrant(r *http.Request, token string) string {
	cur := claimsOf(r)
	if s.Tokens == nil || token == "" {
		return "unauthorized"
	}
	next, err := s.Tokens.Verify(token)
	if err != nil {
		switch {
		case errors.Is(err, errRevoked):
			return "token_revoked"
		case errors.Is(err, errExpired):
			return "token_expired"
		}
		return "unauthorized"
	}
	if next.Team != cur.Team || next.Session != cur.Session || !next.HasScope("exec") {
		return "unauthorized"
	}
	if next.Sandboxes != nil {
		switch next.Sandboxes.Kind {
		case "", "*":
		case "list":
			if !next.Sandboxes.Contains(r.PathValue("id")) {
				return "unauthorized"
			}
		case "created":
			createdBy, found := s.M.CreatedBy(Owner{Team: next.Team, Session: next.Session}, r.PathValue("id"))
			if !found || next.CreatedOwner() == "" || createdBy != next.CreatedOwner() {
				return "unauthorized"
			}
		default:
			return "unauthorized"
		}
	}
	if h := authHandleOf(r.Context()); h != nil && !h.renew(next) {
		return "token_expired"
	}
	return ""
}
