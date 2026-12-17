package hostlink

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	tunnel "github.com/blink-new/blinkvm/engine/tunnel/go"
	"github.com/coder/websocket"
)

// WebSocket streams over the link: terminals (/pty) and an app's own WebSockets (/ports/{port}/...). The controller's
// "req" with ws:true is served by the same handler as a direct call, through an in-process connection: the handler
// upgrades as it would for a client on the network, and the link talks to it as a WebSocket client. So a terminal, a
// dev server's hot-reload socket or a notebook kernel's socket works unchanged. Messages travel as KindWSText and
// KindWSBinary frames both ways; "end" from either side closes the socket, with the close code in "st" when the
// handler gave one.

// MaxWSMessage is the largest message a stream carries either way. The link reads at most ReadLimit per frame.
const MaxWSMessage = ReadLimit - 64

// MaxWSUnread is how many bytes of a stream's messages from the controller may wait for the handler to take them: one
// message of the largest size and room for small ones behind it. More cuts that stream, never the link, so the read
// loop never waits on one socket. They count against the link's body budget too (a team's share is 16 MiB).
const MaxWSUnread = MaxWSMessage + 1<<20

// wsDialTimeout bounds the handler's answer to the upgrade.
const wsDialTimeout = 30 * time.Second

type wsMsg struct {
	typ  websocket.MessageType
	data []byte
	// cost is what the message holds of the budget: its bytes and wsMsgOverhead.
	cost int64
}

// wsMsgOverhead is what each queued message is charged beside its bytes, so empty messages cannot queue for free.
const wsMsgOverhead = 64

// maxWSQueued is the most messages a socket may have waiting for its handler.
const maxWSQueued = 4096

// wsInbox holds a socket's messages from the controller until the handler's socket has written them, within
// MaxWSUnread and the link's body budget: a message holds its share from the moment it arrives until its write to the
// handler returns, so a handler that stops reading cannot make the daemon hold more. push never blocks.
type wsInbox struct {
	bud  *bodyBudget
	team string

	mu       sync.Mutex
	msgs     []wsMsg
	bytes    int64 // queued, as charged
	inflight int64 // popped and being written: the writer gives it back (done), even after close
	ended    bool
	closed   bool
	// endCode and endReason are the controller's close of its side (its client's close), passed to the handler.
	endCode   int
	endReason string
	wake      chan struct{}
}

func newWSInbox(bud *bodyBudget, team string) *wsInbox {
	return &wsInbox{bud: bud, team: team, wake: make(chan struct{}, 1)}
}

func (q *wsInbox) signal() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

// push queues a copy of a message; false (with why) when it would pass what the stream may hold.
func (q *wsInbox) push(typ websocket.MessageType, p []byte) (string, bool) {
	q.mu.Lock()
	if q.ended || q.closed {
		q.mu.Unlock()
		return "", true
	}
	cost := int64(len(p)) + wsMsgOverhead
	if q.bytes+q.inflight+cost > MaxWSUnread || len(q.msgs) >= maxWSQueued {
		q.mu.Unlock()
		return fmt.Sprintf("ws_unread: the socket left more than %d bytes or %d messages unread", MaxWSUnread, maxWSQueued), false
	}
	if why := q.bud.take(q.team, cost); why != "" {
		q.mu.Unlock()
		return "link_body_budget: " + why, false
	}
	// Charged before the message is published, so a writer that takes it at once can never give back first.
	q.bud.hold(cost)
	q.msgs = append(q.msgs, wsMsg{typ: typ, data: append([]byte(nil), p...), cost: cost})
	q.bytes += cost
	q.mu.Unlock()
	q.signal()
	return "", true
}

// end marks that the controller closed its side, with its client's close code (0: none): what is queued is still
// delivered, then the socket closes.
func (q *wsInbox) end(code int, reason string) {
	q.mu.Lock()
	q.ended = true
	q.endCode, q.endReason = code, reason
	q.mu.Unlock()
	q.signal()
}

// close drops what is queued and returns it to the budget; a message being written is returned by its writer (done).
// Idempotent.
func (q *wsInbox) close() {
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return
	}
	q.closed = true
	held := q.bytes
	q.msgs, q.bytes = nil, 0
	q.mu.Unlock()
	q.bud.hold(-held)
	q.bud.give(q.team, held)
	q.signal()
}

// pop takes the next message, waiting for one; io.EOF once the controller closed its side and all is taken. The
// message keeps its share of the budget until done is called for it.
func (q *wsInbox) pop(ctx context.Context) (wsMsg, error) {
	for {
		q.mu.Lock()
		if q.closed {
			q.mu.Unlock()
			return wsMsg{}, net.ErrClosed
		}
		if len(q.msgs) > 0 {
			m := q.msgs[0]
			q.msgs[0] = wsMsg{}
			q.msgs = q.msgs[1:]
			q.bytes -= m.cost
			q.inflight += m.cost
			q.mu.Unlock()
			return m, nil
		}
		ended := q.ended
		q.mu.Unlock()
		if ended {
			return wsMsg{}, io.EOF
		}
		select {
		case <-q.wake:
		case <-ctx.Done():
			return wsMsg{}, ctx.Err()
		}
	}
}

// done returns a written message's share of the budget, also after close: the payload was held until the write ended.
func (q *wsInbox) done(m wsMsg) {
	q.mu.Lock()
	q.inflight -= m.cost
	q.bud.hold(-m.cost)
	q.bud.give(q.team, m.cost)
	q.mu.Unlock()
}

// closeOf is the close the handler's socket gets when the controller ended its side.
func (q *wsInbox) closeOf() (websocket.StatusCode, string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if sendableClose(q.endCode) {
		return websocket.StatusCode(q.endCode), q.endReason
	}
	return websocket.StatusNormalClosure, "closed"
}

// sendableClose says whether a close code may be sent in a close frame (RFC 6455 section 7.4).
func sendableClose(code int) bool {
	switch {
	case code >= 1000 && code <= 1003, code >= 1007 && code <= 1014, code >= 3000 && code <= 4999:
		return true
	}
	return false
}

// oneConn is a listener that hands out one connection, then waits until it is closed.
type oneConn struct {
	once sync.Once
	c    net.Conn
	done chan struct{}
	shut sync.Once
}

func (l *oneConn) Accept() (net.Conn, error) {
	var c net.Conn
	l.once.Do(func() { c = l.c })
	if c != nil {
		return c, nil
	}
	<-l.done
	return nil, net.ErrClosed
}

func (l *oneConn) Close() error {
	l.shut.Do(func() { close(l.done) })
	return nil
}

type linkAddr struct{}

func (linkAddr) Network() string { return "hostlink" }
func (linkAddr) String() string  { return "hostlink" }

func (l *oneConn) Addr() net.Addr { return linkAddr{} }

// wsHop are the request headers the in-process client sets itself, or that describe the controller's hop.
var wsHop = map[string]bool{
	"sec-websocket-key": true, "sec-websocket-version": true, "sec-websocket-extensions": true,
	"sec-websocket-protocol": true, "connection": true, "upgrade": true, "host": true, "content-length": true,
}

// serveWS serves one WebSocket stream: the handler's answer to the upgrade goes back as the "res" (101 with the chosen
// subprotocol, or the handler's refusal as an HTTP answer), then messages flow both ways until either side ends.
func (s *server) serveWS(ctx context.Context, c tunnel.Control, st *stream) {
	defer s.dropOwn(c.S, st)
	hctx := ctx
	if st.bind != nil {
		hctx = st.bind(ctx)
	}
	st.setBound(hctx)
	cli, srv := net.Pipe()
	ln := &oneConn{c: srv, done: make(chan struct{})}
	hs := &http.Server{
		Handler:           s.handler,
		ConnContext:       func(context.Context, net.Conn) context.Context { return hctx },
		ReadHeaderTimeout: wsDialTimeout,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	go func() { _ = hs.Serve(ln) }()
	defer func() {
		_ = cli.Close()
		_ = srv.Close()
		_ = hs.Close()
	}()
	header := http.Header{}
	var protos []string
	for k, v := range c.H {
		lk := strings.ToLower(k)
		if lk == "sec-websocket-protocol" {
			for _, p := range strings.Split(v, ",") {
				if p = strings.TrimSpace(p); p != "" {
					protos = append(protos, p)
				}
			}
			continue
		}
		if wsHop[lk] || lk == publicHostHeader {
			continue
		}
		header.Set(k, v)
	}
	dctx, cancelDial := context.WithTimeout(ctx, wsDialTimeout)
	var dialed sync.Once
	refused := &refusedAnswer{bud: st.ws.bud, team: st.ws.team}
	defer func() { giveBack(refused.bud, refused.team, refused.held) }()
	conn, res, err := websocket.Dial(dctx, "ws://sandbox"+c.P, &websocket.DialOptions{
		HTTPClient: &http.Client{
			Transport: refused.wrap(&http.Transport{
				DialContext: func(context.Context, string, string) (net.Conn, error) {
					var out net.Conn
					dialed.Do(func() { out = cli })
					if out == nil {
						return nil, net.ErrClosed
					}
					return out, nil
				},
				DisableKeepAlives: true,
			}),
			// One connection, and the handler's redirect is the answer itself: the controller keeps it inside the
			// port's root (relay-guard.ts), never this host.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		HTTPHeader:      header,
		Host:            publicHost(c.H),
		Subprotocols:    protos,
		CompressionMode: websocket.CompressionDisabled,
	})
	cancelDial()
	if err != nil {
		if res != nil && res.StatusCode != http.StatusSwitchingProtocols {
			// The handler refused the upgrade (not found, a scope, nothing listening, a redirect): its answer goes back
			// whole, as it would to a direct client: every header, each Set-Cookie on its own, the body up to 1 MiB.
			h := map[string]string{}
			var cookies []string
			for k, v := range res.Header {
				if strings.EqualFold(k, "Set-Cookie") {
					cookies = append(cookies, v...)
					continue
				}
				h[strings.ToLower(k)] = strings.Join(v, ", ")
			}
			if len(cookies) > 0 {
				h["set-cookie"] = cookies[0]
			}
			body := refused.body
			if body == nil && res.Body != nil {
				body, _ = io.ReadAll(res.Body)
			}
			if refused.truncated {
				// A refusal bigger than the host keeps is answered as an error of its own, never cut under its headers.
				h = map[string]string{"content-type": "application/json"}
				cookies = nil
				body, _ = json.Marshal(map[string]any{"error": map[string]any{"code": "upgrade_refused",
					"message":   fmt.Sprintf("the upgrade was refused with HTTP %d and an answer larger than %d bytes", res.StatusCode, maxRefusal),
					"retryable": false}})
				res.StatusCode = http.StatusBadGateway
			}
			delete(h, "content-length")
			_ = s.sendControl(tunnel.Control{T: "res", S: c.S, St: res.StatusCode, H: h, C: cookies})
			for off := 0; off < len(body); off += MaxChunk {
				_ = s.sendData(tunnel.KindResBody, c.S, body[off:min(len(body), off+MaxChunk)])
			}
			_ = s.sendControl(tunnel.Control{T: "end", S: c.S})
			return
		}
		if ctx.Err() == nil {
			_ = s.sendControl(tunnel.Control{T: "err", S: c.S, E: "ws_failed: " + err.Error()})
		}
		return
	}
	defer conn.CloseNow()
	conn.SetReadLimit(MaxWSMessage)
	head := map[string]string{}
	if p := conn.Subprotocol(); p != "" {
		head["sec-websocket-protocol"] = p
	}
	// The app's cookies on its 101, each on its own: the controller passes them only on the app's own preview host.
	var cookies []string
	if res != nil {
		cookies = res.Header.Values("Set-Cookie")
	}
	if s.sendControl(tunnel.Control{T: "res", S: c.S, St: http.StatusSwitchingProtocols, H: head, C: cookies}) != nil {
		return
	}
	// Controller → handler, in order, until the controller ends its side.
	toApp := make(chan struct{})
	go func() {
		defer close(toApp)
		for {
			m, err := st.ws.pop(ctx)
			if err == io.EOF {
				code, reason := st.ws.closeOf()
				_ = conn.Close(code, reason)
				return
			}
			if err != nil {
				return
			}
			wctx, cancel := context.WithTimeout(ctx, 60*time.Second)
			err = conn.Write(wctx, m.typ, m.data)
			cancel()
			st.ws.done(m)
			if err != nil {
				return
			}
		}
	}()
	// Handler → controller, until the handler closes its socket. A message is read in pieces, each taken from the
	// link's and the team's body budget before it is held and given back once its frame is written: however fast apps
	// write while the link drains slowly, their messages hold at most the budget, and a socket that cannot take more is
	// cut alone (1013).
	for {
		typ, r, err := conn.Reader(ctx)
		if err == nil {
			var data []byte
			var held int64
			data, held, err = readBudgeted(r, st.ws.bud, st.ws.team)
			if err == nil {
				kind := tunnel.KindWSBinary
				if typ == websocket.MessageText {
					kind = tunnel.KindWSText
				}
				serr := s.sendData(kind, c.S, data)
				giveBack(st.ws.bud, st.ws.team, held)
				if serr != nil {
					return
				}
				continue
			}
			giveBack(st.ws.bud, st.ws.team, held)
			if errors.Is(err, errWSBudget) {
				_ = s.sendControl(tunnel.Control{T: "end", S: c.S, St: 1013, E: err.Error()})
				st.cancel()
				<-toApp
				return
			}
		}
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			// The handler's close code passes on; a socket that ended without one (its app dropped the connection, or
			// sent a message too big) ends with a code that does not read as a clean close.
			end := tunnel.Control{T: "end", S: c.S, St: int(websocket.StatusInternalError), E: "the socket ended without a close"}
			var ce websocket.CloseError
			if errors.As(err, &ce) {
				end.St, end.E = int(ce.Code), ce.Reason
				if !sendableClose(end.St) {
					end.St, end.E = int(websocket.StatusInternalError), fmt.Sprintf("closed with %d", ce.Code)
				}
			} else if errors.Is(err, websocket.ErrMessageTooBig) || strings.Contains(err.Error(), "read limited") {
				end.St, end.E = int(websocket.StatusMessageTooBig), "message too big"
			}
			_ = s.sendControl(end)
			st.cancel()
			<-toApp
			return
		}
	}
}

// errWSBudget is an app message that does not fit the link's or its team's body budget.
var errWSBudget = errors.New("link_body_budget")

// readBudgeted reads one app message in pieces, taking each from the budget before holding it; held is what it took
// (given back with giveBack once the message is written or dropped).
func readBudgeted(r io.Reader, bud *bodyBudget, team string) (data []byte, held int64, err error) {
	piece := make([]byte, 64<<10)
	for {
		n, rerr := r.Read(piece)
		if n > 0 {
			if why := bud.take(team, int64(n)); why != "" {
				return nil, held, fmt.Errorf("%w: %s", errWSBudget, why)
			}
			bud.hold(int64(n))
			held += int64(n)
			data = append(data, piece[:n]...)
		}
		if rerr == io.EOF {
			return data, held, nil
		}
		if rerr != nil {
			return nil, held, rerr
		}
	}
}

func giveBack(bud *bodyBudget, team string, held int64) {
	if held > 0 {
		bud.hold(-held)
		bud.give(team, held)
	}
}

// maxRefusal is the largest refused-upgrade answer the host passes on whole.
const maxRefusal = 1 << 20

// refusedAnswer keeps the body of a refused upgrade (any answer but 101), up to maxRefusal, before the WebSocket client
// reads only its first KiB; truncated says it was bigger.
type refusedAnswer struct {
	body      []byte
	truncated bool
	// The body is held within the link's and the team's body budget (held is what it took; giveBack when sent).
	bud  *bodyBudget
	team string
	held int64
}

type refusedTransport struct {
	next http.RoundTripper
	ans  *refusedAnswer
}

func (r *refusedAnswer) wrap(next http.RoundTripper) http.RoundTripper {
	return &refusedTransport{next: next, ans: r}
}

func (t *refusedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	res, err := t.next.RoundTrip(req)
	if err != nil || res.StatusCode == http.StatusSwitchingProtocols {
		return res, err
	}
	var b []byte
	if t.ans.bud != nil {
		var err error
		b, t.ans.held, err = readBudgeted(io.LimitReader(res.Body, maxRefusal+1), t.ans.bud, t.ans.team)
		if err != nil {
			// A refusal whose answer does not fit the budget is passed on as a truncated one (502 upgrade_refused).
			b, t.ans.truncated = nil, true
		}
	} else {
		b, _ = io.ReadAll(io.LimitReader(res.Body, maxRefusal+1))
	}
	_ = res.Body.Close()
	if len(b) > maxRefusal {
		b, t.ans.truncated = b[:maxRefusal], true
	}
	t.ans.body = b
	res.Body = io.NopCloser(bytes.NewReader(b))
	return res, nil
}
