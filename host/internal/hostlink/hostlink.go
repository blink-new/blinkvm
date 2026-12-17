// Package hostlink is the host's end of the host link: a second outbound WebSocket, beside the control connection,
// over which the controller carries outside clients' calls to this host's sandbox API. The host opens no inbound
// port for it. Frames are the agent tunnel's (engine/tunnel/go); calls are served by the same handler as the TLS
// listener, so a call through the link passes the same token check as a direct one.
//
// Only the sandbox API's own paths pass (/v1/sandboxes and below). Internal paths (/_..., /v1/stats) are refused,
// and the tunnel's "i" flag, which the container relay honours for the controller's own calls, is never honoured
// here. WebSocket streams (terminals, port WebSockets) are served through an in-process connection (ws.go). A long
// call's 5-minute token is renewed by the controller's "auth" frame (Admission.Renew).
package hostlink

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	tunnel "github.com/blink-new/blinkvm/engine/tunnel/go"
	"github.com/coder/websocket"
)

// MaxChunk is the largest data frame the host sends; bigger writes are split.
const MaxChunk = 256 << 10

// MaxInlineBody is the largest request body carried inline in a single "req" control frame.
const MaxInlineBody = 64 << 10

// MaxInlineResponseBody is the largest response body buffered and base64-encoded inline in a single "res" control
// frame. Larger responses (16 KiB–64 KiB) stream as raw binary frames to avoid +33% base64 wire expansion and
// JSON/atob decode overhead on file reads and directory listings.
const MaxInlineResponseBody = 16 << 10

// CapsHeader advertises hostlink protocol capabilities to the controller on WebSocket dial.
const (
	CapsHeader    = "X-Odr-Link-Caps"
	CapInlineBody = "inline-body"
)

// ReqWindow is how many request-body bytes the controller sends ahead of the host's "ack" frames, which count the
// bytes a call's handler has taken (src/sandbox/tunnel.ts, REQUEST_WINDOW). A controller that honours it never has more
// than ReqWindow of one call's body unread on the host, so MaxUnreadBody is the same figure: a call past it is cut with
// "err", never the link, so the read loop never waits on one call's handler.
const (
	ReqWindow     = 4 << 20
	MaxUnreadBody = ReqWindow
	// MaxStreams is the most calls one link holds at once, as the controller's MAX_STREAMS.
	MaxStreams = 256
	// LinkBodyBudget bounds the request-body bytes one link may make the daemon hold, whatever the controller sends:
	// 256 calls of MaxUnreadBody each would be 1 GiB inside the daemon that supervises the VMs. 64 MiB is 16 full
	// windows at once, beside the controller's own 48 MiB for responses (MAX_TUNNEL_BUFFER).
	LinkBodyBudget = 64 << 20
	// TeamBodyBudget is one team's share of it: a quarter (16 MiB, 4 full windows), so even three teams at their share
	// leave a fourth room; at half a link, two busy teams could fill it and leave every other team only 429s.
	TeamBodyBudget = LinkBodyBudget / 4
)

// CloseHostStopping is the close code of a link whose daemon is restarting (a deploy or an upgrade) and will link
// again: the host's goodbye. The controller answers calls carried to the host 503 host_stopping until the restarted
// daemon links again (src/sandbox/hostlink.ts, HOST_STOPPING_CLOSE). It is sent only when Link.Restarting says so: a
// host that stops for good (powered off after a drain, a Spot reclaim, a scale-in, a plain systemctl stop) closes with
// StatusGoingAway, and the controller answers host_unreachable at once.
const CloseHostStopping websocket.StatusCode = 4010

// Link keeps the host link open, reconnecting with backoff, and serves every call that arrives on it.
type Link struct {
	// URL is wss://<controller>/fast/v1/hosts/<id>/link; Token is the host token, as for the control connection.
	URL   string
	Token string
	// BootID is this daemon's boot (as in its hello): the controller refuses a link from any boot but the host's live
	// one, so an earlier boot's process cannot hold the link once a newer boot has connected.
	BootID string
	// Handler serves the calls: the sandbox API's handler. It takes each call's owner from the claims Auth verified
	// (Admission.Bind) and does not check the token again.
	Handler http.Handler
	// Auth checks each call's token once, before the call reserves any of the link's body budget. Required: a Link
	// without it never dials.
	Auth Auth
	// RefusedWait is the first wait after the controller refuses the link (404, 401, 403, 409, 410: no route, no
	// HOST_LINK, a stale boot); it doubles up to MaxRefusedWait. Zero: DefaultRefusedWait. A new offer ends any wait.
	RefusedWait time.Duration
	// Restarting says, when the daemon stops, whether it is restarting (the operator marked the restart): only then
	// does the link close with CloseHostStopping. Nil: every stop is final.
	Restarting func() bool
	// HTTPClient is an optional client used to dial the link WebSocket. When nil, a dedicated client with
	// DisableKeepAlives=true is used so a 503 refusal (e.g. a non-local Anycast POP) closes the TCP socket and forces
	// a fresh dial on retry instead of pooling and reusing the refused POP's connection.
	HTTPClient *http.Client

	mu        sync.Mutex
	connected bool
	offers    chan struct{}
	once      sync.Once
	dialOnce  sync.Once
	dialHTTP  *http.Client
}

// Waits after the controller refuses the link: minutes, not seconds, so a controller that does not take links is not
// dialled every 30 s; a "link-offer" on the control connection ends the wait at once.
const (
	DefaultRefusedWait = 2 * time.Minute
	MaxRefusedWait     = 16 * time.Minute
)

func (l *Link) offerCh() chan struct{} {
	l.once.Do(func() { l.offers = make(chan struct{}, 1) })
	return l.offers
}

// Offer is the controller's "link-offer", sent after each accepted hello while the controller carries calls to hosts.
// The link dials only after one, and a new one ends any wait after a refusal.
func (l *Link) Offer() {
	select {
	case l.offerCh() <- struct{}{}:
	default:
	}
}

// refusedErr is a dial the controller answered with a refusal (an HTTP status, no WebSocket).
type refusedErr struct{ status int }

func (e refusedErr) Error() string {
	return fmt.Sprintf("the controller refused the link: HTTP %d", e.status)
}

// retryAfterErr is a transient 503 refusal (such as a wrong-continent Anycast POP refusal) carrying a Retry-After wait.
type retryAfterErr struct {
	status int
	wait   time.Duration
}

func (e retryAfterErr) Error() string {
	return fmt.Sprintf("the controller asked the link to retry after %s: HTTP %d", e.wait, e.status)
}

func parseRetryAfter(raw string) time.Duration {
	secs, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || secs <= 0 {
		return 0
	}
	d := time.Duration(secs) * time.Second
	if d > 30*time.Second {
		return 30 * time.Second
	}
	return d
}

func (l *Link) dialClient() *http.Client {
	if l.HTTPClient != nil {
		return l.HTTPClient
	}
	l.dialOnce.Do(func() {
		if tr, ok := http.DefaultTransport.(*http.Transport); ok {
			c := tr.Clone()
			c.DisableKeepAlives = true
			l.dialHTTP = &http.Client{Transport: c}
		} else {
			l.dialHTTP = &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
		}
	})
	return l.dialHTTP
}

// Admission is the host's one check of a carried call's token, made in the read loop before the call reserves any of
// the link's body budget, so the budget is only ever charged to a verified team.
type Admission struct {
	// Team is the verified team the call's body is charged to.
	Team string
	// Bind puts the verified claims in the context the handler runs in, so the handler does not check them again.
	Bind func(context.Context) context.Context
	// Renew, on an admission from the controller's "auth" frame, extends a call admitted earlier (bound: the context
	// its Bind returned) with this fresher token, so a long stream (a terminal, a socket, a streamed command) outlives
	// its first 5-minute token while the controller keeps renewing it. False when the token is not the same caller's;
	// the call then ends at its current token's expiry, as before. Nil: renewal is not supported.
	Renew func(bound context.Context) bool
	// Status, when not zero, refuses the call with Body (JSON), as the handler would answer the same token: nothing
	// is reserved and the handler is not reached.
	Status int
	Body   []byte
}

// Auth checks a call's Authorization header ("Bearer <token>"). It must not block: it runs in the link's read loop.
type Auth func(authorization string) Admission

// Run waits for the controller's offer, then connects and serves until ctx ends, reconnecting with backoff.
func (l *Link) Run(ctx context.Context) {
	if l.Auth == nil {
		log.Printf("hostlink: no token check configured; the link stays closed")
		return
	}
	select {
	case <-ctx.Done():
		return
	case <-l.offerCh():
	}
	backoff := 250 * time.Millisecond
	refused := l.RefusedWait
	if refused <= 0 {
		refused = DefaultRefusedWait
	}
	for ctx.Err() == nil {
		start := time.Now()
		err := l.session(ctx)
		if ctx.Err() != nil {
			return
		}
		// A link that served a while starts over at the short wait: one blip is not a reason to wait 30 s.
		if time.Since(start) > time.Minute {
			backoff = 250 * time.Millisecond
		}
		wait := backoff
		var r refusedErr
		var ra retryAfterErr
		if errors.As(err, &r) {
			wait = refused
			refused = min(2*refused, MaxRefusedWait)
		} else if errors.As(err, &ra) {
			// Honor the controller's Retry-After (bounded below by our own exponential backoff so a broken proxy
			// returning Retry-After: 1 forever cannot pin a tight loop) and keep advancing backoff.
			wait = max(ra.wait, backoff)
			if backoff < 30*time.Second {
				backoff = min(backoff*2, 30*time.Second)
			}
		} else if backoff < 30*time.Second {
			backoff *= 2
		}
		log.Printf("hostlink: connection ended: %v; retrying in %s", err, wait)
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		case <-l.offerCh():
			// A fresh offer (the controller's hello reply) means it takes links now.
		}
	}
}

// Connected reports whether the link is open.
func (l *Link) Connected() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.connected
}

func (l *Link) setConnected(v bool) {
	l.mu.Lock()
	l.connected = v
	l.mu.Unlock()
}

func (l *Link) session(ctx context.Context) error {
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, res, err := websocket.Dial(dctx, l.URL, &websocket.DialOptions{
		HTTPClient: l.dialClient(),
		HTTPHeader: http.Header{
			"Authorization": []string{"Bearer " + l.Token},
			"X-Odr-Boot-Id": []string{l.BootID},
			CapsHeader:      []string{CapInlineBody},
		},
	})
	if err != nil {
		if res != nil {
			switch res.StatusCode {
			case http.StatusNotFound, http.StatusUnauthorized, http.StatusForbidden, http.StatusConflict, http.StatusGone:
				return refusedErr{res.StatusCode}
			case http.StatusServiceUnavailable:
				if ra := parseRetryAfter(res.Header.Get("Retry-After")); ra > 0 {
					return retryAfterErr{status: res.StatusCode, wait: ra}
				}
			}
		}
		return fmt.Errorf("dial: %w", err)
	}
	l.setConnected(true)
	defer l.setConnected(false)
	log.Printf("hostlink: connected")
	// The link serves until the daemon stops (ctx ends), then closes with a close frame before it ends. A marked
	// restart says goodbye (CloseHostStopping), so the controller answers the calls it carries to this host 503
	// host_stopping (retryable) until the restarted daemon links again; any other stop is StatusGoingAway, and those
	// calls get host_unreachable at once.
	sctx, stop := context.WithCancel(context.WithoutCancel(ctx))
	defer stop()
	go func() {
		select {
		case <-sctx.Done():
		case <-ctx.Done():
			code, reason := websocket.StatusGoingAway, "host stopped"
			if l.Restarting != nil && l.Restarting() {
				code, reason = CloseHostStopping, "host_stopping"
			}
			_ = conn.Close(code, reason)
			stop()
		}
	}()
	// Keepalive, as on the control connection: Cloudflare closes idle WebSockets. Protocol pings cost the controller
	// nothing and do not wake its object.
	go func() {
		t := time.NewTicker(20 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-sctx.Done():
				return
			case <-t.C:
				pctx, cancel := context.WithTimeout(sctx, 5*time.Second)
				err := conn.Ping(pctx)
				cancel()
				if err != nil {
					_ = conn.CloseNow()
					return
				}
			}
		}
	}()
	return Serve(sctx, conn, l.Handler, l.Auth)
}

// publicHostHeader carries an app's own preview host (8080-<id>.<domain>), set by the controller alone: the request the
// link serves names it as its Host, so the app's same-origin checks and the redirects it builds match the browser's.
// Without it the request's authority is "sandbox", which the controller maps back (relay-guard.ts).
const publicHostHeader = "x-odr-public-host"

var publicHostRE = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?$`)

// publicHost is a call's public preview authority, or "" for none (or one that is not a host name).
func publicHost(h map[string]string) string {
	for k, v := range h {
		if strings.EqualFold(k, publicHostHeader) && publicHostRE.MatchString(v) {
			return v
		}
	}
	return ""
}

// ReadLimit is the largest frame the host reads from the link: one frame is held at a time, beside the body budget.
const ReadLimit = 8 << 20

// MaxHeld is the most the link makes the daemon hold for request bodies at once: the body budget and the one frame
// being read. The memory guard's reserve must cover it (sbx: DefaultMemoryReserveMiB).
const MaxHeld = LinkBodyBudget + ReadLimit

// Serve reads frames from one link connection and serves its calls until the connection ends. Every open call is
// cancelled when it does. auth checks each call's token once; with none, every call is refused.
func Serve(ctx context.Context, conn *websocket.Conn, h http.Handler, auth Auth) error {
	conn.SetReadLimit(ReadLimit)
	s := newServer(conn, h, auth)
	defer s.closeAll()
	defer conn.CloseNow()
	for {
		typ, data, err := conn.Read(ctx)
		if err != nil {
			return err
		}
		if typ == websocket.MessageBinary {
			s.handleData(data)
			continue
		}
		var c tunnel.Control
		if json.Unmarshal(data, &c) != nil {
			continue
		}
		s.handleControl(c)
	}
}

// PathOK says whether a client's call may reach the handler: the sandbox API's own paths only, never an internal one
// (a path segment starting with "_") and never a path that is not already clean. Below a port's root
// (/v1/sandboxes/{id}/ports/{port}) the path is the app's own: underscores and percent escapes pass (/_next/...,
// "a%20b.png"), as at the relay (src/sandbox/relay-guard.ts clientPath), but no decoded dot segment, doubled slash,
// backslash or control character, so a call never leaves the port's route.
func PathOK(p string) bool {
	// The controller's preparation of a team template ahead of its first create (sbx prepareTeamTemplate),
	// and controller-assigned shared public ready pool targets (sbx setPublicReady).
	if p == "/v1/team-templates/prepare" || p == "/v1/public-ready" {
		return true
	}
	keptID, keptItem := strings.CutPrefix(p, "/v1/kept/")
	keptPath := p == "/v1/kept" || (keptItem && keptID != "" && !strings.Contains(keptID, "/"))
	if !keptPath && p != "/v1/sandboxes" && !strings.HasPrefix(p, "/v1/sandboxes/") {
		return false
	}
	api, app := p, ""
	if m := portRoot.FindStringIndex(p); m != nil && (len(p) == m[1] || p[m[1]] == '/') {
		api, app = p[:m[1]], p[m[1]:]
	}
	for _, seg := range strings.Split(api[1:], "/") {
		if seg == "" && !strings.HasSuffix(api, "/") {
			return false
		}
		if seg == "." || seg == ".." || strings.HasPrefix(seg, "_") {
			return false
		}
	}
	if strings.Contains(api, "//") || strings.ContainsAny(api, "\\%") {
		return false
	}
	return appPathOK(app)
}

// portRoot is a port's root on the sandbox API: what follows it is the app's own path.
var portRoot = regexp.MustCompile(`^/v1/sandboxes/[^/]+/ports/[0-9]{1,5}`)

// appPathOK checks the app's part of a port call: empty, or an absolute path whose decoded segments hold no dot
// segment, no empty segment but a trailing one, and no backslash or control character.
func appPathOK(app string) bool {
	if app == "" {
		return true
	}
	if app[0] != '/' || strings.ContainsRune(app, '\\') {
		return false
	}
	dec, err := url.PathUnescape(app)
	if err != nil {
		return false
	}
	for _, r := range dec {
		if r == '\\' || r < 0x20 || r == 0x7f {
			return false
		}
	}
	segs := strings.Split(dec[1:], "/")
	for i, s := range segs {
		if s == "." || s == ".." || (s == "" && i != len(segs)-1) {
			return false
		}
	}
	return true
}

func pathOf(p string) string {
	if i := strings.IndexByte(p, '?'); i >= 0 {
		return p[:i]
	}
	return p
}

type server struct {
	conn    *websocket.Conn
	handler http.Handler
	auth    Auth
	wmu     sync.Mutex // one writer at a time keeps frames whole and in order per stream

	mu      sync.Mutex
	streams map[uint32]*stream
	budget  *bodyBudget
}

type stream struct {
	bind      func(context.Context) context.Context // the verified claims, for the handler
	ctx       context.Context
	cancel    context.CancelFunc
	body      *bodyQueue // request body chunks; ended at "end"
	ws        *wsInbox   // a WebSocket stream's messages from the controller; nil for HTTP
	closed    bool
	inlineReq bool  // request arrived complete in the "req" frame (no data, end, or ack frames)
	inlineLen int64 // decoded byte length of an inline request body
	// bound is the context the call's handler runs in (Admission.Bind's), for Admission.Renew.
	bound context.Context

	// window is the controller's response window in bytes (0: none). unacked counts response bytes sent and not yet
	// acknowledged; credit wakes a writer waiting for room.
	window  int64
	mu      sync.Mutex
	unacked int64
	credit  chan struct{}
}

// stop ends the call: its handler's context is cancelled and its request body, with the budget it held, is released.
func (st *stream) stop() {
	st.cancel()
	st.body.close()
	if st.ws != nil {
		st.ws.close()
	}
}

func (st *stream) setBound(ctx context.Context) {
	st.mu.Lock()
	st.bound = ctx
	st.mu.Unlock()
}

func (st *stream) boundCtx() context.Context {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.bound
}

// reserve waits until n more response bytes fit the window, or the stream ends. With nothing outstanding a write
// always goes, so a chunk larger than the window cannot stall.
func (st *stream) reserve(ctx context.Context, n int64) error {
	if st.window <= 0 {
		return nil
	}
	waited := false
	for {
		st.mu.Lock()
		if st.unacked == 0 || st.unacked+n <= st.window {
			st.unacked += n
			st.mu.Unlock()
			return nil
		}
		unacked := st.unacked
		st.mu.Unlock()
		if f := windowFull.Load(); !waited && f != nil {
			(*f)(unacked)
		}
		waited = true
		select {
		case <-st.credit:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// windowFull, when set (tests only), is told each time a response writer starts waiting for acks, with the bytes it
// has outstanding: the moment the window is full, observed without a clock.
var windowFull atomic.Pointer[func(unacked int64)]

// ack returns n bytes to the window. An ack counts bytes the controller has read, so it never exceeds what was sent;
// unacked stops at zero, so a controller that acks ahead earns no credit beyond the window.
func (st *stream) ack(n int64) {
	st.mu.Lock()
	st.unacked = max(0, st.unacked-n)
	st.mu.Unlock()
	select {
	case st.credit <- struct{}{}:
	default:
	}
}

func newServer(conn *websocket.Conn, h http.Handler, auth Auth) *server {
	s := &server{conn: conn, handler: h, auth: auth, streams: map[uint32]*stream{},
		budget: newBodyBudget(LinkBodyBudget, TeamBodyBudget)}
	if f := linkOpened.Load(); f != nil {
		(*f)(s.budget)
	}
	return s
}

// linkOpened, when set (tests only), is given each new link's body budget, to read what the daemon holds.
var linkOpened atomic.Pointer[func(*bodyBudget)]

func (s *server) write(timeout time.Duration, typ websocket.MessageType, b []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	s.wmu.Lock()
	defer s.wmu.Unlock()
	return s.conn.Write(ctx, typ, b)
}

func (s *server) sendControl(c tunnel.Control) error {
	b, _ := json.Marshal(c)
	return s.write(30*time.Second, websocket.MessageText, b)
}

func (s *server) sendData(kind byte, id uint32, p []byte) error {
	return s.write(60*time.Second, websocket.MessageBinary, tunnel.Frame(kind, id, p))
}

func (s *server) drop(id uint32) {
	s.mu.Lock()
	st := s.streams[id]
	delete(s.streams, id)
	s.mu.Unlock()
	if st != nil {
		st.stop()
	}
}

// dropOwn removes a call only while it still holds its id, so a finishing call never cancels a newer one that reused
// the id.
func (s *server) dropOwn(id uint32, own *stream) {
	s.mu.Lock()
	if s.streams[id] == own {
		delete(s.streams, id)
	}
	s.mu.Unlock()
	own.stop()
}

func (s *server) closeAll() {
	s.mu.Lock()
	streams := s.streams
	s.streams = map[uint32]*stream{}
	s.mu.Unlock()
	for _, st := range streams {
		st.stop()
	}
}

func (s *server) handleControl(c tunnel.Control) {
	switch c.T {
	case "req":
		// The "i" flag is ignored: nothing internal is served over the link, whoever asks.
		if !PathOK(pathOf(c.P)) {
			go s.refuse(c.S, c.In, http.StatusNotFound, "not_found", "not found")
			return
		}
		s.mu.Lock()
		n := len(s.streams)
		s.mu.Unlock()
		if n >= MaxStreams {
			go s.refuse(c.S, c.In, http.StatusTooManyRequests, "host_link_busy", "the host has too many calls open on its link")
			return
		}
		// The token is checked once, here, before anything is reserved: the budget is charged only to a verified team,
		// and a call whose token fails reserves nothing and is answered as the handler would answer it.
		if s.auth == nil {
			go s.refuse(c.S, c.In, http.StatusServiceUnavailable, "not_configured", "the host link has no token check")
			return
		}
		adm := s.auth(c.H["authorization"])
		if adm.Status != 0 {
			go s.refuseRaw(c.S, c.In, adm.Status, adm.Body)
			return
		}
		team := adm.Team
		if c.WS {
			// A socket reserves nothing up front: each message from the controller holds its own bytes of the budget
			// until the handler takes it (wsInbox).
			ctx, cancel := context.WithCancel(context.Background())
			st := &stream{bind: adm.Bind, ctx: ctx, cancel: cancel, credit: make(chan struct{}, 1),
				body: newBodyQueue(s.budget, team, 0), ws: newWSInbox(s.budget, team)}
			st.body.end()
			s.mu.Lock()
			old := s.streams[c.S]
			s.streams[c.S] = st
			s.mu.Unlock()
			if old != nil {
				old.stop()
			}
			go s.serveWS(ctx, c, st)
			return
		}
		if c.Fin {
			var inlineBytes []byte
			if c.B != "" {
				if len(c.B) > base64.StdEncoding.EncodedLen(MaxInlineBody) {
					go s.refuse(c.S, c.In, http.StatusRequestEntityTooLarge, "body_too_large", "inline request body exceeds maximum size")
					return
				}
				var err error
				inlineBytes, err = base64.StdEncoding.DecodeString(c.B)
				if err != nil {
					go s.refuse(c.S, c.In, http.StatusBadRequest, "bad_request", "invalid inline request body")
					return
				}
				if len(inlineBytes) > MaxInlineBody {
					go s.refuse(c.S, c.In, http.StatusRequestEntityTooLarge, "body_too_large", "inline request body exceeds maximum size")
					return
				}
			}
			want := int64(len(inlineBytes))
			if why := s.budget.take(team, want); why != "" {
				go s.refuseBudget(c.S, c.In, why)
				return
			}
			ctx, cancel := context.WithCancel(context.Background())
			bq := newBodyQueue(s.budget, team, want)
			if len(inlineBytes) > 0 {
				bq.push(inlineBytes)
			}
			bq.end()
			st := &stream{
				bind: adm.Bind, ctx: ctx, cancel: cancel, window: c.W, credit: make(chan struct{}, 1),
				body: bq, closed: true, inlineReq: true, inlineLen: want,
			}
			s.mu.Lock()
			old := s.streams[c.S]
			s.streams[c.S] = st
			s.mu.Unlock()
			if old != nil {
				old.stop()
			}
			go s.serveHTTP(ctx, c, st)
			return
		}
		// The call's body must fit the link's budget before any of it arrives: the controller sends up to ReqWindow of
		// it with no ack, so that much (or the declared length, if smaller) is reserved now, and a call that cannot
		// have it is refused at once rather than grow the daemon's memory.
		want := bodyReservation(c)
		if why := s.budget.take(team, want); why != "" {
			go s.refuseBudget(c.S, c.In, why)
			return
		}
		ctx, cancel := context.WithCancel(context.Background())
		st := &stream{bind: adm.Bind, ctx: ctx, cancel: cancel, window: c.W, credit: make(chan struct{}, 1),
			body: newBodyQueue(s.budget, team, want)}
		s.mu.Lock()
		old := s.streams[c.S]
		s.streams[c.S] = st
		s.mu.Unlock()
		if old != nil {
			old.stop()
		}
		go s.serveHTTP(ctx, c, st)
	case "end":
		s.mu.Lock()
		if st := s.streams[c.S]; st != nil && !st.closed {
			st.closed = true
			if st.ws != nil {
				st.ws.end(c.St, c.E)
			} else {
				st.body.end()
			}
		}
		s.mu.Unlock()
	case "cancel":
		s.drop(c.S)
	case "ack":
		s.mu.Lock()
		st := s.streams[c.S]
		s.mu.Unlock()
		if st != nil {
			st.ack(c.N)
		}
	case "auth":
		// The controller's fresher token for a long call: checked as a new call's would be, then applied to the call's
		// own grant only when it is the same caller's (Admission.Renew). A token that fails changes nothing.
		s.mu.Lock()
		st := s.streams[c.S]
		s.mu.Unlock()
		if st == nil || s.auth == nil {
			return
		}
		bound := st.boundCtx()
		if bound == nil {
			return
		}
		adm := s.auth(c.H["authorization"])
		if adm.Status != 0 || adm.Renew == nil {
			return
		}
		if !adm.Renew(bound) {
			log.Printf("hostlink: stream %d: the controller's renewed token was refused", c.S)
		}
	}
}

func (s *server) refuse(id uint32, inline bool, status int, code, msg string) {
	s.refuseWith(id, inline, status, map[string]any{"code": code, "message": msg}, nil)
}

func (s *server) refuseWith(id uint32, inline bool, status int, e map[string]any, h map[string]string) {
	b, _ := json.Marshal(map[string]any{"error": e})
	s.refuseRaw(id, inline, status, b, h)
}

func (s *server) refuseRaw(id uint32, inline bool, status int, b []byte, h ...map[string]string) {
	head := map[string]string{"content-type": "application/json"}
	for _, m := range h {
		for k, v := range m {
			head[k] = v
		}
	}
	if inline && len(b) <= MaxInlineResponseBody {
		res := tunnel.Control{T: "res", S: id, St: status, H: head, Fin: true}
		if len(b) > 0 && !nullBodyStatus(status) {
			res.B = base64.StdEncoding.EncodeToString(b)
		}
		_ = s.sendControl(res)
		return
	}
	_ = s.sendControl(tunnel.Control{T: "res", S: id, St: status, H: head})
	_ = s.sendData(tunnel.KindResBody, id, b)
	_ = s.sendControl(tunnel.Control{T: "end", S: id})
}

// LinkBodyBudgetFix is the fix a call refused for the body budget carries.
const LinkBodyBudgetFix = "Retry in a second, or run fewer uploads at once on this sandbox's host. Send a Content-Length: " +
	"a body that declares its size holds only that much of the budget, not a full 4 MiB window."

// refuseBudget answers a call whose body does not fit the link's budget: 429 link_body_budget, retryable, nothing run.
func (s *server) refuseBudget(id uint32, inline bool, why string) {
	s.refuseWith(id, inline, http.StatusTooManyRequests, map[string]any{
		"code": "link_body_budget", "message": why, "fix": LinkBodyBudgetFix, "retryable": true,
	}, map[string]string{"retry-after": "1"})
}

// bodyReservation is how much of the link's body budget a call holds while its body may still arrive: the
// controller's window, or the declared length when that is smaller. GET, HEAD and DELETE without a length carry no
// body (serveHTTP treats them so), and hold nothing.
func bodyReservation(c tunnel.Control) int64 {
	if cl := strings.TrimSpace(c.H["content-length"]); cl != "" {
		if n, err := strconv.ParseInt(cl, 10, 64); err == nil && n >= 0 {
			return min(n, ReqWindow)
		}
	}
	switch c.M {
	case http.MethodGet, http.MethodHead, http.MethodDelete:
		return 0
	}
	return ReqWindow
}

// bodyBudget is one link's budget for buffered request bodies: each call reserves what the controller may send it
// unacknowledged, against the link's total and its team's share, so the bytes the daemon holds never pass either.
type bodyBudget struct {
	link, team int64

	mu       sync.Mutex
	reserved int64
	teams    map[string]int64
	// buffered counts the body bytes actually held; the peaks are for tests.
	buffered, peakBuffered, peakReserved, peakTeam int64
}

func newBodyBudget(link, team int64) *bodyBudget {
	return &bodyBudget{link: link, team: team, teams: map[string]int64{}}
}

// take reserves n bytes for a call of team; on refusal it says which limit the call would pass.
func (b *bodyBudget) take(team string, n int64) string {
	if n <= 0 {
		return ""
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.teams[team]+n > b.team {
		return fmt.Sprintf("this team's calls hold %d of its %d bytes of request bodies on this host's link; this call needs %d more",
			b.teams[team], b.team, n)
	}
	if b.reserved+n > b.link {
		return fmt.Sprintf("calls hold %d of the %d bytes of request bodies this host's link allows; this call needs %d more",
			b.reserved, b.link, n)
	}
	b.reserved += n
	b.teams[team] += n
	b.peakReserved = max(b.peakReserved, b.reserved)
	b.peakTeam = max(b.peakTeam, b.teams[team])
	return ""
}

// give returns n reserved bytes.
func (b *bodyBudget) give(team string, n int64) {
	if n <= 0 {
		return
	}
	b.mu.Lock()
	b.reserved -= n
	if b.teams[team] -= n; b.teams[team] <= 0 {
		delete(b.teams, team)
	}
	b.mu.Unlock()
}

func (b *bodyBudget) hold(n int64) {
	b.mu.Lock()
	b.buffered += n
	b.peakBuffered = max(b.peakBuffered, b.buffered)
	b.mu.Unlock()
}

// use reports what the budget holds now and the most it has held.
func (b *bodyBudget) use() (reserved, buffered, peakReserved, peakBuffered, peakTeam int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.reserved, b.buffered, b.peakReserved, b.peakBuffered, b.peakTeam
}

func (s *server) handleData(b []byte) {
	kind, id, p, err := tunnel.Parse(b)
	if err != nil {
		return
	}
	s.mu.Lock()
	st := s.streams[id]
	closed := st == nil || st.closed
	s.mu.Unlock()
	if closed {
		return
	}
	if kind == tunnel.KindWSText || kind == tunnel.KindWSBinary {
		if st.ws == nil {
			return
		}
		typ := websocket.MessageBinary
		if kind == tunnel.KindWSText {
			typ = websocket.MessageText
		}
		// Never waits: a socket whose handler leaves too much unread is cut, and the link reads on.
		if why, ok := st.ws.push(typ, p); !ok {
			s.drop(id)
			go func() { _ = s.sendControl(tunnel.Control{T: "err", S: id, E: why}) }()
		}
		return
	}
	if kind != tunnel.KindReqBody || st.ws != nil {
		return
	}
	// Never waits: a call that holds more unread than it reserved (at most MaxUnreadBody) is cut, and the link reads on.
	if limit, ok := st.body.push(p); !ok {
		s.drop(id)
		go func() {
			_ = s.sendControl(tunnel.Control{T: "err", S: id,
				E: fmt.Sprintf("request_body_unread: the call left more than %d bytes of its request body unread", limit)})
		}()
	}
}

// bodyQueue holds a call's request body until its handler reads it, within what the call reserved of the link's body
// budget. push never blocks. Once the body has ended, the reservation shrinks to what is still held, and each chunk the
// handler takes returns its bytes to the budget; close returns the rest.
type bodyQueue struct {
	bud  *bodyBudget
	team string

	mu     sync.Mutex
	chunks [][]byte
	bytes  int64
	limit  int64 // the bytes this call holds of the budget
	ended  bool
	closed bool
	wake   chan struct{}
}

func newBodyQueue(bud *bodyBudget, team string, limit int64) *bodyQueue {
	return &bodyQueue{bud: bud, team: team, limit: limit, wake: make(chan struct{}, 1)}
}

func (q *bodyQueue) signal() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

// push queues a copy of a chunk; false (with the call's limit) when it would pass what the call reserved. Bytes after
// the body ended or the call was closed are dropped.
func (q *bodyQueue) push(p []byte) (int64, bool) {
	q.mu.Lock()
	if q.ended || q.closed {
		q.mu.Unlock()
		return 0, true
	}
	if q.bytes+int64(len(p)) > q.limit {
		limit := q.limit
		q.mu.Unlock()
		return limit, false
	}
	q.chunks = append(q.chunks, append([]byte(nil), p...))
	q.bytes += int64(len(p))
	q.mu.Unlock()
	q.bud.hold(int64(len(p)))
	q.signal()
	return 0, true
}

// end marks the body complete: no more bytes come, so the reservation beyond what is held goes back.
func (q *bodyQueue) end() {
	q.mu.Lock()
	var back int64
	if !q.ended && !q.closed {
		q.ended = true
		back = q.limit - q.bytes
		q.limit = q.bytes
	}
	q.mu.Unlock()
	q.bud.give(q.team, back)
	q.signal()
}

// errBodyClosed is what a handler reads from a call that was cut or cancelled: never io.EOF, so a cut upload is never
// taken for a whole one.
var errBodyClosed = errors.New("hostlink: the call's request body was cut")

// close drops what is held and returns the call's whole reservation. Idempotent.
func (q *bodyQueue) close() {
	q.mu.Lock()
	if q.closed {
		q.mu.Unlock()
		return
	}
	q.closed = true
	back, held := q.limit, q.bytes
	q.limit, q.bytes, q.chunks = 0, 0, nil
	q.mu.Unlock()
	// Held bytes go first, so the budget never shows more held than reserved.
	q.bud.hold(-held)
	q.bud.give(q.team, back)
	q.signal()
}

// pop takes the next chunk, waiting for one; io.EOF once the body has ended and is all taken.
func (q *bodyQueue) pop(ctx context.Context) ([]byte, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		q.mu.Lock()
		if q.closed {
			q.mu.Unlock()
			return nil, errBodyClosed
		}
		if len(q.chunks) > 0 {
			b := q.chunks[0]
			q.chunks[0] = nil
			q.chunks = q.chunks[1:]
			n := int64(len(b))
			q.bytes -= n
			var back int64
			if q.ended {
				q.limit -= n
				back = n
			}
			q.mu.Unlock()
			q.bud.hold(-n)
			q.bud.give(q.team, back)
			return b, nil
		}
		ended := q.ended
		q.mu.Unlock()
		if ended {
			return nil, io.EOF
		}
		select {
		case <-q.wake:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// bodyReader is a call's request body: each chunk it takes is acknowledged to the controller, which then sends more.
type bodyReader struct {
	ctx  context.Context
	q    *bodyQueue
	buf  []byte
	took func(n int)
}

func (r *bodyReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	for len(r.buf) == 0 {
		b, err := r.q.pop(r.ctx)
		if err != nil {
			return 0, err
		}
		r.took(len(b))
		r.buf = b
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

// writer is a call's http.ResponseWriter: when inline is true (controller set "in":true on "req"), non-streaming
// responses up to MaxInlineResponseBody are buffered until ServeHTTP returns and sent in one "res" frame with B + Fin:true.
// Streaming content types, Flush(), or bodies over MaxInlineResponseBody seamlessly fall back to streaming frames.
type writer struct {
	s          *server
	id         uint32
	st         *stream
	ctx        context.Context
	cancelRead context.CancelFunc
	header     http.Header
	inline     bool
	headerSet  bool
	status     int
	head       map[string]string
	cookies    []string
	buf        []byte
	sent       bool
	failed     bool
}

func nullBodyStatus(status int) bool {
	return status == http.StatusNoContent || status == http.StatusResetContent || status == http.StatusNotModified
}

func isStreamingContentType(ct string) bool {
	l := strings.ToLower(ct)
	return strings.Contains(l, "application/x-ndjson") ||
		strings.Contains(l, "text/event-stream") ||
		strings.Contains(l, "application/grpc") ||
		strings.Contains(l, "application/connect+")
}

func snapshotHeaders(src http.Header) (map[string]string, []string) {
	h := map[string]string{}
	var cookies []string
	for k, v := range src {
		if strings.EqualFold(k, "Set-Cookie") {
			cookies = append(cookies, v...)
			continue
		}
		h[strings.ToLower(k)] = strings.Join(v, ", ")
	}
	if len(cookies) > 0 {
		h["set-cookie"] = cookies[0]
	}
	return h, cookies
}

// SetReadDeadline lets http.NewResponseController cancel a blocked or trickling carried request-body read promptly
// (for example when the handler's auth context expires or is revoked).
func (w *writer) SetReadDeadline(t time.Time) error {
	if !t.IsZero() && !t.After(time.Now()) && w.cancelRead != nil {
		w.cancelRead()
	}
	return nil
}

func (w *writer) Header() http.Header { return w.header }

func (w *writer) sendHead() {
	if w.sent {
		return
	}
	w.sent = true
	if w.s.sendControl(tunnel.Control{T: "res", S: w.id, St: w.status, H: w.head, C: w.cookies}) != nil {
		w.failed = true
	}
}

func (w *writer) writeStream(p []byte) (int, error) {
	n := 0
	for len(p) > 0 {
		chunk := p[:min(len(p), MaxChunk)]
		if err := w.st.reserve(w.ctx, int64(len(chunk))); err != nil {
			w.failed = true
			return n, err
		}
		if err := w.s.sendData(tunnel.KindResBody, w.id, chunk); err != nil {
			w.failed = true
			return n, err
		}
		n += len(chunk)
		p = p[len(chunk):]
	}
	return n, nil
}

func (w *writer) flushStream() {
	if !w.inline {
		return
	}
	w.inline = false
	if !w.headerSet {
		w.headerSet = true
		w.status = http.StatusOK
		w.head, w.cookies = snapshotHeaders(w.header)
	}
	w.sendHead()
	if !w.failed && len(w.buf) > 0 && !nullBodyStatus(w.status) {
		_, _ = w.writeStream(w.buf)
	}
	w.buf = nil
}

func (w *writer) WriteHeader(status int) {
	if w.headerSet {
		return
	}
	w.headerSet = true
	w.status = status
	w.head, w.cookies = snapshotHeaders(w.header)
	if !w.inline || isStreamingContentType(w.head["content-type"]) {
		w.inline = false
		w.sendHead()
	}
}

func (w *writer) Write(p []byte) (int, error) {
	if !w.headerSet {
		w.WriteHeader(http.StatusOK)
	}
	if w.failed {
		return 0, io.ErrClosedPipe
	}
	if w.inline {
		if nullBodyStatus(w.status) {
			return len(p), nil
		}
		if len(w.buf)+len(p) <= MaxInlineResponseBody {
			w.buf = append(w.buf, p...)
			return len(p), nil
		}
		w.flushStream()
		if w.failed {
			return 0, io.ErrClosedPipe
		}
	}
	return w.writeStream(p)
}

// Flush immediately switches an inline response to streaming frames so streaming handlers never stall.
func (w *writer) Flush() {
	if w.inline {
		w.flushStream()
	}
}

func (s *server) serveHTTP(ctx context.Context, c tunnel.Control, st *stream) {
	defer s.dropOwn(c.S, st)
	// The handler's reads acknowledge request bytes to the controller ("ack" from the host counts request bytes).
	// Inline requests arrived complete in the "req" frame and need no ack frames.
	ack := func(n int) { _ = s.sendControl(tunnel.Control{T: "ack", S: c.S, N: int64(n)}) }
	if st.inlineReq {
		ack = func(int) {}
	}
	bodyCtx, cancelBody := context.WithCancel(ctx)
	defer cancelBody()
	body := &bodyReader{ctx: bodyCtx, q: st.body, took: ack}
	hctx := ctx
	if st.bind != nil {
		hctx = st.bind(ctx)
	}
	st.setBound(hctx)
	req, err := http.NewRequestWithContext(hctx, c.M, "http://sandbox"+c.P, body)
	if err != nil {
		_ = s.sendControl(tunnel.Control{T: "err", S: c.S, E: err.Error()})
		return
	}
	for k, v := range c.H {
		req.Header.Set(k, v)
	}
	if h := publicHost(c.H); h != "" {
		req.Host = h
	}
	req.Header.Del(publicHostHeader)
	req.RemoteAddr = "hostlink"
	req.ContentLength = -1
	if cl := c.H["content-length"]; cl != "" {
		fmt.Sscan(cl, &req.ContentLength)
		// The handler never reads past the declared length, as net/http enforces on a direct call.
		if req.ContentLength >= 0 {
			req.Body = io.NopCloser(io.LimitReader(body, req.ContentLength))
		}
	}
	if req.ContentLength < 0 {
		if st.inlineReq {
			req.ContentLength = st.inlineLen
		} else if c.M == http.MethodGet || c.M == http.MethodHead || c.M == http.MethodDelete {
			req.ContentLength = 0
		}
	}
	w := &writer{s: s, id: c.S, st: st, ctx: ctx, cancelRead: cancelBody, header: http.Header{}, inline: c.In}
	aborted := false
	func() {
		defer func() {
			p := recover()
			if p == http.ErrAbortHandler {
				// The handler gave up part way (an app's answer cut off): the controller hears an error, never an end.
				aborted = true
				return
			}
			if p != nil {
				log.Printf("hostlink: handler panic on %s %s: %v", c.M, pathOf(c.P), p)
				if !w.headerSet {
					http.Error(w, "internal error", http.StatusInternalServerError)
				} else if w.inline {
					// Nothing has been sent yet, and the buffered response may be truncated: send an error frame instead.
					aborted = true
				}
			}
		}()
		s.handler.ServeHTTP(w, req)
	}()
	if aborted {
		st.body.close()
		if ctx.Err() == nil {
			_ = s.sendControl(tunnel.Control{T: "err", S: c.S, E: "the answer was cut off"})
		}
		return
	}
	// The handler is done with its body: what it left unread is dropped and the call's budget goes back before the
	// final frame ("res"+Fin or "end"), so a controller that sees the end sees the budget free. Body bytes still arriving are ignored.
	st.body.close()
	if w.inline {
		if !w.headerSet {
			w.headerSet = true
			w.status = http.StatusOK
			w.head, w.cookies = snapshotHeaders(w.header)
		}
		if ctx.Err() == nil {
			res := tunnel.Control{T: "res", S: c.S, St: w.status, H: w.head, C: w.cookies, Fin: true}
			if len(w.buf) > 0 && !nullBodyStatus(w.status) {
				res.B = base64.StdEncoding.EncodeToString(w.buf)
			}
			_ = s.sendControl(res)
		}
		return
	}
	if !w.sent {
		w.WriteHeader(http.StatusOK)
	}
	if ctx.Err() == nil {
		_ = s.sendControl(tunnel.Control{T: "end", S: c.S})
	}
}
