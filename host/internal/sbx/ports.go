package sbx

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/blink-new/blinkvm/host/internal/guestmux"
)

// Ports: /ports/{port}/… reaches a server in the sandbox, HTTP and WebSocket alike, with one port.connect stream per
// TCP connection (engine/mux/SPEC.md section 4.3), as the relay proxies to 127.0.0.1:{port} in a container.

func (s *Server) portRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/v1/sandboxes/{id}/ports/{port}/{rest...}", s.portHandler)
}

// portHandler checks a port call's scope (reads are "read", anything else "exec") and proxies it.
func (s *Server) portHandler(w http.ResponseWriter, r *http.Request) {
	c := claimsOf(r)
	if c.Scope == "public-port" {
		id := r.PathValue("id")
		if !s.allowSandbox(w, r, c, id) {
			return
		}
		if !s.M.IsPublicTraffic(owner(r), id) {
			replySandboxForbidden(w, id)
			return
		}
		s.portProxy(w, r)
		return
	}
	scope := "exec"
	if (r.Method == http.MethodGet || r.Method == http.MethodHead) && strings.TrimSpace(r.Header.Get("Upgrade")) == "" {
		scope = "read"
	}
	s.guard(scope, true, s.portProxy)(w, r)
}

// portPoolTable keeps one HTTP/1.1 keep-alive transport per live *guestmux.Client so repeated HTTP calls to a
// sandbox port (such as code-interpreter /execute cells) reuse an open guestmux port.connect stream and guest TCP
// connection instead of dialing and spawning a new handler thread per call. Strictly scoped per *guestmux.Client
// (never shared across sandboxes or teams) and torn down as soon as mc.Done() closes.
type portPoolTable struct {
	mu    sync.Mutex
	pools map[*guestmux.Client]*portPool
}

type portPool struct {
	tr     *http.Transport
	ctx    context.Context
	cancel context.CancelFunc
}

func (t *portPoolTable) get(mc *guestmux.Client) *http.Transport {
	t.mu.Lock()
	if t.pools == nil {
		t.pools = make(map[*guestmux.Client]*portPool)
	}
	if p, ok := t.pools[mc]; ok {
		t.mu.Unlock()
		return p.tr
	}
	poolCtx, cancel := context.WithCancel(context.Background())
	tr := &http.Transport{
		DialContext: func(dialCtx context.Context, _, addr string) (net.Conn, error) {
			_, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			p, err := strconv.Atoi(portStr)
			if err != nil || p < 1 || p > 65535 {
				return nil, errors.New("invalid guest port")
			}
			return dialPortRetry(dialCtx, poolCtx, mc, p)
		},
		MaxIdleConns:        16,
		MaxIdleConnsPerHost: 8,
		// Stay below Node.js/Uvicorn 5 s default server keep-alive timeout so non-idempotent POSTs never race a guest FIN.
		IdleConnTimeout:       3 * time.Second,
		ResponseHeaderTimeout: 5 * time.Minute,
		ForceAttemptHTTP2:     false,
	}
	p := &portPool{tr: tr, ctx: poolCtx, cancel: cancel}
	t.pools[mc] = p
	t.mu.Unlock()
	go func() {
		<-mc.Done()
		t.mu.Lock()
		if t.pools[mc] == p {
			delete(t.pools, mc)
		}
		t.mu.Unlock()
		cancel()
		tr.CloseIdleConnections()
	}()
	return tr
}

func (s *Server) portProxy(w http.ResponseWriter, r *http.Request) {
	port, err := strconv.Atoi(r.PathValue("port"))
	if err != nil || port < 1 || port > 65535 {
		badRequest(w, "port must be 1-65535")
		return
	}
	mc := s.muxOf(w, r)
	if mc == nil {
		return
	}
	target := &url.URL{Scheme: "http", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}
	// Only a public port's answer (a `public-port` grant: anyone may fetch it) keeps the app's caching headers; every
	// other answer was opened by a token and must never sit in a shared cache keyed by URL alone.
	privateCache := claimsOf(r).Scope != "public-port"
	var cut atomic.Bool
	isUpgrade := strings.TrimSpace(r.Header.Get("Upgrade")) != ""
	var baseTransport *http.Transport
	if isUpgrade {
		// Upgrades (WebSocket) take ownership of the underlying stream and never share a keep-alive pool.
		baseTransport = &http.Transport{
			DialContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
				return dialPortRetry(dialCtx, r.Context(), mc, port)
			},
			DisableKeepAlives:     true,
			ResponseHeaderTimeout: 5 * time.Minute,
		}
	} else {
		baseTransport = s.portPools.get(mc)
	}
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.URL.Path = "/" + r.PathValue("rest")
			// The app gets its path as the client wrote it: an escaped slash (a%2Fb) stays escaped.
			pr.Out.URL.RawPath = ""
			if esc := portSuffix(r.URL.EscapedPath()); esc != "" {
				if dec, err := url.PathUnescape(esc); err == nil && dec == pr.Out.URL.Path {
					pr.Out.URL.RawPath = esc
				}
			}
			// The caller's token is for this API, never for the app: code in one sandbox must not get a token
			// that reaches the session's other sandboxes.
			pr.Out.Header.Del("Authorization")
			// A query the controller marks as the app's own (a drop-in SDK call, whose credential never travels in
			// it) goes on as it is; only the host link can mark one.
			appQuery := r.RemoteAddr == "hostlink" && r.Header.Get(appQueryHeader) == "1"
			pr.Out.Header.Del(appQueryHeader)
			if q := pr.Out.URL.Query(); !appQuery && q.Has("access_token") {
				q.Del("access_token")
				pr.Out.URL.RawQuery = q.Encode()
			}
			pr.Out.Host = r.Host
			pr.SetXForwarded()
			// The Host a front door asked the app to see instead (E2B's maskRequestHost), with the asked-for one kept in
			// X-Forwarded-Host as E2B's proxy keeps it. It comes in the controller's signed token for a carried call
			// alone; a header of that name (which a controller from before it passed on from clients) is dropped.
			if m := claimsOf(r).Mask; m != "" && carried(r) && len(m) <= maxAppHostMask && appHostMaskRE.MatchString(m) {
				pr.Out.Host = m
			}
			pr.Out.Header.Del(appHostMaskHeader)
			// Through the controller to an app's own preview host, the public scheme (https) is the app's: it builds
			// its redirects and checks its origins with it.
			if p := r.Header.Get(publicProtoHeader); p == "https" || p == "http" {
				pr.Out.Header.Set("X-Forwarded-Proto", p)
			}
			pr.Out.Header.Del(publicProtoHeader)
		},
		Transport: &eofRetryRoundTripper{
			base:    baseTransport,
			connCtx: r.Context(),
			delay:   portEOFRetryDelay,
			budget:  portDialRetryBudget,
		},
		// Default FlushInterval (0): Go's ReverseProxy still flushes text/event-stream and chunked (ContentLength == -1)
		// responses immediately, while letting known-Content-Length responses <= MaxInlineBody stay in hostlink's
		// single-frame inline response buffer instead of forcing streaming frames.
		// The app's answer body, watched: a copy that stops on an error (the app gone mid-body) aborts the call below,
		// and cancelling r.Context() (client disconnect or auth revocation) closes res.Body immediately so a pooled
		// keep-alive connection is torn down and the guest sees EOF right away.
		ModifyResponse: func(res *http.Response) error {
			// An upgrade's body is the socket itself, which the proxy writes to: it is left as it is.
			if res.StatusCode != http.StatusSwitchingProtocols {
				res.Body = newCutWatch(r.Context(), res.Body, &cut)
				if privateCache {
					ForcePrivateCache(res.Header)
				}
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, req *http.Request, err error) {
			if reason := authCancelReason(req.Context()); reason != "" {
				replyAuthCanceled(w, reason)
				return
			}
			reply(w, http.StatusBadGateway, map[string]any{"error": map[string]string{"code": "port_unreachable",
				"message": "nothing answered on port " + strconv.Itoa(port) + ": " + err.Error()}})
		},
	}
	rp.ServeHTTP(w, r)
	// ReverseProxy ends quietly when the copy fails outside a net/http server (the host link): the answer would look
	// whole. A cut-off answer fails the call instead, as net/http does with ErrAbortHandler.
	if cut.Load() {
		panic(http.ErrAbortHandler)
	}
	s.M.NotifyFirstWork(r.PathValue("id"))
}

// cutWatch is an app's answer body that remembers a read failing with anything but its end, and closes the body
// immediately if ctx is cancelled mid-stream so a pooled keep-alive connection tears down instead of hanging.
type cutWatch struct {
	io.ReadCloser
	cut     *atomic.Bool
	stopCtx func() bool
	closeMu sync.Mutex
	closed  bool
	eof     atomic.Bool
}

func newCutWatch(ctx context.Context, body io.ReadCloser, cut *atomic.Bool) *cutWatch {
	cw := &cutWatch{ReadCloser: body, cut: cut}
	if ctx != nil {
		cw.stopCtx = context.AfterFunc(ctx, func() {
			if cw.eof.Load() {
				return
			}
			cw.closeMu.Lock()
			already := cw.closed
			cw.closed = true
			cw.closeMu.Unlock()
			if !already {
				_ = body.Close()
			}
		})
	}
	return cw
}

func (c *cutWatch) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	if err == io.EOF {
		c.eof.Store(true)
	} else if err != nil {
		c.cut.Store(true)
	}
	return n, err
}

func (c *cutWatch) Close() error {
	if c.stopCtx != nil {
		c.stopCtx()
	}
	c.closeMu.Lock()
	already := c.closed
	c.closed = true
	c.closeMu.Unlock()
	if already {
		return nil
	}
	return c.ReadCloser.Close()
}

// publicProtoHeader is the public scheme of an app's own preview host, set by the controller (x-odr-public-proto).
const publicProtoHeader = "X-Odr-Public-Proto"

// appQueryHeader marks a port call's query as the app's own, set by the controller over the host link alone.
const appQueryHeader = "X-Odr-App-Query"

// appHostMaskHeader is the Host an app sees in place of the one asked for (E2B's network.maskRequestHost).
const appHostMaskHeader = "X-Odr-App-Host-Mask"

// maxAppHostMask is the longest Host an app may be handed: a 253-character name and a port.
const maxAppHostMask = 253 + len(":65535")

// appHostMaskRE is a host name with an optional port: what may be handed to an app as its Host.
var appHostMaskRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*(:[0-9]{1,5})?$`)

// portSuffix is what follows /v1/sandboxes/{id}/ports/{port} in an escaped path ("/" for none), or "".
func portSuffix(escaped string) string {
	parts := strings.SplitN(escaped, "/", 7) // "", v1, sandboxes, id, ports, port, rest
	if len(parts) < 6 || parts[1] != "v1" || parts[2] != "sandboxes" || parts[4] != "ports" {
		return ""
	}
	if len(parts) == 6 {
		return "/"
	}
	return "/" + parts[6]
}

const portDialRetryBudget = 2 * time.Second

const portEOFRetryDelay = 50 * time.Millisecond

var portDialRetrySteps = []time.Duration{
	50 * time.Millisecond,
	100 * time.Millisecond,
	150 * time.Millisecond,
	200 * time.Millisecond,
}

func isPreHeaderEOF(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

func canRetryPreHeaderEOF(req *http.Request) bool {
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		return false
	}
	if strings.TrimSpace(req.Header.Get("Upgrade")) != "" {
		return false
	}
	return (req.Body == nil || req.Body == http.NoBody) && len(req.TransferEncoding) == 0
}

type portDialDeadlineKey struct{}

func withPortDialDeadline(ctx context.Context, deadline time.Time) context.Context {
	return context.WithValue(ctx, portDialDeadlineKey{}, deadline)
}

func portDialBudget(ctx context.Context, fallback time.Duration) time.Duration {
	if deadline, ok := ctx.Value(portDialDeadlineKey{}).(time.Time); ok {
		rem := time.Until(deadline)
		if rem <= 0 {
			return 0
		}
		return rem
	}
	return fallback
}

// eofRetryRoundTripper retries an idempotent bodyless GET/HEAD once when the upstream dies with a
// pre-header EOF (e.g. a dev server killed mid-request during setup/restart). Both the initial
// attempt and the retry share one portDialRetryBudget deadline so the combined initial wait plus
// EOF retry dial loop never exceeds 2 s total (when the budget is already exhausted on EOF, the
// retry still performs one immediate dial with zero retry sleep). Non-idempotent methods, upgrades,
// requests with bodies, and mid-body EOFs are never retried.
type eofRetryRoundTripper struct {
	base    http.RoundTripper
	connCtx context.Context
	delay   time.Duration
	budget  time.Duration
}

func (rt *eofRetryRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	budget := rt.budget
	if budget <= 0 {
		budget = portDialRetryBudget
	}
	deadline := time.Now().Add(budget)
	firstReq := req.WithContext(withPortDialDeadline(req.Context(), deadline))
	res, err := rt.base.RoundTrip(firstReq)
	if err == nil || !canRetryPreHeaderEOF(req) || !isPreHeaderEOF(err) {
		return res, err
	}
	if req.Context().Err() != nil || rt.connCtx.Err() != nil || authCancelReason(req.Context()) != "" {
		return nil, err
	}
	if rem := time.Until(deadline); rt.delay > 0 && rem > 0 {
		delay := min(rt.delay, rem)
		t := time.NewTimer(delay)
		select {
		case <-req.Context().Done():
			t.Stop()
			return nil, err
		case <-rt.connCtx.Done():
			t.Stop()
			return nil, err
		case <-t.C:
		}
	}
	if req.Context().Err() != nil || rt.connCtx.Err() != nil || authCancelReason(req.Context()) != "" {
		return nil, err
	}
	retryReq := req.Clone(withPortDialDeadline(req.Context(), deadline))
	retryReq.Body = nil
	retryReq.ContentLength = 0
	return rt.base.RoundTrip(retryReq)
}

func isConnectionRefused(err error) bool {
	var ge *guestmux.Error
	return errors.As(err, &ge) && ge.Code == "connection_refused"
}

// dialPortRetry retries dialPort on connection_refused up to the request's remaining
// portDialRetryBudget so brief dev-server restarts do not fail HTTP port requests with 502.
// Retries happen strictly before TCP connects, so no request bytes are ever sent on a failed
// attempt; mid-request EOFs and all other errors fail at once.
func dialPortRetry(dialCtx, connCtx context.Context, mc *guestmux.Client, port int) (net.Conn, error) {
	return dialPortRetryWith(dialCtx, connCtx, portDialBudget(dialCtx, portDialRetryBudget), portDialRetrySteps, func(ctx context.Context) (net.Conn, error) {
		return dialPort(ctx, connCtx, mc, port)
	})
}

func dialPortRetryWith(
	dialCtx, connCtx context.Context,
	budget time.Duration,
	steps []time.Duration,
	dial func(context.Context) (net.Conn, error),
) (net.Conn, error) {
	mergedCtx, cancelMerged := context.WithCancel(dialCtx)
	defer cancelMerged()
	stopConn := context.AfterFunc(connCtx, cancelMerged)
	defer stopConn()

	deadline := time.Now().Add(budget)
	retryCtx, cancelRetry := context.WithDeadline(mergedCtx, deadline)
	defer cancelRetry()

	var lastRefused error
	for attempt := 0; ; attempt++ {
		attemptCtx := mergedCtx
		if attempt > 0 {
			attemptCtx = retryCtx
		}
		conn, err := dial(attemptCtx)
		if err == nil {
			return conn, nil
		}
		if dialCtx.Err() != nil {
			return nil, dialCtx.Err()
		}
		if connCtx.Err() != nil {
			return nil, connCtx.Err()
		}
		if !isConnectionRefused(err) {
			if attempt > 0 && retryCtx.Err() != nil && lastRefused != nil {
				return nil, lastRefused
			}
			return nil, err
		}
		lastRefused = err
		rem := time.Until(deadline)
		wait := 200 * time.Millisecond
		if len(steps) > 0 {
			wait = steps[min(attempt, len(steps)-1)]
		}
		if rem <= 0 || wait >= rem {
			return nil, lastRefused
		}
		t := time.NewTimer(wait)
		select {
		case <-retryCtx.Done():
			t.Stop()
			if dialCtx.Err() != nil {
				return nil, dialCtx.Err()
			}
			if connCtx.Err() != nil {
				return nil, connCtx.Err()
			}
			return nil, lastRefused
		case <-t.C:
		}
	}
}

// dialPort opens a TCP connection to a port in the guest as a port.connect stream; connCtx bounds its lifetime
// (closing the connection when the request ends or its grant expires or is revoked).
func dialPort(dialCtx, connCtx context.Context, mc *guestmux.Client, port int) (net.Conn, error) {
	st, err := mc.OpenContext(dialCtx, "port.connect", map[string]any{"port": port}, nil, false)
	if err != nil {
		return nil, err
	}
	if _, err := st.Reply(dialCtx); err != nil {
		st.Abort()
		return nil, err
	}
	cctx, cancel := context.WithCancel(connCtx)
	stopAbort := context.AfterFunc(cctx, st.Abort)
	return &streamConn{st: st, ctx: cctx, cancel: cancel, stopAbort: stopAbort}, nil
}

// streamConn is a port.connect stream as a net.Conn: data frames are the TCP bytes, FIN is a half close.
type streamConn struct {
	st        *guestmux.Stream
	ctx       context.Context
	cancel    context.CancelFunc
	stopAbort func() bool
	rest      []byte
	rmu       sync.Mutex
	wmu       sync.Mutex
	once      sync.Once
	wdone     bool
}

func (c *streamConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if c.ctx.Err() != nil {
		c.rest = nil
		return 0, net.ErrClosed
	}
	for len(c.rest) == 0 {
		ch, err := c.st.Next(c.ctx)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return 0, net.ErrClosed
			}
			return 0, err
		}
		c.rest = ch.Data
	}
	n := copy(p, c.rest)
	c.rest = c.rest[n:]
	return n, nil
}

func (c *streamConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.wdone || c.ctx.Err() != nil {
		return 0, net.ErrClosed
	}
	if err := c.st.Write(c.ctx, p, false); err != nil {
		return 0, err
	}
	return len(p), nil
}

// CloseWrite sends FIN: the guest shuts down its socket's sending side toward the server.
func (c *streamConn) CloseWrite() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.wdone {
		return nil
	}
	c.wdone = true
	return c.st.Write(c.ctx, nil, true)
}

func (c *streamConn) Close() error {
	c.once.Do(func() {
		if c.stopAbort != nil {
			c.stopAbort()
		}
		if c.ctx.Err() != nil {
			c.cancel()
			c.st.Abort()
			return
		}
		// Never block on c.wmu.Lock() ahead of c.cancel(): if a pooled Write() is blocked on guestmux window credit
		// when r.Context() cancels (disconnect or revocation), cancelling and aborting immediately unblocks Write()
		// and tears down the guest TCP socket without deadlocking http.Transport.
		if c.wmu.TryLock() {
			done := c.wdone
			c.wdone = true
			c.wmu.Unlock()
			if !done {
				finCtx, finCancel := context.WithTimeout(c.ctx, 50*time.Millisecond)
				err := c.st.Write(finCtx, nil, true)
				finCancel()
				if err != nil {
					c.cancel()
					c.st.Abort()
					return
				}
			}
			c.cancel()
			c.st.Close()
			return
		}
		c.cancel()
		c.st.Abort()
	})
	return nil
}

type portAddr struct{}

func (portAddr) Network() string { return "mux" }
func (portAddr) String() string  { return "guest" }

func (c *streamConn) LocalAddr() net.Addr              { return portAddr{} }
func (c *streamConn) RemoteAddr() net.Addr             { return portAddr{} }
func (c *streamConn) SetDeadline(time.Time) error      { return nil }
func (c *streamConn) SetReadDeadline(time.Time) error  { return nil }
func (c *streamConn) SetWriteDeadline(time.Time) error { return nil }

var _ io.ReadWriteCloser = (*streamConn)(nil)
