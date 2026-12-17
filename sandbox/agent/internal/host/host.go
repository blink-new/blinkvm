// Package host is the agent on a sandbox machine. It dials the controller (no inbound port is needed for the relay),
// runs the sandbox as a container with the guest agent inside, enforces its network policy, snapshots and restores
// its filesystem, and serves the data-plane API directly to clients inside the VPC.
package host

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os/exec"
	"path"
	"strings"
	"sync"
	"time"

	tunnel "github.com/blink-new/blinkvm/engine/tunnel/go"
	"github.com/blink-new/blinkvm/host/dnsfilter"
	"github.com/blink-new/blinkvm/sandbox/agent/internal/guest"
	"github.com/coder/websocket"
)

// Config is written by the machine's boot script.
type Config struct {
	Controller   string `json:"controller"`
	SandboxID    string `json:"sandboxId"`
	ConnectToken string `json:"connectToken"`
	// Listen is the direct data-plane address, ":7070" by default; "" turns direct access off.
	Listen string `json:"listen"`
	// Deadline (Unix seconds) powers the machine off whatever happens, so a lost controller never leaves it running.
	Deadline int64 `json:"deadline"`
	// DisconnectGraceSeconds powers the machine off after this long without a controller connection. Default 900.
	DisconnectGraceSeconds int `json:"disconnectGraceSeconds"`
	// Subnet of the sandbox bridge; a range no VPC routes. Default 198.18.250.0/24.
	Subnet string `json:"subnet"`
	// NoShutdown keeps the machine on at the deadline (development only).
	NoShutdown bool   `json:"noShutdown"`
	RunDir     string `json:"runDir"`
	// StateDir holds the agent's own records (its freeze record), never mounted into the container. Default: RunDir
	// with "-state".
	StateDir string `json:"stateDir"`
	BinDir   string `json:"binDir"`
	BootedAt int64  `json:"bootedAtMs"`
	// IMDSURL overrides http://169.254.169.254 for IMDSv2 metadata polling (tests).
	IMDSURL string `json:"imdsUrl,omitempty"`
}

// Host holds one machine's state.
type Host struct {
	cfg      Config
	started  time.Time
	instance string
	ip       string

	mu         sync.Mutex
	conn       *websocket.Conn
	spotNotice string
	prepared   *PrepareSpec
	ready      bool
	dataToken  string
	network    NetworkPolicy
	timings    map[string]int64
	lastConn   time.Time
	rebound    bool
	snapshots  sync.Mutex
	// lastFreeze is the agent's last freeze of the container (freezeRecord), reported to the controller.
	lastFreeze *freezeRecord
	// recent is the agent's last freezes (recentFreezes), oldest first; lastFreeze is the newest.
	recent []*freezeRecord
	// held: the hard end froze the container, and no snapshot's thaw undoes that. Read and written under freezeMu,
	// which also covers the hard end's check-and-freeze and a snapshot's check-and-unpause.
	freezeMu sync.Mutex
	held     bool

	guestTransport *http.Transport
	guestProxy     *httputil.ReverseProxy
	egress         *egressProxy
	// dns is the allowlist's filtering resolver (issue 187): the bridge's only DNS while the sandbox is in allowlist
	// mode.
	dns *dnsfilter.Server
	mux http.Handler
}

func New(cfg Config) *Host {
	if cfg.Listen == "" {
		cfg.Listen = ":7070"
	}
	if cfg.Subnet == "" {
		cfg.Subnet = "198.18.250.0/24"
	}
	if cfg.RunDir == "" {
		cfg.RunDir = "/var/lib/odr/run"
	}
	if cfg.StateDir == "" {
		base := strings.TrimRight(cfg.RunDir, "/")
		if base == "" {
			cfg.StateDir = "/odr-state"
		} else {
			cfg.StateDir = base + "-state"
		}
	}
	if cfg.BinDir == "" {
		cfg.BinDir = "/opt/odr/bin"
	}
	if cfg.DisconnectGraceSeconds == 0 {
		cfg.DisconnectGraceSeconds = 900
	}
	h := &Host{cfg: cfg, started: time.Now(), timings: map[string]int64{}, lastConn: time.Now()}
	sock := cfg.RunDir + "/guest.sock"
	h.guestTransport = &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		},
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 64,
		IdleConnTimeout:     90 * time.Second,
	}
	target := &url.URL{Scheme: "http", Host: "guest"}
	h.guestProxy = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = "guest"
		},
		Transport:     h.guestTransport,
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			writeErr(w, 503, "sandbox_unavailable", "the sandbox is not answering: "+err.Error())
		},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /_host/prepare", h.handlePrepare)
	mux.HandleFunc("POST /_host/init", h.handleInit)
	mux.HandleFunc("POST /_host/network", h.handleNetwork)
	mux.HandleFunc("POST /_host/snapshot", h.handleSnapshot)
	mux.HandleFunc("POST /_host/freeze", h.handleFreeze)
	mux.HandleFunc("GET /_host/container", h.handleContainer)
	mux.HandleFunc("POST /_host/build", h.handleBuild)
	mux.HandleFunc("POST /_host/shutdown", h.handleShutdown)
	mux.HandleFunc("GET /_host/status", h.handleStatus)
	rejectHost := func(w http.ResponseWriter, _ *http.Request) {
		writeErr(w, 501, "not_implemented", "unsupported internal host endpoint")
	}
	mux.HandleFunc("/_host", rejectHost)
	mux.HandleFunc("/_host/", rejectHost)
	mux.HandleFunc("/", h.toGuest)
	h.mux = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if guardInternalHostPath(w, r, true) {
			return
		}
		mux.ServeHTTP(w, r)
	})
	return h
}

// isInternalHostPath reports whether rawPath normalizes to /_host or a path beneath /_host/.
func isInternalHostPath(rawPath string) bool {
	if rawPath == "" {
		return false
	}
	clean := path.Clean("/" + strings.ReplaceAll(rawPath, `\`, "/"))
	return clean == "/_host" || strings.HasPrefix(clean, "/_host/")
}

// guardInternalHostPath rejects malformed RawPath escapes (400) and internal /_host paths (501).
// When allowCanonical is true, canonical unencoded /_host paths continue to the registered mux routes
// while uncleaned, backslash-containing, or percent-encoded /_host paths fail immediately with 501
// instead of triggering ServeMux redirects or bypassing canonicalization on CONNECT.
func guardInternalHostPath(w http.ResponseWriter, r *http.Request, allowCanonical bool) bool {
	var rawDecoded string
	if r.URL.RawPath != "" {
		u, err := url.PathUnescape(r.URL.RawPath)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "bad_request", "invalid request path")
			return true
		}
		rawDecoded = u
	}
	if !isInternalHostPath(r.URL.Path) && !isInternalHostPath(rawDecoded) {
		return false
	}
	if allowCanonical && r.URL.RawPath == "" && r.URL.Path == path.Clean("/"+strings.ReplaceAll(r.URL.Path, `\`, "/")) {
		return false
	}
	writeErr(w, http.StatusNotImplemented, "not_implemented", "unsupported internal host endpoint")
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("content-type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{"error": map[string]string{"code": code, "message": msg}})
}

// writeErrWith is writeErr with more top-level fields in the answer.
func writeErrWith(w http.ResponseWriter, status int, code, msg string, extra map[string]any) {
	out := map[string]any{"error": map[string]string{"code": code, "message": msg}}
	for k, v := range extra {
		out[k] = v
	}
	writeJSON(w, status, out)
}

func (h *Host) mark(name string, since time.Time) {
	h.mu.Lock()
	h.timings[name] = time.Since(since).Milliseconds()
	h.mu.Unlock()
}

// toGuest forwards a data-plane request to the guest agent.
func (h *Host) toGuest(w http.ResponseWriter, r *http.Request) {
	if guardInternalHostPath(w, r, false) {
		return
	}
	h.mu.Lock()
	prepared := h.prepared != nil
	h.mu.Unlock()
	if !prepared {
		writeErr(w, 503, "sandbox_starting", "the sandbox is still starting")
		return
	}
	h.guestProxy.ServeHTTP(w, r)
}

// guestCall makes a request to the guest agent and decodes a JSON answer into out (if not nil).
func (h *Host) guestCall(ctx context.Context, method, path string, body io.Reader, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, "http://guest"+path, body)
	if err != nil {
		return err
	}
	res, err := h.guestTransport.RoundTrip(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
		return fmt.Errorf("guest %s %s: %d %s", method, path, res.StatusCode, strings.TrimSpace(string(b)))
	}
	if out != nil {
		return json.NewDecoder(res.Body).Decode(out)
	}
	_, _ = io.Copy(io.Discard, res.Body)
	return nil
}

func (h *Host) dialGuestWS(ctx context.Context, path string, hdr http.Header) (*websocket.Conn, error) {
	return dialWS(ctx, "ws://guest"+path, &http.Client{Transport: h.guestTransport}, hdr)
}

// dialWS opens a WebSocket offering the subprotocols the client offered (its Sec-WebSocket-Protocol): the server may
// choose one, which the connection's Subprotocol then names. Sent only as a header, a server's choice would fail the
// dial as one never offered.
func dialWS(ctx context.Context, u string, client *http.Client, hdr http.Header) (*websocket.Conn, error) {
	var protos []string
	for _, v := range hdr.Values("Sec-WebSocket-Protocol") {
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				protos = append(protos, p)
			}
		}
	}
	h := hdr.Clone()
	h.Del("Sec-WebSocket-Protocol")
	c, _, err := websocket.Dial(ctx, u, &websocket.DialOptions{HTTPClient: client, HTTPHeader: h, Subprotocols: protos})
	return c, err
}

// Direct is the data-plane listener for clients inside the VPC: /v1/sandboxes/<id>/<path>, with the sandbox's data
// token. It never serves host or internal paths (checked on the decoded path, as the guest's router sees it), and it
// answers only once the sandbox is ready.
func (h *Host) Direct() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		id := h.cfg.SandboxID
		h.mu.Unlock()
		prefix := "/v1/sandboxes/" + id
		if r.URL.Path == "/health" {
			writeJSON(w, 200, map[string]any{"ok": true})
			return
		}
		rest, ok := strings.CutPrefix(r.URL.EscapedPath(), prefix)
		if !ok || (rest != "" && rest[0] != '/') {
			writeErr(w, 404, "not_found", "this machine serves only sandbox "+id)
			return
		}
		if rest == "" {
			rest = "/"
		}
		decoded, err := url.PathUnescape(rest)
		if err != nil || !clientPathOK(rest) {
			writeErr(w, 404, "not_found", "not found")
			return
		}
		h.mu.Lock()
		token, ready := h.dataToken, h.ready
		h.mu.Unlock()
		got, _ := strings.CutPrefix(r.Header.Get("authorization"), "Bearer ")
		if got == "" {
			got = r.URL.Query().Get("access_token")
		}
		if !ready || token == "" || subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
			writeErr(w, 401, "unauthorized", "a valid data-plane token is required")
			return
		}
		r.Header.Del("authorization")
		// The app's host, and the Host it is shown instead, are the controller's to name, through the relay: a direct
		// caller's copy never reaches it.
		r.Header.Del("X-Odr-App-Host")
		r.Header.Del("X-Odr-App-Host-Mask")
		// The client's own escaping goes on to the guest unchanged.
		r.URL.Path = decoded
		r.URL.RawPath = rest
		h.guestProxy.ServeHTTP(w, r)
	})
}

// Run connects to the controller and serves until the context ends, reconnecting after failures.
func (h *Host) Run(ctx context.Context) error {
	h.instance, h.ip = instanceIdentity()
	go h.watchdog(ctx)
	go h.watchSpot(ctx)
	if h.cfg.Listen != "off" && h.cfg.Listen != "" {
		go func() {
			srv := &http.Server{Addr: h.cfg.Listen, Handler: h.Direct(), ReadHeaderTimeout: 10 * time.Second}
			if err := srv.ListenAndServe(); err != nil {
				log.Printf("direct listener: %v", err)
			}
		}()
	}
	backoff := 200 * time.Millisecond
	for ctx.Err() == nil {
		connected, err := h.session(ctx)
		if err != nil {
			log.Printf("controller session: %v", err)
		}
		if connected {
			backoff = 200 * time.Millisecond
		}
		h.mu.Lock()
		rebound := h.rebound
		h.rebound = false
		h.mu.Unlock()
		if rebound {
			continue
		}
		select {
		case <-ctx.Done():
		case <-time.After(backoff):
		}
		if backoff < 10*time.Second {
			backoff *= 2
		}
	}
	return ctx.Err()
}

// session is one controller connection.
func (h *Host) session(ctx context.Context) (bool, error) {
	h.mu.Lock()
	id, token := h.cfg.SandboxID, h.cfg.ConnectToken
	h.mu.Unlock()
	u := strings.TrimRight(h.cfg.Controller, "/") + "/v1/agent/connect?sandbox=" + url.QueryEscape(id)
	u = strings.Replace(strings.Replace(u, "https://", "wss://", 1), "http://", "ws://", 1)
	dctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	conn, _, err := websocket.Dial(dctx, u, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + token}},
	})
	cancel()
	if err != nil {
		return false, err
	}
	defer conn.CloseNow()
	conn.SetReadLimit(32 << 20)
	rl := newRelay(conn, h.mux, h.dialGuestWS)
	defer rl.closeAll()
	info := h.helloInfo()
	info["t"] = "hello"
	hello, _ := json.Marshal(info)
	if err := conn.Write(ctx, websocket.MessageText, hello); err != nil {
		return true, err
	}
	// Publish h.conn and read any queued Spot notice only after hello is written so spot_notice is never first on the wire.
	h.mu.Lock()
	h.conn = conn
	h.lastConn = time.Now()
	pendingSpot := h.spotNotice
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		if h.conn == conn {
			h.conn = nil
		}
		h.mu.Unlock()
	}()
	if pendingSpot != "" {
		h.sendSpotNotice(ctx, conn, pendingSpot)
	}
	sctx, scancel := context.WithCancel(ctx)
	defer scancel()
	go h.heartbeat(sctx, conn)
	for {
		typ, data, err := conn.Read(sctx)
		if err != nil {
			return true, err
		}
		h.mu.Lock()
		h.lastConn = time.Now()
		h.mu.Unlock()
		if typ == websocket.MessageBinary {
			rl.handleData(data)
			continue
		}
		var c tunnel.Control
		if json.Unmarshal(data, &c) != nil {
			continue
		}
		if rl.handleControl(c) {
			continue
		}
		switch c.T {
		case "terminate":
			h.powerOff("controller asked")
		case "rebind":
			// A warm machine was claimed: reconnect as the sandbox that took it.
			var rb struct {
				SandboxID string `json:"sandboxId"`
				Token     string `json:"token"`
			}
			if json.Unmarshal(data, &rb) == nil && rb.SandboxID != "" && rb.Token != "" {
				h.mu.Lock()
				h.cfg.SandboxID, h.cfg.ConnectToken = rb.SandboxID, rb.Token
				h.rebound = true
				h.mu.Unlock()
				log.Printf("rebound to %s", rb.SandboxID)
				return true, nil
			}
		}
	}
}

func (h *Host) helloInfo() map[string]any {
	h.mu.Lock()
	defer h.mu.Unlock()
	return map[string]any{
		"t":          "info",
		"sandboxId":  h.cfg.SandboxID,
		"instanceId": h.instance,
		"privateIp":  h.ip,
		"dataPort":   portOf(h.cfg.Listen),
		"version":    guest.Version,
		"prepared":   h.prepared != nil,
		"ready":      h.ready,
		"bootMs":     h.cfg.BootedAt,
		"agentUpMs":  time.Since(h.started).Milliseconds(),
		"timings":    h.timings,
		// ipRules says this agent applies a network policy's allowCidrs, denyCidrs and cidrStrict (issue 968): the
		// controller sends a policy with them only to an agent that says so, never one that would drop them.
		"ipRules": true,
	}
}

func portOf(listen string) int {
	_, p, err := net.SplitHostPort(listen)
	if err != nil {
		return 0
	}
	var n int
	fmt.Sscan(p, &n)
	return n
}

// heartbeat pings every 30 seconds (the controller's object answers "pong" without waking, which keeps the
// watchdog's lastConn fresh on an idle sandbox) and sends the guest's metrics every minute.
func (h *Host) heartbeat(ctx context.Context, conn *websocket.Conn) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for n := 1; ; n++ {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		wctx, wcancel := context.WithTimeout(ctx, 10*time.Second)
		err := conn.Write(wctx, websocket.MessageText, []byte(`{"t":"ping"}`))
		wcancel()
		if err != nil {
			return
		}
		if n%2 != 0 {
			continue
		}
		m := map[string]any{}
		h.mu.Lock()
		prepared := h.prepared != nil
		h.mu.Unlock()
		if prepared {
			cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			_ = h.guestCall(cctx, "GET", "/metrics", nil, &m)
			cancel()
		}
		b, _ := json.Marshal(map[string]any{"t": "metrics", "m": m})
		wctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err = conn.Write(wctx, websocket.MessageText, b)
		cancel()
		if err != nil {
			return
		}
	}
}

// watchdog powers the machine off at the deadline, or after a long time without the controller.
func (h *Host) watchdog(ctx context.Context) {
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if h.cfg.Deadline > 0 && time.Now().Unix() >= h.cfg.Deadline {
			h.powerOff("deadline reached")
		}
		h.mu.Lock()
		idle := time.Since(h.lastConn)
		h.mu.Unlock()
		if idle > time.Duration(h.cfg.DisconnectGraceSeconds)*time.Second {
			h.powerOff(fmt.Sprintf("no controller connection for %s", idle.Round(time.Second)))
		}
	}
}

func (h *Host) powerOff(reason string) {
	log.Printf("powering off: %s", reason)
	if h.cfg.NoShutdown {
		return
	}
	// The launch template sets shutdown behaviour to terminate, so this ends the machine and its disk.
	_ = exec.Command("shutdown", "-h", "now").Run()
}

func (h *Host) handleShutdown(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(204)
	go func() {
		time.Sleep(200 * time.Millisecond)
		h.powerOff("controller asked")
	}()
}

func (h *Host) handleStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, h.helloInfo())
}

// imds reads one instance metadata path with an IMDSv2 token.
func imds(path string) string {
	return imdsFrom("http://169.254.169.254", path)
}

var imdsClient = &http.Client{Timeout: 2 * time.Second}

func imdsFrom(baseURL, path string) string {
	base := strings.TrimRight(baseURL, "/")
	if base == "" {
		base = "http://169.254.169.254"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, base+"/latest/api/token", nil)
	if err != nil {
		return ""
	}
	req.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", "60")
	res, err := imdsClient.Do(req)
	if err != nil {
		return ""
	}
	tok, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
	res.Body.Close()
	if res.StatusCode != http.StatusOK || len(bytes.TrimSpace(tok)) == 0 {
		return ""
	}
	req, err = http.NewRequestWithContext(ctx, http.MethodGet, base+"/latest/meta-data/"+path, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("X-aws-ec2-metadata-token", strings.TrimSpace(string(tok)))
	res, err = imdsClient.Do(req)
	if err != nil {
		return ""
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return ""
	}
	b, _ := io.ReadAll(io.LimitReader(res.Body, 4096))
	return strings.TrimSpace(string(b))
}

func instanceIdentity() (string, string) {
	return imds("instance-id"), imds("local-ipv4")
}

func (h *Host) sendSpotNotice(ctx context.Context, conn *websocket.Conn, raw string) {
	if conn == nil {
		return
	}
	payload := map[string]any{"t": "spot_notice", "raw": raw}
	var parsed struct {
		Action string `json:"action"`
		Time   string `json:"time"`
	}
	if json.Unmarshal([]byte(raw), &parsed) == nil {
		if parsed.Action != "" {
			payload["action"] = parsed.Action
		}
		if parsed.Time != "" {
			payload["time"] = parsed.Time
		}
	}
	b, _ := json.Marshal(payload)
	wctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := conn.Write(wctx, websocket.MessageText, b); err != nil {
		log.Printf("spot notice send: %v", err)
	}
}

// TriggerSpotNotice records a Spot interruption notice and notifies the controller over the active WebSocket.
func (h *Host) TriggerSpotNotice(ctx context.Context, raw string) {
	h.mu.Lock()
	if h.spotNotice != "" {
		h.mu.Unlock()
		return
	}
	h.spotNotice = raw
	h.timings["spotInterruption"] = time.Now().Unix()
	conn := h.conn
	h.mu.Unlock()
	h.sendSpotNotice(ctx, conn, raw)
}

// watchSpot tells the controller about a Spot interruption notice (two minutes before the machine is reclaimed).
func (h *Host) watchSpot(ctx context.Context) {
	base := h.cfg.IMDSURL
	if base == "" && h.instance == "" {
		return
	}
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if a := imdsFrom(base, "spot/instance-action"); a != "" {
			log.Printf("spot interruption notice: %s", a)
			h.TriggerSpotNotice(ctx, a)
			return
		}
	}
}

// run runs a command and returns its trimmed output. A variable, so tests can record the commands a step runs.
var run = runCommand

func runCommand(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	err := cmd.Run()
	if err != nil {
		return out.String(), fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(errb.String()))
	}
	return strings.TrimSpace(out.String()), nil
}

var errNotPrepared = errors.New("the sandbox is not prepared yet")
