package secretproxy

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/blink-new/blinkvm/host/dnsfilter"
)

const (
	defaultMaxInFlightPerSandbox = 64
	// defaultMaxUpstreamInFlight caps the requests in flight to upstreams from one zone (one team's namespace on a host
	// shared by teams), and maxUpstreamHeaderBytes each answer's headers: one team's upstreams never fill the host
	// daemon's memory, and one team's slow requests never take another team's room.
	defaultMaxUpstreamInFlight = 256
	maxUpstreamHeaderBytes     = 256 << 10
	defaultBodyPeekTimeout     = 10 * time.Second
	maxProxyHeaderBytes        = 64 << 10
	maxDecompressLayers        = 2
	mitmEnqueueTimeout         = 5 * time.Second
)

// Options configures a host secret egress proxy Manager.
type Options struct {
	// Dialer resolves and dials upstream destinations safely; defaults to SafeDialer{}.
	Dialer SafeDialer
	// UpstreamTLSConfig, when non-nil (for tests), is cloned for proxy-to-upstream TLS connections.
	// ServerName is always set per request to the verified destination host.
	UpstreamTLSConfig *tls.Config
	// DNS, when non-nil, is coupled to sandbox policies so allowlist mode restricts DNS answers
	// to allowed domains.
	DNS *dnsfilter.Server
	// DNSLog, when non-nil, receives DNS decisions from DNS.
	DNSLog func(dnsfilter.Decision)
	// AuditSink, when non-nil, receives every secret injection and security refusal event.
	// When nil, events are logged as JSON through Logger (strictly without secret values).
	AuditSink func(AuditEvent)
	// Logger receives operational and default audit log lines; defaults to log.Printf.
	Logger func(format string, args ...any)
	// AllowedConnectPorts limits explicit HTTP CONNECT destination ports (defaults to {443}).
	// When Dialer.AllowPrivateDial is true and AllowedConnectPorts is empty, any valid port is permitted for tests.
	AllowedConnectPorts []int
	// MaxInFlightPerSandbox caps concurrent proxied HTTP/HTTPS requests per sandbox (defaults to 64).
	MaxInFlightPerSandbox int
	// MaxUpstreamInFlight caps the requests in flight to upstreams from one zone's sandboxes (defaults to 256).
	MaxUpstreamInFlight int
	// BodyPeekTimeout caps how long the proxy waits while buffering the initial body prefix (defaults to 10s).
	BodyPeekTimeout time.Duration
	// Now overrides the clock for tests.
	Now func() time.Time
}

// Manager owns per-sandbox secret egress policies, ephemeral CAs, AI token counters,
// and the transparent HTTPS/HTTP/CONNECT proxy handlers.
type Manager struct {
	// tunnels are each sandbox's raw passthrough tunnels (open mode, passthroughUnmatched): a policy that no longer
	// lets them through closes them (CloseTunnels).
	tunnelMu sync.Mutex
	tunnels  map[string]map[net.Conn]struct{}
	// active are each sandbox's proxied HTTP and HTTPS requests in flight: a policy that no longer allows a request's
	// destination ends it (EndDisallowed), a streamed response included. Guarded by tunnelMu.
	active map[string]map[*activeRequest]struct{}

	dialer SafeDialer
	// ipMu guards ipByID: each sandbox's IP rules (SetIPRules), read at every upstream dial. Apart from mu, so a dial
	// never waits on a policy change.
	ipMu                sync.RWMutex
	ipByID              map[string]*IPRules
	upstreamTLS         *tls.Config
	dns                 *dnsfilter.Server
	dnsLog              func(dnsfilter.Decision)
	auditSink           func(AuditEvent)
	logf                func(format string, args ...any)
	allowedConnectPorts map[int]bool
	maxInFlight         int
	upstreamCap         int
	upstreamMu          sync.Mutex
	upstreamByZone      map[string]chan struct{}
	bodyPeekTimeout     time.Duration
	now                 func() time.Time

	mu     sync.RWMutex
	byID   map[string]*sandboxState
	byAddr map[slotKey]string
	// zoneDNS holds each zone's filtering resolver (AddZone); the zone "" uses dns.
	zoneDNS map[string]*dnsfilter.Server

	mitmLn  *chanListener
	mitmSrv *http.Server

	closeOnce sync.Once
}

// slotKey names a sandbox's network slot: its address inside a zone. A zone is one network namespace whose sandboxes
// reach the proxy through listeners of that zone only (a team's on a host shared by teams; "" on a host with one
// owner), so a connection is never matched to a slot of another zone, even one with the same address.
type slotKey struct {
	zone string
	addr netip.Addr
}

type sandboxState struct {
	id          string
	zone        string
	slotAddr    netip.Addr
	policy      *compiledPolicy
	ca          *SandboxCA
	usage       *aiTracker
	sem         chan struct{}
	connSem     chan struct{}
	httpConnSem chan struct{}
}

func (s *sandboxState) key() slotKey { return slotKey{s.zone, s.slotAddr} }

func (s *sandboxState) tryAcquire() bool {
	select {
	case s.sem <- struct{}{}:
		return true
	default:
		return false
	}
}

func (s *sandboxState) release() { <-s.sem }

func (s *sandboxState) tryAcquireConn() bool {
	select {
	case s.connSem <- struct{}{}:
		return true
	default:
		return false
	}
}

func (s *sandboxState) releaseConn() { <-s.connSem }

func (s *sandboxState) tryAcquireHTTPConn() bool {
	select {
	case s.httpConnSem <- struct{}{}:
		return true
	default:
		return false
	}
}

func (s *sandboxState) releaseHTTPConn() { <-s.httpConnSem }

// SandboxSnapshot captures a sandbox's in-RAM proxy binding and policy so callers can roll back
// cleanly if applying host network rules fails after ApplyPolicy.
type SandboxSnapshot struct {
	existed  bool
	zone     string
	slotAddr netip.Addr
	policy   *compiledPolicy
	ca       *SandboxCA
}

type connMetaKey struct{}

type connMeta struct {
	sandboxID string
	// slot is the zone and client address the connection came from: it injects only while the sandbox is bound there.
	slot         slotKey
	sni          string
	sniIP        netip.Addr
	sniIsIP      bool
	connectHost  string
	expectedPort int
	isTLS        bool
}

// httpClientIPKey carries a plain-HTTP connection's slotKey: its zone (the listener's) and its client address.
type httpClientIPKey struct{}

// httpConnSandboxKey carries the sandbox a plain-HTTP connection was accepted for (connSandbox), so each request on
// it, a pipelined or keep-alive one included, is served only while its slot is still that sandbox's (issue 1288).
type httpConnSandboxKey struct{}

// connSandbox is the sandbox bound to a connection's slot when it was accepted: none (st nil) when no sandbox was.
type connSandbox struct {
	id string
	st *sandboxState
}

// NewManager creates a secret egress proxy manager ready to accept policies and serve listeners.
func NewManager(opts Options) *Manager {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	logf := opts.Logger
	if logf == nil {
		logf = log.Printf
	}
	connectPorts := map[int]bool{}
	if len(opts.AllowedConnectPorts) > 0 {
		for _, p := range opts.AllowedConnectPorts {
			connectPorts[p] = true
		}
	} else if !opts.Dialer.AllowPrivateDial {
		connectPorts[443] = true
	}

	maxInFlight := opts.MaxInFlightPerSandbox
	if maxInFlight <= 0 {
		maxInFlight = defaultMaxInFlightPerSandbox
	}
	peekTimeout := opts.BodyPeekTimeout
	if peekTimeout <= 0 {
		peekTimeout = defaultBodyPeekTimeout
	}

	m := &Manager{
		dialer:              opts.Dialer,
		upstreamTLS:         opts.UpstreamTLSConfig,
		dns:                 opts.DNS,
		dnsLog:              opts.DNSLog,
		auditSink:           opts.AuditSink,
		logf:                logf,
		allowedConnectPorts: connectPorts,
		maxInFlight:         maxInFlight,
		upstreamCap:         upstreamCap(opts.MaxUpstreamInFlight),
		upstreamByZone:      make(map[string]chan struct{}),
		bodyPeekTimeout:     peekTimeout,
		now:                 now,
		byID:                make(map[string]*sandboxState),
		byAddr:              make(map[slotKey]string),
		zoneDNS:             make(map[string]*dnsfilter.Server),
		mitmLn:              newChanListener(),
	}
	m.mitmSrv = &http.Server{
		Handler:           http.HandlerFunc(m.handleMITMHTTP),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    maxProxyHeaderBytes,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if mc, ok := c.(*mitmConn); ok {
				return context.WithValue(ctx, connMetaKey{}, mc.meta)
			}
			return ctx
		},
	}
	go func() {
		if err := m.mitmSrv.Serve(m.mitmLn); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			m.logf("secretproxy: internal MITM server stopped: %v", err)
		}
	}()
	return m
}

// Close shuts down the internal MITM HTTP server and destroys all ephemeral sandbox CAs in RAM.
func (m *Manager) Close() error {
	var err error
	m.closeOnce.Do(func() {
		m.mitmLn.Close()
		err = m.mitmSrv.Close()
		m.mitmLn.drain()
		m.mu.Lock()
		for id, st := range m.byID {
			if st.ca != nil {
				st.ca.Destroy()
			}
			if st.slotAddr.IsValid() {
				m.syncDNSLocked(st.zone, st.slotAddr, nil)
			}
			delete(m.byID, id)
		}
		m.byAddr = make(map[slotKey]string)
		m.mu.Unlock()
	})
	return err
}

// ApplyPolicy validates and atomically installs or updates a sandbox's secret policy in host RAM
// without restarting the VM. On the first call for sandboxID it generates a fresh per-sandbox
// ephemeral CA and returns its public certificate PEM with caCreated=true. Subsequent live updates
// preserve the sandbox's CA and cumulative AI token counters.
func (m *Manager) ApplyPolicy(sandboxID string, slotAddr netip.Addr, p Policy) (caCertPEM []byte, caCreated bool, err error) {
	return m.ApplyPolicyIn("", sandboxID, slotAddr, p)
}

// ApplyPolicyIn is ApplyPolicy for a slot in zone: only connections through zone's listeners (ServeHTTPIn,
// ServeHTTPSIn) and its resolver (AddZone) are matched to it.
func (m *Manager) ApplyPolicyIn(zone, sandboxID string, slotAddr netip.Addr, p Policy) (caCertPEM []byte, caCreated bool, err error) {
	if sandboxID == "" {
		return nil, false, errors.New("sandboxID is required")
	}
	if p.SandboxID == "" {
		p.SandboxID = sandboxID
	} else if p.SandboxID != sandboxID {
		return nil, false, fmt.Errorf("policy sandboxId %q does not match target sandbox %q", p.SandboxID, sandboxID)
	}
	cp, err := compilePolicy(p)
	if err != nil {
		return nil, false, err
	}
	if slotAddr.IsValid() {
		slotAddr = slotAddr.Unmap()
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	st := m.byID[sandboxID]
	if st == nil {
		st = m.newSandboxState(sandboxID)
		m.byID[sandboxID] = st
	}
	if st.ca == nil {
		ca, caErr := NewSandboxCA(sandboxID, m.now)
		if caErr != nil {
			if st.policy == nil {
				delete(m.byID, sandboxID)
			}
			return nil, false, caErr
		}
		st.ca = ca
		caCreated = true
	}

	if slotAddr.IsValid() && st.key() != (slotKey{zone, slotAddr}) {
		if st.slotAddr.IsValid() && m.byAddr[st.key()] == sandboxID {
			delete(m.byAddr, st.key())
			m.syncDNSLocked(st.zone, st.slotAddr, nil)
		}
		st.zone, st.slotAddr = zone, slotAddr
		m.byAddr[st.key()] = sandboxID
	}
	st.policy = cp
	if st.slotAddr.IsValid() && m.byAddr[st.key()] == sandboxID {
		m.syncDNSLocked(st.zone, st.slotAddr, cp)
	}
	return st.ca.CertPEM(), caCreated, nil
}

func (m *Manager) newSandboxState(sandboxID string) *sandboxState {
	return &sandboxState{
		id:          sandboxID,
		usage:       newAITracker(),
		sem:         make(chan struct{}, m.maxInFlight),
		connSem:     make(chan struct{}, m.maxInFlight*2),
		httpConnSem: make(chan struct{}, m.maxInFlight*2),
	}
}

// SnapshotSandbox returns the sandbox's current slot binding, compiled policy, and CA reference
// for rollback with RestoreSandbox.
func (m *Manager) SnapshotSandbox(sandboxID string) SandboxSnapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()
	st := m.byID[sandboxID]
	if st == nil {
		return SandboxSnapshot{}
	}
	return SandboxSnapshot{
		existed:  true,
		zone:     st.zone,
		slotAddr: st.slotAddr,
		policy:   st.policy,
		ca:       st.ca,
	}
}

// RestoreSandbox rolls sandboxID back to a snapshot captured before a failed slot-network update,
// destroying any newly created CA and restoring the previous byAddr and DNS filter entries.
func (m *Manager) RestoreSandbox(sandboxID string, snap SandboxSnapshot) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur := m.byID[sandboxID]
	if cur != nil {
		if cur.ca != nil && cur.ca != snap.ca {
			cur.ca.Destroy()
		}
		if cur.slotAddr.IsValid() && m.byAddr[cur.key()] == sandboxID {
			delete(m.byAddr, cur.key())
			m.syncDNSLocked(cur.zone, cur.slotAddr, nil)
		}
	}
	if !snap.existed {
		delete(m.byID, sandboxID)
		return
	}
	if cur == nil {
		cur = m.newSandboxState(sandboxID)
		m.byID[sandboxID] = cur
	}
	cur.zone, cur.slotAddr = snap.zone, snap.slotAddr
	cur.policy = snap.policy
	cur.ca = snap.ca
	if snap.slotAddr.IsValid() {
		m.byAddr[cur.key()] = sandboxID
		m.syncDNSLocked(cur.zone, cur.slotAddr, snap.policy)
	}
}

// BindSlot binds (or rebinds) sandboxID to slotAddr, for example when a sandbox wakes from local
// checkpoint into a new network slot. Reports whether sandboxID has an active policy.
func (m *Manager) BindSlot(sandboxID string, slotAddr netip.Addr) bool {
	return m.BindSlotIn("", sandboxID, slotAddr)
}

// BindSlotIn is BindSlot for a slot in zone (ApplyPolicyIn).
func (m *Manager) BindSlotIn(zone, sandboxID string, slotAddr netip.Addr) bool {
	if !slotAddr.IsValid() {
		return false
	}
	slotAddr = slotAddr.Unmap()
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.byID[sandboxID]
	if st == nil {
		return false
	}
	if st.slotAddr.IsValid() && st.key() != (slotKey{zone, slotAddr}) && m.byAddr[st.key()] == sandboxID {
		delete(m.byAddr, st.key())
		m.syncDNSLocked(st.zone, st.slotAddr, nil)
	}
	st.zone, st.slotAddr = zone, slotAddr
	m.byAddr[st.key()] = sandboxID
	if st.policy != nil {
		m.syncDNSLocked(zone, slotAddr, st.policy)
		return true
	}
	return false
}

// UnbindSlot detaches sandboxID's network slot mapping and DNS filter entry without discarding
// its in-RAM policy or usage counters (for example when moving to local).
func (m *Manager) UnbindSlot(sandboxID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.byID[sandboxID]
	if st == nil || !st.slotAddr.IsValid() {
		return
	}
	if m.byAddr[st.key()] == sandboxID {
		delete(m.byAddr, st.key())
		m.syncDNSLocked(st.zone, st.slotAddr, nil)
	}
	st.zone, st.slotAddr = "", netip.Addr{}
}

// RemovePolicy clears all secret rules for a running sandbox while keeping its usage history.
func (m *Manager) RemovePolicy(sandboxID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.byID[sandboxID]
	if st == nil {
		return
	}
	st.policy = nil
	if st.slotAddr.IsValid() && m.byAddr[st.key()] == sandboxID {
		m.syncDNSLocked(st.zone, st.slotAddr, nil)
	}
}

// RemoveSandbox tears down all state for sandboxID: wipes its policy, zeroes its ephemeral CA
// private key, removes its slot binding, and removes its DNS filter entry.
func (m *Manager) RemoveSandbox(sandboxID string) {
	// The IP rules go last, after the policy and binding (deferred calls run last-in, first-out): a dial that finds
	// no rules then also finds no sandbox, and is refused (ipCheckFor), never let through unchecked.
	defer m.SetIPRules(sandboxID, nil)
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.byID[sandboxID]
	if st == nil {
		return
	}
	delete(m.byID, sandboxID)
	if st.slotAddr.IsValid() {
		if m.byAddr[st.key()] == sandboxID {
			delete(m.byAddr, st.key())
			m.syncDNSLocked(st.zone, st.slotAddr, nil)
		}
	}
	if st.ca != nil {
		st.ca.Destroy()
		st.ca = nil
	}
	st.policy = nil
}

// BoundSlot reports the zone and address sandboxID's network slot is bound to, when it is bound.
func (m *Manager) BoundSlot(sandboxID string) (zone string, addr netip.Addr, ok bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	st := m.byID[sandboxID]
	if st == nil || !st.slotAddr.IsValid() || m.byAddr[st.key()] != sandboxID {
		return "", netip.Addr{}, false
	}
	return st.zone, st.slotAddr, true
}

// boundAt reports whether sandboxID is bound to slot now.
func (m *Manager) boundAt(sandboxID string, slot slotKey) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	st := m.byID[sandboxID]
	return st != nil && st.slotAddr.IsValid() && st.key() == slot && m.byAddr[slot] == sandboxID
}

// tryUpstream takes one of zone's upstream places, reporting false when the zone has none free.
func (m *Manager) tryUpstream(zone string) (func(), bool) {
	m.upstreamMu.Lock()
	sem := m.upstreamByZone[zone]
	if sem == nil {
		sem = make(chan struct{}, m.upstreamCap)
		m.upstreamByZone[zone] = sem
	}
	m.upstreamMu.Unlock()
	select {
	case sem <- struct{}{}:
		var once sync.Once
		return func() { once.Do(func() { <-sem }) }, true
	default:
		return nil, false
	}
}

func upstreamCap(n int) int {
	if n <= 0 {
		return defaultMaxUpstreamInFlight
	}
	return n
}

// temporaryAccept reports an accept error that passes: descriptors, buffers or memory run short, or a connection was
// aborted before it was taken.
func temporaryAccept(err error) bool {
	return errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) || errors.Is(err, syscall.ENOBUFS) ||
		errors.Is(err, syscall.ENOMEM) || errors.Is(err, syscall.ECONNABORTED)
}

// PolicySummary returns redacted metadata for sandboxID strictly without secret values.
func (m *Manager) PolicySummary(sandboxID string) (PolicySummary, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	st := m.byID[sandboxID]
	if st == nil || st.policy == nil {
		return PolicySummary{}, false
	}
	names := make([]string, 0, len(st.policy.rules))
	for _, r := range st.policy.rules {
		names = append(names, r.Name)
	}
	sum := PolicySummary{
		SandboxID: sandboxID,
		AIEnabled: st.policy.raw.AIEnabled,
		Mode:      st.policy.mode,
		RuleCount: len(st.policy.rules),
		RuleNames: names,
	}
	if st.ca != nil {
		sum.HasCA = true
		sum.CAFingerprint = st.ca.Fingerprint()
	}
	return sum, true
}

// HasCA reports whether an ephemeral CA has been generated for sandboxID.
func (m *Manager) HasCA(sandboxID string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	st := m.byID[sandboxID]
	return st != nil && st.ca != nil
}

// CACertPEM returns a copy of sandboxID's public CA certificate PEM (never private key material).
func (m *Manager) CACertPEM(sandboxID string) ([]byte, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	st := m.byID[sandboxID]
	if st == nil || st.ca == nil {
		return nil, false
	}
	return st.ca.CertPEM(), true
}

// IsAllowlist reports whether sandboxID currently runs in strict allowlist mode.
func (m *Manager) IsAllowlist(sandboxID string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	st := m.byID[sandboxID]
	return st != nil && st.policy != nil && st.policy.mode == ModeAllowlist
}

// HasPolicy reports whether sandboxID currently has an active secret policy.
func (m *Manager) HasPolicy(sandboxID string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	st := m.byID[sandboxID]
	return st != nil && st.policy != nil
}

// AIUsage returns a snapshot of sandboxID's AI-provider token accounting.
func (m *Manager) AIUsage(sandboxID string) (AIUsage, bool) {
	m.mu.RLock()
	st := m.byID[sandboxID]
	if st == nil {
		m.mu.RUnlock()
		return AIUsage{}, false
	}
	aiEnabled := st.policy != nil && st.policy.raw.AIEnabled
	tracker := st.usage
	m.mu.RUnlock()
	return tracker.snapshot(sandboxID, aiEnabled), true
}

func (m *Manager) lookupByAddr(zone string, addr netip.Addr) (string, *sandboxState, *compiledPolicy, *SandboxCA) {
	if !addr.IsValid() {
		return "", nil, nil, nil
	}
	addr = addr.Unmap()
	m.mu.RLock()
	defer m.mu.RUnlock()
	id, ok := m.byAddr[slotKey{zone, addr}]
	if !ok {
		return "", nil, nil, nil
	}
	st := m.byID[id]
	if st == nil {
		return "", nil, nil, nil
	}
	return id, st, st.policy, st.ca
}

func (m *Manager) lookupByID(id string) (*sandboxState, *compiledPolicy, *SandboxCA) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	st := m.byID[id]
	if st == nil {
		return nil, nil, nil
	}
	return st, st.policy, st.ca
}

func (m *Manager) emitAudit(ev AuditEvent) {
	if ev.TS.IsZero() {
		ev.TS = m.now().UTC()
	}
	if m.auditSink != nil {
		m.auditSink(ev)
		return
	}
	b, err := json.Marshal(ev)
	if err == nil {
		m.logf("secret_egress_audit %s", string(b))
	}
}

// ServeHTTPS accepts transparent HTTPS connections (DNAT from guest port 443) and terminates TLS
// with each sandbox's ephemeral CA. It runs until ln is closed.
func (m *Manager) ServeHTTPS(ln net.Listener) error { return m.ServeHTTPSIn("", ln) }

// ServeHTTPSIn is ServeHTTPS for zone's listener: its connections match only slots of zone.
func (m *Manager) ServeHTTPSIn(zone string, ln net.Listener) error {
	var delay time.Duration
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			// Out of descriptors or memory for a moment: wait and accept again, as net/http does.
			if temporaryAccept(err) {
				delay = min(max(2*delay, 5*time.Millisecond), time.Second)
				m.logf("secretproxy: accept: %v; again in %s", err, delay)
				time.Sleep(delay)
				continue
			}
			return err
		}
		delay = 0
		go m.serveTransparentTLS(zone, conn, 443)
	}
}

// ServeHTTP serves transparent plain-HTTP egress (port 80, never injects secrets) and explicit
// HTTP proxy CONNECT tunnels on ln.
func (m *Manager) ServeHTTP(ln net.Listener) error { return m.ServeHTTPIn("", ln) }

// ServeHTTPIn is ServeHTTP for zone's listener: its connections match only slots of zone.
func (m *Manager) ServeHTTPIn(zone string, ln net.Listener) error {
	srv := &http.Server{
		Handler:           http.HandlerFunc(m.handleHTTPProxy),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    maxProxyHeaderBytes,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			ctx = context.WithValue(ctx, httpClientIPKey{}, slotKey{zone, remoteAddrIP(c.RemoteAddr())})
			if pc, ok := c.(*permitConn); ok {
				ctx = context.WithValue(ctx, httpConnSandboxKey{}, connSandbox{id: pc.sbxID, st: pc.st})
			}
			return ctx
		},
	}
	err := srv.Serve(&sandboxConnListener{Listener: ln, mgr: m, zone: zone})
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

func (m *Manager) serveTransparentTLS(zone string, rawConn net.Conn, targetPort int) {
	clientIP := remoteAddrIP(rawConn.RemoteAddr())
	sbxID, st, cp, ca := m.lookupByAddr(zone, clientIP)
	if sbxID == "" || st == nil || cp == nil || ca == nil {
		_ = rawConn.Close()
		return
	}
	if !st.tryAcquireConn() {
		_ = rawConn.Close()
		return
	}

	// Optional passthrough for unmatched HTTPS destinations when explicitly enabled in open mode.
	if cp.raw.PassthroughUnmatched && cp.mode != ModeAllowlist {
		_ = rawConn.SetReadDeadline(time.Now().Add(10 * time.Second))
		br := bufio.NewReaderSize(rawConn, 16<<10)
		rawSNI := peekSNI(br)
		_ = rawConn.SetReadDeadline(time.Time{})
		bconn := &bufferedConn{Conn: rawConn, r: br}
		if rawSNI != "" {
			if host, ip, isIP, _, err := parseRequestHost(rawSNI, false, cp.allowIPs); err == nil {
				if !cp.matchesAnyRule(host, ip, isIP) {
					defer st.releaseConn()
					m.passthroughTCP(sbxID, bconn, host, strconv.Itoa(targetPort), cp.allowIPs)
					return
				}
			}
		}
		m.handleTLSConn(bconn, slotKey{zone, clientIP}, sbxID, "", targetPort, st.releaseConn)
		return
	}

	m.handleTLSConn(rawConn, slotKey{zone, clientIP}, sbxID, "", targetPort, st.releaseConn)
}

// activeRequest is a proxied request in flight: its verified destination and the cancel of its upstream context.
type activeRequest struct {
	host   string
	ip     netip.Addr
	isIP   bool
	cancel context.CancelFunc
}

// trackRequest registers a proxied request to host for sandboxID and returns the context its upstream call and
// response run under, ended when a newer policy no longer allows host; done unregisters it. The policy is read again
// after the request is registered, so a change made between the handler's own read and this one ends it too.
func (m *Manager) trackRequest(parent context.Context, sandboxID, host string, ip netip.Addr, isIP bool) (context.Context, func()) {
	ctx, cancel := context.WithCancel(parent)
	r := &activeRequest{host: host, ip: ip, isIP: isIP, cancel: cancel}
	m.tunnelMu.Lock()
	if m.active == nil {
		m.active = map[string]map[*activeRequest]struct{}{}
	}
	if m.active[sandboxID] == nil {
		m.active[sandboxID] = map[*activeRequest]struct{}{}
	}
	m.active[sandboxID][r] = struct{}{}
	m.tunnelMu.Unlock()
	if !m.allowedNow(sandboxID, r) {
		cancel()
	}
	return ctx, func() {
		m.tunnelMu.Lock()
		delete(m.active[sandboxID], r)
		if len(m.active[sandboxID]) == 0 {
			delete(m.active, sandboxID)
		}
		m.tunnelMu.Unlock()
		cancel()
	}
}

// allowedNow reports whether sandboxID's policy now lets a request to r's destination through: an allow-list that
// does not name it, or AI access turned off for an AI provider's host, does not. No policy at all (the proxy is out of
// the path) refuses nothing.
func (m *Manager) allowedNow(sandboxID string, r *activeRequest) bool {
	_, cp, _ := m.lookupByID(sandboxID)
	if cp == nil {
		return true
	}
	if cp.mode == ModeAllowlist && !cp.hostAllowedInAllowlist(r.host, r.ip, r.isIP) {
		return false
	}
	if !cp.raw.AIEnabled {
		if _, ok := cp.matchesAnyAIRule(r.host, r.ip, r.isIP); ok {
			return false
		}
	}
	return true
}

// EndDisallowed ends sandboxID's proxied requests in flight whose destination its policy now refuses: a narrower
// policy applies to a response still streaming, not only to new requests.
func (m *Manager) EndDisallowed(sandboxID string) int {
	m.tunnelMu.Lock()
	reqs := make([]*activeRequest, 0, len(m.active[sandboxID]))
	for r := range m.active[sandboxID] {
		reqs = append(reqs, r)
	}
	m.tunnelMu.Unlock()
	n := 0
	for _, r := range reqs {
		if !m.allowedNow(sandboxID, r) {
			r.cancel()
			n++
		}
	}
	return n
}

// CloseTunnels ends sandboxID's raw passthrough tunnels: a tighter policy (an allow-list, passthrough off) applies to
// them too, not only to new connections.
func (m *Manager) CloseTunnels(sandboxID string) {
	m.tunnelMu.Lock()
	conns := m.tunnels[sandboxID]
	delete(m.tunnels, sandboxID)
	m.tunnelMu.Unlock()
	for c := range conns {
		_ = c.Close()
	}
}

// SetIPRules holds sandbox sandboxID's IP rules (issue 968), which every upstream dial for it keeps to, so its HTTP and
// HTTPS reach no further than its own slot does; nil drops them. The host sets them before the sandbox's VM first
// runs, and RemoveSandbox drops them, after the sandbox's policy.
func (m *Manager) SetIPRules(sandboxID string, r *IPRules) {
	m.ipMu.Lock()
	defer m.ipMu.Unlock()
	if r == nil {
		delete(m.ipByID, sandboxID)
		return
	}
	if m.ipByID == nil {
		m.ipByID = map[string]*IPRules{}
	}
	m.ipByID[sandboxID] = r
}

// AdmitsDial says whether an upstream dial for sandbox sandboxID may reach addr under its IP rules and its policy now.
func (m *Manager) AdmitsDial(sandboxID string, addr netip.Addr) bool {
	_, cp, _ := m.lookupByID(sandboxID)
	return m.ipCheckFor(sandboxID, cp).admits(addr)
}

// ipCheckFor is a dial's IP rules for sandbox sbxID under policy cp. A sandbox with no rules is dialled unchecked
// only while the proxy still holds it: one removed meanwhile (a request held open across its end, whose policy was read
// before) gets none of its dials, as RemoveSandbox drops the sandbox before its rules.
func (m *Manager) ipCheckFor(sbxID string, cp *compiledPolicy) *ipCheck {
	m.ipMu.RLock()
	r := m.ipByID[sbxID]
	m.ipMu.RUnlock()
	if r == nil {
		m.mu.RLock()
		held := m.byID[sbxID] != nil
		m.mu.RUnlock()
		if held {
			return nil
		}
		return &ipCheck{rules: &IPRules{Strict: true}}
	}
	return &ipCheck{rules: r, named: cp != nil && cp.mode == ModeAllowlist}
}

func (m *Manager) passthroughTCP(sbxID string, client net.Conn, host, port string, allowIPs map[netip.Addr]bool) {
	defer client.Close()
	m.tunnelMu.Lock()
	// The sandbox's policy now, read under the lock CloseTunnels takes: a tunnel decided under an older, looser policy
	// that was replaced meanwhile is not opened; one registered before the replacement is closed by its CloseTunnels.
	_, cp, _ := m.lookupByID(sbxID)
	if cp == nil || !cp.raw.PassthroughUnmatched || cp.mode == ModeAllowlist {
		m.tunnelMu.Unlock()
		return
	}
	if m.tunnels == nil {
		m.tunnels = map[string]map[net.Conn]struct{}{}
	}
	if m.tunnels[sbxID] == nil {
		m.tunnels[sbxID] = map[net.Conn]struct{}{}
	}
	m.tunnels[sbxID][client] = struct{}{}
	m.tunnelMu.Unlock()
	defer func() {
		m.tunnelMu.Lock()
		delete(m.tunnels[sbxID], client)
		m.tunnelMu.Unlock()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	up, err := m.dialer.dialHostPort(ctx, host, port, allowIPs, m.ipCheckFor(sbxID, cp))
	cancel()
	if err != nil {
		return
	}
	defer up.Close()
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(up, client)
		if tc, ok := up.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
		close(done)
	}()
	_, _ = io.Copy(client, up)
	<-done
}

func (m *Manager) handleTLSConn(rawConn net.Conn, slot slotKey, sbxID, connectHost string, targetPort int, releaseConn func()) {
	transferred := false
	defer func() {
		if !transferred && releaseConn != nil {
			releaseConn()
		}
	}()
	var (
		verifiedSNI  string
		verifiedIP   netip.Addr
		verifiedIsIP bool
	)
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		// HTTP/1.1 on the guest-to-proxy leg prevents HTTP/2 connection coalescing and
		// :authority-vs-Host parser differentials.
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			st, cp, ca := m.lookupByID(sbxID)
			if st == nil || cp == nil || ca == nil {
				return nil, errors.New("sandbox policy not active")
			}
			if hello.ServerName == "" {
				m.emitAudit(AuditEvent{
					SandboxID: sbxID,
					Kind:      "egress",
					Action:    ActionBlockedHostMismatch,
				})
				return nil, errors.New("TLS SNI is required")
			}
			host, ip, isIP, _, err := parseRequestHost(hello.ServerName, false, cp.allowIPs)
			if err != nil {
				m.emitAudit(AuditEvent{
					SandboxID: sbxID,
					Host:      sanitizeAuditHost(hello.ServerName, cp),
					Kind:      "egress",
					Action:    ActionBlockedHostMismatch,
				})
				return nil, errors.New("invalid TLS SNI")
			}
			if connectHost != "" && host != connectHost {
				m.emitAudit(AuditEvent{
					SandboxID: sbxID,
					Host:      sanitizeAuditHost(host, cp),
					Kind:      "egress",
					Action:    ActionBlockedHostMismatch,
				})
				return nil, errors.New("TLS SNI does not match CONNECT authority")
			}
			// Enforce aiEnabled kill switch and allowlist mode before minting a leaf certificate.
			if !cp.raw.AIEnabled {
				if aiRule, ok := cp.matchesAnyAIRule(host, ip, isIP); ok {
					st.usage.recordBlocked(aiRule.Provider, m.now())
					m.emitAudit(AuditEvent{
						SandboxID: sbxID,
						Name:      aiRule.Name,
						Host:      sanitizeAuditHost(host, cp),
						Header:    aiRule.Header,
						Kind:      KindAIProvider,
						Provider:  aiRule.Provider,
						Action:    ActionBlockedAIDisabled,
					})
					return nil, errors.New("AI provider access is disabled for this sandbox")
				}
			}
			if cp.mode == ModeAllowlist && !cp.hostAllowedInAllowlist(host, ip, isIP) {
				m.emitAudit(AuditEvent{
					SandboxID: sbxID,
					Host:      sanitizeAuditHost(host, cp),
					Kind:      "egress",
					Action:    ActionBlockedDisallowedHost,
				})
				return nil, errors.New("destination host is not allowed by egress policy")
			}
			verifiedSNI, verifiedIP, verifiedIsIP = host, ip, isIP
			return ca.MintLeaf(host, ip, isIP)
		},
	}

	tlsConn := tls.Server(rawConn, tlsCfg)
	hsCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	err := tlsConn.HandshakeContext(hsCtx)
	cancel()
	if err != nil || verifiedSNI == "" {
		_ = tlsConn.Close()
		return
	}

	mc := &mitmConn{
		Conn:    tlsConn,
		onClose: releaseConn,
		meta: connMeta{
			sandboxID:    sbxID,
			slot:         slot,
			sni:          verifiedSNI,
			sniIP:        verifiedIP,
			sniIsIP:      verifiedIsIP,
			connectHost:  connectHost,
			expectedPort: targetPort,
			isTLS:        true,
		},
	}
	transferred = true
	if !m.mitmLn.enqueue(mc) {
		_ = mc.Close()
	}
}

func (m *Manager) handleMITMHTTP(w http.ResponseWriter, req *http.Request) {
	if req.Method == http.MethodConnect {
		writeProxyError(w, http.StatusMethodNotAllowed, "method_not_allowed", "CONNECT is not permitted inside a TLS proxy connection", true)
		return
	}
	meta, ok := req.Context().Value(connMetaKey{}).(connMeta)
	if !ok || meta.sandboxID == "" || !meta.isTLS || meta.sni == "" {
		writeProxyError(w, http.StatusForbidden, "forbidden", "missing verified TLS context", true)
		return
	}
	// Re-read the sandbox's live policy on every HTTP request so policy edits and aiEnabled flips
	// take effect immediately even on already-open keep-alive connections.
	st, cp, _ := m.lookupByID(meta.sandboxID)
	// A connection opened from a slot the sandbox has since left (an unbind, a wake elsewhere, another zone) injects
	// nothing: the sandbox's secrets go only to traffic from where it is bound now.
	if st == nil || cp == nil || !m.boundAt(meta.sandboxID, meta.slot) {
		writeProxyError(w, http.StatusForbidden, "policy_inactive", "sandbox egress policy is inactive", true)
		return
	}
	if !st.tryAcquire() {
		writeProxyError(w, http.StatusTooManyRequests, "too_many_requests", "too many concurrent egress requests for sandbox", false)
		return
	}
	defer st.release()
	// Taken before the body is read, so a request past the zone's room is answered at once and its connection closed.
	releaseUp, ok := m.tryUpstream(meta.slot.zone)
	if !ok {
		writeProxyError(w, http.StatusTooManyRequests, "too_many_requests", "too many concurrent egress requests from this team", true)
		return
	}
	defer releaseUp()

	reqHost, reqIP, reqIsIP, err := validateHTTPRequestTarget(req, "https", meta.expectedPort, cp.allowIPs)
	if err != nil {
		m.emitAudit(AuditEvent{
			SandboxID: meta.sandboxID,
			Host:      sanitizeAuditHost(req.Host, cp),
			Kind:      "egress",
			Action:    ActionBlockedHostMismatch,
		})
		writeProxyError(w, http.StatusForbidden, "invalid_host", "request host validation failed", true)
		return
	}
	auditHost := sanitizeAuditHost(reqHost, cp)

	// Non-negotiable invariant: TLS SNI, HTTP Host (and CONNECT authority) MUST agree identically.
	if reqHost != meta.sni || (meta.connectHost != "" && reqHost != meta.connectHost) {
		m.emitAudit(AuditEvent{
			SandboxID: meta.sandboxID,
			Host:      auditHost,
			Kind:      "egress",
			Action:    ActionBlockedHostMismatch,
		})
		writeProxyError(w, http.StatusForbidden, "host_sni_mismatch", "HTTP Host header does not match TLS SNI", true)
		return
	}

	// Peek up to maxBodyInspectBytes of the request body once with a bounded read deadline.
	bodyPreview, fullBody, bodyHasMore, bodyErr := peekRequestBody(w, req, maxBodyInspectBytes, m.bodyPeekTimeout)
	if bodyErr != nil {
		if isTimeoutErr(bodyErr) {
			writeProxyError(w, http.StatusRequestTimeout, "request_timeout", "timed out reading request body", true)
			return
		}
		writeProxyError(w, http.StatusBadRequest, "bad_request", "could not read request body", true)
		return
	}
	defer fullBody.Close()

	// Partition rules into rules matching this verified host vs all other rules.
	var matched, disallowed, allAIRules []compiledRule
	for _, cr := range cp.rules {
		if cr.Kind == KindAIProvider {
			allAIRules = append(allAIRules, cr)
		}
		if cr.matchesHost(reqHost, reqIP, reqIsIP) {
			matched = append(matched, cr)
		} else {
			disallowed = append(disallowed, cr)
		}
	}

	// AI-provider kill switch: block immediately with 403 when aiEnabled is false.
	if !cp.raw.AIEnabled {
		if aiRule, ok := cp.matchesAnyAIRule(reqHost, reqIP, reqIsIP); ok {
			st.usage.recordBlocked(aiRule.Provider, m.now())
			m.emitAudit(AuditEvent{
				SandboxID: meta.sandboxID,
				Name:      aiRule.Name,
				Host:      auditHost,
				Header:    aiRule.Header,
				Kind:      KindAIProvider,
				Provider:  aiRule.Provider,
				Action:    ActionBlockedAIDisabled,
			})
			writeProxyError(w, http.StatusForbidden, "ai_disabled", "AI provider access is disabled for this sandbox", true)
			return
		}
		if aiRule, leakedAI := detectExfiltration(req, bodyPreview, allAIRules); leakedAI {
			st.usage.recordBlocked(aiRule.Provider, m.now())
			m.emitAudit(AuditEvent{
				SandboxID: meta.sandboxID,
				Name:      aiRule.Name,
				Host:      auditHost,
				Header:    aiRule.Header,
				Kind:      KindAIProvider,
				Provider:  aiRule.Provider,
				Action:    ActionBlockedAIDisabled,
			})
			writeProxyError(w, http.StatusForbidden, "ai_disabled", "AI provider access is disabled for this sandbox", true)
			return
		}
	}

	// Allowlist enforcement: block hosts outside allowed domains/rules.
	if cp.mode == ModeAllowlist && !cp.hostAllowedInAllowlist(reqHost, reqIP, reqIsIP) {
		m.emitAudit(AuditEvent{
			SandboxID: meta.sandboxID,
			Host:      auditHost,
			Kind:      "egress",
			Action:    ActionBlockedDisallowedHost,
		})
		writeProxyError(w, http.StatusForbidden, "host_not_allowed", "destination host is not allowed by egress policy", true)
		return
	}

	// Exfiltration protection: if ANY disallowed rule's placeholder appears in headers, URL, or body,
	// never substitute the real value and reject immediately before dialing upstream.
	if offending, leaked := detectExfiltration(req, bodyPreview, disallowed); leaked {
		m.emitAudit(AuditEvent{
			SandboxID: meta.sandboxID,
			Name:      offending.Name,
			Host:      auditHost,
			Header:    offending.Header,
			Kind:      offending.Kind,
			Provider:  offending.Provider,
			Action:    ActionBlockedExfiltration,
		})
		writeProxyError(w, http.StatusForbidden, "secret_exfiltration_blocked", "secret placeholder is not allowed for this destination host", true)
		return
	}

	// Build outgoing upstream request.
	outURL := &url.URL{
		Scheme:   "https",
		Host:     formatAuthority(reqHost, reqIsIP, meta.expectedPort, 443),
		Path:     req.URL.Path,
		RawPath:  req.URL.RawPath,
		RawQuery: req.URL.RawQuery,
	}
	outHeaders := cloneForwardHeaders(req.Header)

	var injectedRules []compiledRule
	var aiRuleApplied bool
	var aiProvider string

	for _, cr := range matched {
		swapped, injectedHeader := applyRuleInjection(cr, outHeaders, outURL)
		if swapped {
			injectedRules = append(injectedRules, cr)
			m.emitAudit(AuditEvent{
				SandboxID: meta.sandboxID,
				Name:      cr.Name,
				Host:      auditHost,
				Header:    injectedHeader,
				Kind:      cr.Kind,
				Provider:  cr.Provider,
				Action:    ActionInjected,
			})
			if cr.Kind == KindAIProvider {
				aiRuleApplied = true
				if aiProvider == "" {
					aiProvider = cr.Provider
				}
			}
		}
	}

	// Strip Range whenever a secret is injected or the host matches a secret rule so a guest
	// cannot read an echoed secret one slice at a time across separate HTTP range requests
	// (including follow-up requests with a dummy header) to bypass streaming scrubbing.
	if len(injectedRules) > 0 || len(matched) > 0 {
		outHeaders.Del("Range")
	}

	// Remove client Accept-Encoding when parsing AI responses or scrubbing secrets so Go's
	// http.Transport negotiates compression with upstream and exposes plain bytes to the proxy.
	if len(injectedRules) > 0 || aiRuleApplied || len(cp.scrubNeedles) > 0 {
		outHeaders.Del("Accept-Encoding")
	}

	// Guard any unread streaming body beyond maxBodyInspectBytes against disallowed placeholders.
	var bodyToSend io.ReadCloser = fullBody
	if bodyHasMore && bodyToSend != nil && len(disallowed) > 0 {
		bodyToSend = newPlaceholderGuardReader(bodyToSend, disallowed, func(offending compiledRule) {
			m.emitAudit(AuditEvent{
				SandboxID: meta.sandboxID,
				Name:      offending.Name,
				Host:      auditHost,
				Header:    offending.Header,
				Kind:      offending.Kind,
				Provider:  offending.Provider,
				Action:    ActionBlockedExfiltration,
			})
		})
	}

	// The upstream call and its response end when a newer policy no longer allows this destination.
	upCtx, untrack := m.trackRequest(req.Context(), meta.sandboxID, reqHost, reqIP, reqIsIP)
	defer untrack()
	outReq, err := http.NewRequestWithContext(upCtx, req.Method, outURL.String(), bodyToSend)
	if err != nil {
		writeProxyError(w, http.StatusBadRequest, "bad_request", "could not construct upstream request", false)
		return
	}
	outReq.Header = outHeaders
	outReq.Host = outURL.Host
	if req.ContentLength >= 0 {
		outReq.ContentLength = req.ContentLength
	}

	resp, err := m.roundTrip(upCtx, outReq, reqHost, meta.expectedPort, cp.allowIPs, m.ipCheckFor(meta.sandboxID, cp))
	if err != nil {
		if errors.Is(err, errPlaceholderInStream) {
			writeProxyError(w, http.StatusForbidden, "secret_exfiltration_blocked", "secret placeholder is not allowed for this destination host", true)
			return
		}
		m.logf("secretproxy: sandbox=%s host=%s upstream error: %s", meta.sandboxID, auditHost, sanitizeUpstreamError(err, cp.scrubSet))
		writeProxyError(w, http.StatusBadGateway, "upstream_error", "upstream request failed", false)
		return
	}
	defer resp.Body.Close()

	// Redirect protection: if a secret was injected on this request, validate EVERY Location header
	// across all 3xx statuses before forwarding headers or body.
	if len(injectedRules) > 0 && isRedirectStatus(resp.StatusCode) {
		for _, loc := range resp.Header.Values("Location") {
			if !redirectAllowed(outURL, loc, meta.expectedPort, injectedRules, cp.allowIPs) {
				m.emitAudit(AuditEvent{
					SandboxID: meta.sandboxID,
					Name:      injectedRules[0].Name,
					Host:      auditHost,
					Header:    injectedRules[0].Header,
					Kind:      injectedRules[0].Kind,
					Provider:  injectedRules[0].Provider,
					Action:    ActionBlockedRedirect,
				})
				writeProxyError(w, http.StatusForbidden, "redirect_blocked", "redirect to disallowed host blocked", true)
				return
			}
		}
	}

	var respBody io.ReadCloser = resp.Body
	encodings := parseContentEncodings(resp.Header.Values("Content-Encoding"))
	hasBody := req.Method != http.MethodHead && resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotModified
	canScrub := len(encodings) == 0
	decompressed := false
	if len(encodings) > 0 && hasBody && (len(injectedRules) > 0 || len(matched) > 0 || aiRuleApplied || len(cp.scrubNeedles) > 0) {
		decoded, decErr := decodeResponseBody(respBody, encodings)
		if decErr != nil {
			if len(injectedRules) > 0 || len(matched) > 0 {
				writeProxyError(w, http.StatusBadGateway, "unsupported_content_encoding", "upstream returned unsupported content encoding", false)
				return
			}
		} else {
			respBody = decoded
			canScrub = true
			decompressed = true
		}
	}

	copyResponseHeaders(w.Header(), resp.Header)
	if decompressed {
		w.Header().Del("Content-Encoding")
		w.Header().Del("Content-Length")
	}
	scrubHeadersSet(w.Header(), cp.scrubSet)

	// Wrap scrubReader underneath usageTapReader so reflected secrets can never enter AIUsage.ByModel.
	if len(cp.scrubNeedles) > 0 && canScrub && hasBody {
		w.Header().Del("Content-Length")
		respBody = newScrubReaderSet(respBody, cp.scrubSet)
	}
	if aiRuleApplied {
		modelHint := cp.scrubSet.redactString(modelFromRequestPath(req.URL.Path))
		recordModel := resp.StatusCode >= 200 && resp.StatusCode < 300
		respBody = newUsageTapReader(respBody, resp.Header.Get("Content-Type"), aiProvider, modelHint, func(provider, model string, inTok, outTok int64) {
			st.usage.recordRequest(provider, model, inTok, outTok, recordModel, m.now())
		})
	}
	defer respBody.Close()

	w.WriteHeader(resp.StatusCode)
	streamCopy(w, respBody, shouldFlushEach(resp))
}

// handleHTTPProxy handles transparent plain HTTP (port 80) and explicit HTTP proxy CONNECT tunnels.
// Plaintext HTTP NEVER injects secrets and blocks any placeholder transmission.
func (m *Manager) handleHTTPProxy(w http.ResponseWriter, req *http.Request) {
	client, _ := req.Context().Value(httpClientIPKey{}).(slotKey)
	sbxID, st, cp, ca := m.lookupByAddr(client.zone, client.addr)
	// A connection serves only the sandbox it was accepted for: once its slot is another's (the sandbox ended, a new
	// one took the address), a request still on it, pipelined behind a slow one or kept alive, is refused, never served
	// under the new sandbox's policy (issue 1288).
	if pin, ok := req.Context().Value(httpConnSandboxKey{}).(connSandbox); ok && (pin.st == nil || pin.st != st || pin.id != sbxID) {
		writeProxyError(w, http.StatusForbidden, "policy_inactive", "sandbox egress policy is inactive", true)
		return
	}
	if sbxID == "" || st == nil || cp == nil || ca == nil {
		writeProxyError(w, http.StatusForbidden, "policy_inactive", "sandbox egress policy is inactive", true)
		return
	}

	if req.Method == http.MethodConnect {
		m.handleConnect(w, req, client, sbxID, st, cp)
		return
	}
	if !st.tryAcquire() {
		writeProxyError(w, http.StatusTooManyRequests, "too_many_requests", "too many concurrent egress requests for sandbox", false)
		return
	}
	defer st.release()
	releaseUp, ok := m.tryUpstream(client.zone)
	if !ok {
		writeProxyError(w, http.StatusTooManyRequests, "too_many_requests", "too many concurrent egress requests from this team", true)
		return
	}
	defer releaseUp()

	reqHost, reqIP, reqIsIP, err := validateHTTPRequestTarget(req, "http", 80, cp.allowIPs)
	if err != nil {
		m.emitAudit(AuditEvent{
			SandboxID: sbxID,
			Host:      sanitizeAuditHost(req.Host, cp),
			Kind:      "egress",
			Action:    ActionBlockedHostMismatch,
		})
		writeProxyError(w, http.StatusForbidden, "invalid_host", "request host validation failed", true)
		return
	}
	auditHost := sanitizeAuditHost(reqHost, cp)

	bodyPreview, fullBody, bodyHasMore, bodyErr := peekRequestBody(w, req, maxBodyInspectBytes, m.bodyPeekTimeout)
	if bodyErr != nil {
		if isTimeoutErr(bodyErr) {
			writeProxyError(w, http.StatusRequestTimeout, "request_timeout", "timed out reading request body", true)
			return
		}
		writeProxyError(w, http.StatusBadRequest, "bad_request", "could not read request body", true)
		return
	}
	defer fullBody.Close()

	// Never allow any secret placeholder to travel over plaintext HTTP, even to a host listed in rule.Hosts.
	if offending, leaked := detectExfiltration(req, bodyPreview, cp.rules); leaked {
		if offending.Kind == KindAIProvider && !cp.raw.AIEnabled {
			st.usage.recordBlocked(offending.Provider, m.now())
		}
		m.emitAudit(AuditEvent{
			SandboxID: sbxID,
			Name:      offending.Name,
			Host:      auditHost,
			Header:    offending.Header,
			Kind:      offending.Kind,
			Provider:  offending.Provider,
			Action:    ActionBlockedPlaintext,
		})
		writeProxyError(w, http.StatusForbidden, "plaintext_secret_blocked", "secrets and placeholders cannot be sent over plaintext HTTP", true)
		return
	}

	if !cp.raw.AIEnabled {
		if aiRule, ok := cp.matchesAnyAIRule(reqHost, reqIP, reqIsIP); ok {
			st.usage.recordBlocked(aiRule.Provider, m.now())
			m.emitAudit(AuditEvent{
				SandboxID: sbxID,
				Name:      aiRule.Name,
				Host:      auditHost,
				Header:    aiRule.Header,
				Kind:      KindAIProvider,
				Provider:  aiRule.Provider,
				Action:    ActionBlockedAIDisabled,
			})
			writeProxyError(w, http.StatusForbidden, "ai_disabled", "AI provider access is disabled for this sandbox", true)
			return
		}
	}

	if cp.mode == ModeAllowlist && !cp.hostAllowedInAllowlist(reqHost, reqIP, reqIsIP) {
		m.emitAudit(AuditEvent{
			SandboxID: sbxID,
			Host:      auditHost,
			Kind:      "egress",
			Action:    ActionBlockedDisallowedHost,
		})
		writeProxyError(w, http.StatusForbidden, "host_not_allowed", "destination host is not allowed by egress policy", true)
		return
	}

	targetPort := 80
	if _, _, _, p, pErr := parseRequestHost(req.Host, true, cp.allowIPs); pErr == nil && p != 0 {
		targetPort = p
	}
	outURL := &url.URL{
		Scheme:   "http",
		Host:     formatAuthority(reqHost, reqIsIP, targetPort, 80),
		Path:     req.URL.Path,
		RawPath:  req.URL.RawPath,
		RawQuery: req.URL.RawQuery,
	}
	outHeaders := cloneForwardHeaders(req.Header)

	var bodyToSend io.ReadCloser = fullBody
	if bodyHasMore && bodyToSend != nil && len(cp.rules) > 0 {
		bodyToSend = newPlaceholderGuardReader(bodyToSend, cp.rules, func(offending compiledRule) {
			m.emitAudit(AuditEvent{
				SandboxID: sbxID,
				Name:      offending.Name,
				Host:      auditHost,
				Header:    offending.Header,
				Kind:      offending.Kind,
				Provider:  offending.Provider,
				Action:    ActionBlockedPlaintext,
			})
		})
	}

	// The upstream call and its response end when a newer policy no longer allows this destination.
	upCtx, untrack := m.trackRequest(req.Context(), sbxID, reqHost, reqIP, reqIsIP)
	defer untrack()
	outReq, err := http.NewRequestWithContext(upCtx, req.Method, outURL.String(), bodyToSend)
	if err != nil {
		writeProxyError(w, http.StatusBadRequest, "bad_request", "could not construct upstream request", false)
		return
	}
	outReq.Header = outHeaders
	outReq.Host = outURL.Host
	if req.ContentLength >= 0 {
		outReq.ContentLength = req.ContentLength
	}

	resp, err := m.roundTrip(upCtx, outReq, reqHost, targetPort, cp.allowIPs, m.ipCheckFor(sbxID, cp))
	if err != nil {
		if errors.Is(err, errPlaceholderInStream) {
			writeProxyError(w, http.StatusForbidden, "plaintext_secret_blocked", "secrets and placeholders cannot be sent over plaintext HTTP", true)
			return
		}
		m.logf("secretproxy: sandbox=%s host=%s http upstream error: %s", sbxID, auditHost, sanitizeUpstreamError(err, cp.scrubSet))
		writeProxyError(w, http.StatusBadGateway, "upstream_error", "upstream request failed", false)
		return
	}
	defer resp.Body.Close()

	copyResponseHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	streamCopy(w, resp.Body, shouldFlushEach(resp))
}

func (m *Manager) handleConnect(w http.ResponseWriter, req *http.Request, client slotKey, sbxID string, st *sandboxState, cp *compiledPolicy) {
	if req.Host == "" || (req.URL != nil && req.URL.User != nil) {
		writeProxyError(w, http.StatusBadRequest, "invalid_host", "CONNECT requires host:port", true)
		return
	}
	if req.URL != nil && req.URL.Host != "" && !strings.EqualFold(req.URL.Host, req.Host) {
		writeProxyError(w, http.StatusForbidden, "invalid_host", "CONNECT authority mismatch", true)
		return
	}
	host, ip, isIP, port, err := parseRequestHost(req.Host, true, cp.allowIPs)
	if err != nil {
		m.emitAudit(AuditEvent{
			SandboxID: sbxID,
			Host:      sanitizeAuditHost(req.Host, cp),
			Kind:      "egress",
			Action:    ActionBlockedHostMismatch,
		})
		writeProxyError(w, http.StatusForbidden, "invalid_host", "invalid CONNECT target", true)
		return
	}
	auditHost := sanitizeAuditHost(host, cp)
	if port == 0 {
		port = 443
	}
	if len(m.allowedConnectPorts) > 0 && !m.allowedConnectPorts[port] {
		m.emitAudit(AuditEvent{
			SandboxID: sbxID,
			Host:      auditHost,
			Kind:      "egress",
			Action:    ActionBlockedDisallowedHost,
		})
		writeProxyError(w, http.StatusForbidden, "port_not_allowed", "CONNECT destination port is not allowed", true)
		return
	}

	if !cp.raw.AIEnabled {
		if aiRule, ok := cp.matchesAnyAIRule(host, ip, isIP); ok {
			st.usage.recordBlocked(aiRule.Provider, m.now())
			m.emitAudit(AuditEvent{
				SandboxID: sbxID,
				Name:      aiRule.Name,
				Host:      auditHost,
				Header:    aiRule.Header,
				Kind:      KindAIProvider,
				Provider:  aiRule.Provider,
				Action:    ActionBlockedAIDisabled,
			})
			writeProxyError(w, http.StatusForbidden, "ai_disabled", "AI provider access is disabled for this sandbox", true)
			return
		}
	}

	if cp.mode == ModeAllowlist && !cp.hostAllowedInAllowlist(host, ip, isIP) {
		m.emitAudit(AuditEvent{
			SandboxID: sbxID,
			Host:      auditHost,
			Kind:      "egress",
			Action:    ActionBlockedDisallowedHost,
		})
		writeProxyError(w, http.StatusForbidden, "host_not_allowed", "destination host is not allowed by egress policy", true)
		return
	}

	if !st.tryAcquireConn() {
		writeProxyError(w, http.StatusTooManyRequests, "too_many_requests", "too many concurrent CONNECT tunnels for sandbox", true)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		st.releaseConn()
		writeProxyError(w, http.StatusInternalServerError, "internal_error", "CONNECT hijacking unavailable", true)
		return
	}
	rawConn, rw, err := hj.Hijack()
	if err != nil {
		st.releaseConn()
		return
	}
	// Transfer accounting from the plain-HTTP listener semaphore to the CONNECT/MITM connection semaphore.
	if pc, ok := rawConn.(*permitConn); ok {
		pc.releasePermit()
		rawConn = pc.Conn
	}
	if _, err := rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		st.releaseConn()
		_ = rawConn.Close()
		return
	}
	if err := rw.Flush(); err != nil {
		st.releaseConn()
		_ = rawConn.Close()
		return
	}
	var tunnelConn net.Conn = rawConn
	if rw.Reader.Buffered() > 0 {
		tunnelConn = &bufferedConn{Conn: rawConn, r: rw.Reader}
	}

	if cp.raw.PassthroughUnmatched && cp.mode != ModeAllowlist && !cp.matchesAnyRule(host, ip, isIP) {
		go func() {
			defer st.releaseConn()
			m.passthroughTCP(sbxID, tunnelConn, host, strconv.Itoa(port), cp.allowIPs)
		}()
		return
	}
	go m.handleTLSConn(tunnelConn, client, sbxID, host, port, st.releaseConn)
}

func (m *Manager) roundTrip(ctx context.Context, outReq *http.Request, verifiedHost string, targetPort int, allowIPs map[netip.Addr]bool, ip *ipCheck) (*http.Response, error) {
	var tlsCfg *tls.Config
	if m.upstreamTLS != nil {
		tlsCfg = m.upstreamTLS.Clone()
	} else {
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	tlsCfg.ServerName = verifiedHost

	tr := &http.Transport{
		TLSClientConfig:        tlsCfg,
		DisableKeepAlives:      true, // isolated per-request upstream connection prevents cross-sandbox reuse
		ForceAttemptHTTP2:      false,
		ResponseHeaderTimeout:  60 * time.Second,
		TLSHandshakeTimeout:    15 * time.Second,
		MaxResponseHeaderBytes: maxUpstreamHeaderBytes,
		DialContext: func(dctx context.Context, network, _ string) (net.Conn, error) {
			conn, err := m.dialer.dialHostPort(dctx, verifiedHost, strconv.Itoa(targetPort), allowIPs, ip)
			if err == nil {
				setNoDelay(conn)
			}
			return conn, err
		},
	}
	return tr.RoundTrip(outReq)
}

// setNoDelay keeps Nagle off on an upstream TCP connection, so a small request or a streamed write leaves at once. Go
// turns it off on every TCP connection it makes; this holds for a dialer that wraps or replaces Go's.
func setNoDelay(c net.Conn) {
	if nd, ok := c.(interface{ SetNoDelay(bool) error }); ok {
		_ = nd.SetNoDelay(true)
	}
}

// applyRuleInjection injects or swaps the secret for a single rule whose Hosts already matched
// the verified SNI and HTTP Host. Placeholder matching is strictly exact (placeholder or
// prefix+placeholder) against the configured header (or Google/Gemini's ?key parameter); arbitrary
// substring replacement and arbitrary guest-chosen headers are never substituted.
func applyRuleInjection(cr compiledRule, headers http.Header, outURL *url.URL) (bool, string) {
	if cr.Placeholder != "" {
		// 1. If the configured target header matches placeholder (or prefix + placeholder) exactly, swap it.
		if cr.Header != "" {
			if vals := headers.Values(cr.Header); len(vals) > 0 {
				swapped := false
				newVals := make([]string, len(vals))
				for i, v := range vals {
					if v == cr.Placeholder || (cr.Prefix != "" && v == cr.Prefix+cr.Placeholder) {
						newVals[i] = cr.Prefix + cr.Value
						swapped = true
					} else {
						newVals[i] = v
					}
				}
				if swapped {
					headers[http.CanonicalHeaderKey(cr.Header)] = newVals
					return true, cr.Header
				}
			}
		}

		// 2. Google/Gemini query-parameter API key swap (?key=<placeholder>, exact value match only).
		if outURL != nil && outURL.RawQuery != "" && (cr.Provider == "google" || cr.Provider == "gemini") {
			if q, err := url.ParseQuery(outURL.RawQuery); err == nil {
				if vals, ok := q["key"]; ok {
					swapped := false
					for i, v := range vals {
						if v == cr.Placeholder {
							vals[i] = cr.Value
							swapped = true
						}
					}
					if swapped {
						q["key"] = vals
						outURL.RawQuery = q.Encode()
						return true, "query:key"
					}
				}
			}
		}

		// 3. Header-injection fallback: if the rule names a Header and the guest omitted it,
		// inject Prefix + Value directly.
		if cr.Header != "" && len(headers.Values(cr.Header)) == 0 {
			headers.Set(cr.Header, cr.Prefix+cr.Value)
			return true, cr.Header
		}
		return false, ""
	}

	// Pure header-injection rule (no placeholder configured).
	if cr.Header != "" {
		headers.Set(cr.Header, cr.Prefix+cr.Value)
		return true, cr.Header
	}
	return false, ""
}

// validateHTTPRequestTarget strictly parses and cross-checks scheme, Host, req.URL.Host,
// RequestURI authority, and Transfer-Encoding against HTTP smuggling attacks.
func validateHTTPRequestTarget(req *http.Request, expectedScheme string, expectedPort int, allowIPs map[netip.Addr]bool) (string, netip.Addr, bool, error) {
	if req.Host == "" {
		return "", netip.Addr{}, false, errors.New("missing Host header")
	}
	if len(req.Header.Values("Host")) > 0 {
		return "", netip.Addr{}, false, errors.New("duplicate Host header")
	}
	if req.URL == nil {
		return "", netip.Addr{}, false, errors.New("missing URL")
	}
	if req.URL.Scheme != "" && !strings.EqualFold(req.URL.Scheme, expectedScheme) {
		return "", netip.Addr{}, false, errors.New("unexpected URL scheme")
	}
	if req.URL.User != nil {
		return "", netip.Addr{}, false, errors.New("userinfo in URL rejected")
	}
	// Validate scheme and reject userinfo or backslashes in absolute-form RequestURI authorities.
	if raw := req.RequestURI; raw != "" {
		if sep := strings.Index(raw, "://"); sep >= 0 {
			prefix := raw[:sep]
			if !strings.ContainsAny(prefix, "/?#") {
				if !strings.EqualFold(prefix, expectedScheme) {
					return "", netip.Addr{}, false, errors.New("unexpected RequestURI scheme")
				}
				afterScheme := raw[sep+3:]
				authority := afterScheme
				if idx := strings.IndexAny(afterScheme, "/?#"); idx >= 0 {
					authority = afterScheme[:idx]
				}
				if strings.ContainsAny(authority, "@\\") {
					return "", netip.Addr{}, false, errors.New("smuggled authority in RequestURI")
				}
			}
		}
	}
	// Reject ambiguous Transfer-Encoding headers.
	if len(req.TransferEncoding) > 1 || (len(req.TransferEncoding) == 1 && !strings.EqualFold(req.TransferEncoding[0], "chunked")) {
		return "", netip.Addr{}, false, errors.New("unsupported Transfer-Encoding")
	}

	host, ip, isIP, port, err := parseRequestHost(req.Host, true, allowIPs)
	if err != nil {
		return "", netip.Addr{}, false, err
	}
	if port != 0 && expectedPort != 0 && port != expectedPort {
		return "", netip.Addr{}, false, errors.New("Host port mismatch")
	}
	if req.URL.Host != "" {
		uHost, _, _, uPort, uErr := parseRequestHost(req.URL.Host, true, allowIPs)
		if uErr != nil || uHost != host {
			return "", netip.Addr{}, false, errors.New("URL host does not match Host header")
		}
		if uPort != 0 && expectedPort != 0 && uPort != expectedPort {
			return "", netip.Addr{}, false, errors.New("URL port mismatch")
		}
	}
	return host, ip, isIP, nil
}

func isRedirectStatus(code int) bool {
	return code >= 300 && code <= 399
}

// redirectAllowed reports whether a 3xx Location from a secret-injected response stays on HTTPS
// at the expected port, without userinfo or leading triple-slash ambiguity, and points to a host
// permitted by EVERY rule that injected a secret.
func redirectAllowed(base *url.URL, rawLocation string, expectedPort int, injected []compiledRule, allowIPs map[netip.Addr]bool) bool {
	rawLocation = strings.TrimSpace(rawLocation)
	if rawLocation == "" || strings.HasPrefix(rawLocation, "///") || strings.Contains(rawLocation, "\\") {
		return false
	}
	for i := 0; i < len(rawLocation); i++ {
		if rawLocation[i] <= 0x20 || rawLocation[i] >= 0x7f {
			return false
		}
	}
	locURL, err := url.Parse(rawLocation)
	if err != nil {
		return false
	}
	resolved := base.ResolveReference(locURL)
	if resolved.User != nil {
		return false
	}
	if !strings.EqualFold(resolved.Scheme, "https") {
		return false
	}
	host, ip, isIP, port, err := parseRequestHost(resolved.Host, true, allowIPs)
	if err != nil {
		return false
	}
	wantPort := expectedPort
	if wantPort == 0 {
		wantPort = 443
	}
	if port != 0 && port != wantPort {
		return false
	}
	for _, cr := range injected {
		if !cr.matchesHost(host, ip, isIP) {
			return false
		}
	}
	return true
}

func sanitizeUpstreamError(err error, scrubSet *needleSet) string {
	return scrubSet.redactString(formatErrorWithoutQuery(err))
}

func formatErrorWithoutQuery(err error) string {
	if err == nil {
		return ""
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		safeURL := ue.URL
		if parsed, perr := url.Parse(ue.URL); perr == nil {
			parsed.RawQuery = ""
			parsed.Fragment = ""
			parsed.User = nil
			safeURL = parsed.String()
		} else if idx := strings.IndexAny(safeURL, "?#"); idx >= 0 {
			safeURL = safeURL[:idx]
		}
		return fmt.Sprintf("%s %q: %s", ue.Op, safeURL, formatErrorWithoutQuery(ue.Err))
	}
	return err.Error()
}

func parseContentEncodings(vals []string) []string {
	var out []string
	for _, v := range vals {
		for _, tok := range strings.Split(v, ",") {
			t := strings.ToLower(strings.TrimSpace(tok))
			if t == "" || t == "identity" {
				continue
			}
			out = append(out, t)
		}
	}
	return out
}

func decodeResponseBody(body io.ReadCloser, encodings []string) (io.ReadCloser, error) {
	if len(encodings) > maxDecompressLayers {
		return nil, errors.New("too many content-encoding layers")
	}
	// Pre-validate every encoding token before reading any bytes from body so unsupported
	// multi-layer headers (such as "br, gzip") fail cleanly without consuming leading bytes.
	for _, enc := range encodings {
		switch enc {
		case "gzip", "x-gzip", "deflate":
		default:
			return nil, fmt.Errorf("unsupported content-encoding %q", enc)
		}
	}
	cur := io.Reader(body)
	var decoders []io.Closer
	closeDecoders := func() {
		for i := len(decoders) - 1; i >= 0; i-- {
			_ = decoders[i].Close()
		}
	}
	for i := len(encodings) - 1; i >= 0; i-- {
		switch encodings[i] {
		case "gzip", "x-gzip":
			gr, err := gzip.NewReader(cur)
			if err != nil {
				closeDecoders()
				return nil, err
			}
			decoders = append(decoders, gr)
			cur = gr
		case "deflate":
			dr, err := decodeDeflate(cur)
			if err != nil {
				closeDecoders()
				return nil, err
			}
			decoders = append(decoders, dr)
			cur = dr
		default:
			closeDecoders()
			return nil, fmt.Errorf("unsupported content-encoding %q", encodings[i])
		}
	}
	closers := make([]io.Closer, 0, len(decoders)+1)
	closers = append(closers, body)
	closers = append(closers, decoders...)
	return &multiReadCloser{Reader: cur, closers: closers}, nil
}

func decodeDeflate(r io.Reader) (io.ReadCloser, error) {
	br := bufio.NewReader(r)
	hdr, err := br.Peek(2)
	if err == nil && (hdr[0]&0x0f) == 8 && (hdr[0]>>4) <= 7 && ((int(hdr[0])<<8|int(hdr[1]))%31) == 0 {
		return zlib.NewReader(br)
	}
	if err != nil && errors.Is(err, io.EOF) && len(hdr) == 0 {
		return io.NopCloser(bytes.NewReader(nil)), nil
	}
	return flate.NewReader(br), nil
}

type multiReadCloser struct {
	io.Reader
	closers []io.Closer
}

func (m *multiReadCloser) Close() error {
	var first error
	for i := len(m.closers) - 1; i >= 0; i-- {
		if err := m.closers[i].Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func isTimeoutErr(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func formatAuthority(host string, isIP bool, port, defaultPort int) string {
	h := host
	if isIP && strings.Contains(h, ":") {
		h = "[" + h + "]"
	}
	if port != 0 && port != defaultPort {
		return h + ":" + strconv.Itoa(port)
	}
	return h
}

func peekRequestBody(w http.ResponseWriter, req *http.Request, limit int64, timeout time.Duration) ([]byte, io.ReadCloser, bool, error) {
	if req.Body == nil || req.Body == http.NoBody {
		return nil, http.NoBody, false, nil
	}
	if w != nil && timeout > 0 {
		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(time.Now().Add(timeout))
		defer func() { _ = rc.SetReadDeadline(time.Time{}) }()
	}
	lr := io.LimitReader(req.Body, limit+1)
	b, err := io.ReadAll(lr)
	if err != nil {
		return nil, nil, false, err
	}
	if len(b) == 0 {
		_ = req.Body.Close()
		return nil, http.NoBody, false, nil
	}
	if int64(len(b)) <= limit {
		_ = req.Body.Close()
		return b, io.NopCloser(bytes.NewReader(b)), false, nil
	}
	// Body exceeded limit: return preview plus chained reader for the remainder.
	return b[:limit], struct {
		io.Reader
		io.Closer
	}{
		Reader: io.MultiReader(bytes.NewReader(b), req.Body),
		Closer: req.Body,
	}, true, nil
}

var hopByHopHeaders = map[string]bool{
	"Connection":          true,
	"Keep-Alive":          true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Proxy-Connection":    true,
	"Te":                  true,
	"Trailers":            true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
}

func cloneForwardHeaders(src http.Header) http.Header {
	dst := make(http.Header, len(src))
	connTokens := map[string]bool{}
	for _, v := range src.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if t := http.CanonicalHeaderKey(strings.TrimSpace(tok)); t != "" {
				connTokens[t] = true
			}
		}
	}
	for k, vals := range src {
		ck := http.CanonicalHeaderKey(k)
		if hopByHopHeaders[ck] || connTokens[ck] || ck == "Host" {
			continue
		}
		dst[ck] = append([]string(nil), vals...)
	}
	return dst
}

func copyResponseHeaders(dst, src http.Header) {
	for k, vals := range src {
		ck := http.CanonicalHeaderKey(k)
		if hopByHopHeaders[ck] {
			continue
		}
		dst[ck] = append([]string(nil), vals...)
	}
}

func shouldFlushEach(resp *http.Response) bool {
	if resp.ContentLength == -1 {
		return true
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	return strings.Contains(ct, "text/event-stream") ||
		strings.Contains(ct, "application/x-ndjson") ||
		strings.Contains(ct, "application/ndjson") ||
		strings.Contains(ct, "application/jsonl")
}

func streamCopy(w http.ResponseWriter, r io.Reader, flushEach bool) {
	fl, _ := w.(http.Flusher)
	if flushEach && fl != nil {
		fl.Flush()
	}
	buf := make([]byte, 32<<10)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			if flushEach && fl != nil {
				fl.Flush()
			}
		}
		if err != nil {
			return
		}
	}
}

func writeProxyError(w http.ResponseWriter, status int, code, message string, closeConn bool) {
	w.Header().Set("Content-Type", "application/json")
	if closeConn {
		w.Header().Set("Connection", "close")
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":   code,
		"message": message,
	})
}

func sanitizeAuditHost(raw string, cp *compiledPolicy) string {
	if cp != nil {
		if len(cp.scrubNeedles) > 0 {
			raw = cp.scrubSet.redactString(raw)
		}
		if len(cp.placeholders) > 0 {
			// One case-insensitive pass that never scans the markers it writes: a placeholder found inside the marker
			// cannot make the host name grow (issue 2167).
			raw = replaceNeedlesCaseInsensitive(raw, cp.placeholders, redactedMarker)
		}
	}
	if len(raw) > 253 {
		raw = raw[:253]
	}
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c >= 0x20 && c < 0x7f {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func remoteAddrIP(addr net.Addr) netip.Addr {
	if addr == nil {
		return netip.Addr{}
	}
	if ta, ok := addr.(*net.TCPAddr); ok {
		return ta.AddrPort().Addr().Unmap()
	}
	if ap, err := netip.ParseAddrPort(addr.String()); err == nil {
		return ap.Addr().Unmap()
	}
	if h, _, err := net.SplitHostPort(addr.String()); err == nil {
		if a, err := netip.ParseAddr(h); err == nil {
			return a.Unmap()
		}
	}
	return netip.Addr{}
}

// mitmConn wraps a terminated TLS connection with its verified sandbox and SNI metadata,
// releasing the sandbox's connection permit exactly once when the connection closes.
type mitmConn struct {
	net.Conn
	meta      connMeta
	onClose   func()
	closeOnce sync.Once
}

func (c *mitmConn) Close() error {
	err := c.Conn.Close()
	c.closeOnce.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}

// permitConn holds a per-sandbox listener connection permit until Close (or explicit permit
// release when hijacked into a CONNECT tunnel).
type permitConn struct {
	net.Conn
	onClose   func()
	closeOnce sync.Once
	// sbxID and st are the sandbox bound to the connection's slot when it was accepted (none: st nil).
	sbxID string
	st    *sandboxState
}

func (c *permitConn) releasePermit() {
	c.closeOnce.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
	})
}

func (c *permitConn) Close() error {
	err := c.Conn.Close()
	c.releasePermit()
	return err
}

// sandboxConnListener bounds persistent plain-HTTP connections per sandbox on ServeHTTP without
// disrupting http.Server's accept loop.
type sandboxConnListener struct {
	net.Listener
	mgr  *Manager
	zone string
}

func (l *sandboxConnListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		id, st, _, _ := l.mgr.lookupByAddr(l.zone, remoteAddrIP(c.RemoteAddr()))
		if st == nil {
			// No sandbox holds the slot: the connection serves none, even once one takes the slot.
			return &permitConn{Conn: c}, nil
		}
		if !st.tryAcquireHTTPConn() {
			_ = c.Close()
			continue
		}
		return &permitConn{Conn: c, onClose: st.releaseHTTPConn, sbxID: id, st: st}, nil
	}
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// chanListener feeds accepted/hijacked TLS connections into the internal MITM http.Server.
type chanListener struct {
	ch        chan net.Conn
	closed    chan struct{}
	closeOnce sync.Once
	addr      net.Addr
}

func newChanListener() *chanListener {
	return &chanListener{
		ch:     make(chan net.Conn, 64),
		closed: make(chan struct{}),
		addr:   &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443},
	}
}

func (l *chanListener) enqueue(c net.Conn) bool {
	select {
	case <-l.closed:
		return false
	default:
	}
	timer := time.NewTimer(mitmEnqueueTimeout)
	defer timer.Stop()
	select {
	case l.ch <- c:
		return true
	case <-l.closed:
		return false
	case <-timer.C:
		return false
	}
}

func (l *chanListener) drain() {
	for {
		select {
		case c := <-l.ch:
			_ = c.Close()
		default:
			return
		}
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.closeOnce.Do(func() { close(l.closed) })
	return nil
}

func (l *chanListener) Addr() net.Addr { return l.addr }

// peekSNI extracts the TLS ClientHello SNI without consuming bytes from br.
func peekSNI(br *bufio.Reader) string {
	hdr, err := br.Peek(5)
	if err != nil || hdr[0] != 0x16 {
		return ""
	}
	n := int(hdr[3])<<8 | int(hdr[4])
	if n <= 0 || n > (16<<10)-5 {
		return ""
	}
	b, err := br.Peek(5 + n)
	if err != nil {
		return ""
	}
	return parseClientHelloSNI(b[5:])
}

func parseClientHelloSNI(b []byte) string {
	if len(b) < 42 || b[0] != 0x01 {
		return ""
	}
	p := 38
	if p >= len(b) {
		return ""
	}
	p += 1 + int(b[p])
	if p+2 > len(b) {
		return ""
	}
	p += 2 + (int(b[p])<<8 | int(b[p+1]))
	if p >= len(b) {
		return ""
	}
	p += 1 + int(b[p])
	if p+2 > len(b) {
		return ""
	}
	end := p + 2 + (int(b[p])<<8 | int(b[p+1]))
	p += 2
	if end > len(b) {
		end = len(b)
	}
	for p+4 <= end {
		typ := int(b[p])<<8 | int(b[p+1])
		l := int(b[p+2])<<8 | int(b[p+3])
		p += 4
		if p+l > end {
			return ""
		}
		if typ == 0 && l >= 5 {
			q := p + 2
			for q+3 <= p+l {
				nameType := b[q]
				nl := int(b[q+1])<<8 | int(b[q+2])
				q += 3
				if q+nl > p+l {
					return ""
				}
				if nameType == 0 {
					return string(b[q : q+nl])
				}
				q += nl
			}
		}
		p += l
	}
	return ""
}
