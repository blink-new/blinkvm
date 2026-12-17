package sbx

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	neturl "net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/blink-new/blinkvm/host/internal/guestmux"
	"github.com/blink-new/blinkvm/host/internal/guestmux/fakeguest"
	"github.com/blink-new/blinkvm/host/internal/secretproxy"
)

type proxyFakeClone struct {
	fakeClone
	mu          sync.Mutex
	slotAddr    netip.Addr
	localDir    string
	proxyHTTP   netip.AddrPort
	proxyHTTPS  netip.AddrPort
	proxyStrict bool
	dnsAddr     netip.AddrPort
	setProxyErr error
	forgetErr   error
	installErr  error
	activateErr error
	toLocalErr  error
	installedCA [][]byte
	events      []string
	onInstallCA func()
	onDestroy   func()
	onToLocal   func()
	onAbortWake func()
}

func (c *proxyFakeClone) record(ev string) {
	c.mu.Lock()
	c.events = append(c.events, ev)
	c.mu.Unlock()
}

func (c *proxyFakeClone) Activate(ctx context.Context) error {
	c.record("activate")
	c.mu.Lock()
	err := c.activateErr
	c.mu.Unlock()
	if err != nil {
		return err
	}
	return c.fakeClone.Activate(ctx)
}

func (c *proxyFakeClone) Resume(ctx context.Context) error {
	c.record("resume")
	return c.fakeClone.Resume(ctx)
}

func (c *proxyFakeClone) Destroy() error {
	c.record("destroy")
	c.mu.Lock()
	fn := c.onDestroy
	c.mu.Unlock()
	if fn != nil {
		fn()
	}
	return c.fakeClone.Destroy()
}

func (c *proxyFakeClone) LocalDir() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.localDir
}

func (c *proxyFakeClone) ToLocal(_ context.Context, _ []byte) error {
	c.record("toLocal")
	c.mu.Lock()
	fn, err := c.onToLocal, c.toLocalErr
	c.mu.Unlock()
	if fn != nil {
		fn()
	}
	return err
}

func (c *proxyFakeClone) FromLocal(context.Context) error {
	c.record("fromLocal")
	return nil
}

func (c *proxyFakeClone) AbortWake() {
	c.record("abortWake")
	c.mu.Lock()
	fn := c.onAbortWake
	c.mu.Unlock()
	if fn != nil {
		fn()
	}
}

func (c *proxyFakeClone) SlotAddr() netip.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.slotAddr
}

func (c *proxyFakeClone) SetProxy(httpAddr, httpsAddr netip.AddrPort, strict bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if httpAddr.IsValid() || httpsAddr.IsValid() {
		c.events = append(c.events, "setProxy")
		if c.setProxyErr != nil {
			return c.setProxyErr
		}
	} else {
		c.events = append(c.events, "clearProxy")
	}
	c.proxyHTTP, c.proxyHTTPS, c.proxyStrict = httpAddr, httpsAddr, strict
	return nil
}

func (c *proxyFakeClone) ForgetConnections() error {
	c.record("forgetConnections")
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.forgetErr
}

func (c *proxyFakeClone) SetDNS(resolver netip.AddrPort) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dnsAddr = resolver
	return nil
}

func (c *proxyFakeClone) InstallCA(_ context.Context, certPEM []byte) error {
	c.record("installCA")
	c.mu.Lock()
	fn, ierr := c.onInstallCA, c.installErr
	c.mu.Unlock()
	if fn != nil {
		fn()
	}
	if ierr != nil {
		return ierr
	}
	if _, err := secretproxy.ValidatePublicCertPEM(certPEM); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.installedCA = append(c.installedCA, append([]byte(nil), certPEM...))
	return nil
}

type proxyFakeRuntime struct {
	fakeRuntime
	mu     sync.Mutex
	clones []*proxyFakeClone
}

func (r *proxyFakeRuntime) Restore(context.Context, string, string) (Clone, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	idx := len(r.clones)
	c := &proxyFakeClone{
		fakeClone: fakeClone{rt: &r.fakeRuntime},
		slotAddr:  netip.AddrFrom4([4]byte{10, 200, 0, byte(2 + idx*4)}),
	}
	r.clones = append(r.clones, c)
	return c, nil
}

func TestSecretPolicyAndAIUsageRoutesOnSandboxServer(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v, err := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), nil)
	if err != nil {
		t.Fatal(err)
	}
	rt := &proxyFakeRuntime{}
	m := New(rt, Options{Max: 4}, "h1")
	proxyMgr := secretproxy.NewManager(secretproxy.Options{})
	defer proxyMgr.Close()
	cfg := SecretProxyConfig{
		HTTPAddr:  netip.MustParseAddrPort("172.16.0.1:7080"),
		HTTPSAddr: netip.MustParseAddrPort("172.16.0.1:7443"),
		DNSAddr:   netip.MustParseAddrPort("172.16.0.1:7053"),
	}
	m.SetSecretProxy(proxyMgr, cfg)

	srv := (&Server{M: m, Tokens: v}).Handler()
	exp := time.Now().Add(4 * time.Minute).Unix()
	directTok := signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: exp, Carried: false})
	carriedTok := signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: exp, Carried: true})
	otherTok := signToken(priv, Claims{Team: "other", Session: "s2", Scope: "sandbox", Exp: exp, Carried: true})

	call := func(method, path, tok string, body any) *httptest.ResponseRecorder {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// Create sandbox.
	crRec := call("POST", "/v1/sandboxes", directTok, map[string]any{"template": "t2"})
	if crRec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", crRec.Code, crRec.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(crRec.Body.Bytes(), &created)

	const secretVal = "sk-REAL-TOP-SECRET-VALUE-999"
	pol := secretproxy.Policy{
		SandboxID: created.ID,
		AIEnabled: true,
		Mode:      secretproxy.ModeAllowlist,
		Rules: []secretproxy.Rule{{
			Name:        "openai",
			Placeholder: "blink_ph_openai",
			Value:       secretVal,
			Hosts:       []string{"api.openai.com"},
			Kind:        secretproxy.KindAIProvider,
			Provider:    "openai",
		}},
	}

	// Non-carried (direct client) token MUST be refused (403) when setting secret policy!
	refused := call("PUT", "/v1/sandboxes/"+created.ID+"/secret-policy", directTok, pol)
	if refused.Code != http.StatusForbidden {
		t.Fatalf("direct token PUT secret-policy = %d, want 403", refused.Code)
	}

	// Controller-carried token succeeds, installs ONLY public CA once, sets slot proxy+DNS, and NEVER echoes secretVal!
	okRec := call("PUT", "/v1/sandboxes/"+created.ID+"/secret-policy", carriedTok, pol)
	if okRec.Code != http.StatusOK {
		t.Fatalf("carried PUT secret-policy = %d %s", okRec.Code, okRec.Body.String())
	}
	if strings.Contains(okRec.Body.String(), secretVal) {
		t.Fatalf("PUT secret-policy response leaked secret value: %s", okRec.Body.String())
	}
	var sum secretproxy.PolicySummary
	if err := json.Unmarshal(okRec.Body.Bytes(), &sum); err != nil || !sum.HasCA || sum.RuleCount != 1 || !sum.AIEnabled {
		t.Fatalf("unexpected summary: %+v %v", sum, err)
	}

	clone := rt.clones[0]
	clone.mu.Lock()
	if len(clone.installedCA) != 1 || !clone.proxyStrict || clone.proxyHTTPS != cfg.HTTPSAddr || clone.dnsAddr != cfg.DNSAddr {
		t.Fatalf("slot/CA state after apply: CAs=%d strict=%v https=%v dns=%v", len(clone.installedCA), clone.proxyStrict, clone.proxyHTTPS, clone.dnsAddr)
	}
	clone.mu.Unlock()

	// Live update to open mode + aiEnabled=false does NOT re-install CA, updates slot strict=false & clears DNS!
	pol.Mode = secretproxy.ModeOpen
	pol.AIEnabled = false
	okRec2 := call("PUT", "/v1/sandboxes/"+created.ID+"/secret-policy", carriedTok, pol)
	if okRec2.Code != http.StatusOK {
		t.Fatalf("live update PUT secret-policy = %d %s", okRec2.Code, okRec2.Body.String())
	}
	clone.mu.Lock()
	if len(clone.installedCA) != 1 || clone.proxyStrict || clone.dnsAddr.IsValid() {
		t.Fatalf("slot/CA state after live update: CAs=%d strict=%v dns=%v", len(clone.installedCA), clone.proxyStrict, clone.dnsAddr)
	}
	clone.mu.Unlock()

	// Owner can query GET /v1/sandboxes/{id}/ai-usage and GET /v1/ai-usage; other team gets 404.
	uRec := call("GET", "/v1/sandboxes/"+created.ID+"/ai-usage", directTok, nil)
	if uRec.Code != http.StatusOK {
		t.Fatalf("GET ai-usage = %d %s", uRec.Code, uRec.Body.String())
	}
	var u secretproxy.AIUsage
	if err := json.Unmarshal(uRec.Body.Bytes(), &u); err != nil || u.SandboxID != created.ID || u.AIEnabled {
		t.Fatalf("unexpected ai-usage: %+v %v", u, err)
	}
	if otherRec := call("GET", "/v1/sandboxes/"+created.ID+"/ai-usage", otherTok, nil); otherRec.Code != http.StatusNotFound {
		t.Fatalf("other team GET ai-usage = %d, want 404", otherRec.Code)
	}

	listRec := call("GET", "/v1/ai-usage", directTok, nil)
	if listRec.Code != http.StatusOK || !strings.Contains(listRec.Body.String(), created.ID) {
		t.Fatalf("GET /v1/ai-usage = %d %s", listRec.Code, listRec.Body.String())
	}

	// DELETE secret-policy clears rules and resets slot proxy.
	delPol := call("DELETE", "/v1/sandboxes/"+created.ID+"/secret-policy", carriedTok, nil)
	if delPol.Code != http.StatusNoContent {
		t.Fatalf("DELETE secret-policy = %d %s", delPol.Code, delPol.Body.String())
	}
	if proxyMgr.HasPolicy(created.ID) {
		t.Fatal("policy still active after DELETE")
	}

	// Destroying the sandbox tears down its CA and state in proxyMgr.
	delSbx := call("DELETE", "/v1/sandboxes/"+created.ID, directTok, nil)
	if delSbx.Code != http.StatusNoContent {
		t.Fatalf("DELETE sandbox = %d", delSbx.Code)
	}
	if proxyMgr.HasCA(created.ID) {
		t.Fatal("CA survived sandbox destroy")
	}
}

func TestSecretProxyLifecycleOrderingRollbackAndPendingCA(t *testing.T) {
	rt := &proxyFakeRuntime{}
	m := New(rt, Options{Max: 8}, "h1")
	if m.HasSecretProxy() {
		t.Fatal("HasSecretProxy reported true before SetSecretProxy")
	}
	owner := Owner{Team: "acme", Session: "s1"}
	pol := secretproxy.Policy{
		AIEnabled: true,
		Mode:      secretproxy.ModeAllowlist,
		Rules: []secretproxy.Rule{{
			Name: "r1", Placeholder: "ph_1", Value: "sec_1", Hosts: []string{"api.example.com"}, Header: "Authorization",
		}},
	}
	if _, _, err := m.CreateWithSecretPolicy(context.Background(), owner, "t2", true, "", &pol); !errors.Is(err, ErrSecretProxyDisabled) {
		t.Fatalf("create with proxy disabled = %v, want ErrSecretProxyDisabled", err)
	}
	if rt.restored.Load() != 0 {
		t.Fatal("clone restored despite secret proxy disabled")
	}

	proxyMgr := secretproxy.NewManager(secretproxy.Options{})
	defer proxyMgr.Close()
	cfg := SecretProxyConfig{
		HTTPAddr:  netip.MustParseAddrPort("172.16.0.1:7080"),
		HTTPSAddr: netip.MustParseAddrPort("172.16.0.1:7443"),
		DNSAddr:   netip.MustParseAddrPort("172.16.0.1:7053"),
	}
	m.SetSecretProxy(proxyMgr, cfg)
	if !m.HasSecretProxy() {
		t.Fatal("HasSecretProxy reported false after SetSecretProxy")
	}

	// Mismatched secretPolicy.sandboxId rejected before restore.
	badPol := pol
	badPol.SandboxID = "h1-0000000000000002"
	if _, _, err := m.CreateWithSecretPolicy(context.Background(), owner, "t2", true, "h1-0000000000000001", &badPol); err == nil {
		t.Fatal("expected error for mismatched secretPolicy.sandboxId")
	}

	// CreateWithSecretPolicy must apply SetProxy strictly BEFORE Activate, and InstallCA after.
	cr, _, err := m.CreateWithSecretPolicy(context.Background(), owner, "t2", true, "", &pol)
	if err != nil {
		t.Fatalf("CreateWithSecretPolicy: %v", err)
	}
	c0 := rt.clones[0]
	c0.mu.Lock()
	ev := append([]string(nil), c0.events...)
	c0.mu.Unlock()
	pos := func(list []string, want string) int {
		for i, v := range list {
			if v == want {
				return i
			}
		}
		return -1
	}
	if pos(ev, "setProxy") < 0 || pos(ev, "activate") < 0 || pos(ev, "setProxy") > pos(ev, "activate") || pos(ev, "installCA") < pos(ev, "activate") {
		t.Fatalf("unexpected create event order: %v", ev)
	}

	// Destroy must remove secret proxy state strictly BEFORE clone.Destroy().
	hadCAAtDestroy := false
	c0.mu.Lock()
	c0.onDestroy = func() { hadCAAtDestroy = proxyMgr.HasCA(cr.ID) }
	c0.mu.Unlock()
	if err := m.Destroy(owner, cr.ID); err != nil {
		t.Fatal(err)
	}
	if hadCAAtDestroy {
		t.Fatal("secret proxy state was still present when clone.Destroy ran")
	}

	// ApplySecretPolicy rolls back policy & CA when SetProxy fails (and wraps as 5xx runtime error).
	cr2, err := m.Create(context.Background(), owner, "t2", true)
	if err != nil {
		t.Fatal(err)
	}
	c1 := rt.clones[1]
	c1.mu.Lock()
	c1.setProxyErr = errors.New("nft failed")
	c1.mu.Unlock()
	p2 := pol
	p2.SandboxID = cr2.ID
	_, err = m.ApplySecretPolicy(context.Background(), cr2.ID, p2)
	var rtErr *secretPolicyRuntimeError
	if !errors.As(err, &rtErr) || rtErr.status < 500 {
		t.Fatalf("expected 5xx secretPolicyRuntimeError, got %T %v", err, err)
	}
	if proxyMgr.HasPolicy(cr2.ID) || proxyMgr.HasCA(cr2.ID) {
		t.Fatal("ApplySecretPolicy did not roll back policy/CA after SetProxy failure")
	}

	// StateWarm skips InstallCA during ApplySecretPolicy and installs it on activate.
	c1.mu.Lock()
	c1.setProxyErr = nil
	c1.localDir = t.TempDir()
	c1.mu.Unlock()
	s1, err := m.getByID(cr2.ID)
	if err != nil {
		t.Fatal(err)
	}
	s1.mu.Lock()
	s1.idle.state = StateWarm
	s1.mu.Unlock()
	if _, err := m.ApplySecretPolicy(context.Background(), cr2.ID, p2); err != nil {
		t.Fatalf("ApplySecretPolicy while warm: %v", err)
	}
	c1.mu.Lock()
	warmCAs := len(c1.installedCA)
	c1.mu.Unlock()
	if warmCAs != 0 {
		t.Fatalf("InstallCA dialed paused StateWarm VM (%d calls)", warmCAs)
	}
	s1.mu.Lock()
	_, err = m.activate(context.Background(), s1, "test")
	s1.mu.Unlock()
	if err != nil {
		t.Fatalf("activate from warm: %v", err)
	}
	c1.mu.Lock()
	afterWarmCAs := len(c1.installedCA)
	c1.mu.Unlock()
	if afterWarmCAs != 1 {
		t.Fatalf("expected pending CA install after StateWarm activate, got %d", afterWarmCAs)
	}

	// rollbackToCheckpoint resets caInstalled = false and FromLocal binds SetProxy BEFORE Activate.
	s1.mu.Lock()
	m.rollbackToCheckpoint(s1, causeVMEnded, "test rollback")
	if s1.caInstalled {
		s1.mu.Unlock()
		t.Fatal("rollbackToCheckpoint did not clear caInstalled")
	}
	c1.mu.Lock()
	c1.events = nil
	c1.mu.Unlock()
	_, err = m.activate(context.Background(), s1, "wake")
	s1.mu.Unlock()
	if err != nil {
		t.Fatalf("activate from local: %v", err)
	}
	c1.mu.Lock()
	wakeEv := append([]string(nil), c1.events...)
	c1.mu.Unlock()
	if pos(wakeEv, "setProxy") < 0 || pos(wakeEv, "setProxy") > pos(wakeEv, "activate") || pos(wakeEv, "installCA") < pos(wakeEv, "activate") {
		t.Fatalf("unexpected wake event order: %v", wakeEv)
	}

	// Failed FromLocal SetProxy aborts the wake without calling Activate.
	s1.mu.Lock()
	s1.idle.state = StateLocal
	c1.mu.Lock()
	c1.events = nil
	c1.setProxyErr = errors.New("nft boom")
	c1.mu.Unlock()
	_, err = m.activate(context.Background(), s1, "wake-fail")
	s1.mu.Unlock()
	if err == nil {
		t.Fatal("expected wake to fail when SetProxy fails")
	}
	c1.mu.Lock()
	failEv := append([]string(nil), c1.events...)
	c1.setProxyErr = nil
	c1.mu.Unlock()
	if pos(failEv, "activate") >= 0 || pos(failEv, "abortWake") < 0 {
		t.Fatalf("wake did not fail closed before Activate: %v", failEv)
	}

	// ErrRanPausedAgain keeps slot bound in StateWarm; ErrWakeUncertain forces strict proxy & unbinds.
	s1.mu.Lock()
	s1.idle.state = StateLocal
	c1.mu.Lock()
	c1.activateErr = ErrRanPausedAgain
	c1.mu.Unlock()
	_, err = m.activate(context.Background(), s1, "wake-ran-paused")
	if !errors.Is(err, ErrRanPausedAgain) || s1.idle.state != StateWarm {
		s1.mu.Unlock()
		t.Fatalf("ErrRanPausedAgain state=%q err=%v", s1.idle.state, err)
	}
	s1.idle.state = StateLocal
	s1.idle.wakePending = ""
	c1.mu.Lock()
	c1.activateErr = ErrWakeUncertain
	c1.proxyStrict = false
	c1.mu.Unlock()
	_, err = m.activate(context.Background(), s1, "wake-uncertain")
	s1.mu.Unlock()
	if !errors.Is(err, ErrWakeUncertain) {
		t.Fatalf("expected ErrWakeUncertain, got %v", err)
	}
	c1.mu.Lock()
	fencedStrict := c1.proxyStrict
	c1.activateErr = nil
	c1.mu.Unlock()
	if !fencedStrict {
		t.Fatal("ErrWakeUncertain did not enforce strict proxy mode on slot")
	}

	// toLocalWithDisk unbinds secret proxy strictly before ToLocal and rebinds if ToLocal fails.
	s1.mu.Lock()
	s1.idle.wakePending = ""
	s1.idle.state = StateWarm
	proxyMgr.BindSlot(cr2.ID, c1.slotAddr)
	snapBound := proxyMgr.SnapshotSandbox(cr2.ID)
	s1.caInstalled = false
	var snapDuring secretproxy.SandboxSnapshot
	c1.mu.Lock()
	c1.toLocalErr = errors.New("disk full")
	c1.onToLocal = func() {
		c1.events = append(c1.events, "inToLocal")
		snapDuring = proxyMgr.SnapshotSandbox(cr2.ID)
	}
	c1.mu.Unlock()
	m.toLocal(context.Background(), s1)
	s1.mu.Unlock()
	if snapDuring == snapBound {
		t.Fatal("secret proxy slot remained bound when ToLocal ran")
	}
	if snapAfter := proxyMgr.SnapshotSandbox(cr2.ID); snapAfter != snapBound {
		t.Fatal("secret proxy slot was not rebound after failed ToLocal")
	}
	c1.mu.Lock()
	c1.toLocalErr = nil
	c1.onToLocal = nil
	c1.mu.Unlock()

	// Manager.Resume and leaseCheck both install pending CA when resuming a paused active sandbox.
	s1.mu.Lock()
	s1.idle.state = StateActive
	s1.paused = true
	s1.caInstalled = false
	c1.mu.Lock()
	beforeResumeCAs := len(c1.installedCA)
	c1.mu.Unlock()
	s1.mu.Unlock()
	if err := m.Resume(context.Background(), owner, cr2.ID); err != nil {
		t.Fatalf("Manager.Resume: %v", err)
	}
	c1.mu.Lock()
	afterResumeCAs := len(c1.installedCA)
	c1.mu.Unlock()
	if afterResumeCAs != beforeResumeCAs+1 {
		t.Fatalf("Manager.Resume did not install pending CA: before=%d after=%d", beforeResumeCAs, afterResumeCAs)
	}

	m.EnableLeases()
	s1.mu.Lock()
	s1.leaseUntil = m.clock().Add(time.Minute)
	s1.paused = true
	s1.leasePaused = true
	s1.caInstalled = false
	resumed, err := m.leaseCheck(context.Background(), s1)
	s1.mu.Unlock()
	if err != nil || !resumed {
		t.Fatalf("leaseCheck: resumed=%v err=%v", resumed, err)
	}
	c1.mu.Lock()
	afterLeaseCAs := len(c1.installedCA)
	c1.mu.Unlock()
	if afterLeaseCAs != afterResumeCAs+1 {
		t.Fatalf("leaseCheck did not install pending CA: before=%d after=%d", afterResumeCAs, afterLeaseCAs)
	}

	// If vmEpoch advances while InstallCA executes outside s.mu, caInstalled must remain false.
	s1.mu.Lock()
	s1.caInstalled = false
	s1.mu.Unlock()
	c1.mu.Lock()
	c1.onInstallCA = func() {
		s1.mu.Lock()
		s1.vmEpoch++
		s1.mu.Unlock()
	}
	c1.mu.Unlock()
	if _, err := m.ApplySecretPolicy(context.Background(), cr2.ID, p2); err != nil {
		t.Fatalf("ApplySecretPolicy with concurrent epoch bump: %v", err)
	}
	s1.mu.Lock()
	staleInstalled := s1.caInstalled
	s1.mu.Unlock()
	if staleInstalled {
		t.Fatal("ApplySecretPolicy set caInstalled=true after vmEpoch changed during InstallCA")
	}

	_ = m.Destroy(owner, cr2.ID)
}

func TestSecretPolicyRejectedDuringWakePendingAndRemovedBeforeMovedDestroy(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v, err := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), nil)
	if err != nil {
		t.Fatal(err)
	}
	rt := &proxyFakeRuntime{}
	m := New(rt, Options{Max: 4}, "h1")
	proxyMgr := secretproxy.NewManager(secretproxy.Options{})
	defer proxyMgr.Close()
	cfg := SecretProxyConfig{
		HTTPAddr:  netip.MustParseAddrPort("172.16.0.1:7080"),
		HTTPSAddr: netip.MustParseAddrPort("172.16.0.1:7443"),
		DNSAddr:   netip.MustParseAddrPort("172.16.0.1:7053"),
	}
	m.SetSecretProxy(proxyMgr, cfg)

	srv := (&Server{M: m, Tokens: v}).Handler()
	owner := Owner{Team: "acme", Session: "s1"}
	carriedTok := signToken(priv, Claims{Team: owner.Team, Session: owner.Session, Scope: "sandbox", Exp: time.Now().Add(4 * time.Minute).Unix(), Carried: true})

	pol := secretproxy.Policy{
		AIEnabled: true,
		Mode:      secretproxy.ModeAllowlist,
		Rules: []secretproxy.Rule{{
			Name:        "openai",
			Placeholder: "blink_ph_wake",
			Value:       "sk-real-wake-pending",
			Hosts:       []string{"api.openai.com"},
			Kind:        secretproxy.KindAIProvider,
			Provider:    "openai",
		}},
	}
	cr, _, err := m.CreateWithSecretPolicy(context.Background(), owner, "t2", false, "", &pol)
	if err != nil {
		t.Fatalf("CreateWithSecretPolicy: %v", err)
	}
	c := rt.clones[0]
	c.mu.Lock()
	c.localDir = t.TempDir()
	c.activateErr = ErrWakeUncertain
	c.proxyStrict = false
	c.mu.Unlock()

	s, err := m.getByID(cr.ID)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.idle.state = StateLocal
	_, err = m.activate(context.Background(), s, "wake-uncertain")
	s.mu.Unlock()
	if !errors.Is(err, ErrWakeUncertain) {
		t.Fatalf("activate err = %v, want ErrWakeUncertain", err)
	}
	c.mu.Lock()
	fenced := c.proxyStrict
	c.mu.Unlock()
	if !fenced {
		t.Fatal("ErrWakeUncertain did not fence slot strictproxy")
	}

	// Direct manager calls during wakePending must fail with ErrWakePending and preserve strict fencing.
	openPol := pol
	openPol.SandboxID = cr.ID
	openPol.Mode = secretproxy.ModeOpen
	if _, err := m.ApplySecretPolicy(context.Background(), cr.ID, openPol); !errors.Is(err, ErrWakePending) {
		t.Fatalf("ApplySecretPolicy during wakePending err = %v, want ErrWakePending", err)
	}
	if err := m.RemoveSecretPolicy(cr.ID); !errors.Is(err, ErrWakePending) {
		t.Fatalf("RemoveSecretPolicy during wakePending err = %v, want ErrWakePending", err)
	}
	c.mu.Lock()
	stillStrict := c.proxyStrict
	c.mu.Unlock()
	if !stillStrict || !proxyMgr.HasPolicy(cr.ID) {
		t.Fatalf("wakePending policy calls weakened fencing: strict=%v hasPolicy=%v", stillStrict, proxyMgr.HasPolicy(cr.ID))
	}

	// HTTP PUT and DELETE must return 503 Service Unavailable (not 400).
	body, _ := json.Marshal(openPol)
	putReq := httptest.NewRequest("PUT", "/v1/sandboxes/"+cr.ID+"/secret-policy", bytes.NewReader(body))
	putReq.Header.Set("Authorization", "Bearer "+carriedTok)
	putRec := httptest.NewRecorder()
	srv.ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("PUT /secret-policy during wakePending status = %d %s, want 503", putRec.Code, putRec.Body.String())
	}

	delReq := httptest.NewRequest("DELETE", "/v1/sandboxes/"+cr.ID+"/secret-policy", nil)
	delReq.Header.Set("Authorization", "Bearer "+carriedTok)
	delRec := httptest.NewRecorder()
	srv.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("DELETE /secret-policy during wakePending status = %d %s, want 503", delRec.Code, delRec.Body.String())
	}

	// Clearing wakePending and ending via Stop (endMoved) must remove secret proxy strictly before Destroy.
	s.mu.Lock()
	s.idle.wakePending = ""
	s.mu.Unlock()
	m.EnableLeases()
	var policyPresentAtDestroy bool
	c.mu.Lock()
	c.onDestroy = func() {
		policyPresentAtDestroy = proxyMgr.HasPolicy(cr.ID) || proxyMgr.HasCA(cr.ID)
	}
	c.mu.Unlock()
	m.Stop([]string{cr.ID}, map[string]int{cr.ID: 2})
	if policyPresentAtDestroy {
		t.Fatal("endMoved destroyed clone before removing secret proxy policy and CA")
	}
	if proxyMgr.HasPolicy(cr.ID) || proxyMgr.HasCA(cr.ID) {
		t.Fatal("secret proxy state remained after Stop/endMoved")
	}
}

type proxyMuxClone struct {
	proxyFakeClone
	root  string
	once  sync.Once
	mc    *guestmux.Client
	err   error
	guest *fakeguest.Guest
	onMux func()
}

func (c *proxyMuxClone) Mux(context.Context) (*guestmux.Client, error) {
	c.once.Do(func() {
		a, b := net.Pipe()
		c.guest = fakeguest.Serve(b, c.root)
		c.mc, c.err = guestmux.New(a)
	})
	c.mu.Lock()
	fn := c.onMux
	c.mu.Unlock()
	if fn != nil {
		fn()
	}
	return c.mc, c.err
}

type proxyMuxRuntime struct {
	fakeRuntime
	t      *testing.T
	mu     sync.Mutex
	clones []*proxyMuxClone
}

func (r *proxyMuxRuntime) Restore(context.Context, string, string) (Clone, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	idx := len(r.clones)
	c := &proxyMuxClone{
		proxyFakeClone: proxyFakeClone{
			fakeClone: fakeClone{rt: &r.fakeRuntime},
			slotAddr:  netip.AddrFrom4([4]byte{10, 200, 1, byte(2 + idx*4)}),
		},
		root: r.t.TempDir(),
	}
	r.clones = append(r.clones, c)
	return c, nil
}

func TestCreateEnvMergedIntoExecStreamBackgroundAndPTY(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v, err := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), nil)
	if err != nil {
		t.Fatal(err)
	}
	rt := &proxyMuxRuntime{t: t}
	m := New(rt, Options{Max: 8}, "h1")
	proxyMgr := secretproxy.NewManager(secretproxy.Options{})
	defer proxyMgr.Close()
	m.SetSecretProxy(proxyMgr, SecretProxyConfig{
		HTTPAddr:  netip.MustParseAddrPort("172.16.0.1:7080"),
		HTTPSAddr: netip.MustParseAddrPort("172.16.0.1:7443"),
		DNSAddr:   netip.MustParseAddrPort("172.16.0.1:7053"),
	})
	server := &Server{M: m, Tokens: v}
	srv := httptest.NewServer(server.Handler())
	defer srv.Close()

	exp := time.Now().Add(4 * time.Minute).Unix()
	carriedClient := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: exp, Carried: true})}
	directClient := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: exp, Carried: false})}

	const (
		placeholder = "blink_sec_openai_placeholder"
		realSecret  = "sk-REAL-SECRET-NEVER-IN-ENV"
	)
	code, sb := carriedClient.json("POST", "/v1/sandboxes", map[string]any{
		"template": "t2",
		"secretPolicy": secretproxy.Policy{
			AIEnabled: true,
			Mode:      secretproxy.ModeOpen,
			Rules: []secretproxy.Rule{{
				Name:        "OPENAI_API_KEY",
				Placeholder: placeholder,
				Value:       realSecret,
				Hosts:       []string{"api.openai.com"},
				Kind:        secretproxy.KindAIProvider,
				Provider:    "openai",
			}},
		},
		"env": map[string]string{
			"OPENAI_API_KEY":      placeholder,
			"APP_MODE":            "from-create",
			"SSL_CERT_FILE":       "/tmp/create-ca.crt",
			"NODE_EXTRA_CA_CERTS": "/tmp/create-node.crt",
		},
	})
	if code != http.StatusCreated {
		t.Fatalf("create with env + secretPolicy: %d %v", code, sb)
	}
	id := sb["id"].(string)
	base := "/v1/sandboxes/" + id

	// (a) Create-time env merged into foreground exec, streamed exec, background exec, and PTY;
	// (c) active CA trust env vars override create-time CA entries.
	code, ex := directClient.json("POST", base+"/exec", map[string]any{
		"cmd": `printf '%s|%s|%s|%s' "$OPENAI_API_KEY" "$APP_MODE" "$SSL_CERT_FILE" "$NODE_EXTRA_CA_CERTS"`,
	})
	wantDefault := placeholder + "|from-create|" + guestCABundlePath + "|" + guestEgressCAPath
	if code != http.StatusOK || ex["stdout"] != wantDefault {
		t.Fatalf("exec default env: %d got=%q want=%q", code, ex["stdout"], wantDefault)
	}
	if strings.Contains(fmt.Sprint(ex), realSecret) {
		t.Fatalf("exec output leaked real secret: %v", ex)
	}

	code, _, rawStream := directClient.do("POST", base+"/exec?stream=1", strings.NewReader(`{"cmd":"printf '%s|%s|%s|%s' \"$OPENAI_API_KEY\" \"$APP_MODE\" \"$CURL_CA_BUNDLE\" \"$DENO_CERT\""}`))
	if code != http.StatusOK {
		t.Fatalf("stream exec: %d %s", code, rawStream)
	}
	var streamOut string
	for _, ev := range events(t, rawStream) {
		if ev["type"] == "stdout" {
			streamOut += ev["data"].(string)
		}
	}
	if streamOut != wantDefault {
		t.Fatalf("stream default env: got=%q want=%q", streamOut, wantDefault)
	}

	code, bg := directClient.json("POST", base+"/exec", map[string]any{
		"cmd":        `printf '%s|%s|%s|%s' "$OPENAI_API_KEY" "$APP_MODE" "$REQUESTS_CA_BUNDLE" "$GIT_SSL_CAINFO"`,
		"background": true,
	})
	if code != http.StatusOK {
		t.Fatalf("background exec: %d %v", code, bg)
	}
	pid := strconv.Itoa(int(bg["pid"].(float64)))
	_, _, bgRaw := directClient.do("GET", base+"/processes/"+pid+"/output?from=0", nil)
	var bgOut string
	for _, ev := range events(t, bgRaw) {
		if ev["type"] == "stdout" {
			bgOut += ev["data"].(string)
		}
	}
	wantBG := placeholder + "|from-create|" + guestCABundlePath + "|" + guestCABundlePath
	if bgOut != wantBG {
		t.Fatalf("background default env: got=%q want=%q", bgOut, wantBG)
	}

	readPTY := func(query string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		wsURL := strings.Replace(srv.URL, "http", "ws", 1) + base + "/pty?" + query
		ws, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
			HTTPHeader: http.Header{"Authorization": {"Bearer " + directClient.tok}},
		})
		if err != nil {
			t.Fatalf("pty dial: %v", err)
		}
		defer ws.CloseNow()
		var out strings.Builder
		for {
			typ, b, err := ws.Read(ctx)
			if err != nil {
				break
			}
			if typ == websocket.MessageBinary {
				out.Write(b)
			}
		}
		return out.String()
	}

	ptyCmd := `printf '%s|%s|%s|%s' "$OPENAI_API_KEY" "$APP_MODE" "$SSL_CERT_FILE" "$TERM"`
	ptyOut := readPTY("cmd=" + neturl.QueryEscape(ptyCmd))
	wantPTY := placeholder + "|from-create|" + guestCABundlePath + "|xterm-256color"
	if ptyOut != wantPTY {
		t.Fatalf("pty default env: got=%q want=%q", ptyOut, wantPTY)
	}

	// (b) Explicit per-call env overrides create-time env; (c) active CA trust env vars override both.
	code, ex2 := directClient.json("POST", base+"/exec", map[string]any{
		"cmd": `printf '%s|%s|%s|%s|%s|%s|%s|%s|%s' "$OPENAI_API_KEY" "$APP_MODE" "$EXTRA" "$SSL_CERT_FILE" "$REQUESTS_CA_BUNDLE" "$CURL_CA_BUNDLE" "$GIT_SSL_CAINFO" "$NODE_EXTRA_CA_CERTS" "$DENO_CERT"`,
		"env": map[string]string{
			"APP_MODE":            "from-exec",
			"EXTRA":               "per-call",
			"SSL_CERT_FILE":       "/tmp/exec-ssl.crt",
			"REQUESTS_CA_BUNDLE":  "/tmp/exec-req.crt",
			"CURL_CA_BUNDLE":      "/tmp/exec-curl.crt",
			"GIT_SSL_CAINFO":      "/tmp/exec-git.crt",
			"NODE_EXTRA_CA_CERTS": "/tmp/exec-node.crt",
			"DENO_CERT":           "/tmp/exec-deno.crt",
		},
	})
	wantOverride := strings.Join([]string{
		placeholder, "from-exec", "per-call",
		guestCABundlePath, guestCABundlePath, guestCABundlePath, guestCABundlePath,
		guestEgressCAPath, guestEgressCAPath,
	}, "|")
	if code != http.StatusOK || ex2["stdout"] != wantOverride {
		t.Fatalf("exec override env: %d got=%q want=%q", code, ex2["stdout"], wantOverride)
	}

	code, bg2 := directClient.json("POST", base+"/exec", map[string]any{
		"cmd":        `printf '%s|%s|%s' "$OPENAI_API_KEY" "$APP_MODE" "$NODE_EXTRA_CA_CERTS"`,
		"background": true,
		"env": map[string]string{
			"APP_MODE":            "from-bg",
			"NODE_EXTRA_CA_CERTS": "/tmp/bg-node.crt",
		},
	})
	if code != http.StatusOK {
		t.Fatalf("background override exec: %d %v", code, bg2)
	}
	pid2 := strconv.Itoa(int(bg2["pid"].(float64)))
	_, _, bgRaw2 := directClient.do("GET", base+"/processes/"+pid2+"/output?from=0", nil)
	var bgOut2 string
	for _, ev := range events(t, bgRaw2) {
		if ev["type"] == "stdout" {
			bgOut2 += ev["data"].(string)
		}
	}
	if want := placeholder + "|from-bg|" + guestEgressCAPath; bgOut2 != want {
		t.Fatalf("background override env: got=%q want=%q", bgOut2, want)
	}

	ptyOverrideEnv, _ := json.Marshal(map[string]string{
		"APP_MODE":      "from-pty",
		"SSL_CERT_FILE": "/tmp/pty-ssl.crt",
	})
	ptyOut2 := readPTY("cmd=" + neturl.QueryEscape(ptyCmd) + "&env=" + neturl.QueryEscape(string(ptyOverrideEnv)))
	if want := placeholder + "|from-pty|" + guestCABundlePath + "|xterm-256color"; ptyOut2 != want {
		t.Fatalf("pty override env: got=%q want=%q", ptyOut2, want)
	}

	// Non-secret-proxy sandbox with create-time env keeps its values (no CA overlay).
	code, sbNoCA := directClient.json("POST", "/v1/sandboxes", map[string]any{
		"template": "t2",
		"env": map[string]string{
			"CUSTOM_VAR":    "hello",
			"SSL_CERT_FILE": "/custom/ca.pem",
		},
	})
	if code != http.StatusCreated {
		t.Fatalf("create without secretPolicy: %d %v", code, sbNoCA)
	}
	noCAID := sbNoCA["id"].(string)
	code, exNoCA := directClient.json("POST", "/v1/sandboxes/"+noCAID+"/exec", map[string]any{
		"cmd": `printf '%s|%s' "$CUSTOM_VAR" "$SSL_CERT_FILE"`,
	})
	if code != http.StatusOK || exNoCA["stdout"] != "hello|/custom/ca.pem" {
		t.Fatalf("exec without secretPolicy: %d got=%q", code, exNoCA["stdout"])
	}

	// (f) Empty, null, and omitted create-time env remain unchanged and never alias caller maps.
	acmeOwner := Owner{Team: "acme", Session: "s1"}
	for _, body := range []map[string]any{
		{"template": "t2"},
		{"template": "t2", "env": nil},
		{"template": "t2", "env": map[string]string{}},
	} {
		code, sbEmpty := directClient.json("POST", "/v1/sandboxes", body)
		if code != http.StatusCreated {
			t.Fatalf("create empty/null/omitted env: %d %v", code, sbEmpty)
		}
		emptyID := sbEmpty["id"].(string)
		if got, err := m.DefaultEnv(acmeOwner, emptyID); err != nil || got != nil {
			t.Fatalf("DefaultEnv(%s) = (%v, %v), want (nil, nil)", emptyID, got, err)
		}
		if got, err := server.mergeSandboxEnv(acmeOwner, emptyID, nil); err != nil || got != nil {
			t.Fatalf("mergeSandboxEnv(%s, nil) = (%v, %v), want (nil, nil)", emptyID, got, err)
		}
		emptyCaller := map[string]string{}
		got, err := server.mergeSandboxEnv(acmeOwner, emptyID, emptyCaller)
		if err != nil || got == nil || len(got) != 0 {
			t.Fatalf("mergeSandboxEnv(%s, {}) = (%v, %v), want empty non-nil map", emptyID, got, err)
		}
		got["MUTATED"] = "1"
		if len(emptyCaller) != 0 {
			t.Fatalf("mergeSandboxEnv(%s, {}) aliased caller map: %v", emptyID, emptyCaller)
		}
		code, exEmpty := directClient.json("POST", "/v1/sandboxes/"+emptyID+"/exec", map[string]any{
			"cmd": `printf '%s' "${BLINK_UNSET_ENV_CHECK:-unset}"`,
		})
		if code != http.StatusOK || exEmpty["stdout"] != "unset" {
			t.Fatalf("exec empty/null/omitted env: %d got=%q", code, exEmpty["stdout"])
		}
	}
	emptyCaller := map[string]string{}
	if got := mergeEnvMaps(nil, nil, false); got != nil {
		t.Fatalf("mergeEnvMaps(nil, nil, false) = %v, want nil", got)
	}
	clonedEmpty := mergeEnvMaps(nil, emptyCaller, false)
	if clonedEmpty == nil || len(clonedEmpty) != 0 {
		t.Fatalf("mergeEnvMaps(nil, {}, false) = %v, want empty non-nil map", clonedEmpty)
	}
	clonedEmpty["ALIAS_CHECK"] = "1"
	if len(emptyCaller) != 0 {
		t.Fatalf("mergeEnvMaps(nil, {}, false) aliased caller map: %v", emptyCaller)
	}
}

func TestCreateEnvValidationRejectsBadKeysNULAndOversizeWithoutEchoingValues(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v, err := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), nil)
	if err != nil {
		t.Fatal(err)
	}
	rt := &proxyFakeRuntime{}
	m := New(rt, Options{Max: 4}, "h1")
	srv := (&Server{M: m, Tokens: v}).Handler()
	tok := signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Add(4 * time.Minute).Unix()})

	postCreate := func(body map[string]any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		req := httptest.NewRequest("POST", "/v1/sandboxes", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	const canary = "SENSITIVE_CANARY_VALUE_987654"
	cases := []struct {
		name string
		env  map[string]string
	}{
		{name: "empty key", env: map[string]string{"": canary}},
		{name: "digit start", env: map[string]string{"1BAD_KEY": canary}},
		{name: "hyphen in key", env: map[string]string{"BAD-KEY": canary}},
		{name: "equals in key", env: map[string]string{"BAD=KEY": canary}},
		{name: "key too long", env: map[string]string{strings.Repeat("A", maxSandboxEnvKeyBytes+1): canary}},
		{name: "NUL in value", env: map[string]string{"GOOD_KEY": canary + "\x00tail"}},
		{name: "value too long", env: map[string]string{"GOOD_KEY": canary + strings.Repeat("x", maxSandboxEnvValueBytes)}},
	}

	tooMany := make(map[string]string, maxSandboxEnvVars+1)
	for i := 0; i <= maxSandboxEnvVars; i++ {
		tooMany[fmt.Sprintf("K_%d", i)] = canary
	}
	cases = append(cases, struct {
		name string
		env  map[string]string
	}{name: "too many entries", env: tooMany})

	cases = append(cases, struct {
		name string
		env  map[string]string
	}{
		name: "total bytes too large",
		env: map[string]string{
			"BIG_1": canary + strings.Repeat("a", 24<<10),
			"BIG_2": canary + strings.Repeat("b", 24<<10),
			"BIG_3": canary + strings.Repeat("c", 24<<10),
		},
	})

	for _, tc := range cases {
		rec := postCreate(map[string]any{"template": "t2", "env": tc.env})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: status = %d %s, want 400", tc.name, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), canary) {
			t.Fatalf("%s: 400 body echoed env value: %s", tc.name, rec.Body.String())
		}
		var errBody map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &errBody); err != nil || errBody["code"] != "invalid_env" {
			t.Fatalf("%s: unexpected error body: %s", tc.name, rec.Body.String())
		}
	}

	// Null env entry values (e.g. {"env": {"FOO": null}}) must return HTTP 400 invalid_env without echoing keys/values.
	nullRec := postCreate(map[string]any{
		"template": "t2",
		"env":      map[string]any{"FOO": nil, "OTHER": canary},
	})
	if nullRec.Code != http.StatusBadRequest {
		t.Fatalf("null env value: status = %d %s, want 400", nullRec.Code, nullRec.Body.String())
	}
	if strings.Contains(nullRec.Body.String(), "FOO") || strings.Contains(nullRec.Body.String(), canary) {
		t.Fatalf("null env value 400 body echoed key or value: %s", nullRec.Body.String())
	}
	var nullErrBody map[string]string
	if err := json.Unmarshal(nullRec.Body.Bytes(), &nullErrBody); err != nil || nullErrBody["code"] != "invalid_env" {
		t.Fatalf("null env value unexpected error body: %s", nullRec.Body.String())
	}

	// Non-UTF-8 value passed directly to Manager must fail with ErrInvalidEnv without echoing the value.
	badUTF8 := string([]byte{0xff, 0xfe}) + canary
	_, _, err = m.CreateWithOptions(context.Background(), Owner{Team: "acme", Session: "s1"}, "t2", true, CreateOptions{
		Env: map[string]string{"RAW_KEY": badUTF8},
	})
	if !errors.Is(err, ErrInvalidEnv) {
		t.Fatalf("non-UTF-8 env err = %v, want ErrInvalidEnv", err)
	}
	if strings.Contains(err.Error(), canary) {
		t.Fatalf("non-UTF-8 error echoed value: %v", err)
	}
	if rt.restored.Load() != 0 {
		t.Fatalf("restored %d clones despite invalid env", rt.restored.Load())
	}
}

func TestCreateEnvDefensiveCopyLifecycleAndNoRace(t *testing.T) {
	rt := &proxyFakeRuntime{}
	m := New(rt, Options{Max: 8}, "h1")
	proxyMgr := secretproxy.NewManager(secretproxy.Options{})
	defer proxyMgr.Close()
	m.SetSecretProxy(proxyMgr, SecretProxyConfig{
		HTTPAddr:  netip.MustParseAddrPort("172.16.0.1:7080"),
		HTTPSAddr: netip.MustParseAddrPort("172.16.0.1:7443"),
		DNSAddr:   netip.MustParseAddrPort("172.16.0.1:7053"),
	})
	server := &Server{M: m}
	owner := Owner{Team: "acme", Session: "s1"}

	callerEnv := map[string]string{"OPENAI_API_KEY": "blink_sec_init", "KEEP": "v1"}
	cr, _, err := m.CreateWithOptions(context.Background(), owner, "t2", true, CreateOptions{Env: callerEnv})
	if err != nil {
		t.Fatalf("CreateWithOptions: %v", err)
	}

	// Mutating caller's map after create must not mutate stored sandbox env.
	callerEnv["OPENAI_API_KEY"] = "mutated-after-create"
	callerEnv["INJECTED"] = "bad"
	got, err := m.DefaultEnv(owner, cr.ID)
	if err != nil || got["OPENAI_API_KEY"] != "blink_sec_init" || got["KEEP"] != "v1" || got["INJECTED"] != "" {
		t.Fatalf("stored env aliased caller map: (%v, %v)", got, err)
	}

	// Wrong owner and missing sandbox must fail with ErrNotFound.
	if gotWrong, err := m.DefaultEnv(Owner{Team: "other", Session: "s1"}, cr.ID); gotWrong != nil || !errors.Is(err, ErrNotFound) {
		t.Fatalf("DefaultEnv wrong team = (%v, %v), want (nil, ErrNotFound)", gotWrong, err)
	}
	if gotWrongSess, err := m.DefaultEnv(Owner{Team: "acme", Session: "other"}, cr.ID); gotWrongSess != nil || !errors.Is(err, ErrNotFound) {
		t.Fatalf("DefaultEnv wrong session = (%v, %v), want (nil, ErrNotFound)", gotWrongSess, err)
	}
	if gotMissing, err := m.DefaultEnv(owner, "h1-0000000000000000"); gotMissing != nil || !errors.Is(err, ErrNotFound) {
		t.Fatalf("DefaultEnv missing = (%v, %v), want (nil, ErrNotFound)", gotMissing, err)
	}

	// Mutating DefaultEnv return value must not mutate stored sandbox env.
	got["KEEP"] = "corrupted"
	if again, err := m.DefaultEnv(owner, cr.ID); err != nil || again["KEEP"] != "v1" {
		t.Fatalf("DefaultEnv returned aliased map: (%v, %v)", again, err)
	}

	// Default env survives Pause/Resume and in-process toLocal/fromLocal.
	if err := m.Pause(context.Background(), owner, cr.ID); err != nil {
		t.Fatalf("Pause: %v", err)
	}
	if err := m.Resume(context.Background(), owner, cr.ID); err != nil {
		t.Fatalf("Resume: %v", err)
	}
	c0 := rt.clones[0]
	c0.mu.Lock()
	c0.localDir = t.TempDir()
	c0.mu.Unlock()
	s0, err := m.getByID(cr.ID)
	if err != nil {
		t.Fatal(err)
	}
	s0.mu.Lock()
	s0.idle.state = StateWarm
	m.toLocal(context.Background(), s0)
	if s0.idle.state != StateLocal {
		s0.mu.Unlock()
		t.Fatalf("expected StateLocal after toLocal, got %q", s0.idle.state)
	}
	_, err = m.activate(context.Background(), s0, "wake")
	s0.mu.Unlock()
	if err != nil {
		t.Fatalf("activate from local: %v", err)
	}
	if afterWake, err := m.DefaultEnv(owner, cr.ID); err != nil || afterWake["OPENAI_API_KEY"] != "blink_sec_init" || afterWake["KEEP"] != "v1" {
		t.Fatalf("DefaultEnv lost across pause/local/wake: (%v, %v)", afterWake, err)
	}

	// DefaultEnv fails with ErrNotFound when s.gone is set and ErrStopping when m.stopping is set.
	s0.mu.Lock()
	s0.gone = true
	s0.mu.Unlock()
	if gotGone, err := m.DefaultEnv(owner, cr.ID); gotGone != nil || !errors.Is(err, ErrNotFound) {
		t.Fatalf("DefaultEnv while s.gone = (%v, %v), want (nil, ErrNotFound)", gotGone, err)
	}
	s0.mu.Lock()
	s0.gone = false
	s0.mu.Unlock()

	m.mu.Lock()
	m.stopping = true
	m.mu.Unlock()
	if gotStop, err := m.DefaultEnv(owner, cr.ID); gotStop != nil || !errors.Is(err, ErrStopping) {
		t.Fatalf("DefaultEnv while m.stopping = (%v, %v), want (nil, ErrStopping)", gotStop, err)
	}
	m.mu.Lock()
	m.stopping = false
	m.mu.Unlock()

	// Concurrent mergeSandboxEnv, DefaultEnv, ApplySecretPolicy, and Destroy must not race or alias.
	pol := secretproxy.Policy{
		SandboxID: cr.ID,
		AIEnabled: true,
		Mode:      secretproxy.ModeOpen,
		Rules: []secretproxy.Rule{{
			Name:        "OPENAI_API_KEY",
			Placeholder: "blink_sec_init",
			Value:       "sk-race-secret",
			Hosts:       []string{"api.openai.com"},
			Kind:        secretproxy.KindAIProvider,
			Provider:    "openai",
		}},
	}
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			for j := 0; j < 25; j++ {
				perCall := map[string]string{"CALL": strconv.Itoa(idx), "SSL_CERT_FILE": "/tmp/caller.crt"}
				merged, _ := server.mergeSandboxEnv(owner, cr.ID, perCall)
				if merged != nil {
					merged["CALL"] = "mutated"
				}
				if perCall["CALL"] != strconv.Itoa(idx) || perCall["SSL_CERT_FILE"] != "/tmp/caller.crt" {
					t.Errorf("mergeSandboxEnv mutated caller map: %v", perCall)
				}
				if d, _ := m.DefaultEnv(owner, cr.ID); d != nil {
					d["KEEP"] = "mutated"
				}
			}
		}(i)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		_, _ = m.ApplySecretPolicy(context.Background(), cr.ID, pol)
		_ = m.Destroy(owner, cr.ID)
	}()
	close(start)
	wg.Wait()

	if afterDestroy, err := m.DefaultEnv(owner, cr.ID); afterDestroy != nil || !errors.Is(err, ErrNotFound) {
		t.Fatalf("DefaultEnv after Destroy = (%v, %v), want (nil, ErrNotFound)", afterDestroy, err)
	}
	s0.mu.Lock()
	cleared := s0.env == nil
	s0.mu.Unlock()
	if !cleared {
		t.Fatal("sandbox.env was not cleared on Destroy")
	}

	// Ending via Stop (endMoved) also clears sandbox.env.
	m.EnableLeases()
	cr2, _, err := m.CreateWithOptions(context.Background(), owner, "t2", true, CreateOptions{
		Env: map[string]string{"MOVED_KEY": "blink_sec_moved"},
	})
	if err != nil {
		t.Fatalf("CreateWithOptions cr2: %v", err)
	}
	s1, err := m.getByID(cr2.ID)
	if err != nil {
		t.Fatal(err)
	}
	m.Stop([]string{cr2.ID}, map[string]int{cr2.ID: 2})
	if afterStop, err := m.DefaultEnv(owner, cr2.ID); afterStop != nil || !errors.Is(err, ErrNotFound) {
		t.Fatalf("DefaultEnv after Stop/endMoved = (%v, %v), want (nil, ErrNotFound)", afterStop, err)
	}
	s1.mu.Lock()
	clearedMoved := s1.env == nil
	s1.mu.Unlock()
	if !clearedMoved {
		t.Fatal("sandbox.env was not cleared on Stop/endMoved")
	}
}

func TestCreateEnvHTTPFailsClosedWhenStoppingOrGone(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v, err := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), nil)
	if err != nil {
		t.Fatal(err)
	}
	rt := &proxyMuxRuntime{t: t}
	m := New(rt, Options{Max: 4}, "h1")
	srv := httptest.NewServer((&Server{M: m, Tokens: v}).Handler())
	defer srv.Close()

	tok := signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Add(4 * time.Minute).Unix()})
	client := dpClient{t, srv.URL, tok}

	code, sb := client.json("POST", "/v1/sandboxes", map[string]any{
		"template": "t2",
		"env":      map[string]string{"OPENAI_API_KEY": "blink_sec_placeholder"},
	})
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, sb)
	}
	id := sb["id"].(string)
	base := "/v1/sandboxes/" + id
	s, err := m.getByID(id)
	if err != nil {
		t.Fatal(err)
	}
	clone := rt.clones[0]
	marker := filepath.Join(clone.root, "should-never-run")
	cmd := "touch " + marker

	cases := []struct {
		name           string
		wantCode       int
		wantRetryAfter string
		wantErrCode    string
		trip           func()
		reset          func()
	}{
		{
			name:           "stopping",
			wantCode:       http.StatusServiceUnavailable,
			wantRetryAfter: "5",
			wantErrCode:    "host_stopping",
			trip: func() {
				m.mu.Lock()
				m.stopping = true
				m.mu.Unlock()
			},
			reset: func() {
				m.mu.Lock()
				m.stopping = false
				m.mu.Unlock()
			},
		},
		{
			name:        "gone",
			wantCode:    http.StatusNotFound,
			wantErrCode: "not_found",
			trip: func() {
				s.mu.Lock()
				s.gone = true
				s.env = nil
				s.mu.Unlock()
			},
			reset: func() {
				s.mu.Lock()
				s.gone = false
				s.env = map[string]string{"OPENAI_API_KEY": "blink_sec_placeholder"}
				s.mu.Unlock()
			},
		},
	}

	for _, tc := range cases {
		checkHTTP := func(label, method, path string, body string) {
			t.Helper()
			clone.mu.Lock()
			clone.onMux = tc.trip
			clone.mu.Unlock()
			status, hdr, raw := client.do(method, path, strings.NewReader(body))
			clone.mu.Lock()
			clone.onMux = nil
			clone.mu.Unlock()
			tc.reset()
			if status != tc.wantCode {
				t.Fatalf("%s/%s: status = %d %s, want %d", tc.name, label, status, raw, tc.wantCode)
			}
			if tc.wantRetryAfter != "" && hdr.Get("Retry-After") != tc.wantRetryAfter {
				t.Fatalf("%s/%s: Retry-After = %q, want %q", tc.name, label, hdr.Get("Retry-After"), tc.wantRetryAfter)
			}
			var errResp struct {
				Error struct {
					Code string `json:"code"`
				} `json:"error"`
			}
			if err := json.Unmarshal([]byte(raw), &errResp); err != nil || errResp.Error.Code != tc.wantErrCode {
				t.Fatalf("%s/%s: error body = %s, want code %q", tc.name, label, raw, tc.wantErrCode)
			}
		}

		execBody, _ := json.Marshal(map[string]any{"cmd": cmd})
		bgBody, _ := json.Marshal(map[string]any{"cmd": cmd, "background": true})
		checkHTTP("exec", "POST", base+"/exec", string(execBody))
		checkHTTP("stream", "POST", base+"/exec?stream=1", string(execBody))
		checkHTTP("background", "POST", base+"/exec", string(bgBody))

		// PTY must fail closed with HTTP error strictly before WebSocket upgrade.
		clone.mu.Lock()
		clone.onMux = tc.trip
		clone.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		wsURL := strings.Replace(srv.URL, "http", "ws", 1) + base + "/pty?cmd=" + neturl.QueryEscape(cmd)
		ws, resp, dialErr := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
			HTTPHeader: http.Header{"Authorization": {"Bearer " + tok}},
		})
		cancel()
		clone.mu.Lock()
		clone.onMux = nil
		clone.mu.Unlock()
		tc.reset()
		if dialErr == nil {
			_ = ws.CloseNow()
			t.Fatalf("%s/pty: WebSocket unexpectedly upgraded", tc.name)
		}
		if resp == nil || resp.StatusCode != tc.wantCode {
			got := 0
			if resp != nil {
				got = resp.StatusCode
			}
			t.Fatalf("%s/pty: HTTP status = %d (err=%v), want %d", tc.name, got, dialErr, tc.wantCode)
		}
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
		if tc.wantRetryAfter != "" && resp.Header.Get("Retry-After") != tc.wantRetryAfter {
			t.Fatalf("%s/pty: Retry-After = %q, want %q", tc.name, resp.Header.Get("Retry-After"), tc.wantRetryAfter)
		}
	}

	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("command executed despite stopping/gone failure (stat err=%v)", err)
	}
}

func TestSecretProxyEndpointsEnforceScopedGrants(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v, err := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), nil)
	if err != nil {
		t.Fatal(err)
	}
	rt := &proxyFakeRuntime{}
	m := New(rt, Options{Max: 8}, "h1")
	proxyMgr := secretproxy.NewManager(secretproxy.Options{})
	defer proxyMgr.Close()
	cfg := SecretProxyConfig{
		HTTPAddr:  netip.MustParseAddrPort("172.16.0.1:7080"),
		HTTPSAddr: netip.MustParseAddrPort("172.16.0.1:7443"),
		DNSAddr:   netip.MustParseAddrPort("172.16.0.1:7053"),
	}
	m.SetSecretProxy(proxyMgr, cfg)

	srv := (&Server{M: m, Tokens: v}).Handler()
	srvAllowDirect := (&Server{M: m, Tokens: v, AllowDirectSecretPolicy: true}).Handler()
	exp := time.Now().Add(4 * time.Minute).Unix()
	rootTok := signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: exp, Carried: true})
	v2DirectWithSecrets := signToken(priv, Claims{
		Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: exp, Carried: false,
		Scopes: []string{"create", "read", "secrets"}, Sandboxes: &SandboxScope{Kind: "*"}, TokenKid: "kid-direct",
	})
	v2CarriedNoSecrets := signToken(priv, Claims{
		Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: exp, Carried: true,
		Scopes: []string{"create", "read"}, Sandboxes: &SandboxScope{Kind: "*"}, TokenKid: "kid-nosec",
	})
	v2CarriedWithSecrets := signToken(priv, Claims{
		Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: exp, Carried: true,
		Scopes: []string{"create", "read", "secrets"}, Sandboxes: &SandboxScope{Kind: "*"}, TokenKid: "kid-all",
	})
	v2CarriedCreated := signToken(priv, Claims{
		Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: exp, Carried: true,
		Scopes: []string{"create", "read", "secrets"}, Sandboxes: &SandboxScope{Kind: "created"}, TokenKid: "kid-created",
	})
	v2ExecOnly := signToken(priv, Claims{
		Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: exp,
		Scopes: []string{"exec"}, Sandboxes: &SandboxScope{Kind: "*"}, TokenKid: "kid-exec",
	})

	callOn := func(h http.Handler, method, path, tok string, body any) *httptest.ResponseRecorder {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	call := func(method, path, tok string, body any) *httptest.ResponseRecorder {
		return callOn(srv, method, path, tok, body)
	}

	var a, b struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(call("POST", "/v1/sandboxes", rootTok, map[string]any{"template": "t2"}).Body.Bytes(), &a)
	_ = json.Unmarshal(call("POST", "/v1/sandboxes", rootTok, map[string]any{"template": "t2"}).Body.Bytes(), &b)
	if a.ID == "" || b.ID == "" {
		t.Fatalf("failed to create sandboxes: a=%q b=%q", a.ID, b.ID)
	}

	pol := secretproxy.Policy{
		AIEnabled: true,
		Mode:      secretproxy.ModeAllowlist,
		Rules: []secretproxy.Rule{{
			Name:        "openai",
			Placeholder: "blink_ph_openai",
			Value:       "sk-secret-value-1234",
			Hosts:       []string{"api.openai.com"},
			Kind:        secretproxy.KindAIProvider,
			Provider:    "openai",
		}},
	}
	polForA := pol
	polForA.SandboxID = a.ID

	// (a) Direct (non-carried) sandbox:v2 grants are strictly forbidden (403 secret_policy_controller_only),
	// even with secrets scope and even when AllowDirectSecretPolicy is true.
	for name, handler := range map[string]http.Handler{"default": srv, "allowDirect": srvAllowDirect} {
		if rec := callOn(handler, "POST", "/v1/sandboxes", v2DirectWithSecrets, map[string]any{"template": "t2", "secretPolicy": pol}); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "secret_policy_controller_only") {
			t.Fatalf("%s direct v2 create with secretPolicy = %d %s, want 403 secret_policy_controller_only", name, rec.Code, rec.Body.String())
		}
		if rec := callOn(handler, "PUT", "/v1/sandboxes/"+a.ID+"/secret-policy", v2DirectWithSecrets, polForA); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "secret_policy_controller_only") {
			t.Fatalf("%s direct v2 PUT secret-policy = %d %s, want 403 secret_policy_controller_only", name, rec.Code, rec.Body.String())
		}
		if rec := callOn(handler, "DELETE", "/v1/sandboxes/"+a.ID+"/secret-policy", v2DirectWithSecrets, nil); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "secret_policy_controller_only") {
			t.Fatalf("%s direct v2 DELETE secret-policy = %d %s, want 403 secret_policy_controller_only", name, rec.Code, rec.Body.String())
		}
	}

	// (b) Carried sandbox:v2 grants WITHOUT secrets scope are rejected 403 on create-with-secretPolicy and PUT/DELETE.
	if rec := call("POST", "/v1/sandboxes", v2CarriedNoSecrets, map[string]any{"template": "t2", "secretPolicy": pol}); rec.Code != http.StatusForbidden {
		t.Fatalf("carried v2 without secrets create with secretPolicy = %d %s, want 403", rec.Code, rec.Body.String())
	}
	if rec := call("PUT", "/v1/sandboxes/"+a.ID+"/secret-policy", v2CarriedNoSecrets, polForA); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "scope_required") {
		t.Fatalf("carried v2 without secrets PUT secret-policy = %d %s, want 403 scope_required", rec.Code, rec.Body.String())
	}
	if rec := call("DELETE", "/v1/sandboxes/"+a.ID+"/secret-policy", v2CarriedNoSecrets, nil); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "scope_required") {
		t.Fatalf("carried v2 without secrets DELETE secret-policy = %d %s, want 403 scope_required", rec.Code, rec.Body.String())
	}

	// (b2) A network allow-list alone (no rule, AI access on) is the controller's network change: a carried grant with
	// create takes it at create without the secrets scope; with a rule or AI access off it still needs secrets. A
	// carried network change (lifecycle) removing a policy that is not there answers as done.
	v2CarriedLifecycle := signToken(priv, Claims{
		Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: exp, Carried: true,
		Scopes: []string{"lifecycle", "read"}, Sandboxes: &SandboxScope{Kind: "*"}, TokenKid: "kid-life",
	})
	if rec := call("DELETE", "/v1/sandboxes/"+a.ID+"/secret-policy", v2CarriedLifecycle, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("carried lifecycle DELETE of no policy = %d %s, want 204", rec.Code, rec.Body.String())
	}
	netOnly := secretproxy.Policy{AIEnabled: true, Mode: secretproxy.ModeAllowlist, AllowHosts: []string{"pypi.org"}}
	if rec := call("POST", "/v1/sandboxes", v2CarriedNoSecrets, map[string]any{"template": "t2", "secretPolicy": netOnly}); rec.Code == http.StatusForbidden {
		t.Fatalf("carried v2 without secrets create with a network-only policy = %d %s, want it taken", rec.Code, rec.Body.String())
	}
	aiOff := netOnly
	aiOff.AIEnabled = false
	if rec := call("POST", "/v1/sandboxes", v2CarriedNoSecrets, map[string]any{"template": "t2", "secretPolicy": aiOff}); rec.Code != http.StatusForbidden {
		t.Fatalf("carried v2 without secrets create with AI access off = %d %s, want 403", rec.Code, rec.Body.String())
	}

	// (c) Carried sandbox:v2 grants WITH secrets scope are accepted on POST (with secretPolicy + env) and PUT/DELETE,
	// preserving createdByToken and create-time env defaults while enforcing sandbox scope.
	createRec := call("POST", "/v1/sandboxes", v2CarriedCreated, map[string]any{
		"template":     "t2",
		"secretPolicy": pol,
		"env":          map[string]string{"OPENAI_API_KEY": "blink_ph_openai"},
	})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("carried v2 with secrets create = %d %s, want 201", createRec.Code, createRec.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(createRec.Body.Bytes(), &created)
	if created.ID == "" {
		t.Fatalf("carried v2 create returned empty id: %s", createRec.Body.String())
	}
	if creator, ok := m.CreatedBy(Owner{Team: "acme", Session: "s1"}, created.ID); !ok || creator != "kid-created" {
		t.Fatalf("CreatedBy(%s) = (%q, %v), want (%q, true)", created.ID, creator, ok, "kid-created")
	}
	if defEnv, err := m.DefaultEnv(Owner{Team: "acme", Session: "s1", TokenOwner: "kid-created"}, created.ID); err != nil || defEnv["OPENAI_API_KEY"] != "blink_ph_openai" {
		t.Fatalf("DefaultEnv(%s) = (%v, %v), want OPENAI_API_KEY=blink_ph_openai", created.ID, defEnv, err)
	}
	// sandboxes: "created" token can PUT/DELETE secret-policy on its own sandbox, but is forbidden on sandbox a.
	polForCreated := pol
	polForCreated.SandboxID = created.ID
	if rec := call("PUT", "/v1/sandboxes/"+created.ID+"/secret-policy", v2CarriedCreated, polForCreated); rec.Code != http.StatusOK {
		t.Fatalf("carried v2 created PUT own secret-policy = %d %s, want 200", rec.Code, rec.Body.String())
	}
	if rec := call("PUT", "/v1/sandboxes/"+a.ID+"/secret-policy", v2CarriedCreated, polForA); rec.Code != http.StatusForbidden {
		t.Fatalf("carried v2 created PUT other sandbox secret-policy = %d %s, want 403", rec.Code, rec.Body.String())
	}
	if rec := call("DELETE", "/v1/sandboxes/"+created.ID+"/secret-policy", v2CarriedCreated, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("carried v2 created DELETE own secret-policy = %d %s, want 204", rec.Code, rec.Body.String())
	}
	// Carried wildcard sandbox:v2 with secrets can PUT/DELETE on sandbox a as well.
	if rec := call("PUT", "/v1/sandboxes/"+a.ID+"/secret-policy", v2CarriedWithSecrets, polForA); rec.Code != http.StatusOK {
		t.Fatalf("carried v2 wildcard PUT secret-policy = %d %s, want 200", rec.Code, rec.Body.String())
	}
	if rec := call("DELETE", "/v1/sandboxes/"+a.ID+"/secret-policy", v2CarriedWithSecrets, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("carried v2 wildcard DELETE secret-policy = %d %s, want 204", rec.Code, rec.Body.String())
	}

	// AI usage endpoints require read scope and respect sandbox list scoping.
	if rec := call("GET", "/v1/sandboxes/"+a.ID+"/ai-usage", v2ExecOnly, nil); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "scope_required") {
		t.Fatalf("exec-only GET sandbox ai-usage = %d %s, want 403 scope_required", rec.Code, rec.Body.String())
	}
	if rec := call("GET", "/v1/ai-usage", v2ExecOnly, nil); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "scope_required") {
		t.Fatalf("exec-only GET /v1/ai-usage = %d %s, want 403 scope_required", rec.Code, rec.Body.String())
	}
	v2ListA := signToken(priv, Claims{
		Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: exp,
		Scopes: []string{"read"}, Sandboxes: &SandboxScope{Kind: "list", IDs: []string{a.ID}}, TokenKid: "kid-a",
	})
	if rec := call("GET", "/v1/sandboxes/"+a.ID+"/ai-usage", v2ListA, nil); rec.Code != http.StatusOK {
		t.Fatalf("list-scoped GET allowed sandbox ai-usage = %d %s, want 200", rec.Code, rec.Body.String())
	}
	if rec := call("GET", "/v1/sandboxes/"+b.ID+"/ai-usage", v2ListA, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("list-scoped GET other sandbox ai-usage = %d %s, want 403", rec.Code, rec.Body.String())
	}
	listRec := call("GET", "/v1/ai-usage", v2ListA, nil)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list-scoped GET /v1/ai-usage = %d %s, want 200", listRec.Code, listRec.Body.String())
	}
	var listed struct {
		Sandboxes []secretproxy.AIUsage `json:"sandboxes"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listed); err != nil || len(listed.Sandboxes) != 1 || listed.Sandboxes[0].SandboxID != a.ID {
		t.Fatalf("list-scoped /v1/ai-usage = %+v (err=%v), want only %s", listed.Sandboxes, err, a.ID)
	}
}

// An allow-list taking effect ends the slot's direct flows that the open policy let start; a policy that was already
// an allow-list, or one that stays open, leaves the slot's flows alone.
func TestAnAllowlistTakingEffectEndsDirectFlows(t *testing.T) {
	rt := &proxyFakeRuntime{}
	m := New(rt, Options{Max: 4}, "h1")
	proxyMgr := secretproxy.NewManager(secretproxy.Options{})
	defer proxyMgr.Close()
	m.SetSecretProxy(proxyMgr, SecretProxyConfig{
		HTTPAddr:  netip.MustParseAddrPort("172.16.0.1:7080"),
		HTTPSAddr: netip.MustParseAddrPort("172.16.0.1:7443"),
		DNSAddr:   netip.MustParseAddrPort("172.16.0.1:7053"),
	})
	o := Owner{Team: "acme", Session: "s1"}
	cr, err := m.Create(context.Background(), o, "t2", false)
	if err != nil {
		t.Fatal(err)
	}
	rt.mu.Lock()
	c := rt.clones[len(rt.clones)-1]
	rt.mu.Unlock()
	forgets := func() int {
		c.mu.Lock()
		defer c.mu.Unlock()
		n := 0
		for _, e := range c.events {
			if e == "forgetConnections" {
				n++
			}
		}
		return n
	}
	apply := func(p secretproxy.Policy) {
		t.Helper()
		p.SandboxID = cr.ID
		if _, err := m.ApplySecretPolicy(context.Background(), cr.ID, p); err != nil {
			t.Fatal(err)
		}
	}
	apply(secretproxy.Policy{AIEnabled: false})
	if n := forgets(); n != 0 {
		t.Fatalf("an open policy ended %d flows", n)
	}
	apply(secretproxy.Policy{AIEnabled: true, Mode: secretproxy.ModeAllowlist, AllowHosts: []string{"pypi.org"}})
	if n := forgets(); n != 1 {
		t.Fatalf("an allow-list taking effect ended flows %d times, want 1", n)
	}
	apply(secretproxy.Policy{AIEnabled: true, Mode: secretproxy.ModeAllowlist, AllowHosts: []string{"npmjs.org"}})
	if n := forgets(); n != 1 {
		t.Fatalf("a second allow-list ended flows again (%d)", n)
	}
	// A failed attempt stays pending: the same allow-list applied again ends the flows it left.
	apply(secretproxy.Policy{AIEnabled: false})
	c.mu.Lock()
	c.forgetErr = errors.New("conntrack busy")
	c.mu.Unlock()
	strictPol := secretproxy.Policy{SandboxID: cr.ID, AIEnabled: true, Mode: secretproxy.ModeAllowlist, AllowHosts: []string{"pypi.org"}}
	if _, err := m.ApplySecretPolicy(context.Background(), cr.ID, strictPol); err == nil {
		t.Fatal("a failed flow cleanup answered success")
	}
	c.mu.Lock()
	c.forgetErr = nil
	c.mu.Unlock()
	if _, err := m.ApplySecretPolicy(context.Background(), cr.ID, strictPol); err != nil {
		t.Fatal(err)
	}
	if n := forgets(); n != 3 {
		t.Fatalf("the retry did not end the flows again (%d attempts, want 3)", n)
	}
}

// A direct fork (one the controller did not carry) gives the child no egress policy: it is refused while the parent's
// policy restricts it (an allow-list, AI access off) or is required and not in place yet.
func TestADirectForkOfARestrictedParentIsRefused(t *testing.T) {
	m := New(&proxyFakeRuntime{}, Options{Max: 2}, "h1")
	proxyMgr := secretproxy.NewManager(secretproxy.Options{})
	defer proxyMgr.Close()
	m.SetSecretProxy(proxyMgr, SecretProxyConfig{
		HTTPAddr:  netip.MustParseAddrPort("172.16.0.1:7080"),
		HTTPSAddr: netip.MustParseAddrPort("172.16.0.1:7443"),
		DNSAddr:   netip.MustParseAddrPort("172.16.0.1:7053"),
	})
	s := &sandbox{id: "h1-a"}
	if m.directForkRefused(s) {
		t.Fatal("a parent with no egress policy was refused")
	}
	s.secretPolicyRequired = true
	if !m.directForkRefused(s) {
		t.Fatal("a parent whose required policy is not in place was not refused")
	}
	addr := netip.MustParseAddr("127.0.0.1")
	if _, _, err := proxyMgr.ApplyPolicy("h1-a", addr, secretproxy.Policy{SandboxID: "h1-a", AIEnabled: true, Mode: secretproxy.ModeAllowlist, AllowHosts: []string{"pypi.org"}}); err != nil {
		t.Fatal(err)
	}
	if !m.directForkRefused(s) {
		t.Fatal("a parent under an allow-list was not refused")
	}
	if _, _, err := proxyMgr.ApplyPolicy("h1-a", addr, secretproxy.Policy{SandboxID: "h1-a", AIEnabled: false}); err != nil {
		t.Fatal(err)
	}
	if !m.directForkRefused(s) {
		t.Fatal("a parent with AI access off was not refused")
	}
}
