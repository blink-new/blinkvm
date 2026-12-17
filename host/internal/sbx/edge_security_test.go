package sbx

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func signV2Token(t *testing.T, priv ed25519.PrivateKey, c Claims) string {
	t.Helper()
	body, err := json.Marshal(c)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	prefix := "v1"
	if c.Jailed {
		prefix = "v2"
	}
	payload := prefix + "." + base64.RawURLEncoding.EncodeToString(body)
	sig := ed25519.Sign(priv, []byte(payload))
	return payload + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestEdgeDirectSecurityGates(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	now := time.Unix(1_800_000_000, 0)
	v, err := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), func() time.Time { return now })
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	v.SetJailed(true)

	baseClaims := func(scope string, scopes []string) Claims {
		return Claims{
			Team:       "acme",
			Session:    "ses_edge_test",
			Scope:      scope,
			Exp:        now.Add(60 * time.Second).Unix(),
			Scopes:     scopes,
			Sandboxes:  &SandboxScope{Kind: "list", IDs: []string{"h-test-01"}},
			TokenKid:   "child1",
			ParentKid:  "parent1",
			Jailed:     true,
			EdgeDirect: true,
		}
	}

	// 1. Token carrying "create" scope is rejected outright at Verify.
	badCreateTok := signV2Token(t, priv, baseClaims("dataplane", []string{"create", "exec"}))
	if _, err := v.Verify(badCreateTok); err == nil {
		t.Fatal("expected edgeDirect token with create scope to be rejected")
	}

	// 2. Wildcard sandbox scope rejected on edgeDirect tokens.
	badWildcard := baseClaims("envd", []string{"exec", "read", "write"})
	badWildcard.Sandboxes = &SandboxScope{Kind: "*"}
	if _, err := v.Verify(signV2Token(t, priv, badWildcard)); err == nil {
		t.Fatal("expected edgeDirect token with wildcard sandboxes to be rejected")
	}

	// 3. Valid envd token verifies signature, but fails closed (503 policy_unavailable) before any policy sync.
	envdClaims := baseClaims("envd", []string{"exec", "read", "write"})
	envdClaims.Exp = now.Add(6 * time.Hour).Unix() // allowed up to 24h on edgeDirect envd
	envdTok := signV2Token(t, priv, envdClaims)
	c, err := v.Verify(envdTok)
	if err != nil {
		t.Fatalf("valid envd token verify failed: %v", err)
	}
	if status, code, _ := v.CheckPolicy(c); status != http.StatusServiceUnavailable || code != "policy_unavailable" {
		t.Fatalf("before sync: got status=%d code=%q, want 503 policy_unavailable", status, code)
	}

	// 4. After fresh policy sync, CheckPolicy allows; stale lower policyVersion is ignored.
	v.SetPolicyState(false, nil, 10, now)
	if status, code, _ := v.CheckPolicy(c); status != 0 {
		t.Fatalf("after fresh sync: got status=%d code=%q, want 0", status, code)
	}
	v.SetPolicyState(true, map[string]string{"acme": "team_suspended"}, 9, now)
	if status, code, _ := v.CheckPolicy(c); status != 0 {
		t.Fatalf("stale policyVersion 9 must be ignored, got status=%d code=%q", status, code)
	}

	// 5. Fail-closed once the 20 s lease expires (21 s later), and Reap() cancels active streams.
	ctxLease, _, stopLease := v.watch(context.Background(), c)
	defer stopLease()
	now = now.Add(21 * time.Second)
	if status, code, _ := v.CheckPolicy(c); status != http.StatusServiceUnavailable || code != "policy_unavailable" {
		t.Fatalf("after 21s lease expiry: got status=%d code=%q, want 503 policy_unavailable", status, code)
	}
	v.Reap()
	if reason := authCancelReason(ctxLease); reason != "policy_unavailable" {
		t.Fatalf("lease expiry Reap cancel reason=%q, want policy_unavailable", reason)
	}

	// 6. TouchPolicySync restores admission cleanly.
	v.TouchPolicySync(now)
	if status, _, _ := v.CheckPolicy(c); status != 0 {
		t.Fatalf("after TouchPolicySync: got status=%d, want 0", status)
	}

	// 7. Team suspension blocks with 403 and cancels active stream immediately.
	ctx, _, stop := v.watch(context.Background(), c)
	defer stop()
	v.SetPolicyState(false, map[string]string{"acme": "team_suspended"}, 11, now)
	if status, code, _ := v.CheckPolicy(c); status != http.StatusForbidden || code != "team_suspended" {
		t.Fatalf("suspended team: got status=%d code=%q, want 403 team_suspended", status, code)
	}
	if reason := authCancelReason(ctx); reason != "team_suspended" {
		t.Fatalf("suspended team watch cancel reason=%q, want team_suspended", reason)
	}

	// 8. Cap reached blocks with 402.
	v.SetPolicyState(false, map[string]string{"acme": "cap_reached"}, 12, now)
	if status, code, _ := v.CheckPolicy(c); status != http.StatusPaymentRequired || code != "cap_reached" {
		t.Fatalf("cap_reached team: got status=%d code=%q, want 402 cap_reached", status, code)
	}

	// 9. Kill switch blocks with 503 service_paused and cancels active stream immediately.
	v.SetPolicyState(false, nil, 13, now)
	ctx2, _, stop2 := v.watch(context.Background(), c)
	defer stop2()
	v.SetPolicyState(true, nil, 14, now)
	if status, code, _ := v.CheckPolicy(c); status != http.StatusServiceUnavailable || code != "service_paused" {
		t.Fatalf("killSwitch: got status=%d code=%q, want 503 service_paused", status, code)
	}
	if reason := authCancelReason(ctx2); reason != "service_paused" {
		t.Fatalf("killSwitch watch cancel reason=%q, want service_paused", reason)
	}

	// 10. Parent key revocation (`tok:acme:parent1`) revokes child/envd token and cancels active stream immediately.
	v.SetPolicyState(false, nil, 15, now)
	ctx3, _, stop3 := v.watch(context.Background(), c)
	defer stop3()
	v.RevokeTokens("acme", []string{"parent1"}, now.Add(time.Hour))
	if _, err := v.Verify(envdTok); err != errRevoked {
		t.Fatalf("after parent key revoke: got err=%v, want errRevoked", err)
	}
	if reason := authCancelReason(ctx3); reason != "token_revoked" {
		t.Fatalf("parent revoke watch cancel reason=%q, want token_revoked", reason)
	}

	// 11. Per-sandbox revocation (`sbx:acme:h-test-02`) revokes tokens targeting that sandbox, and forbidden scopes are rejected.
	if _, err := v.Verify(signV2Token(t, priv, baseClaims("dataplane", []string{"read", "secrets"}))); err == nil {
		t.Fatal("expected dataplane token with secrets scope to be rejected")
	}
	if _, err := v.Verify(signV2Token(t, priv, baseClaims("traffic", []string{"write"}))); err == nil {
		t.Fatal("expected traffic token with write scope to be rejected")
	}
	c2 := baseClaims("dataplane", []string{"exec", "read"})
	c2.Sandboxes = &SandboxScope{Kind: "list", IDs: []string{"h-test-02"}}
	c2.ParentKid = "parent2"
	c2.TokenKid = "child2"
	tok2 := signV2Token(t, priv, c2)
	if _, err := v.Verify(tok2); err != nil {
		t.Fatalf("tok2 verify before sbx revoke: %v", err)
	}
	v.Revoke([]string{"sbx:acme:h-test-02"}, now.Add(time.Hour))
	if _, err := v.Verify(tok2); err != errRevoked {
		t.Fatalf("tok2 after sbx revoke: got err=%v, want errRevoked", err)
	}
}

func TestEdgeDirectServerEnforcement(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	now := time.Unix(1_800_000_000, 0)
	v, err := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), func() time.Time { return now })
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	v.SetJailed(true)

	m := New(&muxRuntime{t: t}, Options{
		Ready: map[string]int{"default": 1},
		Max:   4,
		Idle:  -1,
	}, "h-edge")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go m.Run(ctx)
	srv := (&Server{M: m, Tokens: v}).Handler()

	// Create one public-traffic sandbox and one private sandbox via carried controller token.
	carriedTok := signV2Token(t, priv, Claims{
		Team:      "acme",
		Session:   "ses_ctrl",
		Scope:     "sandbox:v2",
		Exp:       now.Add(4 * time.Minute).Unix(),
		Carried:   true,
		Scopes:    []string{"create", "read", "exec", "write", "lifecycle"},
		Sandboxes: &SandboxScope{Kind: "*"},
		TokenKid:  "k_ctrl",
		Jailed:    true,
	})
	createBox := func(id string, pubTraffic bool) {
		body, _ := json.Marshal(map[string]any{"template": "t2", "id": id, "allowPublicTraffic": pubTraffic})
		req := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+carriedTok)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create %s failed: %d %s", id, rec.Code, rec.Body.String())
		}
	}
	const pubID = "h-edge-0000000000000001"
	const privID = "h-edge-0000000000000002"
	createBox(pubID, true)
	createBox(privID, false)

	// EdgeDirect token fails closed with 503 + Retry-After before policy sync.
	dpTok := signV2Token(t, priv, Claims{
		Team:       "acme",
		Session:    "ses_ctrl",
		Scope:      "dataplane",
		Exp:        now.Add(60 * time.Second).Unix(),
		Scopes:     []string{"read", "exec", "write"},
		Sandboxes:  &SandboxScope{Kind: "list", IDs: []string{pubID}},
		TokenKid:   "k_dp",
		ParentKid:  "k_ctrl",
		Jailed:     true,
		EdgeDirect: true,
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/sandboxes/"+pubID+"/exec", bytes.NewReader([]byte(`{"cmd":"echo hi"}`)))
	req.Header.Set("Authorization", "Bearer "+dpTok)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "1" {
		t.Fatalf("before sync expected 503 Retry-After:1, got %d hdr=%q body=%s", rec.Code, rec.Header().Get("Retry-After"), rec.Body.String())
	}

	// Sync policy -> exec succeeds, but POST /v1/sandboxes is forbidden.
	v.SetPolicyState(false, nil, 1, now)
	reqCreate := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", bytes.NewReader([]byte(`{"template":"default"}`)))
	reqCreate.Header.Set("Authorization", "Bearer "+dpTok)
	recCreate := httptest.NewRecorder()
	srv.ServeHTTP(recCreate, reqCreate)
	if recCreate.Code != http.StatusForbidden {
		t.Fatalf("edgeDirect POST /v1/sandboxes: got %d, want 403", recCreate.Code)
	}

	// public-port token (empty scopes list emitted explicitly like JS mintEdgeToken) is forbidden on /exec AND forbidden on private sandbox ports.
	pubPortRaw, _ := json.Marshal(map[string]any{
		"team":       "acme",
		"session":    "ses_ctrl",
		"scope":      "public-port",
		"exp":        now.Add(60 * time.Second).Unix(),
		"scopes":     []string{},
		"sandboxes":  []string{privID},
		"kid":        "pub-" + privID,
		"jailed":     true,
		"edgeDirect": true,
	})
	pubPortBody := "v2." + base64.RawURLEncoding.EncodeToString(pubPortRaw)
	pubPortTok := pubPortBody + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(pubPortBody)))
	reqExec := httptest.NewRequest(http.MethodPost, "/v1/sandboxes/"+privID+"/exec", bytes.NewReader([]byte(`{"cmd":"id"}`)))
	reqExec.Header.Set("Authorization", "Bearer "+pubPortTok)
	recExec := httptest.NewRecorder()
	srv.ServeHTTP(recExec, reqExec)
	if recExec.Code != http.StatusForbidden {
		t.Fatalf("public-port on /exec: got %d, want 403", recExec.Code)
	}
	// Spoofed /ports/ substring inside another route or dot-dot traversal must also be rejected with 403.
	reqSpoof := httptest.NewRequest(http.MethodGet, "/v1/sandboxes/"+privID+"/files/ports/foo", nil)
	reqSpoof.Header.Set("Authorization", "Bearer "+pubPortTok)
	recSpoof := httptest.NewRecorder()
	srv.ServeHTTP(recSpoof, reqSpoof)
	if recSpoof.Code != http.StatusForbidden {
		t.Fatalf("public-port on spoofed /files/ports/ path: got %d, want 403", recSpoof.Code)
	}
	reqPrivPort := httptest.NewRequest(http.MethodGet, "/v1/sandboxes/"+privID+"/ports/3000/", nil)
	reqPrivPort.Header.Set("Authorization", "Bearer "+pubPortTok)
	recPrivPort := httptest.NewRecorder()
	srv.ServeHTTP(recPrivPort, reqPrivPort)
	if recPrivPort.Code != http.StatusForbidden {
		t.Fatalf("public-port on private sandbox port: got %d, want 403", recPrivPort.Code)
	}
	if !m.IsPublicTraffic(Owner{Team: "acme", Session: "ses_ctrl"}, pubID) {
		t.Fatal("expected pubID to report IsPublicTraffic=true")
	}
	if m.IsPublicTraffic(Owner{Team: "acme", Session: "ses_ctrl"}, privID) {
		t.Fatal("expected privID to report IsPublicTraffic=false")
	}
}

func TestVerifierHotCacheAcrossNoopSyncsAndKeyRotation(t *testing.T) {
	pub1, priv1, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub2, priv2, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub1B64 := base64.RawURLEncoding.EncodeToString(pub1)
	pub2B64 := base64.RawURLEncoding.EncodeToString(pub2)

	now := time.Unix(1_800_000_000, 0)
	v, err := NewVerifier(pub1B64, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	v.SetJailed(true)
	v.SetPolicyState(false, nil, 1, now)

	tok1 := signV2Token(t, priv1, Claims{
		Team:       "acme",
		Session:    "ses_hot",
		Scope:      "dataplane",
		Exp:        now.Add(60 * time.Second).Unix(),
		Scopes:     []string{"read", "exec", "write"},
		Sandboxes:  &SandboxScope{Kind: "list", IDs: []string{"h-hot-01"}},
		TokenKid:   "k_hot",
		Jailed:     true,
		EdgeDirect: true,
	})
	if _, err := v.Verify(tok1); err != nil {
		t.Fatalf("initial verify: %v", err)
	}
	if v.CacheLen() != 1 {
		t.Fatalf("CacheLen=%d, want 1", v.CacheLen())
	}

	// Identical SetKeys (5s poll replay) must NOT wipe the verified token cache.
	if err := v.SetKeys([]string{pub1B64}); err != nil {
		t.Fatal(err)
	}
	if v.CacheLen() != 1 {
		t.Fatalf("noop SetKeys wiped cache: CacheLen=%d, want 1", v.CacheLen())
	}

	// Unchanged SetPolicyState and repeated Revoke for unrelated session must keep tok1 cached.
	now = now.Add(5 * time.Second)
	v.SetPolicyState(false, nil, 2, now)
	v.Revoke([]string{"ses_other"}, now.Add(time.Hour))
	v.Revoke([]string{"ses_other"}, now.Add(time.Hour))
	if v.CacheLen() != 1 {
		t.Fatalf("unrelated policy/revoke wiped cache: CacheLen=%d, want 1", v.CacheLen())
	}

	// Key rotation MUST clear cache immediately and reject tok1 while accepting tok2.
	if err := v.SetKeys([]string{pub2B64}); err != nil {
		t.Fatal(err)
	}
	if v.CacheLen() != 0 {
		t.Fatalf("key rotation did not clear cache: CacheLen=%d", v.CacheLen())
	}
	if _, err := v.Verify(tok1); err == nil {
		t.Fatal("tok1 from rotated-out key unexpectedly verified")
	}
	tok2 := signV2Token(t, priv2, Claims{
		Team:       "acme",
		Session:    "ses_hot",
		Scope:      "dataplane",
		Exp:        now.Add(60 * time.Second).Unix(),
		Scopes:     []string{"read", "exec", "write"},
		Sandboxes:  &SandboxScope{Kind: "list", IDs: []string{"h-hot-01"}},
		TokenKid:   "k_hot2",
		Jailed:     true,
		EdgeDirect: true,
	})
	if _, err := v.Verify(tok2); err != nil {
		t.Fatalf("tok2 verify after rotation: %v", err)
	}
}

type blockingPauseClone struct {
	Clone
	entered chan struct{}
	release chan struct{}
}

func (c *blockingPauseClone) Pause(ctx context.Context) error {
	close(c.entered)
	<-c.release
	return c.Clone.Pause(ctx)
}

func TestGetSandboxStatusReadOnlyAndGuards(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	now := time.Unix(1_800_000_000, 0).UTC()
	v, err := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), func() time.Time { return now })
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	v.SetJailed(true)
	v.SetPolicyState(false, nil, 1, now)

	m := New(&muxRuntime{t: t}, Options{
		Ready: map[string]int{"default": 1},
		Max:   4,
		Idle:  -1,
	}, "h-get")
	m.now = func() time.Time { return now }
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go m.Run(ctx)
	s := &Server{M: m, Tokens: v}
	srv := s.Handler()

	carriedTok := signV2Token(t, priv, Claims{
		Team:      "acme",
		Session:   "ses_ctrl",
		Scope:     "sandbox:v2",
		Exp:       now.Add(4 * time.Minute).Unix(),
		Carried:   true,
		Scopes:    []string{"create", "read", "exec", "write", "lifecycle"},
		Sandboxes: &SandboxScope{Kind: "*"},
		TokenKid:  "k_ctrl",
		Jailed:    true,
	})
	createBox := func(id string, ttl int64, onTimeout string) {
		body, _ := json.Marshal(map[string]any{
			"template":   "t2",
			"id":         id,
			"ttlSeconds": ttl,
			"onTimeout":  onTimeout,
		})
		req := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+carriedTok)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create %s failed: %d %s", id, rec.Code, rec.Body.String())
		}
	}

	const boxID = "h-get-0000000000000001"
	const pauseTimeoutID = "h-get-0000000000000002"
	createBox(boxID, 300, "delete")
	createBox(pauseTimeoutID, 180, "pause")

	mintRead := func(team, session, targetID string, scopes []string) string {
		return signV2Token(t, priv, Claims{
			Team:       team,
			Session:    session,
			Scope:      "dataplane",
			Exp:        now.Add(60 * time.Second).Unix(),
			Scopes:     scopes,
			Sandboxes:  &SandboxScope{Kind: "list", IDs: []string{targetID}},
			TokenKid:   "k_dp",
			ParentKid:  "k_ctrl",
			Jailed:     true,
			EdgeDirect: true,
		})
	}
	doGet := func(targetID, tok string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/v1/sandboxes/"+targetID, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	readTok := mintRead("acme", "ses_ctrl", boxID, []string{"read", "exec"})

	// 1. Running box returns 200 with status="running", state="active", expiresAt, rev, and Cache-Control: no-store.
	//    It must not touch idle timers or mutate state.
	sb := m.live[boxID]
	sb.mu.Lock()
	sb.idle.lastCall = now.Add(-42 * time.Second)
	sb.lifeRev = 777
	origLastCall := sb.idle.lastCall
	sb.mu.Unlock()

	rec := doGet(boxID, readTok)
	if rec.Code != http.StatusOK {
		t.Fatalf("running GET: got %d %s, want 200", rec.Code, rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control=%q, want no-store", cc)
	}
	var got SandboxStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if got.ID != boxID || got.Status != "running" || got.State != StateActive || got.Rev != 777 {
		t.Fatalf("unexpected running status: %+v", got)
	}
	if got.ExpiresAt == nil || !got.ExpiresAt.Equal(now.Add(300*time.Second)) {
		t.Fatalf("expiresAt=%v, want %v", got.ExpiresAt, now.Add(300*time.Second))
	}
	sb.mu.Lock()
	afterLastCall := sb.idle.lastCall
	sb.mu.Unlock()
	if !afterLastCall.Equal(origLastCall) {
		t.Fatalf("GET touched idle lastCall: got %v, want %v", afterLastCall, origLastCall)
	}

	// 2. onTimeout:"pause" box returns its pause deadline as expiresAt.
	pauseTimeoutTok := mintRead("acme", "ses_ctrl", pauseTimeoutID, []string{"read"})
	recPT := doGet(pauseTimeoutID, pauseTimeoutTok)
	if recPT.Code != http.StatusOK {
		t.Fatalf("onTimeout=pause GET: got %d %s, want 200", recPT.Code, recPT.Body.String())
	}
	var gotPT SandboxStatus
	if err := json.Unmarshal(recPT.Body.Bytes(), &gotPT); err != nil {
		t.Fatalf("decode pauseTimeout status: %v", err)
	}
	if gotPT.Status != "running" || gotPT.ExpiresAt == nil || !gotPT.ExpiresAt.Equal(now.Add(180*time.Second)) {
		t.Fatalf("unexpected pauseTimeout status: %+v", gotPT)
	}

	// 3. Read guard: missing "read" scope -> 403 scope_required; wrong sandbox ID in list -> 403 forbidden.
	execOnlyTok := mintRead("acme", "ses_ctrl", boxID, []string{"exec"})
	if recNoRead := doGet(boxID, execOnlyTok); recNoRead.Code != http.StatusForbidden || !strings.Contains(recNoRead.Body.String(), "scope_required") {
		t.Fatalf("exec-only token on GET: got %d %s, want 403 scope_required", recNoRead.Code, recNoRead.Body.String())
	}
	wrongBoxTok := mintRead("acme", "ses_ctrl", pauseTimeoutID, []string{"read"})
	if recWrongBox := doGet(boxID, wrongBoxTok); recWrongBox.Code != http.StatusForbidden {
		t.Fatalf("wrong-box token on GET: got %d %s, want 403", recWrongBox.Code, recWrongBox.Body.String())
	}

	// 4. Owner lookup: absent box, wrong team, and wrong session all return 404.
	absentTok := mintRead("acme", "ses_ctrl", "h-get-9999999999999999", []string{"read"})
	if recAbsent := doGet("h-get-9999999999999999", absentTok); recAbsent.Code != http.StatusNotFound {
		t.Fatalf("absent box: got %d %s, want 404", recAbsent.Code, recAbsent.Body.String())
	}
	wrongTeamTok := mintRead("other-team", "ses_ctrl", boxID, []string{"read"})
	if recWrongTeam := doGet(boxID, wrongTeamTok); recWrongTeam.Code != http.StatusNotFound {
		t.Fatalf("wrong team: got %d %s, want 404", recWrongTeam.Code, recWrongTeam.Body.String())
	}
	wrongSessTok := mintRead("acme", "ses_other", boxID, []string{"read"})
	if recWrongSess := doGet(boxID, wrongSessTok); recWrongSess.Code != http.StatusNotFound {
		t.Fatalf("wrong session: got %d %s, want 404", recWrongSess.Code, recWrongSess.Body.String())
	}

	// 5. Idle warm/local box reports running without waking it.
	sb.mu.Lock()
	sb.idle.state = StateWarm
	sb.mu.Unlock()
	recWarm := doGet(boxID, readTok)
	if recWarm.Code != http.StatusOK {
		t.Fatalf("warm GET: got %d %s, want 200", recWarm.Code, recWarm.Body.String())
	}
	var gotWarm SandboxStatus
	_ = json.Unmarshal(recWarm.Body.Bytes(), &gotWarm)
	if gotWarm.Status != "running" || gotWarm.State != StateWarm {
		t.Fatalf("warm GET body=%+v, want status=running state=warm", gotWarm)
	}
	sb.mu.Lock()
	if sb.idle.state != StateWarm {
		sb.mu.Unlock()
		t.Fatalf("GET woke warm box: state=%q", sb.idle.state)
	}
	sb.idle.state = StateActive
	sb.mu.Unlock()

	// 6. P1-1: wakePending returns 409, never running.
	sb.mu.Lock()
	sb.idle.wakePending = "/tmp/fake-wake"
	sb.mu.Unlock()
	recWake := doGet(boxID, readTok)
	if recWake.Code != http.StatusConflict || strings.Contains(recWake.Body.String(), `"running"`) {
		t.Fatalf("wakePending GET: got %d %s, want 409 (never running)", recWake.Code, recWake.Body.String())
	}
	sb.mu.Lock()
	sb.idle.wakePending = ""
	sb.mu.Unlock()

	// 7. P1-1: slow operation in flight (opToLocal) returns 409 immediately, never running.
	sb.mu.Lock()
	op := sb.mu.beginOp(opToLocal)
	recBusy := doGet(boxID, readTok)
	sb.mu.endOp(op)
	sb.mu.finishOp(op)
	sb.mu.Unlock()
	if recBusy.Code != http.StatusConflict || strings.Contains(recBusy.Body.String(), `"running"`) {
		t.Fatalf("slow-op GET: got %d %s, want 409 (never running)", recBusy.Code, recBusy.Body.String())
	}

	// 8. Interrupted box returns 409, never running.
	sb.mu.Lock()
	sb.interrupted = true
	sb.mu.Unlock()
	if recInt := doGet(boxID, readTok); recInt.Code != http.StatusConflict || strings.Contains(recInt.Body.String(), `"running"`) {
		t.Fatalf("interrupted GET: got %d %s, want 409", recInt.Code, recInt.Body.String())
	}
	sb.mu.Lock()
	sb.interrupted = false
	sb.mu.Unlock()

	// 9. Pausing race: while Pause holds s.mu, concurrent GET waits for the lock and answers 409 paused (never running).
	entered := make(chan struct{})
	release := make(chan struct{})
	sb.mu.Lock()
	sb.clone = &blockingPauseClone{Clone: sb.clone, entered: entered, release: release}
	sb.mu.Unlock()

	pauseDone := make(chan error, 1)
	go func() {
		pauseDone <- m.Pause(context.Background(), Owner{Team: "acme", Session: "ses_ctrl"}, boxID)
	}()
	<-entered

	getDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		getDone <- doGet(boxID, readTok)
	}()
	select {
	case r := <-getDone:
		t.Fatalf("GET returned while pause held s.mu: %d %s", r.Code, r.Body.String())
	case <-time.After(30 * time.Millisecond):
	}
	close(release)
	if err := <-pauseDone; err != nil {
		t.Fatalf("Pause failed: %v", err)
	}
	recPausedRace := <-getDone
	if recPausedRace.Code != http.StatusConflict || strings.Contains(recPausedRace.Body.String(), `"running"`) {
		t.Fatalf("pausing race GET: got %d %s, want 409 paused", recPausedRace.Code, recPausedRace.Body.String())
	}

	// 10. Already paused box returns 409, never running.
	if recPaused := doGet(boxID, readTok); recPaused.Code != http.StatusConflict || strings.Contains(recPaused.Body.String(), `"running"`) {
		t.Fatalf("paused GET: got %d %s, want 409", recPaused.Code, recPaused.Body.String())
	}

	// 11. P2-2: per-box GET rate limit triggers 429 on flood without blocking another box.
	rateLimited := false
	for i := 0; i < int(statusReadBurst)+5; i++ {
		if r := doGet(pauseTimeoutID, pauseTimeoutTok); r.Code == http.StatusTooManyRequests {
			rateLimited = true
			break
		}
	}
	if !rateLimited {
		t.Fatal("expected per-box GET rate limit to return 429 on flood")
	}
}

// F6: a regional-edge dataplane grant only admits (its own minute ends nothing open), but the API token it was minted
// for ends the streams it opened when that token expires (TokenExp). A token without an expiry ends none.
func TestEdgeDataplaneStreamEndsAtItsTokensExpiry(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	now := time.Unix(1_800_000_000, 0)
	v, err := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), func() time.Time { return now })
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	v.SetJailed(true)
	v.TouchPolicySync(now)
	// As the controller mints it: the grant's own expiry is a minute on, or its token's expiry when sooner.
	grant := func(tokenExp int64) Claims {
		exp := now.Add(60 * time.Second).Unix()
		if tokenExp > 0 && tokenExp < exp {
			exp = tokenExp
		}
		tok := signV2Token(t, priv, Claims{
			Team:       "acme",
			Session:    "ses_edge_test",
			Scope:      "dataplane",
			Exp:        exp,
			Scopes:     []string{"exec"},
			Sandboxes:  &SandboxScope{Kind: "list", IDs: []string{"h-test-01"}},
			TokenKid:   "child1",
			ParentKid:  "parent1",
			Jailed:     true,
			EdgeDirect: true,
			TokenExp:   tokenExp,
		})
		c, err := v.Verify(tok)
		if err != nil {
			t.Fatalf("verify: %v", err)
		}
		if c.TokenExp != tokenExp {
			t.Fatalf("TokenExp = %d after Verify, want %d", c.TokenExp, tokenExp)
		}
		return c
	}

	// Its token expires in a second: the stream ends then, on its own timer.
	soon, stopSoon := v.WatchAdmissionOnly(context.Background(), grant(now.Add(time.Second).Unix()))
	defer stopSoon()
	select {
	case <-soon.Done():
		if reason := authCancelReason(soon); reason != "token_expired" {
			t.Fatalf("cancel reason = %q, want token_expired", reason)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the stream outlived its token's expiry")
	}

	// Its token expires in an hour; one without an expiry; one renewed (a raw client's `auth` frame) with a fresh grant
	// of an hour-token, and one renewed with a fresh grant of a token without an expiry.
	later, stopLater := v.WatchAdmissionOnly(context.Background(), grant(now.Add(time.Hour).Unix()))
	defer stopLater()
	never, stopNever := v.WatchAdmissionOnly(context.Background(), grant(0))
	defer stopNever()
	renewedLater, hLater, stopRenewedLater := v.watchWithOptions(context.Background(), grant(now.Add(time.Hour).Unix()), true)
	defer stopRenewedLater()
	renewedNever, hNever, stopRenewedNever := v.watchWithOptions(context.Background(), grant(0), true)
	defer stopRenewedNever()
	if !hLater.renew(grant(now.Add(time.Hour).Unix())) || !hNever.renew(grant(0)) {
		t.Fatal("a fresh dataplane grant did not renew its stream")
	}

	// Two minutes on, past every grant's own minute: nothing ends, since a grant only admits.
	now = now.Add(2 * time.Minute)
	v.TouchPolicySync(now)
	v.Reap()
	for name, ctx := range map[string]context.Context{"hour": later, "none": never, "renewed hour": renewedLater, "renewed none": renewedNever} {
		if ctx.Err() != nil {
			t.Fatalf("the %s stream ended at its grant's expiry: %q", name, authCancelReason(ctx))
		}
	}

	// Two hours on: a sweep ends the hour-tokens' streams only.
	now = now.Add(2 * time.Hour)
	v.TouchPolicySync(now)
	v.Reap()
	for name, ctx := range map[string]context.Context{"hour": later, "renewed hour": renewedLater} {
		if reason := authCancelReason(ctx); reason != "token_expired" {
			t.Fatalf("the %s stream: cancel reason = %q, want token_expired", name, reason)
		}
	}
	for name, ctx := range map[string]context.Context{"none": never, "renewed none": renewedNever} {
		if ctx.Err() != nil {
			t.Fatalf("the %s stream of a token without an expiry ended: %q", name, authCancelReason(ctx))
		}
	}
}
