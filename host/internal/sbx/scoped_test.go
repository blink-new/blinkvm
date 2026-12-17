package sbx

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/coder/websocket"
)

func allScopes() []string {
	return []string{"create", "read", "exec", "write", "lifecycle", "fork", "secrets"}
}

func withoutScope(omit string) []string {
	out := make([]string, 0, 6)
	for _, s := range allScopes() {
		if s != omit {
			out = append(out, s)
		}
	}
	return out
}

func scopedTestServer(t *testing.T, rt Runtime, nowFn func() time.Time) (*httptest.Server, *Verifier, *Manager, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v, err := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), nowFn)
	if err != nil {
		t.Fatal(err)
	}
	m := New(rt, Options{Max: 8}, "h1")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go m.Run(ctx)
	s := &Server{M: m, Tokens: v, DebugRoutes: true}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	return srv, v, m, priv
}

func signRawClaims(priv ed25519.PrivateKey, rawJSON string) string {
	body := "v1." + base64.RawURLEncoding.EncodeToString([]byte(rawJSON))
	sig := ed25519.Sign(priv, []byte(body))
	return body + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestScopedGrantVerificationAndRevocation(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	var mu sync.Mutex
	now := time.Unix(1_800_000_000, 0)
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	v, err := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), nowFn)
	if err != nil {
		t.Fatal(err)
	}

	// Valid scoped v2 grants.
	validList := signToken(priv, Claims{
		Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: now.Unix() + 300,
		Scopes: []string{"read", "exec"}, Sandboxes: &SandboxScope{Kind: "list", IDs: []string{"h1-a"}}, TokenKid: "k1",
	})
	if c, err := v.Verify(validList); err != nil || !c.HasScope("read") || c.HasScope("write") || !c.Sandboxes.Contains("h1-a") {
		t.Fatalf("valid list grant: %+v %v", c, err)
	}

	validCreated := signToken(priv, Claims{
		Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: now.Unix() + 300,
		Scopes: []string{"create", "read"}, Sandboxes: &SandboxScope{Kind: "created"}, TokenKid: "k2",
	})
	if c, err := v.Verify(validCreated); err != nil || c.Sandboxes.Kind != "created" || c.TokenKid != "k2" {
		t.Fatalf("valid created grant: %+v %v", c, err)
	}

	// Valid legacy unrestricted grant with all four v2 fields omitted.
	legacy := signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: now.Unix() + 300})
	if _, err := v.Verify(legacy); err != nil {
		t.Fatalf("valid legacy grant: %v", err)
	}

	// Legacy scope carrying any v2 field, v2 missing required fields, owner without kid, explicit JSON null, unknown scope all rejected.
	expStr := strconv.FormatInt(now.Unix()+300, 10)
	for _, tc := range []struct {
		name string
		tok  string
	}{
		{"unknown scope", signToken(priv, Claims{
			Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: now.Unix() + 300,
			Scopes: []string{"root"}, Sandboxes: &SandboxScope{Kind: "*"}, TokenKid: "k1",
		})},
		{"created without kid", signToken(priv, Claims{
			Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: now.Unix() + 300,
			Scopes: []string{"read"}, Sandboxes: &SandboxScope{Kind: "created"},
		})},
		{"legacy with scopes", signRawClaims(priv, `{"team":"acme","session":"s1","scope":"sandbox","exp":`+expStr+`,"scopes":["read"]}`)},
		{"legacy with kid", signRawClaims(priv, `{"team":"acme","session":"s1","scope":"sandbox","exp":`+expStr+`,"kid":"k1"}`)},
		{"legacy with sandboxes", signRawClaims(priv, `{"team":"acme","session":"s1","scope":"sandbox","exp":`+expStr+`,"sandboxes":"*"}`)},
		{"legacy with owner", signRawClaims(priv, `{"team":"acme","session":"s1","scope":"sandbox","exp":`+expStr+`,"owner":"k0"}`)},
		{"v2 missing scopes", signRawClaims(priv, `{"team":"acme","session":"s1","scope":"sandbox:v2","exp":`+expStr+`,"sandboxes":"*","kid":"k1"}`)},
		{"v2 missing sandboxes", signRawClaims(priv, `{"team":"acme","session":"s1","scope":"sandbox:v2","exp":`+expStr+`,"scopes":["read"],"kid":"k1"}`)},
		{"v2 missing kid", signRawClaims(priv, `{"team":"acme","session":"s1","scope":"sandbox:v2","exp":`+expStr+`,"scopes":["read"],"sandboxes":"*"}`)},
		{"v2 owner without kid", signRawClaims(priv, `{"team":"acme","session":"s1","scope":"sandbox:v2","exp":`+expStr+`,"scopes":["read"],"sandboxes":"*","owner":"k0"}`)},
		{"v2 null scopes", signRawClaims(priv, `{"team":"acme","session":"s1","scope":"sandbox:v2","exp":`+expStr+`,"scopes":null,"sandboxes":"*","kid":"k1"}`)},
		{"v2 null sandboxes", signRawClaims(priv, `{"team":"acme","session":"s1","scope":"sandbox:v2","exp":`+expStr+`,"scopes":["read"],"sandboxes":null,"kid":"k1"}`)},
		{"legacy null scopes", signRawClaims(priv, `{"team":"acme","session":"s1","scope":"sandbox","exp":`+expStr+`,"scopes":null}`)},
		{"legacy null sandboxes", signRawClaims(priv, `{"team":"acme","session":"s1","scope":"sandbox","exp":`+expStr+`,"sandboxes":null}`)},
		{"legacy uppercase SCOPES", signRawClaims(priv, `{"team":"acme","session":"s1","scope":"sandbox","exp":`+expStr+`,"SCOPES":["read"]}`)},
		{"legacy mixed-case Kid", signRawClaims(priv, `{"team":"acme","session":"s1","scope":"sandbox","exp":`+expStr+`,"Kid":"k1"}`)},
		{"legacy mixed-case Sandboxes", signRawClaims(priv, `{"team":"acme","session":"s1","scope":"sandbox","exp":`+expStr+`,"Sandboxes":"*"}`)},
		{"legacy mixed-case Owner", signRawClaims(priv, `{"team":"acme","session":"s1","scope":"sandbox","exp":`+expStr+`,"Owner":"k0"}`)},
		{"v2 mixed-case null Scopes", signRawClaims(priv, `{"team":"acme","session":"s1","scope":"sandbox:v2","exp":`+expStr+`,"Scopes":null,"sandboxes":"*","kid":"k1"}`)},
		{"v2 duplicate mixed-case null Scopes", signRawClaims(priv, `{"team":"acme","session":"s1","scope":"sandbox:v2","exp":`+expStr+`,"scopes":["read"],"SCOPES":null,"sandboxes":"*","kid":"k1"}`)},
		{"unknown jwt scope", signRawClaims(priv, `{"team":"acme","session":"s1","scope":"sandbox:v3","exp":`+expStr+`,"scopes":["read"],"sandboxes":"*","kid":"k1"}`)},
	} {
		if _, err := v.Verify(tc.tok); !errors.Is(err, errBadToken) {
			t.Fatalf("%s: got %v, want errBadToken", tc.name, err)
		}
	}

	// Expired grant answers errExpired (401 token_expired).
	expiredTok := signToken(priv, Claims{
		Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: now.Unix() - 1,
		Scopes: []string{"read"}, Sandboxes: &SandboxScope{Kind: "*"}, TokenKid: "k3",
	})
	if _, err := v.Verify(expiredTok); !errors.Is(err, errExpired) {
		t.Fatalf("expired token: got %v, want errExpired", err)
	}
	_, status, refusal := v.check(expiredTok, true)
	if status != http.StatusUnauthorized || refusal["error"].(map[string]any)["code"] != "token_expired" {
		t.Fatalf("expired check: %d %+v", status, refusal)
	}

	// Revoking by team + token kid rejects cached token immediately without affecting other kids or other teams.
	otherTeamSameKid := signToken(priv, Claims{
		Team: "beta", Session: "s1", Scope: "sandbox:v2", Exp: now.Unix() + 300,
		Scopes: []string{"read"}, Sandboxes: &SandboxScope{Kind: "*"}, TokenKid: "k1",
	})
	v.RevokeTokens("acme", []string{"k1"}, now.Add(6*time.Minute))
	if _, err := v.Verify(validList); !errors.Is(err, errRevoked) {
		t.Fatalf("revoked kid: got %v, want errRevoked", err)
	}
	_, status, refusal = v.check(validList, true)
	if status != http.StatusUnauthorized || refusal["error"].(map[string]any)["code"] != "token_revoked" {
		t.Fatalf("revoked check: %d %+v", status, refusal)
	}
	if _, err := v.Verify(validCreated); err != nil {
		t.Fatalf("other kid affected by revoke: %v", err)
	}
	if _, err := v.Verify(otherTeamSameKid); err != nil {
		t.Fatalf("other team with same kid affected by revoke: %v", err)
	}
}

func TestHostDirectRoutesEnforceEveryScope(t *testing.T) {
	srv, _, _, priv := scopedTestServer(t, &muxRuntime{t: t}, nil)
	exp := time.Now().Unix() + 300

	mint := func(scopes []string, sb *SandboxScope, kid string) dpClient {
		return dpClient{
			t:   t,
			url: srv.URL,
			tok: signToken(priv, Claims{
				Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: exp,
				Scopes: scopes, Sandboxes: sb, TokenKid: kid,
			}),
		}
	}

	full := mint(allScopes(), &SandboxScope{Kind: "*"}, "k-root")
	code, created := full.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	if code != http.StatusCreated {
		t.Fatalf("setup create: %d %v", code, created)
	}
	id := created["id"].(string)
	base := "/v1/sandboxes/" + id

	// Seed a file and a background process so read/exec/write routes have live targets.
	code, _, _ = full.do("PUT", base+"/files?path=/work/a.txt", strings.NewReader("hello"))
	if code != http.StatusOK {
		t.Fatalf("seed file: %d", code)
	}
	code, bg := full.json("POST", base+"/exec", map[string]any{"cmd": "sleep 30", "background": true})
	if code != http.StatusOK {
		t.Fatalf("seed bg proc: %d %v", code, bg)
	}
	pid := int(bg["pid"].(float64))

	checkScopeDenied := func(name, scope, method, path string, body any) {
		t.Helper()
		c := mint(withoutScope(scope), &SandboxScope{Kind: "*"}, "k-deny")
		var r io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			r = bytes.NewReader(b)
		}
		st, _, raw := c.do(method, path, r)
		if st != http.StatusForbidden {
			t.Fatalf("%s without %q: got %d (%s), want 403", name, scope, st, string(raw))
		}
		if method == "HEAD" {
			return
		}
		var resp struct {
			Error struct {
				Code  string `json:"code"`
				Scope string `json:"scope"`
			} `json:"error"`
		}
		if json.Unmarshal(raw, &resp) != nil || resp.Error.Code != "scope_required" || resp.Error.Scope != scope {
			t.Fatalf("%s without %q: body=%s", name, scope, string(raw))
		}
	}

	checkScopeAllowed := func(name, scope, method, path string, body any, wantNot int) {
		t.Helper()
		c := mint([]string{scope}, &SandboxScope{Kind: "*"}, "k-allow")
		var r io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			r = bytes.NewReader(b)
		}
		st, _, raw := c.do(method, path, r)
		if st == wantNot {
			t.Fatalf("%s with %q: unexpectedly got %d (%s)", name, scope, st, string(raw))
		}
	}

	// create (+ exec when body.Exec is set)
	checkScopeDenied("create", "create", "POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	checkScopeDenied("create+exec", "exec", "POST", "/v1/sandboxes", map[string]any{"template": "t2", "exec": "true"})
	{
		c := mint([]string{"create"}, &SandboxScope{Kind: "*"}, "k-create")
		st, out := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
		if st != http.StatusCreated {
			t.Fatalf("create with create scope: %d %v", st, out)
		}
		full.do("DELETE", "/v1/sandboxes/"+out["id"].(string), nil)
	}

	// read routes
	for _, tc := range []struct{ name, method, path string }{
		{"list sandboxes", "GET", "/v1/sandboxes"},
		{"read file", "GET", base + "/files?path=/work/a.txt"},
		{"head file", "HEAD", base + "/files?path=/work/a.txt"},
		{"list dir", "GET", base + "/files/list?path=/work"},
		{"stat file", "GET", base + "/files/stat?path=/work/a.txt"},
		{"archive down", "GET", base + "/files/archive?path=/work"},
		{"list procs", "GET", base + "/processes"},
		{"get proc", "GET", base + "/processes/" + strconv.Itoa(pid)},
		{"proc output", "GET", base + "/processes/" + strconv.Itoa(pid) + "/output?follow=0"},
		{"port GET", "GET", base + "/ports/3000/"},
		{"stats", "GET", "/v1/stats"},
		{"memory", "GET", "/v1/memory"},
		{"disk", "GET", "/v1/disk"},
	} {
		checkScopeDenied(tc.name, "read", tc.method, tc.path, nil)
		checkScopeAllowed(tc.name, "read", tc.method, tc.path, nil, http.StatusForbidden)
	}
	checkScopeDenied("files watch", "read", "GET", base+"/files/watch?path=/work", nil)

	// write routes
	checkScopeDenied("write file", "write", "PUT", base+"/files?path=/work/b.txt", "x")
	checkScopeAllowed("write file", "write", "PUT", base+"/files?path=/work/b.txt", "x", http.StatusForbidden)
	checkScopeDenied("mkdir", "write", "POST", base+"/files/mkdir", map[string]any{"path": "/work/d1"})
	checkScopeAllowed("mkdir", "write", "POST", base+"/files/mkdir", map[string]any{"path": "/work/d1"}, http.StatusForbidden)
	checkScopeDenied("move", "write", "POST", base+"/files/move", map[string]any{"from": "/work/b.txt", "to": "/work/c.txt"})
	checkScopeAllowed("move", "write", "POST", base+"/files/move", map[string]any{"from": "/work/b.txt", "to": "/work/c.txt"}, http.StatusForbidden)
	checkScopeDenied("delete file", "write", "DELETE", base+"/files?path=/work/c.txt", nil)
	checkScopeAllowed("delete file", "write", "DELETE", base+"/files?path=/work/c.txt", nil, http.StatusForbidden)
	checkScopeDenied("archive up", "write", "PUT", base+"/files/archive?path=/work", nil)

	// exec routes
	checkScopeDenied("exec", "exec", "POST", base+"/exec", map[string]any{"cmd": "echo ok"})
	checkScopeAllowed("exec", "exec", "POST", base+"/exec", map[string]any{"cmd": "echo ok"}, http.StatusForbidden)
	checkScopeDenied("pty", "exec", "GET", base+"/pty", nil)
	checkScopeDenied("port POST", "exec", "POST", base+"/ports/3000/api", map[string]any{})
	{
		// Non-websocket Upgrade header on GET /ports/... requires exec scope, not read.
		readOnly := mint([]string{"read"}, &SandboxScope{Kind: "*"}, "k-ro-upg")
		req, _ := http.NewRequest("GET", srv.URL+base+"/ports/3000/", nil)
		req.Header.Set("Authorization", "Bearer "+readOnly.tok)
		req.Header.Set("Upgrade", "h2c")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("port GET Upgrade:h2c: %v", err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusForbidden {
			t.Fatalf("port GET Upgrade:h2c with read only: got %d, want 403", res.StatusCode)
		}
	}
	checkScopeDenied("stdin", "exec", "POST", base+"/processes/"+strconv.Itoa(pid)+"/stdin", "hi")
	checkScopeAllowed("stdin", "exec", "POST", base+"/processes/"+strconv.Itoa(pid)+"/stdin", "hi", http.StatusForbidden)
	checkScopeDenied("signal", "exec", "POST", base+"/processes/"+strconv.Itoa(pid)+"/signal", map[string]any{"signal": "SIGTERM"})
	checkScopeDenied("kill", "exec", "DELETE", base+"/processes/"+strconv.Itoa(pid), nil)
	checkScopeAllowed("kill", "exec", "DELETE", base+"/processes/"+strconv.Itoa(pid), nil, http.StatusForbidden)

	// fork (debug checkpoint route on host)
	checkScopeDenied("checkpoint", "fork", "POST", base+"/checkpoint", nil)

	// lifecycle routes
	checkScopeDenied("timeout", "lifecycle", "POST", base+"/timeout", map[string]any{"ttlSeconds": 120})
	checkScopeAllowed("timeout", "lifecycle", "POST", base+"/timeout", map[string]any{"ttlSeconds": 120}, http.StatusForbidden)
	checkScopeDenied("idle", "lifecycle", "POST", base+"/idle", map[string]any{"idleSeconds": 60})
	checkScopeAllowed("idle", "lifecycle", "POST", base+"/idle", map[string]any{"idleSeconds": 60}, http.StatusForbidden)
	checkScopeDenied("awake POST", "lifecycle", "POST", base+"/awake", map[string]any{"seconds": 30})
	checkScopeAllowed("awake POST", "lifecycle", "POST", base+"/awake", map[string]any{"seconds": 30}, http.StatusForbidden)
	checkScopeDenied("awake DELETE", "lifecycle", "DELETE", base+"/awake", nil)
	checkScopeAllowed("awake DELETE", "lifecycle", "DELETE", base+"/awake", nil, http.StatusForbidden)
	checkScopeDenied("pause", "lifecycle", "POST", base+"/pause", nil)
	checkScopeAllowed("pause", "lifecycle", "POST", base+"/pause", nil, http.StatusForbidden)
	checkScopeDenied("resume", "lifecycle", "POST", base+"/resume", nil)
	checkScopeAllowed("resume", "lifecycle", "POST", base+"/resume", nil, http.StatusForbidden)
	checkScopeDenied("destroy", "lifecycle", "DELETE", base, nil)
	checkScopeAllowed("destroy", "lifecycle", "DELETE", base, nil, http.StatusForbidden)
}

func TestHostSandboxRestrictionsListAndCreated(t *testing.T) {
	srv, _, _, priv := scopedTestServer(t, &muxRuntime{t: t}, nil)
	exp := time.Now().Unix() + 300

	mint := func(scopes []string, sb *SandboxScope, kid string) dpClient {
		return dpClient{
			t:   t,
			url: srv.URL,
			tok: signToken(priv, Claims{
				Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: exp,
				Scopes: scopes, Sandboxes: sb, TokenKid: kid,
			}),
		}
	}

	parent := mint(allScopes(), &SandboxScope{Kind: "*"}, "k-parent")
	_, sParent := parent.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	parentID := sParent["id"].(string)

	// Token with sandboxes: "created" creates its own sandbox and cannot touch parentID.
	agent := mint([]string{"create", "read", "exec", "write", "lifecycle"}, &SandboxScope{Kind: "created"}, "k-agent")
	code, sAgent := agent.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	if code != http.StatusCreated {
		t.Fatalf("agent create: %d %v", code, sAgent)
	}
	agentID := sAgent["id"].(string)

	// List only returns agentID.
	code, list := agent.json("GET", "/v1/sandboxes", nil)
	if code != http.StatusOK {
		t.Fatalf("agent list: %d %v", code, list)
	}
	items := list["sandboxes"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["id"] != agentID {
		t.Fatalf("agent list should only show created sandbox %s, got %v", agentID, items)
	}

	// Agent can exec on agentID, forbidden on parentID, forbidden on host-wide /v1/stats.
	if st, _ := agent.json("POST", "/v1/sandboxes/"+agentID+"/exec", map[string]any{"cmd": "echo ok"}); st != http.StatusOK {
		t.Fatalf("agent exec own: %d", st)
	}
	if st, _ := agent.json("POST", "/v1/sandboxes/"+parentID+"/exec", map[string]any{"cmd": "echo nope"}); st != http.StatusForbidden {
		t.Fatalf("agent exec parent's sandbox: got %d, want 403", st)
	}
	if st, _, _ := agent.do("DELETE", "/v1/sandboxes/"+parentID, nil); st != http.StatusForbidden {
		t.Fatalf("agent delete parent's sandbox: got %d, want 403", st)
	}
	if st, _, _ := agent.do("GET", "/v1/stats", nil); st != http.StatusForbidden {
		t.Fatalf("agent stats: got %d, want 403", st)
	}

	// Token restricted to explicit list [parentID] sees only parentID and cannot create or touch agentID.
	pinned := mint(allScopes(), &SandboxScope{Kind: "list", IDs: []string{parentID}}, "k-pinned")
	code, pList := pinned.json("GET", "/v1/sandboxes", nil)
	if code != http.StatusOK || len(pList["sandboxes"].([]any)) != 1 || pList["sandboxes"].([]any)[0].(map[string]any)["id"] != parentID {
		t.Fatalf("pinned list: %d %v", code, pList)
	}
	if st, _ := pinned.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"}); st != http.StatusForbidden {
		t.Fatalf("pinned create: got %d, want 403", st)
	}
	if st, _ := pinned.json("POST", "/v1/sandboxes/"+parentID+"/exec", map[string]any{"cmd": "echo ok"}); st != http.StatusOK {
		t.Fatalf("pinned exec own: %d", st)
	}
	if st, _ := pinned.json("POST", "/v1/sandboxes/"+agentID+"/exec", map[string]any{"cmd": "echo nope"}); st != http.StatusForbidden {
		t.Fatalf("pinned exec other: got %d, want 403", st)
	}

	// Rotated child token (kid: "k-agent-2", owner: "k-agent") keeps access to sandboxes created by "k-agent",
	// stamps newly created sandboxes under "k-agent", and stays unaffected if "k-agent" is revoked.
	rotated := dpClient{
		t:   t,
		url: srv.URL,
		tok: signToken(priv, Claims{
			Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: exp,
			Scopes:    []string{"create", "read", "exec", "write", "lifecycle"},
			Sandboxes: &SandboxScope{Kind: "created"},
			TokenKid:  "k-agent-2",
			Owner:     "k-agent",
		}),
	}
	if st, _ := rotated.json("POST", "/v1/sandboxes/"+agentID+"/exec", map[string]any{"cmd": "echo ok"}); st != http.StatusOK {
		t.Fatalf("rotated exec prior sandbox: %d", st)
	}
	if st, _ := rotated.json("POST", "/v1/sandboxes/"+parentID+"/exec", map[string]any{"cmd": "echo nope"}); st != http.StatusForbidden {
		t.Fatalf("rotated exec parent sandbox: got %d, want 403", st)
	}
	code, sRot := rotated.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	if code != http.StatusCreated {
		t.Fatalf("rotated create: %d %v", code, sRot)
	}
	rotID := sRot["id"].(string)
	code, rList := rotated.json("GET", "/v1/sandboxes", nil)
	if code != http.StatusOK || len(rList["sandboxes"].([]any)) != 2 {
		t.Fatalf("rotated list should include both %s and %s, got %d %v", agentID, rotID, code, rList)
	}
}

func TestOpenStreamsAndTerminalsCloseOnRevocationAndExpiryBound(t *testing.T) {
	var mu sync.Mutex
	clock := time.Now()
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return clock
	}
	srv, v, m, priv := scopedTestServer(t, &muxRuntime{t: t}, nowFn)

	rootTok := signToken(priv, Claims{
		Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: nowFn().Unix() + 300,
		Scopes: allScopes(), Sandboxes: &SandboxScope{Kind: "*"}, TokenKid: "k-root",
	})
	_ = m
	root := dpClient{t: t, url: srv.URL, tok: rootTok}
	code, sb := root.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, sb)
	}
	id := sb["id"].(string)
	base := "/v1/sandboxes/" + id

	// 1. Open PTY closes immediately with 4401 token_revoked when token kid is revoked.
	t.Run("pty closes immediately on token revocation", func(t *testing.T) {
		tok := signToken(priv, Claims{
			Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: nowFn().Unix() + 300,
			Scopes: []string{"exec"}, Sandboxes: &SandboxScope{Kind: "*"}, TokenKid: "k-pty-rev",
		})
		wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + base + "/pty?cmd=sleep+30"
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ws, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
			HTTPHeader: http.Header{"Authorization": {"Bearer " + tok}},
		})
		if err != nil {
			t.Fatalf("dial pty: %v", err)
		}
		defer ws.CloseNow()

		// Revoke token kid -> PTY must close promptly with 4401 token_revoked.
		v.RevokeTokens("acme", []string{"k-pty-rev"}, nowFn().Add(6*time.Minute))
		for {
			_, _, rerr := ws.Read(ctx)
			if rerr != nil {
				if websocket.CloseStatus(rerr) != websocket.StatusCode(4401) || !strings.Contains(rerr.Error(), "token_revoked") {
					t.Fatalf("pty close after revoke: %v (status %d)", rerr, websocket.CloseStatus(rerr))
				}
				break
			}
		}
	})

	// 2. Open PTY closes when 5-minute grant expires (tested via fake clock advance + Reap).
	t.Run("pty closes at 5-minute grant expiry bound", func(t *testing.T) {
		tok := signToken(priv, Claims{
			Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: nowFn().Unix() + 300,
			Scopes: []string{"exec"}, Sandboxes: &SandboxScope{Kind: "*"}, TokenKid: "k-pty-exp",
		})
		wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + base + "/pty?cmd=sleep+30"
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ws, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
			HTTPHeader: http.Header{"Authorization": {"Bearer " + tok}},
		})
		if err != nil {
			t.Fatalf("dial pty: %v", err)
		}
		defer ws.CloseNow()

		mu.Lock()
		clock = clock.Add(5*time.Minute + time.Second)
		mu.Unlock()
		v.Reap()

		for {
			_, _, rerr := ws.Read(ctx)
			if rerr != nil {
				if websocket.CloseStatus(rerr) != websocket.StatusCode(4401) || !strings.Contains(rerr.Error(), "token_expired") {
					t.Fatalf("pty close after expiry: %v (status %d)", rerr, websocket.CloseStatus(rerr))
				}
				break
			}
		}
	})

	// 3. Open exec?stream=1 NDJSON stream emits token_revoked error and closes on revocation.
	t.Run("exec stream closes on revocation", func(t *testing.T) {
		tok := signToken(priv, Claims{
			Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: nowFn().Unix() + 300,
			Scopes: []string{"exec"}, Sandboxes: &SandboxScope{Kind: "*"}, TokenKid: "k-exec-rev",
		})
		req, _ := http.NewRequest("POST", srv.URL+base+"/exec?stream=1", strings.NewReader(`{"cmd":"sleep 30"}`))
		req.Header.Set("Authorization", "Bearer "+tok)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("exec stream: %v", err)
		}
		defer res.Body.Close()
		sc := bufio.NewScanner(res.Body)
		if !sc.Scan() || !strings.Contains(sc.Text(), `"type":"start"`) {
			t.Fatalf("expected start line, got %q (%v)", sc.Text(), sc.Err())
		}
		v.RevokeTokens("acme", []string{"k-exec-rev"}, nowFn().Add(6*time.Minute))
		gotErr := false
		for sc.Scan() {
			if strings.Contains(sc.Text(), `"code":"token_revoked"`) {
				gotErr = true
			}
		}
		if !gotErr {
			t.Fatalf("expected token_revoked error event before stream closed")
		}
	})

	// 4. Open files/watch stream emits token_revoked error and closes on revocation.
	t.Run("files watch stream closes on revocation", func(t *testing.T) {
		tok := signToken(priv, Claims{
			Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: nowFn().Unix() + 300,
			Scopes: []string{"read"}, Sandboxes: &SandboxScope{Kind: "*"}, TokenKid: "k-watch-rev",
		})
		req, _ := http.NewRequest("GET", srv.URL+base+"/files/watch?path=/", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("watch stream: %v", err)
		}
		defer res.Body.Close()
		sc := bufio.NewScanner(res.Body)
		if !sc.Scan() || !strings.Contains(sc.Text(), `"type":"ready"`) {
			t.Fatalf("expected ready line, got %q (%v)", sc.Text(), sc.Err())
		}
		v.RevokeTokens("acme", []string{"k-watch-rev"}, nowFn().Add(6*time.Minute))
		gotErr := false
		for sc.Scan() {
			if strings.Contains(sc.Text(), `"code":"token_revoked"`) {
				gotErr = true
			}
		}
		if !gotErr {
			t.Fatalf("expected token_revoked error event before watch stream closed")
		}
	})

	// 5. Wall-clock short grant expiry (1s) closes an open stream automatically without manual Reap.
	t.Run("wall-clock timer closes open exec stream on expiry", func(t *testing.T) {
		srvReal, _, _, privReal := scopedTestServer(t, &muxRuntime{t: t}, nil)
		rt := dpClient{t: t, url: srvReal.URL, tok: signToken(privReal, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
		_, sb2 := rt.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
		shortTok := signToken(privReal, Claims{
			Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: time.Now().Unix() + 1,
			Scopes: []string{"exec"}, Sandboxes: &SandboxScope{Kind: "*"}, TokenKid: "k-short",
		})
		req, _ := http.NewRequest("POST", srvReal.URL+"/v1/sandboxes/"+sb2["id"].(string)+"/exec?stream=1", strings.NewReader(`{"cmd":"sleep 30"}`))
		req.Header.Set("Authorization", "Bearer "+shortTok)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("exec stream: %v", err)
		}
		defer res.Body.Close()
		gotErr := false
		sc := bufio.NewScanner(res.Body)
		for sc.Scan() {
			if strings.Contains(sc.Text(), `"code":"token_expired"`) {
				gotErr = true
			}
		}
		if !gotErr {
			t.Fatalf("expected wall-clock token_expired error event on open stream")
		}
	})

	// 6. Revoking prior token kid kills C1 without killing rotated C2 (kid: "k-rot-2", owner: "k-rot-1").
	t.Run("revoking prior kid does not kill rotated child token owning same sandboxes", func(t *testing.T) {
		c1Tok := signToken(priv, Claims{
			Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: nowFn().Unix() + 300,
			Scopes: []string{"create", "read", "exec"}, Sandboxes: &SandboxScope{Kind: "created"},
			TokenKid: "k-rot-1",
		})
		c1 := dpClient{t: t, url: srv.URL, tok: c1Tok}
		code, created := c1.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
		if code != http.StatusCreated {
			t.Fatalf("c1 create: %d %v", code, created)
		}
		cid := created["id"].(string)

		c2Tok := signToken(priv, Claims{
			Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: nowFn().Unix() + 300,
			Scopes: []string{"create", "read", "exec"}, Sandboxes: &SandboxScope{Kind: "created"},
			TokenKid: "k-rot-2", Owner: "k-rot-1",
		})
		c2 := dpClient{t: t, url: srv.URL, tok: c2Tok}

		v.RevokeTokens("acme", []string{"k-rot-1"}, nowFn().Add(6*time.Minute))
		if st, _ := c1.json("POST", "/v1/sandboxes/"+cid+"/exec", map[string]any{"cmd": "echo nope"}); st != http.StatusUnauthorized {
			t.Fatalf("revoked c1 exec: got %d, want 401", st)
		}
		if st, _ := c2.json("POST", "/v1/sandboxes/"+cid+"/exec", map[string]any{"cmd": "echo ok"}); st != http.StatusOK {
			t.Fatalf("rotated c2 exec after c1 revoke: got %d, want 200", st)
		}
	})
}

func TestCreatedSandboxMissingAndEndedIsolation(t *testing.T) {
	srv, _, m, priv := scopedTestServer(t, &muxRuntime{t: t}, nil)
	exp := time.Now().Unix() + 300
	mintCreated := func(kid string) dpClient {
		return dpClient{
			t:   t,
			url: srv.URL,
			tok: signToken(priv, Claims{
				Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: exp,
				Scopes:    []string{"create", "read", "exec", "lifecycle"},
				Sandboxes: &SandboxScope{Kind: "created"}, TokenKid: kid,
			}),
		}
	}
	a := mintCreated("kid-a")
	b := mintCreated("kid-b")

	// Missing sandbox fails closed with 404 (allowSandbox does not return true).
	if st, _, _ := a.do("POST", "/v1/sandboxes/h1-does-not-exist/exec", strings.NewReader(`{"cmd":"true"}`)); st != http.StatusNotFound {
		t.Fatalf("missing sandbox for created token: got %d, want 404", st)
	}

	// Ended sandbox recorded for kid-a is forbidden (403) to kid-b without leaking sandbox_ended, while kid-a sees sandbox_ended.
	m.keepEndingWithToken("h1-ended-a", Owner{Team: "acme", Session: "s1"}, "kid-a", "vm_ended", "secret ending detail")
	stB, _, rawB := b.do("POST", "/v1/sandboxes/h1-ended-a/exec", strings.NewReader(`{"cmd":"true"}`))
	if stB != http.StatusForbidden || strings.Contains(string(rawB), "sandbox_ended") || strings.Contains(string(rawB), "secret ending detail") {
		t.Fatalf("kid-b reading kid-a ending: status=%d body=%s", stB, string(rawB))
	}
	stA, _, rawA := a.do("POST", "/v1/sandboxes/h1-ended-a/exec", strings.NewReader(`{"cmd":"true"}`))
	if stA != http.StatusNotFound || !strings.Contains(string(rawA), "sandbox_ended") {
		t.Fatalf("kid-a reading own ending: status=%d body=%s", stA, string(rawA))
	}

	// Info omits CreatedByToken from wire JSON while Manager.All exposes it for control.SandboxReport propagation.
	code, created := a.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, created)
	}
	id := created["id"].(string)
	_, _, listRaw := a.do("GET", "/v1/sandboxes", nil)
	if strings.Contains(string(listRaw), "createdByToken") || strings.Contains(string(listRaw), "kid-a") {
		t.Fatalf("public list leaked CreatedByToken: %s", string(listRaw))
	}
	var found bool
	for _, owned := range m.All() {
		if owned.ID == id {
			found = true
			if owned.CreatedByToken != "kid-a" {
				t.Fatalf("Manager.All CreatedByToken = %q, want kid-a", owned.CreatedByToken)
			}
			rep := control.SandboxReport{ID: owned.ID, Team: owned.Owner.Team, Session: owned.Owner.Session, CreatedByToken: owned.CreatedByToken}
			b, _ := json.Marshal(rep)
			if !strings.Contains(string(b), `"createdByToken":"kid-a"`) {
				t.Fatalf("SandboxReport JSON missing createdByToken: %s", string(b))
			}
		}
	}
	if !found {
		t.Fatalf("sandbox %s missing from Manager.All", id)
	}
}

func TestNoisyStreamCancelsAndPtyRejectsInvalidAuthAndRevokedInput(t *testing.T) {
	rt := &muxRuntime{t: t}
	// `yes` never ends: without this its output piles up in the fake guest for the rest of the test binary (3 GB).
	t.Cleanup(func() {
		rt.mu.Lock()
		defer rt.mu.Unlock()
		for _, c := range rt.clones {
			// Mux's Once orders the fake guest's creation before this read.
			if _, err := c.Mux(context.Background()); err == nil {
				c.guest.KillSessions()
			}
		}
	})
	srv, v, _, priv := scopedTestServer(t, rt, nil)
	exp := time.Now().Unix() + 300
	root := dpClient{
		t:   t,
		url: srv.URL,
		tok: signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: exp}),
	}
	code, sb := root.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, sb)
	}
	base := "/v1/sandboxes/" + sb["id"].(string)

	// Continuous noisy output stream exits promptly once token is revoked.
	t.Run("noisy exec stream terminates on revoke", func(t *testing.T) {
		tok := signToken(priv, Claims{
			Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: exp,
			Scopes: []string{"exec"}, Sandboxes: &SandboxScope{Kind: "*"}, TokenKid: "k-noisy",
		})
		req, _ := http.NewRequest("POST", srv.URL+base+"/exec?stream=1", strings.NewReader(`{"cmd":"yes noisy-line"}`))
		req.Header.Set("Authorization", "Bearer "+tok)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("exec stream: %v", err)
		}
		defer res.Body.Close()
		done := make(chan bool, 1)
		go func() {
			sc := bufio.NewScanner(res.Body)
			sc.Buffer(make([]byte, 64<<10), 1<<20)
			revoked := false
			gotErr := false
			for sc.Scan() {
				line := sc.Text()
				if !revoked && strings.Contains(line, `"type":"stdout"`) {
					revoked = true
					v.RevokeTokens("acme", []string{"k-noisy"}, time.Now().Add(6*time.Minute))
				}
				if strings.Contains(line, `"code":"token_revoked"`) {
					gotErr = true
				}
			}
			done <- gotErr
		}()
		select {
		case gotErr := <-done:
			if !gotErr {
				t.Fatalf("expected token_revoked terminal event on noisy stream")
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("noisy stream did not terminate promptly after revocation")
		}
	})

	// Invalid in-band auth renewal closes PTY with 4401 (not 1001).
	t.Run("invalid pty in-band auth closes with 4401", func(t *testing.T) {
		tok := signToken(priv, Claims{
			Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: exp,
			Scopes: []string{"exec"}, Sandboxes: &SandboxScope{Kind: "*"}, TokenKid: "k-pty-auth",
		})
		wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + base + "/pty?cmd=sleep+30"
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ws, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
			HTTPHeader: http.Header{"Authorization": {"Bearer " + tok}},
		})
		if err != nil {
			t.Fatalf("dial pty: %v", err)
		}
		defer ws.CloseNow()
		if err := ws.Write(ctx, websocket.MessageText, []byte(`{"type":"auth","token":"v1.bad.sig"}`)); err != nil {
			t.Fatalf("write auth: %v", err)
		}
		for {
			_, _, rerr := ws.Read(ctx)
			if rerr != nil {
				if websocket.CloseStatus(rerr) != websocket.StatusCode(4401) {
					t.Fatalf("bad in-band auth close status = %d (%v), want 4401", websocket.CloseStatus(rerr), rerr)
				}
				break
			}
		}
	})

	// Revoked PTY stops delivering client input into the guest immediately.
	t.Run("pty rejects guest input after revocation", func(t *testing.T) {
		tok := signToken(priv, Claims{
			Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: exp,
			Scopes: []string{"exec"}, Sandboxes: &SandboxScope{Kind: "*"}, TokenKid: "k-pty-in",
		})
		wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + base + "/pty?cmd=cat"
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ws, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
			HTTPHeader: http.Header{"Authorization": {"Bearer " + tok}},
		})
		if err != nil {
			t.Fatalf("dial pty: %v", err)
		}
		defer ws.CloseNow()
		v.RevokeTokens("acme", []string{"k-pty-in"}, time.Now().Add(6*time.Minute))
		// Write attempts after revocation must not keep the session alive; reading yields closure.
		for range 10 {
			_ = ws.Write(ctx, websocket.MessageBinary, []byte("after-revoke\n"))
		}
		for {
			_, data, rerr := ws.Read(ctx)
			if rerr != nil {
				if websocket.CloseStatus(rerr) != websocket.StatusCode(4401) || !strings.Contains(rerr.Error(), "token_revoked") {
					t.Fatalf("pty close after revoke while writing: %v (status %d)", rerr, websocket.CloseStatus(rerr))
				}
				break
			}
			if strings.Contains(string(data), "after-revoke") {
				t.Fatalf("guest echoed PTY input sent after revocation")
			}
		}
	})

	// Noisy PTY output still delivers a clean 4401 token_revoked close frame instead of EOF.
	t.Run("noisy pty delivers 4401 token_revoked close frame", func(t *testing.T) {
		tok := signToken(priv, Claims{
			Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: exp,
			Scopes: []string{"exec"}, Sandboxes: &SandboxScope{Kind: "*"}, TokenKid: "k-pty-noisy",
		})
		wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + base + "/pty?cmd=" + url.QueryEscape("yes noisy-line")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ws, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
			HTTPHeader: http.Header{"Authorization": {"Bearer " + tok}},
		})
		if err != nil {
			t.Fatalf("dial pty: %v", err)
		}
		defer ws.CloseNow()

		// Wait until at least one output frame arrives so ws.Write is actively streaming when revoked.
		if _, _, err := ws.Read(ctx); err != nil {
			t.Fatalf("initial noisy pty read: %v", err)
		}
		v.RevokeTokens("acme", []string{"k-pty-noisy"}, time.Now().Add(6*time.Minute))
		for {
			_, _, rerr := ws.Read(ctx)
			if rerr != nil {
				if websocket.CloseStatus(rerr) != websocket.StatusCode(4401) || !strings.Contains(rerr.Error(), "token_revoked") {
					t.Fatalf("noisy pty close after revoke: %v (status %d)", rerr, websocket.CloseStatus(rerr))
				}
				break
			}
		}
	})

	// A stalled peer that withholds its WebSocket close frame still receives 4401 and gets disconnected promptly.
	t.Run("stalled pty peer withholding close frame is disconnected after grace window", func(t *testing.T) {
		prevGrace := ptyCloseGraceMs.Swap(150)
		t.Cleanup(func() { ptyCloseGraceMs.Store(prevGrace) })

		tok := signToken(priv, Claims{
			Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: exp,
			Scopes: []string{"exec"}, Sandboxes: &SandboxScope{Kind: "*"}, TokenKid: "k-pty-stall",
		})
		u, err := url.Parse(srv.URL + base + "/pty?cmd=sleep+30")
		if err != nil {
			t.Fatal(err)
		}
		conn, err := net.DialTimeout("tcp", u.Host, 2*time.Second)
		if err != nil {
			t.Fatalf("dial tcp: %v", err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

		reqStr := "GET " + u.RequestURI() + " HTTP/1.1\r\n" +
			"Host: " + u.Host + "\r\n" +
			"Connection: Upgrade\r\n" +
			"Upgrade: websocket\r\n" +
			"Sec-WebSocket-Version: 13\r\n" +
			"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" + // gitleaks:allow (test fixture, not a credential)
			"Authorization: Bearer " + tok + "\r\n\r\n"
		if _, err := io.WriteString(conn, reqStr); err != nil {
			t.Fatalf("write upgrade: %v", err)
		}
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, &http.Request{Method: "GET"})
		if err != nil {
			t.Fatalf("read upgrade response: %v", err)
		}
		if resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("upgrade status = %d, want 101", resp.StatusCode)
		}

		v.RevokeTokens("acme", []string{"k-pty-stall"}, time.Now().Add(6*time.Minute))

		// Read raw RFC 6455 frames until the server's unmasked Close frame arrives; never send a Close reply.
		var closeCode uint16
		var closeReason string
		for {
			var hdr [2]byte
			if _, err := io.ReadFull(br, hdr[:]); err != nil {
				t.Fatalf("read frame header: %v", err)
			}
			opcode := hdr[0] & 0x0f
			n := int64(hdr[1] & 0x7f)
			switch n {
			case 126:
				var ext [2]byte
				if _, err := io.ReadFull(br, ext[:]); err != nil {
					t.Fatalf("read 16-bit len: %v", err)
				}
				n = int64(binary.BigEndian.Uint16(ext[:]))
			case 127:
				var ext [8]byte
				if _, err := io.ReadFull(br, ext[:]); err != nil {
					t.Fatalf("read 64-bit len: %v", err)
				}
				n = int64(binary.BigEndian.Uint64(ext[:]))
			}
			payload := make([]byte, n)
			if _, err := io.ReadFull(br, payload); err != nil {
				t.Fatalf("read frame payload: %v", err)
			}
			if opcode == 0x8 {
				if len(payload) < 2 {
					t.Fatalf("short close payload: %q", payload)
				}
				closeCode = binary.BigEndian.Uint16(payload[:2])
				closeReason = string(payload[2:])
				break
			}
		}
		if closeCode != 4401 || closeReason != "token_revoked" {
			t.Fatalf("close frame = (%d, %q), want (4401, %q)", closeCode, closeReason, "token_revoked")
		}

		// Withholding the reply close frame must still result in prompt TCP teardown after the grace window.
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		var one [1]byte
		_, rerr := br.Read(one[:])
		if rerr == nil {
			t.Fatalf("expected server to close stalled TCP connection, got extra byte %x", one[0])
		}
		var ne net.Error
		if errors.As(rerr, &ne) && ne.Timeout() {
			t.Fatalf("server failed to disconnect stalled peer within grace window: %v", rerr)
		}
	})
}

func TestRenewWatchTimerGenPreventsStaleCancellation(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	v, err := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	c1 := Claims{Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: now.Unix() + 10, Scopes: []string{"exec"}, Sandboxes: &SandboxScope{Kind: "*"}, TokenKid: "k1"}
	ctx, handle, cleanup := v.watch(context.Background(), c1)
	defer cleanup()

	v.mu.Lock()
	w := v.active[handle.id]
	staleGen := w.timerGen
	v.mu.Unlock()

	c2 := c1
	c2.Exp = now.Unix() + 300
	if !handle.renew(c2) {
		t.Fatal("renew returned false")
	}

	// Simulate an already-queued timer callback from staleGen running after renewWatch updated timerGen.
	v.mu.Lock()
	cur, ok := v.active[handle.id]
	shouldCancel := ok && cur == w && cur.timerGen == staleGen
	newGen := cur.timerGen
	v.mu.Unlock()
	if shouldCancel || newGen <= staleGen {
		t.Fatalf("stale generation matched after renew: old=%d new=%d", staleGen, newGen)
	}
	if ctx.Err() != nil {
		t.Fatalf("renewed watch context unexpectedly canceled: %v", ctx.Err())
	}
}

type blockingDeadlineWriter struct {
	*httptest.ResponseRecorder
	started   chan struct{}
	release   chan struct{}
	mu        sync.Mutex
	deadlines []time.Time
}

func (b *blockingDeadlineWriter) SetReadDeadline(d time.Time) error {
	b.mu.Lock()
	b.deadlines = append(b.deadlines, d)
	first := len(b.deadlines) == 1
	b.mu.Unlock()
	if first && b.started != nil {
		close(b.started)
		<-b.release
	}
	return nil
}

func TestAbortBodyOnCancelSynchronizesAndResetsDeadline(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	w := &blockingDeadlineWriter{
		ResponseRecorder: httptest.NewRecorder(),
		started:          make(chan struct{}),
		release:          make(chan struct{}),
	}
	stop := abortBodyOnCancel(ctx, w)
	cancel()
	<-w.started

	cleanupDone := make(chan struct{})
	go func() {
		defer close(cleanupDone)
		stop()
	}()
	select {
	case <-cleanupDone:
		t.Fatal("cleanup returned before AfterFunc callback finished")
	case <-time.After(20 * time.Millisecond):
	}
	close(w.release)
	<-cleanupDone
	// Calling cleanup a second time must be a safe no-op.
	stop()

	w.mu.Lock()
	got := append([]time.Time(nil), w.deadlines...)
	w.mu.Unlock()
	if len(got) != 2 || got[0].IsZero() || !got[1].IsZero() {
		t.Fatalf("read deadlines = %v, want [non-zero, zero]", got)
	}

	// Uncanceled context never touches SetReadDeadline.
	w2 := &blockingDeadlineWriter{ResponseRecorder: httptest.NewRecorder()}
	stop2 := abortBodyOnCancel(context.Background(), w2)
	stop2()
	stop2()
	if len(w2.deadlines) != 0 {
		t.Fatalf("uncanceled cleanup set deadlines %v, want none", w2.deadlines)
	}
}

func TestAnswerCallAfterRaceRepliesAuthCanceled(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	v, err := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	clone := &muxClone{root: t.TempDir()}
	mc, err := clone.Mux(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer mc.Close()

	s := &Server{Tokens: v}
	c := Claims{
		Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: now.Unix() + 300,
		Scopes: []string{"exec"}, Sandboxes: &SandboxScope{Kind: "*"}, TokenKid: "k-race",
	}
	ctx, _, cleanup := v.watch(context.Background(), c)
	defer cleanup()
	v.RevokeTokens("acme", []string{"k-race"}, now.Add(time.Minute))

	req := httptest.NewRequest("POST", "/v1/sandboxes/h1-1/exec", nil).WithContext(ctx)
	req.SetPathValue("id", "h1-1")
	rec := httptest.NewRecorder()
	s.answerCallAfterRace(rec, req, mc, execRequest{CallID: "call-1"}, "sess-1", callOneShot, func() {})
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), `"token_revoked"`) {
		t.Fatalf("answerCallAfterRace after revoke = %d %s, want 401 token_revoked", rec.Code, rec.Body.String())
	}
}

// The direct grant the controller signs for a full-access, non-expiring team key names the key in the v2 form (every
// scope, every sandbox; issue 1369). Revoking the key ends that grant's open terminal at once (4401) and refuses its
// next direct call, long before the grant expires. The legacy grant such a key got before names no key: the same
// revocation does not reach it.
func TestRevokingAFullAccessTeamKeyEndsItsDirectTerminalAtOnce(t *testing.T) {
	srv, v, _, priv := scopedTestServer(t, &muxRuntime{t: t}, time.Now)
	full := signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox:v2", Exp: time.Now().Unix() + 300,
		Scopes: allScopes(), Sandboxes: &SandboxScope{Kind: "*"}, TokenKid: "k-team"})
	legacy := signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})
	code, sb := (dpClient{t: t, url: srv.URL, tok: full}).json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, sb)
	}
	base := "/v1/sandboxes/" + sb["id"].(string)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dial := func(tok string) *websocket.Conn {
		ws, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http")+base+"/pty?cmd=cat",
			&websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + tok}}})
		if err != nil {
			t.Fatalf("dial pty: %v", err)
		}
		t.Cleanup(func() { ws.CloseNow() })
		return ws
	}
	echo := func(ws *websocket.Conn, s string) {
		t.Helper()
		if err := ws.Write(ctx, websocket.MessageBinary, []byte(s)); err != nil {
			t.Fatalf("write %q: %v", s, err)
		}
		got := ""
		for !strings.Contains(got, s) {
			typ, b, err := ws.Read(ctx)
			if err != nil {
				t.Fatalf("read %q: %v (got %q)", s, err, got)
			}
			if typ == websocket.MessageBinary {
				got += string(b)
			}
		}
	}
	keyed, old := dial(full), dial(legacy)
	echo(keyed, "before\n")
	echo(old, "before\n")
	revoked := time.Now()
	v.RevokeTokens("acme", []string{"k-team"}, time.Now().Add(6*time.Minute))
	for {
		_, _, err := keyed.Read(ctx)
		if err == nil {
			continue
		}
		if websocket.CloseStatus(err) != websocket.StatusCode(4401) || !strings.Contains(err.Error(), "token_revoked") {
			t.Fatalf("terminal after the revocation: %v (status %d)", err, websocket.CloseStatus(err))
		}
		break
	}
	if d := time.Since(revoked); d > 5*time.Second {
		t.Fatalf("terminal ended %s after the revocation", d)
	}
	if code, _ := (dpClient{t: t, url: srv.URL, tok: full}).json("GET", "/v1/sandboxes", nil); code != http.StatusUnauthorized {
		t.Fatalf("direct call after the revocation: %d, want 401", code)
	}
	// The legacy grant names no key: it would run until it expired.
	echo(old, "still\n")
}
