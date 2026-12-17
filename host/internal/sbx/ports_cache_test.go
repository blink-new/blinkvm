package sbx

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

// cacheApp is a sandbox app that asks shared caches to keep its answer (as Vite does for pre-bundled deps).
func cacheApp(t *testing.T) int {
	t.Helper()
	appSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		w.Header().Set("Cache-Control", "public, max-age=600")
		w.Header().Set("CDN-Cache-Control", "max-age=600")
		w.Header().Set("Surrogate-Control", "max-age=600")
		_, _ = io.WriteString(w, "export const a = 1;")
	}))
	t.Cleanup(appSrv.Close)
	return appSrv.Listener.Addr().(*net.TCPAddr).Port
}

func assertPrivateAnswer(t *testing.T, what string, code int, h http.Header, body string) {
	t.Helper()
	if code != http.StatusOK || body != "export const a = 1;" {
		t.Fatalf("%s: status=%d body=%q", what, code, body)
	}
	if got := h.Get("Cache-Control"); got != "private, max-age=600" {
		t.Fatalf("%s: Cache-Control = %q, want %q", what, got, "private, max-age=600")
	}
	for _, k := range []string{"CDN-Cache-Control", "Surrogate-Control"} {
		if v := h.Get(k); v != "" {
			t.Fatalf("%s: %s = %q, want it removed", what, k, v)
		}
	}
}

// A port call opened by a token (not a public-port grant) never answers with caching headers a shared cache would
// obey: the app's "public" becomes "private" and its CDN-only headers go, while its browser directives stay.
func TestPortProxyPrivateAnswerIsNeverSharedCacheable(t *testing.T) {
	port := cacheApp(t)
	srv, priv, _ := dpServerS(t, &muxRuntime{t: t})
	tok := signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})
	c := dpClient{t, srv.URL, tok}
	_, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/sandboxes/"+sb["id"].(string)+"/ports/"+strconv.Itoa(port)+"/app.js", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	assertPrivateAnswer(t, "sandbox grant", res.StatusCode, res.Header, string(body))
}

// On one public-traffic sandbox, a public-port grant (anyone may fetch the answer) keeps the app's own caching
// headers, and a call the controller carries gets "private".
func TestPortProxyPublicGrantKeepsAppCacheHeaders(t *testing.T) {
	port := cacheApp(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	v, err := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	v.SetJailed(true)
	m := New(&muxRuntime{t: t}, Options{Ready: map[string]int{"default": 1}, Max: 4, Idle: -1}, "h-edge")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go m.Run(ctx)
	srv := (&Server{M: m, Tokens: v}).Handler()

	carriedTok := signV2Token(t, priv, Claims{
		Team: "acme", Session: "ses_ctrl", Scope: "sandbox:v2", Exp: now.Add(4 * time.Minute).Unix(), Carried: true,
		Scopes:    []string{"create", "read", "exec", "write", "lifecycle"},
		Sandboxes: &SandboxScope{Kind: "*"}, TokenKid: "k_ctrl", Jailed: true,
	})
	const pubID = "h-edge-0000000000000001"
	body, _ := json.Marshal(map[string]any{"template": "t2", "id": pubID, "allowPublicTraffic": true})
	req := httptest.NewRequest(http.MethodPost, "/v1/sandboxes", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+carriedTok)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	v.SetPolicyState(false, nil, 1, now) // an edge-direct grant needs a fresh policy lease

	pubPortRaw, _ := json.Marshal(map[string]any{
		"team": "acme", "session": "ses_ctrl", "scope": "public-port", "exp": now.Add(60 * time.Second).Unix(),
		"scopes": []string{}, "sandboxes": []string{pubID}, "kid": "pub-" + pubID, "jailed": true, "edgeDirect": true,
	})
	pubPortBody := "v2." + base64.RawURLEncoding.EncodeToString(pubPortRaw)
	pubPortTok := pubPortBody + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(pubPortBody)))

	get := func(tok string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/v1/sandboxes/"+pubID+"/ports/"+strconv.Itoa(port)+"/app.js", nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		return w
	}

	pubRec := get(pubPortTok)
	if pubRec.Code != http.StatusOK || pubRec.Body.String() != "export const a = 1;" {
		t.Fatalf("public-port grant: status=%d body=%q", pubRec.Code, pubRec.Body.String())
	}
	if cc, cdn, sur := pubRec.Header().Get("Cache-Control"), pubRec.Header().Get("CDN-Cache-Control"), pubRec.Header().Get("Surrogate-Control"); cc != "public, max-age=600" || cdn != "max-age=600" || sur != "max-age=600" {
		t.Fatalf("public-port grant caching headers = %q / %q / %q, want the app's own", cc, cdn, sur)
	}

	carriedRec := get(carriedTok)
	assertPrivateAnswer(t, "carried call", carriedRec.Code, carriedRec.Header(), carriedRec.Body.String())
}
