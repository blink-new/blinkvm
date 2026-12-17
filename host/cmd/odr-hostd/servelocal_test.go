package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/hostlink"
	"github.com/blink-new/blinkvm/host/internal/sbx"
)

const testLocalKey = "0123456789abcdef0123456789abcdef" // gitleaks:allow (test fixture, not a credential)

func TestServeLocalGoldenFlag(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want map[string]string
		err  string
	}{
		{args: []string{"/srv/golden/default"}, want: map[string]string{"default": "/srv/golden/default"}},
		{args: []string{"py=/srv/g/py/", "/srv/g/d"}, want: map[string]string{"py": "/srv/g/py", "default": "/srv/g/d"}},
		{args: []string{"/srv/a=b"}, want: map[string]string{"default": "/srv/a=b"}},
		{args: []string{"code-interpreter-v1=/g/ci"}, want: map[string]string{"code-interpreter-v1": "/g/ci"}},
		{args: []string{"/a", "/b"}, err: `template "default" is given twice`},
		{args: []string{"x=/a", "x=/b"}, err: `template "x" is given twice`},
		{args: []string{"=/a"}, err: "template name"},
		{args: []string{"bad name=/a"}, err: "template name"},
		{args: []string{"x="}, err: "no golden directory"},
		{args: []string{""}, err: "no golden directory"},
	} {
		g := goldenFlags{}
		var err error
		for _, a := range tc.args {
			if err = g.Set(a); err != nil {
				break
			}
		}
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("%q: err %v, want %q", tc.args, err, tc.err)
			}
			continue
		}
		if err != nil || len(g) != len(tc.want) {
			t.Errorf("%q: %v %v, want %v", tc.args, g, err, tc.want)
			continue
		}
		for k, v := range tc.want {
			if g[k] != v {
				t.Errorf("%q: %s=%q, want %q", tc.args, k, g[k], v)
			}
		}
	}
}

func TestServeLocalFlags(t *testing.T) {
	o, err := parseServeLocal([]string{"--golden", "/srv/golden/default"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if o.listen != "127.0.0.1:8080" || o.work != "/srv/vms" || o.apiKey != "" || o.goldens["default"] != "/srv/golden/default" {
		t.Fatalf("defaults: %+v", o)
	}
	if o, err = parseServeLocal([]string{"--golden", "/g", "--api-key", "flagkey-0123456789"}, "envkey-0123456789"); err != nil || o.apiKey != "flagkey-0123456789" { // gitleaks:allow (test fixture, not a credential)
		t.Fatalf("--api-key wins over the environment: %+v %v", o, err)
	}
	if o, err = parseServeLocal([]string{"--golden", "/g"}, "envkey-0123456789"); err != nil || o.apiKey != "envkey-0123456789" {
		t.Fatalf("BLINKVM_LOCAL_KEY is the default key: %+v %v", o, err)
	}
	for _, tc := range []struct {
		args []string
		err  string
	}{
		{nil, "--golden is required"},
		{[]string{"--golden", "/g", "--max-vms", "0"}, "--max-vms"},
		{[]string{"--golden", "/g", "--max-vms", "4097"}, "--max-vms"},
		{[]string{"--golden", "/g", "--ready", "-1"}, "--ready"},
		{[]string{"--golden", "a=/a", "--golden", "b=/b", "--ready", "3", "--max-vms", "5"}, "holds more clones"},
		{[]string{"--golden", "/g", "extra"}, "unexpected arguments"},
	} {
		if _, err := parseServeLocal(tc.args, ""); err == nil || !strings.Contains(err.Error(), tc.err) {
			t.Errorf("%q: err %v, want %q", tc.args, err, tc.err)
		}
	}
}

func TestServeLocalAPIKey(t *testing.T) {
	for _, listen := range []string{"127.0.0.1:8080", "[::1]:8080", "localhost:8080", "127.0.0.2:9"} {
		k, gen, err := localAPIKey(listen, "")
		if err != nil || !gen || len(k) != 64 {
			t.Fatalf("%s: a loopback listener without a key gets a generated 32-byte hex key: %q %v %v", listen, k, gen, err)
		}
		k2, _, _ := localAPIKey(listen, "")
		if k2 == k {
			t.Fatal("generated keys repeat")
		}
	}
	for _, listen := range []string{"0.0.0.0:8080", ":8080", "[::]:8080", "10.0.0.5:8080", "example.com:8080"} {
		if _, _, err := localAPIKey(listen, ""); err == nil || !strings.Contains(err.Error(), "--api-key") {
			t.Fatalf("%s: a non-loopback listener without --api-key must refuse to start, got %v", listen, err)
		}
		if k, gen, err := localAPIKey(listen, testLocalKey); err != nil || gen || k != testLocalKey {
			t.Fatalf("%s: a given key is used as is: %q %v %v", listen, k, gen, err)
		}
	}
	if _, _, err := localAPIKey("127.0.0.1:8080", "short"); err == nil {
		t.Fatal("a key shorter than 16 characters must be refused")
	}
	if _, _, err := localAPIKey("no-port", testLocalKey); err == nil {
		t.Fatal("a listen address without a port must be refused")
	}
}

func TestServeLocalLoadGoldens(t *testing.T) {
	dir := t.TempDir()
	for name, size := range map[string]int{"rootfs.ext4": 1, "vmstate": 1, "mem": 512 << 20} {
		f, err := os.Create(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(int64(size)); err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
	}
	gs, err := loadLocalGoldens(goldenFlags{"default": dir})
	if err != nil || gs["default"].Dir != dir || gs["default"].MemMiB != 512 {
		t.Fatalf("golden: %+v %v", gs["default"], err)
	}
	if _, err := loadLocalGoldens(goldenFlags{"default": t.TempDir()}); err == nil || !strings.Contains(err.Error(), "odr-hostd golden") {
		t.Fatalf("an empty directory is no golden: %v", err)
	}
}

// newTestLocalAPI is the real serve-local front over a manager whose clones are fakes.
func newTestLocalAPI(t *testing.T) (*localAPI, *httptest.Server) {
	return newTestLocalAPIWith(t, &testLocalRuntime{root: t.TempDir()})
}

func newTestLocalAPIWith(t *testing.T, rt sbx.Runtime) (*localAPI, *httptest.Server) {
	t.Helper()
	// These fake clones run no guest agent.
	optional := map[string]bool{}
	for _, name := range rt.Templates() {
		optional[name] = true
	}
	m := sbx.New(rt, sbx.Options{Max: 4, LocalRootLocked: true, LocalAfter: -1, AgentOptional: optional}, "local")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		m.Run(ctx)
		close(done)
	}()
	a, err := newLocalAPI(m, rt.Templates(), testLocalKey)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(a)
	t.Cleanup(func() {
		srv.Close()
		endLocalSandboxes(m)
		cancel()
		<-done
	})
	return a, srv
}

func localCall(t *testing.T, srv *httptest.Server, method, path string, hdr map[string]string, body any) (int, map[string]any) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, srv.URL+path, rd)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return res.StatusCode, out
}

func TestServeLocalAuth(t *testing.T) {
	_, srv := newTestLocalAPI(t)
	bearer := map[string]string{"Authorization": "Bearer " + testLocalKey}
	for name, hdr := range map[string]map[string]string{
		"no key":          nil,
		"wrong bearer":    {"Authorization": "Bearer " + strings.Repeat("x", len(testLocalKey))},
		"key prefix":      {"Authorization": "Bearer " + testLocalKey[:20]},
		"wrong X-API-Key": {"X-API-Key": "nope-nope-nope-nope"},
		"not bearer":      {"Authorization": testLocalKey},
	} {
		if code, out := localCall(t, srv, "GET", "/v1/sandboxes", hdr, nil); code != http.StatusUnauthorized || out["error"] != "unauthorized" {
			t.Errorf("%s: %d %v, want 401 unauthorized", name, code, out)
		}
	}
	for name, hdr := range map[string]map[string]string{"bearer": bearer, "X-API-Key": {"X-API-Key": testLocalKey}} {
		code, out := localCall(t, srv, "GET", "/v1/sandboxes", hdr, nil)
		if list, ok := out["sandboxes"].([]any); code != http.StatusOK || !ok || len(list) != 0 {
			t.Errorf("%s: %d %v, want 200 with no sandboxes", name, code, out)
		}
	}

	// A network policy is the controller's to set (403 for a direct caller): the local key's holder gets past that
	// check, to the host's own answer (these fake clones take no policy).
	code, out := localCall(t, srv, "POST", "/v1/sandboxes", bearer, map[string]any{"template": "default", "network": map[string]any{"mode": "none"}})
	if code == http.StatusForbidden || out["code"] != "network_policy_unsupported" {
		t.Fatalf("create with network none: %d %v", code, out)
	}
	// The minted grant carries every scope and every sandbox: a create, a read, a list and a delete all pass.
	code, out = localCall(t, srv, "POST", "/v1/sandboxes", bearer, map[string]any{"template": "default"})
	id, _ := out["id"].(string)
	if code != http.StatusOK && code != http.StatusCreated || !strings.HasPrefix(id, "local-") {
		t.Fatalf("create: %d %v", code, out)
	}
	// A client's own controller headers are dropped: the call is still the local team's.
	spoof := map[string]string{"Authorization": "Bearer " + testLocalKey, "X-Odr-Team": "other", "X-Odr-Session": "other"}
	if code, out := localCall(t, srv, "GET", "/v1/sandboxes/"+id, spoof, nil); code != http.StatusOK || out["id"] != id {
		t.Fatalf("get: %d %v", code, out)
	}
	code, out = localCall(t, srv, "GET", "/v1/sandboxes", map[string]string{"X-API-Key": testLocalKey}, nil)
	if list, _ := out["sandboxes"].([]any); code != http.StatusOK || len(list) != 1 {
		t.Fatalf("list after create: %d %v", code, out)
	}
	if code, out := localCall(t, srv, "DELETE", "/v1/sandboxes/"+id, bearer, nil); code/100 != 2 {
		t.Fatalf("delete: %d %v", code, out)
	}
	if code, out := localCall(t, srv, "GET", "/v1/sandboxes", bearer, nil); code != http.StatusOK || len(out["sandboxes"].([]any)) != 0 {
		t.Fatalf("list after delete: %d %v", code, out)
	}
}

func TestServeLocalHealthz(t *testing.T) {
	a, srv := newTestLocalAPI(t)
	code, out := localCall(t, srv, "GET", "/healthz", nil, nil)
	if code != http.StatusOK || out["ok"] != true || out["running"] != float64(0) || out["ready"] == nil {
		t.Fatalf("healthz from loopback without a key: %d %v", code, out)
	}
	if tpl, _ := out["templates"].([]any); len(tpl) != 1 || tpl[0] != "default" {
		t.Fatalf("templates: %v", out["templates"])
	}
	// From another machine it needs the key.
	req := httptest.NewRequest("GET", "/healthz", nil)
	req.RemoteAddr = "203.0.113.7:4000"
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("healthz from elsewhere without a key: %d", rec.Code)
	}
	req.Header.Set("X-API-Key", testLocalKey)
	rec = httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("healthz from elsewhere with the key: %d", rec.Code)
	}
	if code, _ := localCall(t, srv, "POST", "/healthz", nil, nil); code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /healthz: %d", code)
	}
}

func TestServeLocalSessions501(t *testing.T) {
	_, srv := newTestLocalAPI(t)
	if code, _ := localCall(t, srv, "POST", "/v1/sessions", nil, map[string]any{}); code != http.StatusUnauthorized {
		t.Fatalf("sessions without a key: %d", code)
	}
	code, out := localCall(t, srv, "POST", "/v1/sessions", map[string]string{"Authorization": "Bearer " + testLocalKey}, map[string]any{})
	if code != http.StatusNotImplemented || out["error"] != "local_direct_mode" {
		t.Fatalf("sessions: %d %v, want 501 local_direct_mode", code, out)
	}
}

func TestServeLocalGrant(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	v, err := sbx.NewVerifier(base64.RawURLEncoding.EncodeToString(pub), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	g := &localGrants{priv: priv, life: sbx.MaxTokenLife, now: func() time.Time { return now }}
	tok, err := g.token()
	if err != nil {
		t.Fatal(err)
	}
	c, err := v.Verify(tok)
	if err != nil {
		t.Fatalf("the host's own verifier refuses the minted grant: %v", err)
	}
	if c.Team != localTeam || c.Session != localSession || c.Scope != "sandbox:v2" || !c.Carried || c.TokenKid != localKid ||
		c.Sandboxes == nil || c.Sandboxes.Kind != "*" || !slices.Equal(c.Scopes, localScopes) || len(c.Scopes) != 7 {
		t.Fatalf("claims: %+v", c)
	}
	if d := time.Unix(c.Exp, 0).Sub(now); d > sbx.MaxTokenLife || d < sbx.MaxTokenLife-time.Second {
		t.Fatalf("grant life %s, want %s", d, sbx.MaxTokenLife)
	}
	now = now.Add(sbx.MaxTokenLife / 3)
	if again, _ := g.token(); again != tok {
		t.Fatal("a grant with more than half its life left is reused")
	}
	now = now.Add(sbx.MaxTokenLife / 3)
	next, _ := g.token()
	c2, err := v.Verify(next)
	if next == tok || err != nil || c2.Exp <= c.Exp {
		t.Fatalf("a grant past half its life is replaced: %v %+v", err, c2)
	}
	// A renewal is accepted only from the same caller with the same rights (sbx sameCaller): only Exp may differ.
	c2.Exp = c.Exp
	if !slices.Equal(c.Scopes, c2.Scopes) || c2.Team != c.Team || c2.Session != c.Session || c2.TokenKid != c.TokenKid ||
		c2.Scope != c.Scope || c2.Sandboxes.Kind != c.Sandboxes.Kind || c2.Carried != c.Carried {
		t.Fatalf("renewal grant differs: %+v vs %+v", c2, c)
	}
	// A grant signed by any other key is refused.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	forged, _ := (&localGrants{priv: other, life: sbx.MaxTokenLife, now: time.Now}).token()
	if _, err := v.Verify(forged); err == nil {
		t.Fatal("a grant of another key verifies")
	}
}

// blockingRuntime's clones run "block" until release is closed or the call's context ends.
type blockingRuntime struct {
	testLocalRuntime
	release chan struct{}
}

func (r *blockingRuntime) Restore(context.Context, string, string) (sbx.Clone, error) {
	return &blockingClone{release: r.release}, nil
}

type blockingClone struct {
	testLocalClone
	release chan struct{}
}

func (c *blockingClone) Exec(ctx context.Context, cmd string) (sbx.Result, error) {
	if cmd != "block" {
		return sbx.Result{}, nil
	}
	select {
	case <-c.release:
		return sbx.Result{}, nil
	case <-ctx.Done():
		return sbx.Result{}, ctx.Err()
	}
}

// A call that outlives its grant is cut at the grant's expiry unless serve-local renews it: an exec through the real
// sbx.Server, on 2-second grants, held for 2.5 s.
func TestServeLocalRenewsLongCalls(t *testing.T) {
	for _, renew := range []bool{false, true} {
		t.Run(fmt.Sprintf("renew=%v", renew), func(t *testing.T) {
			t.Parallel()
			release := make(chan struct{})
			a, srv := newTestLocalAPIWith(t, &blockingRuntime{testLocalRuntime{root: t.TempDir()}, release})
			a.grants.life = 2 * time.Second
			a.renewEvery = 250 * time.Millisecond
			if !renew {
				a.renewEvery = time.Hour
			}
			var renewed atomic.Int32
			admit := a.auth
			a.auth = func(authorization string) hostlink.Admission {
				adm := admit(authorization)
				if inner := adm.Renew; inner != nil {
					adm.Renew = func(bound context.Context) bool {
						ok := inner(bound)
						if ok {
							renewed.Add(1)
						}
						return ok
					}
				}
				return adm
			}
			bearer := map[string]string{"Authorization": "Bearer " + testLocalKey}
			code, out := localCall(t, srv, "POST", "/v1/sandboxes", bearer, map[string]any{"template": "default"})
			id, _ := out["id"].(string)
			if code/100 != 2 || id == "" {
				t.Fatalf("create: %d %v", code, out)
			}
			time.AfterFunc(2500*time.Millisecond, func() { close(release) })
			code, out = localCall(t, srv, "POST", "/v1/sandboxes/"+id+"/exec", bearer, map[string]any{"cmd": "block"})
			if renew {
				if code != http.StatusOK || renewed.Load() < 3 {
					t.Fatalf("a renewed call: %d %v after %d renewals, want 200", code, out, renewed.Load())
				}
				return
			}
			if e, _ := out["error"].(map[string]any); code != http.StatusUnauthorized || e["code"] != "token_expired" || renewed.Load() != 0 {
				t.Fatalf("an unrenewed call outlived its grant: %d %v (%d renewals)", code, out, renewed.Load())
			}
		})
	}
}

func TestServeLocalHostNetLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "net.lock")
	unlock, err := lockHostNet(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lockHostNet(path); err == nil || !strings.Contains(err.Error(), "another odr-hostd serve-local") {
		t.Fatalf("a second serve-local on the host: %v", err)
	}
	unlock()
	unlock2, err := lockHostNet(path)
	if err != nil {
		t.Fatalf("after the first stops: %v", err)
	}
	unlock2()
}

func TestServeLocalProcStat(t *testing.T) {
	for stat, want := range map[string]struct {
		state string
		ppid  int
		ok    bool
	}{
		"4242 (firecracker) S 17 4242 17 0 -1":    {"S", 17, true},
		"4242 (odd ) name) (x) Z 99 4242 17 0 -1": {"Z", 99, true},
		"4242 (no parent":                         {"", 0, false},
		"4242 (x) R":                              {"", 0, false},
	} {
		state, ppid, ok := parseProcStat(stat)
		if state != want.state || ppid != want.ppid || ok != want.ok {
			t.Errorf("%q: %q %d %v, want %+v", stat, state, ppid, ok, want)
		}
	}
}

// Not parallel: reapChildren kills every child of the test process.
func TestServeLocalReapChildren(t *testing.T) {
	if n := reapChildren(0); n != 0 {
		t.Fatalf("killed %d children before any started", n)
	}
	quick := exec.Command("sh", "-c", "sleep 0.2")
	stuck := exec.Command("sleep", "60")
	for _, c := range []*exec.Cmd{quick, stuck} {
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
	}
	waited := make(chan error, 2)
	for _, c := range []*exec.Cmd{quick, stuck} {
		go func() { waited <- c.Wait() }()
	}
	if n := reapChildren(time.Second); n != 1 {
		t.Fatalf("killed %d children, want only the one still running after the wait", n)
	}
	for range 2 {
		select {
		case <-waited:
		case <-time.After(5 * time.Second):
			t.Fatal("a child outlived reapChildren")
		}
	}
	if stuck.ProcessState == nil || stuck.ProcessState.Success() {
		t.Fatalf("the stuck child was not killed: %v", stuck.ProcessState)
	}
}

func TestServeLocalScrub(t *testing.T) {
	r := httptest.NewRequest("GET", "/v1/sandboxes/x/ports/3000/?access_token=k&a=1", nil)
	r.Header.Set("Authorization", "Bearer k")
	r.Header.Set("X-API-Key", "k")
	r.Header.Set("X-Odr-Net-Op", "9")
	r.Header.Set("X-Odr-Team", "other")
	r.Header.Set("Accept", "text/html")
	scrubLocalRequest(r)
	if r.Header.Get("Authorization") != "" || r.Header.Get("X-API-Key") != "" || r.Header.Get("X-Odr-Net-Op") != "" ||
		r.Header.Get("X-Odr-Team") != "" || r.Header.Get("Accept") != "text/html" {
		t.Fatalf("headers: %v", r.Header)
	}
	if r.URL.RawQuery != "a=1" {
		t.Fatalf("query: %q", r.URL.RawQuery)
	}
}

func TestServeLocalWebSocketQueryKey(t *testing.T) {
	a, _ := newTestLocalAPI(t)
	r := httptest.NewRequest("GET", "/v1/sandboxes/x/pty?access_token="+testLocalKey, nil)
	if a.authorized(r) {
		t.Fatal("access_token is a key only on a WebSocket upgrade")
	}
	r.Header.Set("Upgrade", "websocket")
	if !a.authorized(r) {
		t.Fatal("a WebSocket upgrade may carry the key as access_token")
	}
}

// The SDK shim (localCompat): what the controller's sandbox API answers, over the host's own.

var localAuth = map[string]string{"Authorization": "Bearer " + testLocalKey}

var isoMillisRE = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$`)

func compatOf(a *localAPI) *localCompat { return a.next.(*localCompat) }

func compatCreate(t *testing.T, srv *httptest.Server, body map[string]any, hdr ...string) string {
	t.Helper()
	h := map[string]string{"Authorization": "Bearer " + testLocalKey}
	for i := 0; i+1 < len(hdr); i += 2 {
		h[hdr[i]] = hdr[i+1]
	}
	code, out := localCall(t, srv, "POST", "/v1/sandboxes", h, body)
	id, _ := out["id"].(string)
	if code/100 != 2 || id == "" {
		t.Fatalf("create %v: %d %v", body, code, out)
	}
	return id
}

func localErrCode(out map[string]any) string {
	if e, ok := out["error"].(map[string]any); ok {
		c, _ := e["code"].(string)
		return c
	}
	c, _ := out["code"].(string)
	return c
}

// A create without a template takes the default one and answers as the controller shows a host's sandbox.
func TestServeLocalCompatCreate(t *testing.T) {
	_, srv := newTestLocalAPI(t)
	code, out := localCall(t, srv, "POST", "/v1/sandboxes", localAuth, nil)
	if code != http.StatusCreated || !strings.HasPrefix(fmt.Sprint(out["id"]), "local-") {
		t.Fatalf("create with no body: %d %v", code, out)
	}
	for k, want := range map[string]any{"status": "running", "image": "template:default", "size": "default",
		"backend": "microvm", "path": "host-via-controller", "onTimeout": "delete", "stored": false,
		"memorySnapshots": true, "state": "active"} {
		if out[k] != want {
			t.Errorf("%s = %v, want %v", k, out[k], want)
		}
	}
	// No ttlSeconds is the controller's default lifetime (an hour), never "until deleted".
	if exp, err := time.Parse(time.RFC3339, fmt.Sprint(out["expiresAt"])); err != nil || time.Until(exp) < 59*time.Minute || time.Until(exp) > time.Hour {
		t.Errorf("default expiresAt %v", out["expiresAt"])
	}
	if v, ok := out["dataPlane"]; !ok || v != nil {
		t.Errorf("dataPlane = %v (present %v), want null", v, ok)
	}
	created, _ := out["createdAt"].(string)
	if !isoMillisRE.MatchString(created) || out["readyAt"] != created {
		t.Errorf("createdAt %v readyAt %v", out["createdAt"], out["readyAt"])
	}
	if l, _ := out["labels"].(map[string]any); l == nil || len(l) != 0 {
		t.Errorf("labels = %v, want {}", out["labels"])
	}
	if n, _ := out["network"].(map[string]any); n["mode"] != "open" {
		t.Errorf("network = %v", out["network"])
	}
	if _, ok := out["readyMs"]; !ok {
		t.Errorf("the host's own create fields go too: %v", out)
	}

	// "base" and "default" name the default template; labels, metadata and a lifetime are kept.
	for _, tpl := range []string{"base", "default"} {
		code, out = localCall(t, srv, "POST", "/v1/sandboxes", localAuth, map[string]any{"template": tpl, "ttlSeconds": 60,
			"labels": map[string]string{"app": tpl}, "metadata": map[string]string{"app": tpl}, "autoResume": false, "volumes": []any{},
			"aiEnabled": true, "arch": localArch})
		if code != http.StatusCreated || out["image"] != "template:default" {
			t.Fatalf("create %s: %d %v", tpl, code, out)
		}
		exp, err := time.Parse(time.RFC3339, fmt.Sprint(out["expiresAt"]))
		if !isoMillisRE.MatchString(fmt.Sprint(out["expiresAt"])) || err != nil || time.Until(exp) < 50*time.Second || time.Until(exp) > 61*time.Second {
			t.Errorf("expiresAt %v", out["expiresAt"])
		}
		if l, _ := out["labels"].(map[string]any); l["app"] != tpl {
			t.Errorf("labels %v", out["labels"])
		}
		if m, _ := out["metadata"].(map[string]any); m["app"] != tpl {
			t.Errorf("metadata %v", out["metadata"])
		}
	}
	// A template the host does not serve is the host's answer.
	if code, out := localCall(t, srv, "POST", "/v1/sandboxes", localAuth, map[string]any{"template": "nope"}); code != http.StatusNotFound {
		t.Fatalf("unknown template: %d %v", code, out)
	}
}

// What only a controller serves is refused, and no sandbox is made: never a sandbox without what was asked.
func TestServeLocalCompatCreateRefusals(t *testing.T) {
	a, srv := newTestLocalAPI(t)
	for name, body := range map[string]map[string]any{
		"secrets":       {"secrets": map[string]string{"K": "v"}},
		"secretRules":   {"secretRules": map[string]any{"r": map[string]any{"value": "v"}}},
		"snapshot":      {"snapshot": "snap-1"},
		"image":         {"image": "ubuntu:24.04"},
		"size":          {"size": "small-x64"},
		"volumes":       {"volumes": []any{map[string]string{"name": "v", "mountPath": "/data"}}},
		"autoResume":    {"autoResume": true, "onTimeout": "pause"},
		"network.allow": {"network": map[string]any{"mode": "allowlist", "allow": []string{"example.com"}}},
		"models":        {"models": []any{map[string]string{"name": "m"}}},
		"market":        {"market": "spot"},
		"aiEnabled":     {"aiEnabled": false},
	} {
		code, out := localCall(t, srv, "POST", "/v1/sandboxes", localAuth, body)
		if e, _ := out["error"].(map[string]any); code != http.StatusNotImplemented || e["code"] != "not_supported_local" ||
			!strings.HasPrefix(fmt.Sprint(e["message"]), name) {
			t.Errorf("%s: %d %v, want 501 not_supported_local", name, code, out)
		}
	}
	for name, body := range map[string]any{
		"labels not strings":  map[string]any{"labels": map[string]any{"a": 1}},
		"metadata not object": map[string]any{"metadata": []string{"a"}},
		"too many labels": map[string]any{"labels": func() map[string]string {
			m := map[string]string{}
			for i := range maxLocalLabels + 1 {
				m[fmt.Sprint(i)] = "x"
			}
			return m
		}()},
		"key too long":       map[string]any{"metadata": map[string]string{strings.Repeat("k", maxLocalLabelKey+1): "v"}},
		"value too long":     map[string]any{"labels": map[string]string{"k": strings.Repeat("v", maxLocalLabelValue+1)}},
		"empty key":          map[string]any{"labels": map[string]string{"": "v"}},
		"body not object":    []any{1},
		"template a number":  map[string]any{"template": 7},
		"allowlist no host":  map[string]any{"network": map[string]any{"mode": "allowlist", "allow": []string{}, "allowCidrs": []string{"10.0.0.0/8"}}},
		"none with IP rules": map[string]any{"network": map[string]any{"mode": "none", "denyCidrs": []string{"10.0.0.0/8"}}},
		"network not object": map[string]any{"network": "open"},
		"another arch":       map[string]any{"arch": map[string]string{"x64": "arm64", "arm64": "x64"}[localArch]},
	} {
		if code, out := localCall(t, srv, "POST", "/v1/sandboxes", localAuth, body); code != http.StatusBadRequest {
			t.Errorf("%s: %d %v, want 400", name, code, out)
		}
	}
	big := map[string]any{"startCmd": strings.Repeat("x", maxLocalCreateBody)}
	if code, _ := localCall(t, srv, "POST", "/v1/sandboxes", localAuth, big); code != http.StatusRequestEntityTooLarge {
		t.Errorf("a body past 256 KiB: %d", code)
	}
	long := map[string]string{"Authorization": "Bearer " + testLocalKey, "Idempotency-Key": strings.Repeat("k", maxLocalLabelKey+1)}
	if code, _ := localCall(t, srv, "POST", "/v1/sandboxes", long, nil); code != http.StatusBadRequest {
		t.Errorf("an Idempotency-Key past %d bytes: %d", maxLocalLabelKey, code)
	}
	if n := len(compatOf(a).m.List(localOwner)); n != 0 {
		t.Fatalf("%d sandboxes made by refused creates", n)
	}
	if code, out := localCall(t, srv, "GET", "/v1/sizes", localAuth, nil); code != http.StatusNotImplemented || localErrCode(out) != "not_supported_local" {
		t.Fatalf("sizes: %d %v", code, out)
	}
}

type namedRuntime struct {
	testLocalRuntime
	names []string
}

func (r *namedRuntime) Templates() []string { return r.names }

// The default template is "default" when served, else the only template; with several and no "default", none.
func TestServeLocalCompatDefaultTemplate(t *testing.T) {
	for _, tc := range []struct {
		names []string
		want  string
	}{{[]string{"default", "python"}, "default"}, {[]string{"python"}, "python"}, {[]string{"a", "b"}, ""}} {
		c := newLocalCompat(sbx.New(&namedRuntime{names: tc.names}, sbx.Options{Max: 1}, "local"), http.NotFoundHandler(), tc.names)
		if c.defaultTemplate != tc.want {
			t.Errorf("%v: %q, want %q", tc.names, c.defaultTemplate, tc.want)
		}
	}
	_, srv := newTestLocalAPIWith(t, &namedRuntime{testLocalRuntime{root: t.TempDir()}, []string{"python"}})
	for _, body := range []map[string]any{nil, {"template": "default"}, {"template": "base"}} {
		code, out := localCall(t, srv, "POST", "/v1/sandboxes", localAuth, body)
		if code != http.StatusCreated || out["image"] != "template:python" {
			t.Fatalf("create %v on a host serving only python: %d %v", body, code, out)
		}
	}
}

// A sandbox reads as running or paused (never the host's 409 for a paused one); the list pages newest first and
// filters by label and status; PATCH replaces labels or metadata.
func TestServeLocalCompatReads(t *testing.T) {
	a, srv := newTestLocalAPI(t)
	var ids []string
	for i := range 3 {
		ids = append(ids, compatCreate(t, srv, map[string]any{"labels": map[string]string{"n": fmt.Sprint(i), "all": "yes"}}))
	}
	if code, out := localCall(t, srv, "POST", "/v1/sandboxes/"+ids[1]+"/pause", localAuth, nil); code != http.StatusOK || out["status"] != "paused" || out["id"] != ids[1] {
		t.Fatalf("pause: %d %v", code, out)
	}
	code, out := localCall(t, srv, "GET", "/v1/sandboxes/"+ids[1], localAuth, nil)
	if _, ready := out["readyAt"]; code != http.StatusOK || out["status"] != "paused" || out["state"] != "paused" || ready {
		t.Fatalf("get paused: %d %v", code, out)
	}
	if code, out := localCall(t, srv, "GET", "/v1/sandboxes/local-0000000000000000", localAuth, nil); code != http.StatusNotFound || localErrCode(out) != "not_found" {
		t.Fatalf("get unknown: %d %v", code, out)
	}

	// Newest first, one a page, every sandbox once, then no next.
	infos := compatOf(a).m.List(localOwner)
	slices.SortFunc(infos, func(x, y sbx.Info) int {
		if c := y.Created.UnixMilli() - x.Created.UnixMilli(); c != 0 {
			return int(c)
		}
		return strings.Compare(y.ID, x.ID)
	})
	var paged []string
	after := ""
	for range 4 {
		q := "/v1/sandboxes?limit=1"
		if after != "" {
			q += "&after=" + after
		}
		code, out := localCall(t, srv, "GET", q, localAuth, nil)
		list, _ := out["sandboxes"].([]any)
		if code != http.StatusOK || len(list) > 1 {
			t.Fatalf("page: %d %v", code, out)
		}
		for _, s := range list {
			paged = append(paged, fmt.Sprint(s.(map[string]any)["id"]))
		}
		if out["next"] == nil {
			break
		}
		after = fmt.Sprint(out["next"])
	}
	want := []string{infos[0].ID, infos[1].ID, infos[2].ID}
	if !slices.Equal(paged, want) {
		t.Fatalf("pages %v, want %v", paged, want)
	}
	for q, want := range map[string][]string{
		"label=n:2":                {ids[2]},
		"label=all:yes&label=n:0":  {ids[0]},
		"label=n:9":                nil,
		"status=paused":            {ids[1]},
		"status=running&label=n:1": nil,
	} {
		_, out := localCall(t, srv, "GET", "/v1/sandboxes?"+q, localAuth, nil)
		var got []string
		for _, s := range out["sandboxes"].([]any) {
			got = append(got, fmt.Sprint(s.(map[string]any)["id"]))
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", q, got, want)
		}
	}
	for _, q := range []string{"limit=0", "limit=x", "after=nope", "after=12:", "after=x:local-1"} {
		if code, _ := localCall(t, srv, "GET", "/v1/sandboxes?"+q, localAuth, nil); code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", q, code)
		}
	}

	// A list drops what the shim held for a sandbox that is gone, and keeps the rest.
	c := compatOf(a)
	c.mu.Lock()
	c.meta["local-gone"] = localMeta{labels: map[string]string{"a": "b"}}
	c.mu.Unlock()
	localCall(t, srv, "GET", "/v1/sandboxes", localAuth, nil)
	c.mu.Lock()
	_, gone := c.meta["local-gone"]
	kept := len(c.meta)
	c.mu.Unlock()
	if gone || kept != 3 {
		t.Fatalf("after a list: gone held %v, %d held, want 3", gone, kept)
	}

	// PATCH replaces what it names and keeps the rest.
	code, out = localCall(t, srv, "PATCH", "/v1/sandboxes/"+ids[0], localAuth, map[string]any{"metadata": map[string]string{"m": "1"}})
	if l, _ := out["labels"].(map[string]any); code != http.StatusOK || l["n"] != "0" || out["metadata"].(map[string]any)["m"] != "1" {
		t.Fatalf("patch metadata: %d %v", code, out)
	}
	code, out = localCall(t, srv, "PATCH", "/v1/sandboxes/"+ids[0], localAuth, map[string]any{"labels": map[string]string{"x": "y"}})
	if l, _ := out["labels"].(map[string]any); code != http.StatusOK || len(l) != 1 || l["x"] != "y" || out["metadata"].(map[string]any)["m"] != "1" {
		t.Fatalf("patch labels: %d %v", code, out)
	}
	for name, tc := range map[string]struct {
		id   string
		body any
		code int
	}{
		"network":    {ids[0], map[string]any{"network": map[string]string{"mode": "none"}}, http.StatusNotImplemented},
		"bad labels": {ids[0], map[string]any{"labels": map[string]int{"a": 1}}, http.StatusBadRequest},
		"not object": {ids[0], []int{1}, http.StatusBadRequest},
		"unknown":    {"local-0000000000000000", map[string]any{"labels": map[string]string{}}, http.StatusNotFound},
	} {
		if code, out := localCall(t, srv, "PATCH", "/v1/sandboxes/"+tc.id, localAuth, tc.body); code != tc.code {
			t.Errorf("patch %s: %d %v, want %d", name, code, out, tc.code)
		}
	}
}

// Pause, resume, timeout and connect answer the sandbox; connect resumes a paused one and never shortens a lifetime;
// a delete, or a sandbox's end any other way, drops what the shim held for it.
func TestServeLocalCompatLifecycle(t *testing.T) {
	a, srv := newTestLocalAPI(t)
	c := compatOf(a)
	id := compatCreate(t, srv, map[string]any{"metadata": map[string]string{"k": "v"}})
	expiresIn := func(out map[string]any) time.Duration {
		t.Helper()
		at, err := time.Parse(time.RFC3339, fmt.Sprint(out["expiresAt"]))
		if err != nil {
			t.Fatalf("expiresAt %v: %v", out["expiresAt"], err)
		}
		return time.Until(at)
	}
	call := func(method, path string, body any, want int) map[string]any {
		t.Helper()
		code, out := localCall(t, srv, method, path, localAuth, body)
		if code != want {
			t.Fatalf("%s %s: %d %v, want %d", method, path, code, out, want)
		}
		return out
	}
	base := "/v1/sandboxes/" + id
	if out := call("POST", base+"/timeout", map[string]any{"ttlSeconds": 120}, 200); out["id"] != id || out["status"] != "running" ||
		expiresIn(out) < 110*time.Second {
		t.Fatalf("timeout: %v", out)
	}
	if out := call("POST", base+"/connect", map[string]any{"ttlSeconds": 30, "wait": true}, 200); expiresIn(out) < 110*time.Second {
		t.Fatalf("connect shortened the lifetime: %v", out["expiresAt"])
	}
	if out := call("POST", base+"/connect", map[string]any{"ttlSeconds": 600}, 200); expiresIn(out) < 590*time.Second {
		t.Fatalf("connect did not extend the lifetime: %v", out["expiresAt"])
	}
	if out := call("POST", base+"/pause", nil, 200); out["status"] != "paused" || out["metadata"].(map[string]any)["k"] != "v" {
		t.Fatalf("pause: %v", out)
	}
	if out := call("POST", base+"/resume", map[string]any{}, 200); out["status"] != "running" {
		t.Fatalf("resume: %v", out)
	}
	// A resume of a running sandbox is the host's refusal, as it came.
	if code, out := localCall(t, srv, "POST", base+"/resume", localAuth, nil); code != http.StatusConflict {
		t.Fatalf("resume running: %d %v", code, out)
	}
	call("POST", base+"/pause", nil, 200)
	if out := call("POST", base+"/connect", nil, 200); out["status"] != "running" {
		t.Fatalf("connect paused: %v", out)
	}
	if out := call("POST", base+"/connect", nil, 200); out["status"] != "running" {
		t.Fatalf("connect running, no ttl: %v", out)
	}
	call("POST", "/v1/sandboxes/local-0000000000000000/connect", nil, 404)
	call("POST", base+"/connect", "nope", 400)
	call("POST", "/v1/sandboxes/local-0000000000000000/pause", nil, 404)

	call("DELETE", base, nil, 204)
	c.mu.Lock()
	_, held := c.meta[id]
	c.mu.Unlock()
	if held {
		t.Fatal("a deleted sandbox's metadata is still held")
	}
	call("DELETE", base, nil, 404)

	// A sandbox that ends without a delete through the shim (its lifetime, a stop) is dropped too (OnGone).
	other := compatCreate(t, srv, map[string]any{"labels": map[string]string{"k": "v"}})
	if err := c.m.Destroy(localOwner, other); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	_, held = c.meta[other]
	c.mu.Unlock()
	if held {
		t.Fatal("an ended sandbox's metadata is still held")
	}
}

// A resume that another resume beat joins it, as at the controller: 200 with the running sandbox, its lifetime extended
// to ttlSeconds and never shortened.
func TestServeLocalCompatResumeJoins(t *testing.T) {
	a, srv := newTestLocalAPI(t)
	c := compatOf(a)
	id := compatCreate(t, srv, map[string]any{"ttlSeconds": 60})
	// A call bound to a local grant, as localAPI.ServeHTTP binds one.
	tok, err := a.grants.token()
	if err != nil {
		t.Fatal(err)
	}
	adm := a.auth("Bearer " + tok)
	if adm.Status != 0 {
		t.Fatalf("grant refused: %d", adm.Status)
	}
	r := httptest.NewRequest("POST", "/v1/sandboxes/"+id+"/resume", nil).WithContext(adm.Bind(context.Background()))
	expires := func() time.Duration {
		t.Helper()
		info, ok := c.info(id)
		if !ok || info.Expires == nil || info.Paused {
			t.Fatalf("sandbox %+v (found %v)", info, ok)
		}
		return time.Until(*info.Expires)
	}
	// Running already (another resume took it): the host's 409 becomes this resume's join.
	if rec := c.resume(r, id, []byte(`{"ttlSeconds":600,"extendOnly":true}`), 600); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), "alreadyRunning") || expires() < 590*time.Second {
		t.Fatalf("join with ttlSeconds: %d %s, expires in %s", rec.Code, rec.Body, expires())
	}
	if rec := c.resume(r, id, nil, 30); rec.Code != http.StatusOK || expires() < 590*time.Second {
		t.Fatalf("a join shortened the lifetime: %d, expires in %s", rec.Code, expires())
	}
	localCall(t, srv, "POST", "/v1/sandboxes/"+id+"/pause", localAuth, nil)
	if rec := c.resume(r, id, []byte(`{}`), 0); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "alreadyRunning") {
		t.Fatalf("resume of a paused sandbox: %d %s", rec.Code, rec.Body)
	}
	expires()
	if rec := c.resume(r, "local-0000000000000000", nil, 0); rec.Code != http.StatusNotFound {
		t.Fatalf("resume of no sandbox: %d %s", rec.Code, rec.Body)
	}
}

// gateRuntime's restores wait for open, so a create is under way while another call comes.
type gateRuntime struct {
	testLocalRuntime
	open     chan struct{}
	restores atomic.Int32
}

func (r *gateRuntime) Restore(ctx context.Context, tpl, id string) (sbx.Clone, error) {
	r.restores.Add(1)
	select {
	case <-r.open:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return r.testLocalRuntime.Restore(ctx, tpl, id)
}

// A create's Idempotency-Key names one sandbox: a retry, or a call while the first still runs, gets it; a create that
// made none lets the key go; a key is held 10 minutes.
func TestServeLocalCompatIdempotency(t *testing.T) {
	rt := &gateRuntime{testLocalRuntime: testLocalRuntime{root: t.TempDir()}, open: make(chan struct{})}
	a, srv := newTestLocalAPIWith(t, rt)
	c := compatOf(a)
	create := func(key string, body any) (int, http.Header, map[string]any, error) {
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest("POST", srv.URL+"/v1/sandboxes", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+testLocalKey)
		req.Header.Set("Idempotency-Key", key)
		res, err := srv.Client().Do(req)
		if err != nil {
			return 0, nil, nil, err
		}
		defer res.Body.Close()
		var out map[string]any
		err = json.NewDecoder(res.Body).Decode(&out)
		return res.StatusCode, res.Header, out, err
	}
	// Three creates with one key while the first restores: one sandbox, and all three answer it (a call that comes
	// after the first settled takes the replay path, one before it the wait).
	results := make(chan string, 3)
	for range 3 {
		go func() {
			code, _, out, err := create("k1", nil)
			if err != nil || code/100 != 2 {
				results <- fmt.Sprintf("%d %v %v", code, out, err)
				return
			}
			results <- fmt.Sprint(out["id"])
		}()
	}
	for rt.restores.Load() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	close(rt.open)
	first := <-results
	for range 2 {
		if got := <-results; got != first || !strings.HasPrefix(got, "local-") {
			t.Fatalf("same key: %q and %q", first, got)
		}
	}
	if n := len(c.m.List(localOwner)); n != 1 || rt.restores.Load() != 1 {
		t.Fatalf("%d sandboxes from %d restores for one key", n, rt.restores.Load())
	}
	if again := compatCreate(t, srv, nil, "Idempotency-Key", "k1"); again != first {
		t.Fatalf("a retry made %s, want %s", again, first)
	}

	// A create that made no sandbox lets its key go: the retry runs.
	if code, _, _, _ := create("k2", map[string]any{"template": "nope"}); code != http.StatusNotFound {
		t.Fatalf("failed create: %d", code)
	}
	second := compatCreate(t, srv, nil, "Idempotency-Key", "k2")
	if second == first {
		t.Fatal("a new key made no new sandbox")
	}

	// A deleted sandbox's key answers not found; past 10 minutes a key makes a new sandbox.
	localCall(t, srv, "DELETE", "/v1/sandboxes/"+first, localAuth, nil)
	if code, _, _, _ := create("k1", nil); code != http.StatusNotFound {
		t.Fatalf("the key of a deleted sandbox: %d", code)
	}
	c.mu.Lock()
	c.now = func() time.Time { return time.Now().Add(localIdemFor) }
	c.mu.Unlock()
	if third := compatCreate(t, srv, nil, "Idempotency-Key", "k1"); third == first || third == second {
		t.Fatalf("an expired key gave back %s", third)
	}
}

// A create that waits past idemWait for the one under way with its key answers 409 idempotency_in_progress, which both
// SDKs retry, instead of running on a grant that may have run out meanwhile.
func TestServeLocalCompatIdempotencyInProgress(t *testing.T) {
	rt := &gateRuntime{testLocalRuntime: testLocalRuntime{root: t.TempDir()}, open: make(chan struct{})}
	a, srv := newTestLocalAPIWith(t, rt)
	c := compatOf(a)
	c.mu.Lock()
	c.idemWait = 20 * time.Millisecond
	c.mu.Unlock()
	hdr := map[string]string{"Authorization": "Bearer " + testLocalKey, "Idempotency-Key": "k"}
	firstDone := make(chan int, 1)
	go func() {
		req, _ := http.NewRequest("POST", srv.URL+"/v1/sandboxes", nil)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		res, err := srv.Client().Do(req)
		if err != nil {
			firstDone <- 0
			return
		}
		res.Body.Close()
		firstDone <- res.StatusCode
	}()
	for rt.restores.Load() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	code, out := localCall(t, srv, "POST", "/v1/sandboxes", hdr, nil)
	if e, _ := out["error"].(map[string]any); code != http.StatusConflict || e["code"] != "idempotency_in_progress" || e["retryable"] != true {
		t.Fatalf("a create waiting past idemWait: %d %v", code, out)
	}
	close(rt.open)
	if code := <-firstDone; code != http.StatusCreated {
		t.Fatalf("the first create: %d", code)
	}
}

// claim's wait, step by step: a create under way is waited for; one that made a sandbox answers it, one that made none
// hands the key on; the wait ends at its limit or with the caller; at the cap the oldest settled key goes.
func TestServeLocalCompatIdempotencyClaim(t *testing.T) {
	c := &localCompat{now: time.Now, idem: map[string]*localCreate{}}
	type got struct {
		e      *localCreate
		replay string
	}
	claimLater := func(key string, wait time.Duration) chan got {
		ch := make(chan got, 1)
		go func() {
			e, replay := c.claim(context.Background(), key, wait)
			ch <- got{e, replay}
		}()
		return ch
	}
	for _, made := range []string{"local-1", ""} {
		e, _ := c.claim(context.Background(), "k", time.Minute)
		waiter := claimLater("k", time.Minute)
		select {
		case g := <-waiter:
			t.Fatalf("a claim did not wait for the create under way: %+v", g)
		case <-time.After(50 * time.Millisecond):
		}
		c.settle("k", e, made)
		g := <-waiter
		if made != "" && (g.e != nil || g.replay != made) {
			t.Fatalf("after a create that made %s: %+v", made, g)
		}
		if made == "" {
			if g.e == nil || g.replay != "" || c.idem["k"] != g.e {
				t.Fatalf("after a create that made none, the waiter runs it: %+v", g)
			}
			c.settle("k", g.e, "")
		}
		delete(c.idem, "k")
	}
	e, _ := c.claim(context.Background(), "k", time.Minute)
	if g := <-claimLater("k", 10*time.Millisecond); g.e != nil || g.replay != "" {
		t.Fatalf("a wait past its limit: %+v", g)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if g, replay := c.claim(ctx, "k", time.Minute); g != nil || replay != "" {
		t.Fatalf("a claim whose caller left: %v %q", g, replay)
	}
	c.settle("k", e, "")

	now := time.Now()
	for i := range maxLocalIdem {
		c.idem[fmt.Sprint(i)] = &localCreate{done: make(chan struct{}), at: now.Add(time.Duration(i) * time.Millisecond), id: "local-x"}
	}
	if e, _ := c.claim(context.Background(), "new", time.Minute); e == nil || c.idem["new"] != e || c.idem["0"] != nil ||
		len(c.idem) != maxLocalIdem {
		t.Fatalf("at the cap: held %v, oldest held %v, %d keys", c.idem["new"] != nil, c.idem["0"] != nil, len(c.idem))
	}
}

// The view of a sandbox in each of its states, as hostView shows it.
func TestServeLocalCompatView(t *testing.T) {
	c := &localCompat{meta: map[string]localMeta{"s": {labels: map[string]string{"a": "b"}, network: json.RawMessage(`{"mode":"none"}`)}}}
	created := time.Date(2026, 12, 17, 10, 0, 0, 123456789, time.UTC)
	exp := created.Add(time.Hour)
	v := c.view(sbx.Info{ID: "s", Template: "py", Created: created, Expires: &exp, State: "active", PauseOnTimeout: true,
		EnvNames: []string{"A"}, Shape: sbx.Size{VCPUs: 2, MemMiB: 2048}, StateReason: "r", ForkedFrom: "p", CheckpointRev: 3}, nil)
	for k, want := range map[string]any{"status": "running", "createdAt": "2026-12-17T10:00:00.123Z", "readyAt": "2026-12-17T10:00:00.123Z",
		"expiresAt": "2026-12-17T11:00:00.123Z", "onTimeout": "pause", "image": "template:py", "size": "py", "vcpus": 2,
		"memoryMB": 2048, "stateReason": "r", "forkedFrom": "p", "checkpointRevision": int64(3)} {
		if v[k] != want {
			t.Errorf("%s = %#v, want %#v", k, v[k], want)
		}
	}
	if b, _ := json.Marshal(v["network"]); string(b) != `{"mode":"none"}` {
		t.Errorf("network %s", b)
	}
	for state, info := range map[string]sbx.Info{
		"paused":      {ID: "p", Paused: true, State: sbx.StatePaused},
		"interrupted": {ID: "i", State: sbx.StateInterrupted},
		"running":     {ID: "w", State: "warm"},
	} {
		v := c.view(info, nil)
		if _, ready := v["readyAt"]; v["status"] != state || ready != (state == "running") {
			t.Errorf("%s: %v", state, v)
		}
	}
}

// Calls the shim does not answer reach sbx.Server as they came.
func TestServeLocalCompatPassThrough(t *testing.T) {
	_, srv := newTestLocalAPI(t)
	id := compatCreate(t, srv, nil)
	if code, out := localCall(t, srv, "POST", "/v1/sandboxes/"+id+"/exec", localAuth, map[string]any{"cmd": "true"}); code != http.StatusOK {
		t.Fatalf("exec: %d %v", code, out)
	}
	if code, out := localCall(t, srv, "PUT", "/v1/sandboxes/"+id+"/env", localAuth, map[string]any{"env": map[string]string{"A": "1"}}); code/100 != 2 {
		t.Fatalf("env: %d %v", code, out)
	}
	if code, out := localCall(t, srv, "GET", "/v1/stats", localAuth, nil); code != http.StatusOK || out["live"] == nil {
		t.Fatalf("stats: %d %v", code, out)
	}
}
