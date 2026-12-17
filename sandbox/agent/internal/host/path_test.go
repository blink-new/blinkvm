package host

import (
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"testing"
)

func TestClientPathOK(t *testing.T) {
	for p, want := range map[string]bool{
		"/":                         true,
		"/exec":                     true,
		"/files/list":               true,
		"/ports/3000/":              true,
		"/ports/3000/_next/app.js":  true, // only the first segment is reserved
		"/ports/3000/a%2Fb":         true, // an escaped slash that makes no dot segment
		"/ports/3000/caf%C3%A9":     true,
		"/_host/init":               false,
		"/%5fhost/init":             false, // the router unescapes it to /_host/init
		"/%5Frestore":               false,
		"/_env":                     false,
		"/files/%2e%2e/_host":       false,
		"/files/a%2F..%2F..%2F_env": false, // escaped slashes that make dot segments
		"/files/./x":                false,
		"//_host/init":              false,
		"/files//x":                 false,
		`/files\x`:                  false,
		"/files/%5cx":               false,
		"/files/%00":                false,
		"/files/%zz":                false,
		"exec":                      false,
	} {
		if got := clientPathOK(p); got != want {
			t.Errorf("clientPathOK(%q) = %v, want %v", p, got, want)
		}
	}
}

// The direct listener refuses internal and non-canonical paths before the token check and before the guest.
func TestDirectRefusesInternalPaths(t *testing.T) {
	h := New(Config{SandboxID: "sbx_a", RunDir: t.TempDir()})
	h.dataToken, h.ready = "tok", true
	srv := httptest.NewServer(h.Direct())
	defer srv.Close()
	get := func(path string) int {
		req, _ := http.NewRequest("GET", srv.URL+path, nil)
		req.Header.Set("authorization", "Bearer tok")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	for _, p := range []string{
		"/v1/sandboxes/sbx_a/_env",
		"/v1/sandboxes/sbx_a/%5fenv",
		"/v1/sandboxes/sbx_a/%5Frestore",
		"/v1/sandboxes/sbx_a/files%2F..%2F_env",
		"/v1/sandboxes/sbx_a/files/%2e%2e/_link",
		"/v1/sandboxes/sbx_b/exec",
	} {
		if code := get(p); code != 404 {
			t.Errorf("%s: got %d, want 404", p, code)
		}
	}
	// A plain path passes the checks and reaches the guest, which is not running here.
	if code := get("/v1/sandboxes/sbx_a/files?path=/etc/hosts"); code != 503 {
		t.Errorf("plain path: got %d, want 503 from the missing guest", code)
	}
}

// A direct caller cannot name the app's host, or the Host it is shown instead: the relay-only headers are the
// controller's alone (issue 719, E2B's maskRequestHost).
func TestDirectDropsTheAppHostHeader(t *testing.T) {
	var got http.Header
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = r.Header.Clone() }))
	defer guest.Close()
	u, _ := url.Parse(guest.URL)
	h := New(Config{SandboxID: "sbx_a", RunDir: t.TempDir()})
	h.dataToken, h.ready = "tok", true
	h.guestProxy = &httputil.ReverseProxy{Rewrite: func(pr *httputil.ProxyRequest) { pr.SetURL(u) }}
	srv := httptest.NewServer(h.Direct())
	defer srv.Close()
	req, _ := http.NewRequest("GET", srv.URL+"/v1/sandboxes/sbx_a/ports/3000/", nil)
	req.Header.Set("authorization", "Bearer tok")
	req.Header.Set("X-Odr-App-Host", "attacker.example")
	req.Header.Set("X-Odr-App-Host-Mask", "internal.example")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if got == nil || got.Get("X-Odr-App-Host") != "" || got.Get("X-Odr-App-Host-Mask") != "" {
		t.Fatalf("the guest got %v", got)
	}
}
