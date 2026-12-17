package host

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func TestUnknownHostRoutesNeverReachGuest(t *testing.T) {
	runDir := t.TempDir()
	sock := filepath.Join(runDir, "guest.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	var guestHits atomic.Int32
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			guestHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	h := New(Config{SandboxID: "sbx_test", RunDir: runDir})
	h.mu.Lock()
	h.prepared = &PrepareSpec{}
	h.mu.Unlock()

	cases := []struct {
		method string
		target string
	}{
		{"PUT", "/_host/secret-rules"},
		{"GET", "/_host/ai-usage"},
		{"POST", "/_host/unknown"},
		{"DELETE", "/_host/secret-policy"},
		{"GET", "/_host"},
		{"GET", "/_host/"},
		{"PUT", "//_host/secret-rules"},
		{"GET", "/./_host/ai-usage"},
		{"GET", "/../_host/ai-usage"},
		{"GET", "/a/../_host/ai-usage"},
		{"PUT", "/%2f_host/secret-rules"},
		{"GET", "/%2e/_host/ai-usage"},
		{"GET", "/%2e%2e/_host/ai-usage"},
		{"GET", "/a/%2e%2e/_host/ai-usage"},
		{"PUT", "/%5fhost/secret-rules"},
		{"GET", "/%5fhost/status"},
		{"CONNECT", "//_host/secret-rules"},
		{"CONNECT", "/_host/secret-rules"},
	}
	for _, tc := range cases {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(tc.method, tc.target, nil)
		h.mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotImplemented {
			t.Errorf("%s %s: status = %d, want 501 (body=%q)", tc.method, tc.target, rec.Code, rec.Body.String())
		}
		var body struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Error.Code != "not_implemented" {
			t.Errorf("%s %s: unexpected JSON body %q", tc.method, tc.target, rec.Body.String())
		}
	}

	// Malformed RawPath fails closed with 400.
	badRec := httptest.NewRecorder()
	badReq := httptest.NewRequest("GET", "/ok", nil)
	badReq.URL.RawPath = "/%zz_host/secret-rules"
	h.mux.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("malformed RawPath: status = %d, want 400 (body=%q)", badRec.Code, badRec.Body.String())
	}

	// Legitimate canonical registered /_host routes remain reachable.
	statusRec := httptest.NewRecorder()
	h.mux.ServeHTTP(statusRec, httptest.NewRequest("GET", "/_host/status", nil))
	if statusRec.Code != http.StatusOK {
		t.Fatalf("GET /_host/status: status = %d, want 200 (body=%q)", statusRec.Code, statusRec.Body.String())
	}

	// Defense-in-depth: direct toGuest invocation also refuses /_host/* paths (canonical, uncleaned, encoded, CONNECT).
	for _, tc := range []struct {
		method string
		target string
	}{
		{"PUT", "/_host/secret-rules"},
		{"PUT", "//_host/secret-rules"},
		{"GET", "/%2f_host/ai-usage"},
		{"GET", "/%5fhost/secret-rules"},
		{"CONNECT", "//_host/secret-rules"},
	} {
		rec := httptest.NewRecorder()
		h.toGuest(rec, httptest.NewRequest(tc.method, tc.target, nil))
		if rec.Code != http.StatusNotImplemented {
			t.Fatalf("toGuest %s %s: status = %d, want 501", tc.method, tc.target, rec.Code)
		}
	}

	if got := guestHits.Load(); got != 0 {
		t.Fatalf("guest.sock received %d requests for internal /_host routes, want 0", got)
	}
}
