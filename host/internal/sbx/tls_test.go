package sbx

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"
)

// testCA signs host certificates the way the controller does: the host's own key, its IP, a day.
type testCA struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
	pem  []byte
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour * 24 * 365)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &testCA{key: k, cert: c, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (ca *testCA) sign(t *testing.T, spkiB64 string, ip string, notAfter time.Time) string {
	t.Helper()
	der, _ := base64.RawURLEncoding.DecodeString(spkiB64)
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "h1"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: notAfter, IPAddresses: []net.IP{net.ParseIP(ip)},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	cder, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, pub, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cder}))
}

func TestHostTLSServesOnlyAValidCertificateForItsOwnKey(t *testing.T) {
	ca := newTestCA(t)
	h, err := NewHostTLS()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	h.now = func() time.Time { return now }
	// Another key's certificate, or an expired one, is refused and changes nothing.
	other, _ := NewHostTLS()
	if err := h.SetCertificate(ca.sign(t, other.PublicKey(), "127.0.0.1", now.Add(time.Hour))); err == nil {
		t.Fatal("a certificate for another key was installed")
	}
	if err := h.SetCertificate(ca.sign(t, h.PublicKey(), "127.0.0.1", now.Add(-time.Minute))); err == nil {
		t.Fatal("an expired certificate was installed")
	}
	if h.Remaining() != 0 {
		t.Fatal("no certificate yet")
	}
	if err := h.SetCertificate(ca.sign(t, h.PublicKey(), "127.0.0.1", now.Add(24*time.Hour))); err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", h.Config())
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca.pem)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}, DisableKeepAlives: true}}
	res, err := client.Get("https://" + ln.Addr().String())
	if err != nil {
		t.Fatalf("a client pinning the CA must connect: %v", err)
	}
	res.Body.Close()
	// Past its end the certificate is never presented: the handshake fails.
	now = now.Add(25 * time.Hour)
	if _, err := client.Get("https://" + ln.Addr().String()); err == nil {
		t.Fatal("an expired certificate was served")
	}
}

func TestVerifierAcceptsAnyKeyInItsSetAndSwapsTheSetAtOnce(t *testing.T) {
	mk := func() (ed25519.PrivateKey, string) {
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		return priv, base64.RawURLEncoding.EncodeToString(pub)
	}
	oldPriv, oldPub := mk()
	newPriv, newPub := mk()
	token := func(priv ed25519.PrivateKey) string {
		body, _ := json.Marshal(Claims{Team: "acme", Session: "ses_1", Scope: "sandbox", Exp: time.Now().Add(time.Minute).Unix()})
		claims := "v1." + base64.RawURLEncoding.EncodeToString(body)
		return claims + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(claims)))
	}
	v, _ := NewVerifier(oldPub, nil)
	if err := v.SetKeys([]string{newPub, oldPub}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []ed25519.PrivateKey{oldPriv, newPriv} {
		if _, err := v.Verify(token(p)); err != nil {
			t.Fatalf("a key in the set must verify: %v", err)
		}
	}
	// The rotation ends: the old key goes, and its tokens with it (the cache is cleared too).
	if err := v.SetKeys([]string{newPub}); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(token(oldPriv)); err == nil {
		t.Fatal("a token of a dropped key still verifies")
	}
	// A set that is too long, empty or holds a malformed key changes nothing.
	_, k3 := mk()
	_, k4 := mk()
	_, k5 := mk()
	for _, bad := range [][]string{{}, {newPub, k3, k4, k5, oldPub}, {newPub, "short"}} {
		if err := v.SetKeys(bad); err == nil {
			t.Fatalf("set %v accepted", bad)
		}
	}
	if _, err := v.Verify(token(newPriv)); err != nil {
		t.Fatalf("a refused set must leave the current one: %v", err)
	}
}
