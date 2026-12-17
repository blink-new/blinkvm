package sbx

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"sync"
	"time"
)

// HostTLS is the sandbox API's TLS identity on a host with a controller (architecture 4.4, client entry): the host
// makes its own ECDSA P-256 key at boot and sends the public half in its hello; the controller signs a day-long
// certificate for it and the host's private IP. The listener serves only while it holds a certificate that has not
// expired, so an expired one is never presented.
type HostTLS struct {
	key  *ecdsa.PrivateKey
	now  func() time.Time
	mu   sync.RWMutex
	cert *tls.Certificate
	end  time.Time
}

// NewHostTLS makes the host's key.
func NewHostTLS() (*HostTLS, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &HostTLS{key: k, now: time.Now}, nil
}

// PublicKey is the host key's public half as SPKI DER, base64url: the hello's tlsKey.
func (h *HostTLS) PublicKey() string {
	der, _ := x509.MarshalPKIXPublicKey(&h.key.PublicKey)
	return base64.RawURLEncoding.EncodeToString(der)
}

// SetCertificate installs a certificate from the controller ("sandbox-cert"). It must certify this host's own key and
// still be valid; otherwise nothing changes.
func (h *HostTLS) SetCertificate(certPEM string) error {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return errors.New("sandbox-cert: no PEM certificate")
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	pub, ok := c.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&h.key.PublicKey) {
		return errors.New("sandbox-cert: the certificate is not for this host's key")
	}
	if !h.now().Before(c.NotAfter) {
		return errors.New("sandbox-cert: the certificate has expired")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.cert = &tls.Certificate{Certificate: [][]byte{block.Bytes}, PrivateKey: h.key, Leaf: c}
	h.end = c.NotAfter
	return nil
}

// Remaining is how long the current certificate stays valid; zero without one.
func (h *HostTLS) Remaining() time.Duration {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.cert == nil {
		return 0
	}
	if d := h.end.Sub(h.now()); d > 0 {
		return d
	}
	return 0
}

// Config is the listener's TLS configuration: a handshake fails, rather than present an expired certificate.
func (h *HostTLS) Config() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			h.mu.RLock()
			defer h.mu.RUnlock()
			if h.cert == nil || !h.now().Before(h.end) {
				return nil, errors.New("no valid certificate yet")
			}
			return h.cert, nil
		},
	}
}
