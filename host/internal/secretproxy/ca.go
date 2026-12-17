package secretproxy

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	// caLifetime covers MaxTTL (7 days) plus clock-skew headroom.
	caLifetime = 8 * 24 * time.Hour
	// leafLifetime bounds minted leaf certificates; renewed automatically before expiry.
	leafLifetime = 1 * time.Hour
	// leafRenewSkew refreshes a cached leaf when less than this much validity remains.
	leafRenewSkew = 10 * time.Minute
	// maxCachedLeaves caps per-sandbox leaf certs in host RAM to bound memory under SNI churn.
	maxCachedLeaves = 128
)

// SandboxCA is a per-sandbox ephemeral root CA held exclusively in host RAM.
// Its private key never enters the guest VM, checkpoints, forks, or logs.
type SandboxCA struct {
	sandboxID   string
	fingerprint string
	certPEM     []byte

	mu        sync.Mutex
	destroyed bool
	cert      *x509.Certificate
	key       *ecdsa.PrivateKey
	leaves    map[string]cachedLeaf
	order     []string
	now       func() time.Time
}

type cachedLeaf struct {
	tlsCert  *tls.Certificate
	signer   *managedSigner
	notAfter time.Time
}

// managedSigner guards an ephemeral leaf private key with an RWMutex so Destroy can zero its
// big.Int scalar backing words without racing concurrent crypto/tls handshakes.
type managedSigner struct {
	pub crypto.PublicKey
	mu  sync.RWMutex
	key *ecdsa.PrivateKey
}

func (s *managedSigner) Public() crypto.PublicKey { return s.pub }

func (s *managedSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.key == nil {
		return nil, errors.New("sandbox leaf key destroyed")
	}
	return s.key.Sign(r, digest, opts)
}

func (s *managedSigner) destroy() {
	s.mu.Lock()
	defer s.mu.Unlock()
	zeroECDSAKey(s.key)
	s.key = nil
}

func zeroECDSAKey(k *ecdsa.PrivateKey) {
	if k == nil || k.D == nil {
		return
	}
	clear(k.D.Bits())
	k.D.SetInt64(0)
}

// NewSandboxCA generates a fresh ephemeral ECDSA P-256 root CA for one sandbox.
func NewSandboxCA(sandboxID string, now func() time.Time) (*SandboxCA, error) {
	if now == nil {
		now = time.Now
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate sandbox CA key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	t := now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "Blink Sandbox Egress CA (" + sandboxID + ")",
			Organization: []string{"Blink Sandbox"},
		},
		NotBefore:             t.Add(-5 * time.Minute),
		NotAfter:              t.Add(caLifetime),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("sign sandbox CA certificate: %w", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse sandbox CA certificate: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	sum := sha256.Sum256(der)
	return &SandboxCA{
		sandboxID:   sandboxID,
		fingerprint: hex.EncodeToString(sum[:]),
		certPEM:     certPEM,
		cert:        parsed,
		key:         key,
		leaves:      make(map[string]cachedLeaf),
		now:         now,
	}, nil
}

// CertPEM returns a defensive copy of the public CA certificate PEM (never any key material).
func (ca *SandboxCA) CertPEM() []byte {
	return append([]byte(nil), ca.certPEM...)
}

// Fingerprint returns the SHA-256 hex digest of the public CA certificate DER.
func (ca *SandboxCA) Fingerprint() string {
	return ca.fingerprint
}

// MintLeaf returns a short-lived TLS server certificate signed by this sandbox's ephemeral CA
// for the validated host (DNS name or explicitly allowed IP literal).
func (ca *SandboxCA) MintLeaf(host string, ip netip.Addr, isIP bool) (*tls.Certificate, error) {
	if host == "" {
		return nil, errors.New("cannot mint leaf certificate for empty host")
	}
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if ca.destroyed || ca.key == nil || ca.cert == nil {
		return nil, errors.New("sandbox CA destroyed")
	}
	now := ca.now()
	if entry, ok := ca.leaves[host]; ok && entry.notAfter.After(now.Add(leafRenewSkew)) {
		return entry.tlsCert, nil
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate leaf key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	notAfter := now.Add(leafLifetime)
	if notAfter.After(ca.cert.NotAfter) {
		notAfter = ca.cert.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: host,
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	if isIP {
		tmpl.IPAddresses = []net.IP{ip.AsSlice()}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &leafKey.PublicKey, ca.key)
	if err != nil {
		return nil, fmt.Errorf("sign leaf certificate: %w", err)
	}
	parsedLeaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse leaf certificate: %w", err)
	}
	signer := &managedSigner{
		pub: leafKey.Public(),
		key: leafKey,
	}
	tlsCert := &tls.Certificate{
		Certificate: [][]byte{der, ca.cert.Raw},
		PrivateKey:  signer,
		Leaf:        parsedLeaf,
	}

	if prev, existed := ca.leaves[host]; existed {
		if prev.signer != nil {
			prev.signer.destroy()
		}
	} else {
		if len(ca.order) >= maxCachedLeaves {
			evict := ca.order[0]
			ca.order = ca.order[1:]
			if old, ok := ca.leaves[evict]; ok && old.signer != nil {
				old.signer.destroy()
			}
			delete(ca.leaves, evict)
		}
		ca.order = append(ca.order, host)
	}
	ca.leaves[host] = cachedLeaf{tlsCert: tlsCert, signer: signer, notAfter: notAfter}
	return tlsCert, nil
}

// Destroy clears cached leaves and zeroes the ephemeral CA and leaf private key scalar words in RAM.
func (ca *SandboxCA) Destroy() {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if ca.destroyed {
		return
	}
	ca.destroyed = true
	zeroECDSAKey(ca.key)
	for k, v := range ca.leaves {
		if v.signer != nil {
			v.signer.destroy()
		}
		delete(ca.leaves, k)
	}
	ca.key = nil
	ca.cert = nil
	ca.order = nil
}

// ValidatePublicCertPEM verifies that pemBytes contains exactly one valid X.509 CA certificate
// and zero private key blocks. Both the host and guest trust hooks enforce this invariant.
func ValidatePublicCertPEM(pemBytes []byte) (*x509.Certificate, error) {
	if strings.Contains(strings.ToUpper(string(pemBytes)), "PRIVATE KEY") {
		return nil, errors.New("refusing PEM containing private key material")
	}
	block, rest := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	if block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("unexpected PEM block type %q (want CERTIFICATE)", block.Type)
	}
	if next, _ := pem.Decode(rest); next != nil {
		return nil, errors.New("PEM must contain exactly one CERTIFICATE block")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("invalid X.509 certificate: %w", err)
	}
	if !cert.IsCA {
		return nil, errors.New("certificate is not a CA")
	}
	return cert, nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generate serial number: %w", err)
	}
	if n.Sign() <= 0 {
		n.SetInt64(1)
	}
	return n, nil
}
