package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestInstallEgressCAInstallsPublicCertAndRejectsPrivateKeys(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Blink Sandbox Test CA"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	dir := t.TempDir()
	sysBundle := filepath.Join(dir, "sys-ca.crt")
	if err := os.WriteFile(sysBundle, []byte("-----BEGIN CERTIFICATE-----\nSYS\n-----END CERTIFICATE-----\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	profileDir := filepath.Join(dir, "profile.d")
	if err := os.MkdirAll(profileDir, 0o755); err != nil {
		t.Fatal(err)
	}
	paths := caInstallPaths{
		caCert:       filepath.Join(dir, "run/blink/egress-ca.crt"),
		caBundle:     filepath.Join(dir, "run/blink/ca-bundle.crt"),
		systemBundle: sysBundle,
		profileFile:  filepath.Join(profileDir, "blink-egress-ca.sh"),
	}

	if err := installEgressCA(certPEM, paths); err != nil {
		t.Fatalf("installEgressCA: %v", err)
	}
	gotCA, err := os.ReadFile(paths.caCert)
	if err != nil || !strings.Contains(string(gotCA), "BEGIN CERTIFICATE") {
		t.Fatalf("egress CA file: %q %v", gotCA, err)
	}
	gotBundle, err := os.ReadFile(paths.caBundle)
	if err != nil || !strings.Contains(string(gotBundle), "SYS") || !strings.Contains(string(gotBundle), strings.TrimSpace(certPEM)) {
		t.Fatalf("combined bundle missing system or sandbox cert: %v", err)
	}
	gotProfile, err := os.ReadFile(paths.profileFile)
	if err != nil || !strings.Contains(string(gotProfile), "NODE_EXTRA_CA_CERTS=") || !strings.Contains(string(gotProfile), "SSL_CERT_FILE=") {
		t.Fatalf("profile script incomplete: %q %v", gotProfile, err)
	}

	// Must refuse PEM carrying private key bytes!
	keyDER, _ := x509.MarshalECPrivateKey(key)
	privPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	if err := installEgressCA(certPEM+privPEM, paths); err == nil {
		t.Fatal("installEgressCA accepted a PEM containing private key material")
	}

	// update-ca-certificates must execute before concatenating caBundle so updated roots are captured.
	sysCADir := filepath.Join(dir, "usr-local-ca")
	if err := os.MkdirAll(sysCADir, 0o755); err != nil {
		t.Fatal(err)
	}
	updateScript := filepath.Join(dir, "fake-update-ca")
	scriptBody := "#!/bin/sh\nprintf -- '-----BEGIN CERTIFICATE-----\\nUPDATED_ROOT\\n-----END CERTIFICATE-----\\n' > " + sysBundle + "\n"
	if err := os.WriteFile(updateScript, []byte(scriptBody), 0o755); err != nil {
		t.Fatal(err)
	}
	paths.systemCADir = sysCADir
	paths.updateCmd = updateScript
	if err := installEgressCA(certPEM, paths); err != nil {
		t.Fatalf("installEgressCA with updateCmd: %v", err)
	}
	updatedBundle, err := os.ReadFile(paths.caBundle)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(updatedBundle), "UPDATED_ROOT") || !strings.Contains(string(updatedBundle), strings.TrimSpace(certPEM)) {
		t.Fatalf("combined bundle did not capture output of update-ca-certificates: %s", updatedBundle)
	}
}
