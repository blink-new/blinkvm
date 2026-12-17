package main

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const (
	// GuestEgressCAPath holds the sandbox's public ephemeral egress CA certificate in tmpfs.
	GuestEgressCAPath = "/run/blink/egress-ca.crt"
	// GuestCABundlePath holds the system CA bundle concatenated with the sandbox's egress CA.
	GuestCABundlePath = "/run/blink/ca-bundle.crt"
)

type caInstallPaths struct {
	caCert       string
	caBundle     string
	systemBundle string
	systemCADir  string
	profileFile  string
	updateCmd    string
}

var defaultCAPaths = caInstallPaths{
	caCert:       GuestEgressCAPath,
	caBundle:     GuestCABundlePath,
	systemBundle: "/etc/ssl/certs/ca-certificates.crt",
	systemCADir:  "/usr/local/share/ca-certificates",
	profileFile:  "/etc/profile.d/blink-egress-ca.sh",
	updateCmd:    "update-ca-certificates",
}

// validatePublicCACert ensures the guest only ever accepts a single public X.509 CA certificate
// and never private key material.
func validatePublicCACert(pemBytes []byte) error {
	if strings.Contains(strings.ToUpper(string(pemBytes)), "PRIVATE KEY") {
		return errors.New("refusing CA PEM containing private key material")
	}
	block, rest := pem.Decode(pemBytes)
	if block == nil || block.Type != "CERTIFICATE" {
		return errors.New("CA payload must be a PEM CERTIFICATE")
	}
	if next, _ := pem.Decode(rest); next != nil {
		return errors.New("CA payload must contain exactly one CERTIFICATE block")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("invalid CA certificate: %w", err)
	}
	if !cert.IsCA {
		return errors.New("certificate is not a CA")
	}
	return nil
}

// installEgressCA writes ONLY the sandbox's public CA certificate into the guest trust store
// and exports standard CA bundle environment paths for OpenSSL, curl, git, Python, Node, and Deno.
func installEgressCA(pemText string, p caInstallPaths) error {
	pemBytes := []byte(strings.TrimSpace(pemText) + "\n")
	if err := validatePublicCACert(pemBytes); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p.caCert), 0o755); err != nil {
		return fmt.Errorf("create CA dir: %w", err)
	}
	if err := writeFileAtomic(p.caCert, pemBytes, 0o644); err != nil {
		return fmt.Errorf("write egress CA: %w", err)
	}

	if p.systemCADir != "" {
		if st, err := os.Stat(p.systemCADir); err == nil && st.IsDir() {
			dst := filepath.Join(p.systemCADir, "blink-egress-ca.crt")
			if err := writeFileAtomic(dst, pemBytes, 0o644); err == nil && p.updateCmd != "" {
				if bin, err := exec.LookPath(p.updateCmd); err == nil {
					_ = children.run(exec.Command(bin))
				}
			}
		}
	}

	// Build a combined bundle after update-ca-certificates completes so runtimes honoring
	// SSL_CERT_FILE / REQUESTS_CA_BUNDLE / CURL_CA_BUNDLE / GIT_SSL_CAINFO read the updated system roots.
	var bundle []byte
	if p.systemBundle != "" {
		if sys, err := os.ReadFile(p.systemBundle); err == nil {
			bundle = append(bundle, sys...)
			if len(bundle) > 0 && bundle[len(bundle)-1] != '\n' {
				bundle = append(bundle, '\n')
			}
		}
	}
	if !bytes.Contains(bundle, bytes.TrimSpace(pemBytes)) {
		bundle = append(bundle, pemBytes...)
	}
	if err := os.MkdirAll(filepath.Dir(p.caBundle), 0o755); err != nil {
		return fmt.Errorf("create bundle dir: %w", err)
	}
	if err := writeFileAtomic(p.caBundle, bundle, 0o644); err != nil {
		return fmt.Errorf("write CA bundle: %w", err)
	}

	if p.profileFile != "" {
		if st, err := os.Stat(filepath.Dir(p.profileFile)); err == nil && st.IsDir() {
			profile := fmt.Sprintf(
				"export SSL_CERT_FILE=%q\nexport REQUESTS_CA_BUNDLE=%q\nexport CURL_CA_BUNDLE=%q\nexport GIT_SSL_CAINFO=%q\nexport NODE_EXTRA_CA_CERTS=%q\nexport DENO_CERT=%q\n",
				p.caBundle, p.caBundle, p.caBundle, p.caBundle, p.caCert, p.caCert,
			)
			_ = writeFileAtomic(p.profileFile, []byte(profile), 0o644)
		}
	}
	return nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func egressCAEnv() []string {
	if _, err := os.Stat(GuestEgressCAPath); err != nil {
		return nil
	}
	bundle := GuestCABundlePath
	if _, err := os.Stat(bundle); err != nil {
		bundle = GuestEgressCAPath
	}
	return []string{
		"SSL_CERT_FILE=" + bundle,
		"REQUESTS_CA_BUNDLE=" + bundle,
		"CURL_CA_BUNDLE=" + bundle,
		"GIT_SSL_CAINFO=" + bundle,
		"NODE_EXTRA_CA_CERTS=" + GuestEgressCAPath,
		"DENO_CERT=" + GuestEgressCAPath,
	}
}
