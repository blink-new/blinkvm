//go:build linux

package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/blink-new/blinkvm/host/internal/jail"
)

// pooledJail lays out what a released native slot keeps: dev/ with its device paths, an empty run/, an empty
// root-owned vols/ and the VMM binary.
func pooledJail(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, d := range []string{"dev/net", "run", "vols"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"dev/kvm", "dev/net/tun", "dev/urandom", "firecracker"} {
		if err := os.WriteFile(filepath.Join(dir, f), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestLeftoversAllowsOnlyAnEmptyVolsDir(t *testing.T) {
	dir := pooledJail(t)
	if left := leftovers(&jail.Jail{Dir: dir}); len(left) != 0 {
		t.Fatalf("a released pooled jail with an empty vols/ must hold no leftovers, got %v", left)
	}

	// A volume a VM left under vols/ is reported.
	if err := os.WriteFile(filepath.Join(dir, "vols", "vol0"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if left := leftovers(&jail.Jail{Dir: dir}); !slices.Equal(left, []string{"vols/vol0"}) {
		t.Fatalf("a file under vols/ must be reported, got %v", left)
	}

	// vols as a link (a VM pointing it elsewhere) is reported.
	dir = pooledJail(t)
	if err := os.Remove(filepath.Join(dir, "vols")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(dir, "vols")); err != nil {
		t.Fatal(err)
	}
	if left := leftovers(&jail.Jail{Dir: dir}); !slices.Equal(left, []string{"vols"}) {
		t.Fatalf("vols/ as a link must be reported, got %v", left)
	}
}

func TestJailLeftoversAllowsOnlyAnEmptyVolsDir(t *testing.T) {
	dir := pooledJail(t)
	// jailLeftovers accepts device nodes only under dev/; regular files stand in for them here, so drop them.
	for _, f := range []string{"dev/kvm", "dev/net/tun", "dev/urandom"} {
		if err := os.Remove(filepath.Join(dir, f)); err != nil {
			t.Fatal(err)
		}
	}
	if left := jailLeftovers(dir, "firecracker"); len(left) != 0 {
		t.Fatalf("a released pooled jail with an empty vols/ must hold no leftovers, got %v", left)
	}
	if err := os.WriteFile(filepath.Join(dir, "vols", "vol0"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if left := jailLeftovers(dir, "firecracker"); !slices.Equal(left, []string{"vols/vol0"}) {
		t.Fatalf("a file under vols/ must be reported, got %v", left)
	}
	if err := os.RemoveAll(filepath.Join(dir, "vols")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "vols"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if left := jailLeftovers(dir, "firecracker"); !slices.Equal(left, []string{"vols"}) {
		t.Fatalf("vols as a file must be reported, got %v", left)
	}
}
