package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEnsureDevStdioInCreatesStandardLinksIdempotently(t *testing.T) {
	dev := t.TempDir()
	ensureDevStdioIn(dev)

	want := map[string]string{
		"fd":     "/proc/self/fd",
		"stdin":  "/proc/self/fd/0",
		"stdout": "/proc/self/fd/1",
		"stderr": "/proc/self/fd/2",
	}
	for name, target := range want {
		got, err := os.Readlink(filepath.Join(dev, name))
		if err != nil {
			t.Fatalf("readlink %s: %v", name, err)
		}
		if got != target {
			t.Fatalf("%s -> %q, want %q", name, got, target)
		}
	}

	// Second call is a no-op and preserves all links.
	ensureDevStdioIn(dev)
	for name, target := range want {
		got, err := os.Readlink(filepath.Join(dev, name))
		if err != nil || got != target {
			t.Fatalf("after second call: %s -> %q (%v), want %q", name, got, err, target)
		}
	}
}

func TestEnsureDevStdioInPreservesExistingEntries(t *testing.T) {
	dev := t.TempDir()
	customLink := filepath.Join(dev, "stdin")
	if err := os.Symlink("/custom/stdin", customLink); err != nil {
		t.Fatal(err)
	}
	regularFile := filepath.Join(dev, "stderr")
	if err := os.WriteFile(regularFile, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}

	ensureDevStdioIn(dev)

	if got, err := os.Readlink(customLink); err != nil || got != "/custom/stdin" {
		t.Fatalf("existing symlink changed: %q (%v)", got, err)
	}
	if b, err := os.ReadFile(regularFile); err != nil || string(b) != "keep" {
		t.Fatalf("existing file changed: %q (%v)", string(b), err)
	}
	for _, pair := range [][2]string{{"fd", "/proc/self/fd"}, {"stdout", "/proc/self/fd/1"}} {
		if got, err := os.Readlink(filepath.Join(dev, pair[0])); err != nil || got != pair[1] {
			t.Fatalf("%s -> %q (%v), want %q", pair[0], got, err, pair[1])
		}
	}
}
