package durable

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// A rename whose directory flush fails reports ErrRenamedUnsynced, and the new file is the one in place: a caller that
// cleans up after a failed write must treat it as written.
func TestAReplaceWhoseDirectoryFlushFailsSaysTheNewFileIsInPlace(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	flushed := syncDir
	syncDir = func(string) error { return errors.New("injected flush failure") }
	defer func() { syncDir = flushed }()
	err := ReplaceSynced(path, []byte("new"))
	if !errors.Is(err, ErrRenamedUnsynced) {
		t.Fatalf("ReplaceSynced: %v, want ErrRenamedUnsynced", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "new" {
		t.Fatalf("file holds %q after the rename, want new", b)
	}
	// A write that fails before its rename says nothing of the kind.
	syncDir = flushed
	if err := ReplaceSynced(filepath.Join(dir, "missing", "x.json"), []byte("x")); err == nil ||
		errors.Is(err, ErrRenamedUnsynced) {
		t.Fatalf("a write into a missing directory: %v", err)
	}
}
