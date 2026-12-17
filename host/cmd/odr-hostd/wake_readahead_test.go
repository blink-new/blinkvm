package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCmdWakeReadAheadFlagsAndArgs(t *testing.T) {
	dir := t.TempDir()
	mem := filepath.Join(dir, "base.mem")
	ws := filepath.Join(dir, "working-set.list")
	if err := os.WriteFile(mem, make([]byte, 16*4096), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ws, []byte("R 0\nW 1000\nR f000\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Legacy positional invocation (async FADV_WILLNEED mode).
	if err := cmdWakeReadAhead([]string{mem, ws, "65536"}); err != nil {
		t.Fatalf("legacy wake-readahead failed: %v", err)
	}

	// Sync mode with flags and explicit "--" separator.
	if err := cmdWakeReadAhead([]string{"--sync", "65536", "--timeout-ms", "120", "--", mem, ws, "131072"}); err != nil {
		t.Fatalf("sync wake-readahead failed: %v", err)
	}

	// Sync mode with empty working-set path (missing working-set.list fallback).
	if err := cmdWakeReadAhead([]string{"--sync", "65536", "--timeout-ms", "120", "--", mem, "", "131072"}); err != nil {
		t.Fatalf("sync wake-readahead with empty wsPath failed: %v", err)
	}

	// Missing required positional arguments returns usage error.
	if err := cmdWakeReadAhead([]string{"--sync", "65536", "--", mem}); err == nil {
		t.Fatalf("expected usage error when fewer than 2 positional args supplied")
	}
}
