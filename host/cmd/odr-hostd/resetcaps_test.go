package main

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

// Lowering every VM's disk cap is the first thing a start does: before its configuration is read, so a start that
// fails at any later step (here, a configuration that cannot be read) has lowered them already.
func TestTheResetIsTheFirstThingAStartDoes(t *testing.T) {
	called := false
	prev := resetCaps
	resetCaps = func() (int, error) { called = true; return 0, nil }
	defer func() { resetCaps = prev }()
	err := cmdServe([]string{"--config", filepath.Join(t.TempDir(), "missing.json")})
	if err == nil || !called {
		t.Fatalf("a start that failed at its configuration: reset %v, err %v", called, err)
	}
	// A reset that fails does not stop the start (the VM it could not reset is ended there): the start goes on to its
	// next step, here the configuration that cannot be read.
	called = false
	resetCaps = func() (int, error) { called = true; return 0, errors.New("io.max refused") }
	if err := cmdServe([]string{"--config", filepath.Join(t.TempDir(), "missing.json")}); !called || err == nil ||
		strings.Contains(err.Error(), "io.max refused") {
		t.Fatalf("a failed reset stopped the start: %v", err)
	}
}
