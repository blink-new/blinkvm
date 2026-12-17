package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestCloneCredentialIsolatesMutatedSlices(t *testing.T) {
	a := &agent{
		runnerCred: &syscall.Credential{Uid: 1001, Gid: 1001, Groups: []uint32{27, 999}},
		runnerEnv:  []string{"HOME=/home/runner", "USER=runner"},
	}
	cred1, env1, err := a.cachedRunnerCredential()
	if err != nil {
		t.Fatalf("cachedRunnerCredential: %v", err)
	}
	cred1.Groups[0] = 42
	env1[0] = "HOME=/tmp/mutated"
	_ = append(env1, "EXTRA=1")

	cred2, env2, err := a.cachedRunnerCredential()
	if err != nil {
		t.Fatalf("cachedRunnerCredential second call: %v", err)
	}
	if cred2.Groups[0] != 27 {
		t.Fatalf("cached groups were mutated: %v", cred2.Groups)
	}
	if env2[0] != "HOME=/home/runner" || len(env2) != 2 {
		t.Fatalf("cached env was mutated: %v", env2)
	}
}

func TestReadFileWarmFollowsSymlinkAndSkipsDirs(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "ca-certificates.crt")
	if err := os.WriteFile(target, []byte("cert-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "ca-link.crt")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if got := readFileWarm(link); got != int64(len("cert-bytes")) {
		t.Fatalf("expected %d bytes through symlink, got %d", len("cert-bytes"), got)
	}
	if got := readFileWarm(dir); got != 0 {
		t.Fatalf("expected 0 bytes for directory, got %d", got)
	}
	if got := readFileWarm(filepath.Join(dir, "missing")); got != 0 {
		t.Fatalf("expected 0 bytes for missing file, got %d", got)
	}
}
