//go:build linux

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSetupStoredUploadThrottleResolvesMountDeviceAndAncestor(t *testing.T) {
	srv := t.TempDir()
	// Simulate a fresh host where /srv exists (mounted NVMe or EBS) but /srv/work/sbx/local has not been created yet.
	missingRoot := filepath.Join(srv, "work", "sbx", "local")
	cgBase := t.TempDir()
	cgParent := filepath.Join(cgBase, "odr")
	wantCG := filepath.Join(cgBase, "odr-stored-upload")
	if err := os.MkdirAll(wantCG, 0o755); err != nil {
		t.Fatal(err)
	}
	// Fake cgroup.procs so NewUploadThrottle's cgroup v2 check succeeds in a unit test directory.
	if err := os.WriteFile(filepath.Join(wantCG, "cgroup.procs"), nil, 0o644); err != nil {
		t.Fatal(err)
	}

	var probedPath string
	u := setupStoredUploadThrottleWith(true, missingRoot, cgParent, func(p string) (string, error) {
		probedPath = p
		return "259:5", nil
	})
	if u == nil {
		t.Fatal("expected UploadThrottle, got nil")
	}
	if probedPath != srv {
		t.Fatalf("blockDev probed %q, want existing mount ancestor %q", probedPath, srv)
	}
	if u.IODev != "259:5" {
		t.Fatalf("IODev = %q, want dynamically resolved 259:5", u.IODev)
	}
	if u.CgroupDir != wantCG {
		t.Fatalf("CgroupDir = %q, want sibling %q", u.CgroupDir, wantCG)
	}

	// A plain directory without cgroup.procs must be rejected so UseCgroupFD never targets a non-cgroup dir.
	badCGParent := filepath.Join(t.TempDir(), "odr")
	if got := setupStoredUploadThrottleWith(true, missingRoot, badCGParent, func(string) (string, error) {
		return "259:5", nil
	}); got != nil {
		t.Fatalf("expected nil for non-cgroup dir without cgroup.procs, got %+v", got)
	}

	// When blockDev lookup fails, CPU/IO priority isolation still attaches with empty IODev.
	uFallback := setupStoredUploadThrottleWith(true, missingRoot, cgParent, func(string) (string, error) {
		return "", os.ErrNotExist
	})
	if uFallback == nil {
		t.Fatal("expected UploadThrottle with CPU/IO fallback when blockDev fails, got nil")
	}
	if uFallback.IODev != "" {
		t.Fatalf("fallback IODev = %q, want empty", uFallback.IODev)
	}

	// Non-jailed hosts must skip upload throttling.
	if got := setupStoredUploadThrottleWith(false, missingRoot, cgParent, func(string) (string, error) {
		t.Fatal("should not probe block device on non-jailed host")
		return "", nil
	}); got != nil {
		t.Fatalf("expected nil on non-jailed host, got %+v", got)
	}
}
