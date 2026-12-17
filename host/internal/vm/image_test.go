package vm

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeVMM writes an executable that behaves like a VMM binary when asked for its features.
func fakeVMM(t *testing.T, name, script string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func imageDir(t *testing.T, manifest string) string {
	t.Helper()
	dir := t.TempDir()
	if manifest != "" {
		if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(manifest), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestStockVMMRefusesAnImageWithAbsentZeroRegions(t *testing.T) {
	// Stock Firecracker rejects an unknown flag.
	stock := fakeVMM(t, "firecracker-stock", `echo "error: unexpected argument '--odr-features' found" >&2; exit 1`)
	patched := fakeVMM(t, "firecracker-patched", `[ "$1" = --odr-features ] && echo "zero-runs"`)
	absent := imageDir(t, `{"version": 1, "zero_regions": "absent"}`)

	err := CheckImage(absent, stock)
	if err == nil || !strings.Contains(err.Error(), "refusing image") {
		t.Fatalf("stock VMM with an absent-zero image: got %v, want a refusal", err)
	}
	if err := CheckImage(absent, patched); err != nil {
		t.Fatalf("patched VMM: %v", err)
	}
	// Dense images, and golden directories with no manifest, need nothing from the VMM.
	for _, dir := range []string{imageDir(t, `{"version": 1, "zero_regions": "instantiated"}`), imageDir(t, `{"version": 1}`), imageDir(t, "")} {
		if err := CheckImage(dir, stock); err != nil {
			t.Fatalf("%s with a stock VMM: %v", dir, err)
		}
	}
	if err := CheckImage(imageDir(t, `{"zero_regions": "sideways"}`), patched); err == nil {
		t.Fatal("an unknown zero_regions value must be refused")
	}
}

func TestAZeroRunsListAloneNeedsTheFeature(t *testing.T) {
	stock := fakeVMM(t, "firecracker-stock", `exit 1`)
	patched := fakeVMM(t, "firecracker-patched", `echo "zero-runs"`)
	// A local checkpoint: the list next to its memory file and no manifest.
	dir := imageDir(t, "")
	if err := os.WriteFile(filepath.Join(dir, ZeroRunsFile), []byte("200000 200000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := CheckImage(dir, stock); err == nil || !strings.Contains(err.Error(), "refusing image") {
		t.Fatalf("a zero-runs list with a stock VMM: got %v, want a refusal", err)
	}
	if err := CheckImage(dir, patched); err != nil {
		t.Fatalf("patched VMM: %v", err)
	}
}

func TestVMMFeaturesNoticesABinaryReplacedInPlace(t *testing.T) {
	bin := fakeVMM(t, "firecracker", `exit 1`)
	if VMMFeatures(bin)[FeatureZeroRuns] {
		t.Fatal("the stock build reports zero-runs")
	}
	// The upgrade writes a different build at the same path.
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho prepopulate zero-runs\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if !VMMFeatures(bin)[FeatureZeroRuns] {
		t.Fatal("the cache kept the old build's answer after the binary was replaced")
	}
}

func TestCheckImageRefusesASnapshotWithoutResetOnAStockVMM(t *testing.T) {
	stock := fakeVMM(t, "firecracker-stock-0005", `exit 1`)
	patched := fakeVMM(t, "firecracker-patched-0005", `[ "$1" = --odr-features ] && printf 'zero-runs\nvsock-reset-on-restore\n'`)
	dir := t.TempDir()
	if err := CheckImage(dir, stock); err != nil {
		t.Fatalf("an unmarked snapshot: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, ResetOnRestoreFile), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := CheckImage(dir, stock); err == nil {
		t.Fatal("a stock VMM was allowed a snapshot taken without a vsock reset")
	}
	if err := CheckImage(dir, patched); err != nil {
		t.Fatalf("the patched VMM was refused: %v", err)
	}
}
