package sbx

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// checkpointMemoryFits compares a checkpoint's memory file with the memory the host gives its template.
func TestACheckpointFitsOnlyTheMemoryItWasTakenWith(t *testing.T) {
	dir := t.TempDir()
	if err := checkpointMemoryFits(dir, "default", 0); err != nil {
		t.Fatalf("a template with no size is not checked: %v", err)
	}
	if err := checkpointMemoryFits(dir, "default", 2); err == nil || !strings.Contains(err.Error(), "checkpoint_shape_unknown") {
		t.Fatalf("no memory file: %v", err)
	}
	mem := filepath.Join(dir, "mem")
	if err := os.WriteFile(mem, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(mem, 8<<20); err != nil {
		t.Fatal(err)
	}
	if err := checkpointMemoryFits(dir, "default", 2); err == nil || !strings.Contains(err.Error(), "checkpoint_shape_mismatch") {
		t.Fatalf("8 MiB into 2 MiB: %v", err)
	}
	if err := checkpointMemoryFits(dir, "default", 8); err != nil {
		t.Fatalf("8 MiB into 8 MiB: %v", err)
	}
}

// A fetched checkpoint restores only into the memory it was taken with: a host that gives its template another size (a
// rolling resize) refuses the adoption, so the recovery tries another host; a host giving it the same size adopts it.
func TestAFetchedCopyIsRefusedWhereItsTemplateHasAnotherMemory(t *testing.T) {
	a := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := a.goLocal()
	src, err := readRecord(c.LocalDir())
	if err != nil {
		t.Fatal(err)
	}
	fetch := func(t *testing.T, root string, memBytes int64) string {
		t.Helper()
		dir := filepath.Join(root, ".fetch")
		copyTree(t, c.LocalDir(), dir)
		mem := filepath.Join(dir, "mem")
		if err := os.WriteFile(mem, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(mem, memBytes); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	sized := func(memMiB int) Options {
		return Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second,
			Sizes: map[string]Size{src.Template: {VCPUs: 2, MemMiB: memMiB}}}
	}
	rootB := t.TempDir()
	b := newIdleHarness(t, rootB, sized(2))
	err = b.m.AdoptLocal(me, id, fetch(t, rootB, 8<<20), 3)
	if !errors.Is(err, ErrAdoptRefused) || !strings.Contains(err.Error(), "checkpoint_shape_mismatch") {
		t.Fatalf("an 8 MiB checkpoint on a host giving its template 2 MiB: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(rootB, id)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused checkpoint was adopted anyway: %v", err)
	}
	rootC := t.TempDir()
	cH := newIdleHarness(t, rootC, sized(8))
	if err := cH.m.AdoptLocal(me, id, fetch(t, rootC, 8<<20), 3); err != nil {
		t.Fatalf("the same memory: %v", err)
	}
}

// checkpointShapeFits also compares the vCPUs and memory a checkpoint's record names with the shape the host gives its
// template; a record written before records kept a shape is checked on its memory file alone.
func TestACheckpointFitsOnlyTheVCPUsItWasTakenWith(t *testing.T) {
	dir := t.TempDir()
	mem := filepath.Join(dir, "mem")
	if err := os.WriteFile(mem, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(mem, 8<<20); err != nil {
		t.Fatal(err)
	}
	rec := localRecord{Template: "default", VCPUs: 2, MemMiB: 8}
	if err := checkpointShapeFits(dir, rec, Size{VCPUs: 4, MemMiB: 8}); err == nil ||
		!strings.Contains(err.Error(), "checkpoint_shape_mismatch") || !strings.Contains(err.Error(), "vCPUs") {
		t.Fatalf("2 vCPUs into 4: %v", err)
	}
	if err := checkpointShapeFits(dir, rec, Size{VCPUs: 2, MemMiB: 8}); err != nil {
		t.Fatalf("2 vCPUs into 2: %v", err)
	}
	if err := checkpointShapeFits(dir, localRecord{Template: "default"}, Size{VCPUs: 4, MemMiB: 8}); err != nil {
		t.Fatalf("a record without a shape is checked on its memory file alone: %v", err)
	}
	if err := checkpointShapeFits(dir, rec, Size{}); err != nil {
		t.Fatalf("a template with no size is not checked: %v", err)
	}
	if err := checkpointShapeFits(dir, localRecord{Template: "default", VCPUs: 2, MemMiB: 4}, Size{VCPUs: 2, MemMiB: 8}); err == nil ||
		!strings.Contains(err.Error(), "checkpoint_shape_mismatch") {
		t.Fatalf("a record naming 4 MiB into 8: %v", err)
	}
}

// A sandbox's checkpoint records the shape its VM was made with, and a host that gives its template other vCPUs refuses
// to adopt it (so the recovery tries another host); a host giving it the same shape adopts it and keeps the shape.
func TestAFetchedCopyIsRefusedWhereItsTemplateHasOtherVCPUs(t *testing.T) {
	shaped := func(vcpus int) Options {
		return Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second,
			Sizes: map[string]Size{"t2": {VCPUs: vcpus, MemMiB: 8}}}
	}
	a := newIdleHarness(t, t.TempDir(), shaped(2))
	id, c := a.goLocal()
	src, err := readRecord(c.LocalDir())
	if err != nil {
		t.Fatal(err)
	}
	if src.Template != "t2" || src.VCPUs != 2 || src.MemMiB != 8 {
		t.Fatalf("the record keeps its template's shape: %+v", src)
	}
	fetch := func(t *testing.T, root string) string {
		t.Helper()
		dir := filepath.Join(root, ".fetch")
		copyTree(t, c.LocalDir(), dir)
		mem := filepath.Join(dir, "mem")
		if err := os.WriteFile(mem, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(mem, 8<<20); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	rootB := t.TempDir()
	b := newIdleHarness(t, rootB, shaped(4))
	err = b.m.AdoptLocal(me, id, fetch(t, rootB), 3)
	if !errors.Is(err, ErrAdoptRefused) || !strings.Contains(err.Error(), "checkpoint_shape_mismatch") {
		t.Fatalf("a 2-vCPU checkpoint on a host giving its template 4: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(rootB, id)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused checkpoint was adopted anyway: %v", err)
	}
	rootC := t.TempDir()
	cH := newIdleHarness(t, rootC, shaped(2))
	if err := cH.m.AdoptLocal(me, id, fetch(t, rootC), 3); err != nil {
		t.Fatalf("the same shape: %v", err)
	}
	s, err := cH.m.get(me, id)
	if err != nil {
		t.Fatalf("the adopted sandbox is not served: %v", err)
	}
	s.mu.Lock()
	shape := s.shape
	s.mu.Unlock()
	if shape != (Size{VCPUs: 2, MemMiB: 8}) {
		t.Fatalf("the adopted sandbox keeps its record's shape: %+v", shape)
	}
}
