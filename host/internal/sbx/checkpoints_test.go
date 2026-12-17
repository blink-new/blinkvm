package sbx

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Sixth review of #420, finding 2: deleteScratch checks for itself, on the directory, never on its caller's word.
func TestDeleteScratchDeletesOnlyMarkedScratchWithNoRecord(t *testing.T) {
	var seen []deleteReason
	f := func(_ string, why deleteReason) { seen = append(seen, why) }
	prev := onDeleteCheckpoint.Swap(&f)
	t.Cleanup(func() { onDeleteCheckpoint.Store(prev) })
	mk := func(files ...string) string {
		d := filepath.Join(t.TempDir(), "ck")
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
		for _, f := range append(files, "mem") {
			if err := os.WriteFile(filepath.Join(d, f), []byte("x"), 0o640); err != nil {
				t.Fatal(err)
			}
		}
		return d
	}
	// The marker and no record: deleted.
	d := mk(scratchName)
	if err := deleteScratch(d); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(d); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("marked scratch was not deleted: %v", err)
	}
	// The marker beside a record under any of its names: refused, and the directory stays whole.
	for _, rec := range []string{recordName, retiredName, wakingName} {
		d := mk(scratchName, rec)
		if err := deleteScratch(d); !errors.Is(err, errNotScratch) {
			t.Fatalf("scratch beside %s: %v", rec, err)
		}
		if _, err := os.Lstat(filepath.Join(d, "mem")); err != nil {
			t.Fatalf("a refused delete touched %s: %v", d, err)
		}
	}
	// No marker: refused.
	d = mk()
	if err := deleteScratch(d); !errors.Is(err, errNotScratch) {
		t.Fatalf("no marker: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(d, "mem")); err != nil {
		t.Fatalf("a refused delete touched it: %v", err)
	}
	// Gone already: nothing to do.
	if err := deleteScratch(filepath.Join(t.TempDir(), "gone")); err != nil {
		t.Fatal(err)
	}
	want := []deleteReason{scratchOnly, scratchRefused, scratchRefused, scratchRefused, scratchRefused}
	if len(seen) != len(want) {
		t.Fatalf("reported %v, want %v", seen, want)
	}
	for i := range want {
		if seen[i] != want[i] {
			t.Fatalf("reported %v, want %v", seen, want)
		}
	}
}

// An owner's delete, through any path, writes the sandbox's delete mark before any copy goes: a crash part way then finishes the delete
// at the restart, and never serves the copies left.
func TestAnOwnersDeleteMarksBeforeAnyCopyGoes(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.goLocal()
	kept := c.dir + ".new" // a second copy, as a failed move keeps one
	if err := os.MkdirAll(kept, 0o750); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(c.dir, recordName))
	if err := os.WriteFile(filepath.Join(kept, recordName), b, 0o640); err != nil {
		t.Fatal(err)
	}
	var deletes, unmarked int
	f := func(dir string, why deleteReason) {
		if why == ownerDeleted {
			deletes++
			if !idMarkedDeleted(root, id) {
				unmarked++
			}
		}
	}
	prev := onDeleteCheckpoint.Swap(&f)
	t.Cleanup(func() { onDeleteCheckpoint.Store(prev) })
	// As the controller's stop naming it ends it (lease.go): Destroy marks before it calls end, this path does not.
	s, err := h.m.get(me, id)
	if err != nil || !h.m.takeAndEnd(s, endOwner) {
		t.Fatalf("take: %v", err)
	}
	if deletes != 2 || unmarked != 0 {
		t.Fatalf("%d copies deleted, %d of them before the delete mark was written", deletes, unmarked)
	}
}
