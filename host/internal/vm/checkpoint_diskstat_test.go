//go:build linux

package vm

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDiskStatOfDetectsWriteAndMatchesWhenUnchanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rootfs.ext4")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Write([]byte("initial")); err != nil {
		t.Fatal(err)
	}
	var st1, st2, st3 unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st1); err != nil {
		t.Fatal(err)
	}
	if err := unix.Fstat(int(f.Fd()), &st2); err != nil {
		t.Fatal(err)
	}
	d1, d2 := diskStatOf(st1), diskStatOf(st2)
	if !d1.valid || d1 != d2 {
		t.Fatalf("unchanged disk stat mismatch: %+v vs %+v", d1, d2)
	}
	if _, err := f.Write([]byte("-more-bytes")); err != nil {
		t.Fatal(err)
	}
	if err := unix.Fstat(int(f.Fd()), &st3); err != nil {
		t.Fatal(err)
	}
	d3 := diskStatOf(st3)
	if d3 == d1 {
		t.Fatalf("expected disk stat to change after write: %+v == %+v", d3, d1)
	}
}
