package vm

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// writePieces writes 4 KiB pieces of want at the given offsets, last first, to scatter them on disk.
func writePieces(t *testing.T, f *os.File, want []byte, from, to int) {
	t.Helper()
	for off := to - 4096; off >= from; off -= 4096 {
		for i := off; i < off+4096; i++ {
			want[i] = byte(i%241 + 1)
		}
		if _, err := f.WriteAt(want[off:off+4096], int64(off)); err != nil {
			t.Fatal(err)
		}
	}
}

func extentsOrSkip(t *testing.T, path string) int {
	t.Helper()
	n, err := Extents(path)
	if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOTTY) {
		t.Skip("file system cannot count extents")
	}
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestRewriteFillsSmallHolesAndKeepsLargeOnes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "disk")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	const size = 80 << 20
	want := make([]byte, size)
	// Data at 0-1 MiB, a 2 MiB hole, data at 3-4 MiB, a 70 MiB hole, data at 74-80 MiB.
	writePieces(t, f, want, 0, 1<<20)
	writePieces(t, f, want, 3<<20, 4<<20)
	writePieces(t, f, want, 74<<20, size)
	f.Close()
	if err := Rewrite(path, MinHole); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("rewritten file differs from the original")
	}
	if _, err := os.Stat(path + ".rewrite"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("temporary file left behind: %v", err)
	}
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		t.Fatal(err)
	}
	// The 70 MiB hole stays a hole: about 10 MiB is allocated, not 80.
	if alloc := st.Blocks * 512; alloc > 20<<20 {
		t.Fatalf("allocated %d bytes; the large hole was filled", alloc)
	}
	if n := extentsOrSkip(t, path); n < 2 || n > 4 {
		t.Fatalf("rewritten file has %d extents, want 2 to 4 (one per span)", n)
	}
}

func TestDataSpansMergesAcrossSmallHoles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	block := bytes.Repeat([]byte{1}, 4096)
	for _, off := range []int64{0, 8 << 20, 40 << 20} {
		if _, err := f.WriteAt(block, off); err != nil {
			t.Fatal(err)
		}
	}
	spans, err := dataSpans(int(f.Fd()), 40<<20+4096, MinHole)
	if errors.Is(err, unix.EINVAL) {
		t.Skip("file system has no SEEK_DATA")
	}
	if err != nil {
		t.Fatal(err)
	}
	// 0 and 8 MiB merge (an 8 MiB hole); 40 MiB stays apart (a 32 MiB hole).
	if len(spans) != 2 || spans[0][0] != 0 || spans[1][0] != 40<<20 {
		t.Fatalf("spans %v", spans)
	}
}

func TestRewriteEmptyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(path, nil, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := Rewrite(path, MinHole); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(path); err != nil || st.Size() != 0 {
		t.Fatalf("empty file after rewrite: %v %v", st, err)
	}
}

func TestAllZero(t *testing.T) {
	for _, n := range []int{0, 1, 7, 8, 9, 15, 16, 65, 4096} {
		b := make([]byte, n)
		if !AllZero(b) {
			t.Fatalf("AllZero(zeros[%d]) = false", n)
		}
		if n > 0 {
			for _, idx := range []int{0, n / 2, n - 1} {
				b[idx] = 1
				if AllZero(b) {
					t.Fatalf("AllZero(len=%d, nonzero at %d) = true", n, idx)
				}
				b[idx] = 0
			}
		}
	}
}

func TestWriteCompactSparseFileKeepsLargeHolesAndMergesSmallOnes(t *testing.T) {
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "src")
	dstPath := filepath.Join(dir, "dst")
	const size = 60 << 20
	want := make([]byte, size)
	// Non-zero at 0..1 MiB, 4 MiB zero gap (merged), non-zero at 5..6 MiB, 40 MiB zero gap (kept sparse), non-zero at 46..48 MiB.
	for i := 0; i < 1<<20; i++ {
		want[i] = byte(i%251 + 1)
	}
	for i := 5 << 20; i < 6<<20; i++ {
		want[i] = byte(i%239 + 1)
	}
	for i := 46 << 20; i < 48<<20; i++ {
		want[i] = byte(i%227 + 1)
	}
	if err := os.WriteFile(srcPath, want, 0o600); err != nil {
		t.Fatal(err)
	}
	in, err := os.Open(srcPath)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	if err := WriteCompactSparseFile(in, dstPath, MinHole); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dstPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("compacted file differs from source")
	}
	var st unix.Stat_t
	if err := unix.Stat(dstPath, &st); err != nil {
		t.Fatal(err)
	}
	// 6 MiB + 2 MiB = ~8 MiB allocated, not 60 MiB.
	if alloc := st.Blocks * 512; alloc > 16<<20 {
		t.Fatalf("allocated %d bytes; large hole was not kept sparse", alloc)
	}
	if n := extentsOrSkip(t, dstPath); n < 2 || n > 4 {
		t.Fatalf("compacted file has %d extents, want 2..4", n)
	}

	// All-zero file stays completely sparse (0 blocks) with exact apparent size.
	zeroSrc := filepath.Join(dir, "zero.src")
	zeroDst := filepath.Join(dir, "zero.dst")
	if err := os.WriteFile(zeroSrc, make([]byte, 2<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	zin, err := os.Open(zeroSrc)
	if err != nil {
		t.Fatal(err)
	}
	defer zin.Close()
	if err := WriteCompactSparseFile(zin, zeroDst, MinHole); err != nil {
		t.Fatal(err)
	}
	if err := unix.Stat(zeroDst, &st); err != nil {
		t.Fatal(err)
	}
	if st.Size != 2<<20 || st.Blocks != 0 {
		t.Fatalf("all-zero compact: size=%d blocks=%d, want size=%d blocks=0", st.Size, st.Blocks, 2<<20)
	}
}
