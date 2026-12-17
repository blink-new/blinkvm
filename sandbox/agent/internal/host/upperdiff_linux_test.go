package host

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/blink-new/blinkvm/sandbox/agent/internal/guest"
)

// The real reader (diskFS) on a real directory: files, a symlink and a sparse file of 10 GiB with two data segments,
// restored onto a fresh tree with the file still sparse.
func TestTheRealUpperReaderCarriesFilesLinksAndSparseFiles(t *testing.T) {
	upper := t.TempDir()
	if err := os.MkdirAll(filepath.Join(upper, "work"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(upper, "work/a.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("a.txt", filepath.Join(upper, "work/link")); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(upper, "work/big.img"))
	if err != nil {
		t.Fatal(err)
	}
	const size = 10 << 30
	if err := f.Truncate(size); err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(bytes.Repeat([]byte("d"), 8192), 5<<30); err != nil {
		t.Fatal(err)
	}
	f.Close()
	var buf bytes.Buffer
	if _, _, err := upperDiffTar(&buf, diskFS{}, upper, nil); err != nil {
		t.Fatal(err)
	}
	if buf.Len() > 1<<20 {
		t.Fatalf("archive of %d bytes for 8 KiB of data", buf.Len())
	}
	root := t.TempDir()
	if _, err := guest.ExtractRestore(&buf, root, nil, nil); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "work/a.txt")); string(b) != "hello" {
		t.Fatalf("a.txt %q", b)
	}
	if l, _ := os.Readlink(filepath.Join(root, "work/link")); l != "a.txt" {
		t.Fatalf("link %q", l)
	}
	fi, err := os.Stat(filepath.Join(root, "work/big.img"))
	if err != nil || fi.Size() != size || allocated(fi) > 16<<20 {
		t.Fatalf("big.img: %v %v, %d bytes on disk", fi, err, allocated(fi))
	}
	got := make([]byte, 8192)
	fh, _ := os.Open(filepath.Join(root, "work/big.img"))
	defer fh.Close()
	if _, err := fh.ReadAt(got, 5<<30); err != nil || !bytes.Equal(got, bytes.Repeat([]byte("d"), 8192)) {
		t.Fatalf("data at 5 GiB: %v", err)
	}
}
