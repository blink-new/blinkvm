package vm

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestSubtractPages(t *testing.T) {
	got := subtractPages(0x10000, 0x20000, []uint64{0x0, 0x10000, 0x14000, 0x15000, 0x1f000, 0x30000})
	want := [][2]uint64{{0x11000, 0x14000}, {0x16000, 0x1f000}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %x, want %x", got, want)
	}
	if got := subtractPages(0, 0x3000, nil); !reflect.DeepEqual(got, [][2]uint64{{0, 0x3000}}) {
		t.Fatalf("no written pages: got %x", got)
	}
}

func TestWriteZeroRunsAndWorkingSet(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "src.list"), filepath.Join(dir, "dst.list")
	if err := os.WriteFile(src, []byte("10000 10000\n100000 2000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeZeroRuns(src, dst, []uint64{0x12000, 0x101000}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(dst)
	if string(b) != "10000 2000\n13000 d000\n100000 1000\n" {
		t.Fatalf("zero runs: %q", b)
	}
	if err := writeZeroRuns(filepath.Join(dir, "none"), filepath.Join(dir, "out"), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "out")); !os.IsNotExist(err) {
		t.Fatal("no source list should write no list")
	}
	ws, out := filepath.Join(dir, "ws.list"), filepath.Join(dir, "ws-out.list")
	if err := os.WriteFile(ws, []byte("R 1000\nW 2000\nR 3000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for mode, want := range map[string]string{
		"base":    "R 1000\nW 2000\nR 3000\n",
		"read":    "R 1000\nW 2000\nR 3000\nR 9000\n",
		"written": "R 1000\nW 2000\nW 3000\nW 9000\n",
	} {
		CheckpointWorkingSet = mode
		if err := mergeWorkingSet(ws, out, []uint64{0x3000, 0x9000}); err != nil {
			t.Fatal(err)
		}
		if b, _ = os.ReadFile(out); string(b) != want {
			t.Fatalf("%s working set: %q", mode, b)
		}
	}
	CheckpointWorkingSet = "base"
}

func TestDataInRunsFindsWritesInHoles(t *testing.T) {
	dir := t.TempDir()
	mem, list := filepath.Join(dir, "mem"), filepath.Join(dir, "zero-runs.list")
	f, err := os.Create(mem)
	if err != nil {
		t.Fatal(err)
	}
	// 64 pages, all holes; then a write at page 3 (inside the run) and page 40 (outside it).
	if err := f.Truncate(64 * 4096); err != nil {
		t.Fatal(err)
	}
	for _, p := range []int64{3, 40} {
		if _, err := f.WriteAt(make([]byte, 4096), p*4096); err != nil {
			t.Fatal(err)
		}
	}
	f.Close()
	if err := os.WriteFile(list, []byte("0 20000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := dataInRuns(mem, list)
	if err != nil {
		t.Fatal(err)
	}
	// File systems may allocate more than the page written; the written page must be there and nothing outside the run.
	has3 := false
	for _, p := range got {
		has3 = has3 || p == 3*4096
		if p >= 0x20000 {
			t.Fatalf("page %x is outside the run", p)
		}
	}
	if !has3 {
		t.Fatalf("the written page is missing: %x", got)
	}
	if got, _ := dataInRuns(mem, filepath.Join(dir, "none")); got != nil {
		t.Fatalf("no list: %x", got)
	}
}

func TestUnionSorted(t *testing.T) {
	got := unionSorted([]uint64{1, 3, 5}, []uint64{2, 3, 6})
	if !reflect.DeepEqual(got, []uint64{1, 2, 3, 5, 6}) {
		t.Fatalf("got %v", got)
	}
}

func TestCheckpointRefusesUntrackedVM(t *testing.T) {
	in := &Instance{}
	if _, err := in.Checkpoint(t.Context(), filepath.Join(t.TempDir(), "ck"), false); err != ErrNotCheckpointable {
		t.Fatalf("got %v", err)
	}
}

func TestCopyDataWritesOnlyDataExtents(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "src"), filepath.Join(dir, "dst")
	f, err := os.Create(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(64 * 4096); err != nil {
		t.Fatal(err)
	}
	for _, p := range []int64{2, 50} {
		if _, err := f.WriteAt(bytes.Repeat([]byte{byte(p)}, 4096), p*4096); err != nil {
			t.Fatal(err)
		}
	}
	f.Close()
	if err := os.WriteFile(dst, bytes.Repeat([]byte{'x'}, 64*4096), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := copyData(src, dst); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(dst)
	for p := 0; p < 64; p++ {
		want := byte('x')
		if p == 2 || p == 50 {
			want = byte(p)
		}
		// A file system may report more than the written page as data; those pages read as zeros from src.
		if got := b[p*4096]; got != want && !(got == 0 && want == 'x') {
			t.Fatalf("page %d: got %d, want %d", p, got, want)
		}
	}
}

func TestForkWorkingSetListsTheResidentPages(t *testing.T) {
	dir := t.TempDir()
	ws, out := filepath.Join(dir, "ws.list"), filepath.Join(dir, "out.list")
	if err := os.WriteFile(ws, []byte("R 1000\nW 2000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	resident := map[uint64]bool{0x1000: true, 0x3000: false, 0x4000: true}
	for mode, want := range map[string]string{
		"resident":         "R 1000\nW 2000\nR 3000\nR 4000\n",
		"resident-written": "W 1000\nW 2000\nR 3000\nW 4000\n",
	} {
		if err := mergeWorkingSetWith(ws, out, []uint64{0x1000, 0x4000}, resident, mode); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(out); string(b) != want {
			t.Fatalf("%s: %q", mode, b)
		}
	}
}
