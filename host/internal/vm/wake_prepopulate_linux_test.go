//go:build linux

package vm

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/blink-new/blinkvm/host/internal/jail"
)

func TestSelectWakeWorkingSetResidentPriorityAndEBSCap(t *testing.T) {
	dir := t.TempDir()
	memPath := filepath.Join(dir, memName)
	const totalPages = 16
	wf, err := os.Create(memPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wf.Write(bytes.Repeat([]byte{0x42}, totalPages*int(warmPageSize))); err != nil {
		_ = wf.Close()
		t.Fatal(err)
	}
	if err := wf.Sync(); err != nil {
		_ = wf.Close()
		t.Fatal(err)
	}
	if err := wf.Close(); err != nil {
		t.Fatal(err)
	}

	wsPath := filepath.Join(dir, WorkingSetName)
	var sb strings.Builder
	for i := 0; i < totalPages; i++ {
		fmt.Fprintf(&sb, "R %x\n", i*int(warmPageSize))
	}
	if err := os.WriteFile(wsPath, []byte(sb.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	// Local NVMe full budget: keeps all 16 pages without trimming.
	dataAll, trimmed, err := selectWakeWorkingSetBytes(wsPath, memPath, totalPages, totalPages)
	if err != nil || trimmed {
		t.Fatalf("full budget select = trimmed=%v err=%v, want false, nil", trimmed, err)
	}
	if got := strings.Split(strings.TrimSpace(string(dataAll)), "\n"); len(got) != totalPages {
		t.Fatalf("full budget got %d entries, want %d", len(got), totalPages)
	}

	// Drop cache and warm only the upper 4 pages (pages 12..15), then select with maxPages=16, maxColdPages=2 (EBS-like).
	f, err := os.Open(memPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var sfs unix.Statfs_t
	isTmpfs := unix.Fstatfs(int(f.Fd()), &sfs) == nil && sfs.Type == unix.TMPFS_MAGIC
	if !isTmpfs {
		_ = unix.Fadvise(int(f.Fd()), 0, int64(totalPages)*warmPageSize, unix.FADV_DONTNEED)
		buf := make([]byte, 4*warmPageSize)
		if _, err := f.ReadAt(buf, 12*warmPageSize); err != nil {
			t.Fatal(err)
		}
		dataEBS, trimmedEBS, err := selectWakeWorkingSetBytes(wsPath, memPath, totalPages, 2)
		if err != nil || !trimmedEBS {
			t.Fatalf("EBS select = trimmed=%v err=%v, want true, nil", trimmedEBS, err)
		}
		lines := strings.Split(strings.TrimSpace(string(dataEBS)), "\n")
		// Must include all 4 resident pages (12..15) plus at most 2 cold pages (0..1), sorted ascending.
		if len(lines) < 4 || len(lines) > 6 {
			t.Fatalf("EBS select got %d entries (%v), want 4..6 (resident + <=2 cold)", len(lines), lines)
		}
		joined := string(dataEBS)
		for _, p := range []int{12, 13, 14, 15} {
			want := fmt.Sprintf("R %x\n", p*int(warmPageSize))
			if !strings.Contains(joined, want) {
				t.Fatalf("EBS select missed resident page %d (%q) in:\n%s", p, want, joined)
			}
		}
	}

	// RAM guard: MemAvailable <= 2 GiB skips wake prepopulation cleanly.
	origAvail := memAvailableBytesFn
	t.Cleanup(func() { memAvailableBytesFn = origAvail })
	memAvailableBytesFn = func() int64 { return WarmMinFreeMemBytes }
	j := &jail.Jail{Dir: t.TempDir(), GID: os.Getgid()}
	placed, tr, err := placeBoundedWakeWorkingSet(j, wsPath, memPath, jail.Copy, false)
	if err != nil || placed || !tr {
		t.Fatalf("placeBoundedWakeWorkingSet at 2 GiB floor = (%v, %v, %v), want (false, true, nil)", placed, tr, err)
	}
}

func TestSelectWakeWorkingSetPrioritizesWritableColdPagesAndCapsNVMeCold(t *testing.T) {
	dir := t.TempDir()
	memPath := filepath.Join(dir, memName)
	const totalPages = 16
	wf, err := os.Create(memPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wf.Write(bytes.Repeat([]byte{0x33}, totalPages*int(warmPageSize))); err != nil {
		_ = wf.Close()
		t.Fatal(err)
	}
	if err := wf.Sync(); err != nil {
		_ = wf.Close()
		t.Fatal(err)
	}
	if err := wf.Close(); err != nil {
		t.Fatal(err)
	}

	// Pages 0..11 are read-only ("R"), pages 12..15 are high-GPA writable wake-critical ("W").
	wsPath := filepath.Join(dir, WorkingSetName)
	var sb strings.Builder
	for i := 0; i < 12; i++ {
		fmt.Fprintf(&sb, "R %x\n", i*int(warmPageSize))
	}
	for i := 12; i < totalPages; i++ {
		fmt.Fprintf(&sb, "W %x\n", i*int(warmPageSize))
	}
	if err := os.WriteFile(wsPath, []byte(sb.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	// Passing empty memPath treats all pages as cold (no residency map): capping cold to 5 pages must pick all 4 high-GPA
	// writable ("W") pages plus 1 lowest read-only ("R") page, emitted in ascending offset order.
	data, trimmed, err := selectWakeWorkingSetBytes(wsPath, "", totalPages, 5)
	if err != nil || !trimmed {
		t.Fatalf("selectWakeWorkingSetBytes = trimmed=%v err=%v, want true, nil", trimmed, err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 5 {
		t.Fatalf("got %d lines %v, want 5", len(lines), lines)
	}
	want := []string{"R 0", "W c000", "W d000", "W e000", "W f000"}
	for i := range want {
		if lines[i] != want[i] {
			t.Fatalf("line[%d] = %q, want %q (all=%v)", i, lines[i], want[i], lines)
		}
	}

	// Verify NVMe wake cold cap (MaxNVMeWakeColdPages=2048 = 8 MiB) and 128 MiB async readahead / checkpoint working-set limits.
	if MaxNVMeWakeColdPages != 2048 || MaxEBSWakeColdPages != 1024 {
		t.Fatalf("unexpected wake cold caps: nvme=%d ebs=%d", MaxNVMeWakeColdPages, MaxEBSWakeColdPages)
	}
	if MaxJailedRecentPages < 32768 || MaxWakeReadAheadBytes < 128<<20 {
		t.Fatalf("expected >= 128 MiB checkpoint working-set and NVMe readahead caps, got pages=%d ra=%d",
			MaxJailedRecentPages, MaxWakeReadAheadBytes)
	}
}

func TestRunWakeReadAheadSyncWarmsColdFileAndRespectsRAMFloor(t *testing.T) {
	dir := t.TempDir()
	memPath := filepath.Join(dir, memName)
	const fileBytes = 4 << 20 // 4 MiB
	if err := os.WriteFile(memPath, bytes.Repeat([]byte{0x5a}, fileBytes), 0o600); err != nil {
		t.Fatal(err)
	}
	wsPath := filepath.Join(dir, WorkingSetName)
	var sb strings.Builder
	for off := 0; off < 2<<20; off += int(warmPageSize) {
		fmt.Fprintf(&sb, "R %x\n", off)
	}
	if err := os.WriteFile(wsPath, []byte(sb.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	// Verify RAM floor guard skips sync readahead cleanly.
	origAvail := memAvailableBytesFn
	t.Cleanup(func() { memAvailableBytesFn = origAvail })
	memAvailableBytesFn = func() int64 { return WarmMinFreeMemBytes }
	if memNeedsWakeSyncReadAhead(memPath, wsPath, 2<<20) {
		t.Fatalf("memNeedsWakeSyncReadAhead = true at 2 GiB RAM floor, want false")
	}
	if err := RunWakeReadAheadSync(memPath, wsPath, 2<<20, 4<<20, 0); err != nil {
		t.Fatalf("RunWakeReadAheadSync at RAM floor: %v", err)
	}
	memAvailableBytesFn = func() int64 { return 32 << 30 }

	f, err := os.Open(memPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var sfs unix.Statfs_t
	isTmpfs := unix.Fstatfs(int(f.Fd()), &sfs) == nil && sfs.Type == unix.TMPFS_MAGIC
	if !isTmpfs {
		_ = f.Sync()
		_ = unix.Fadvise(int(f.Fd()), 0, fileBytes, unix.FADV_DONTNEED)
		if !memNeedsWakeSyncReadAhead(memPath, wsPath, 2<<20) {
			t.Fatalf("memNeedsWakeSyncReadAhead = false on cold file after DONTNEED, want true")
		}
		if err := RunWakeReadAheadSync(memPath, wsPath, 2<<20, 4<<20, 0); err != nil {
			t.Fatalf("RunWakeReadAheadSync on cold file: %v", err)
		}
		if memNeedsWakeSyncReadAhead(memPath, wsPath, 2<<20) {
			t.Fatalf("memNeedsWakeSyncReadAhead = true after RunWakeReadAheadSync, want false (resident)")
		}

		// Missing working-set.list falls back to low+high SEEK_DATA extents and warms the file.
		_ = unix.Fadvise(int(f.Fd()), 0, fileBytes, unix.FADV_DONTNEED)
		if !memNeedsWakeSyncReadAhead(memPath, "", 2<<20) {
			t.Fatalf("memNeedsWakeSyncReadAhead (no ws) = false on cold file, want true")
		}
		if err := RunWakeReadAheadSync(memPath, "", 2<<20, 0, 0); err != nil {
			t.Fatalf("RunWakeReadAheadSync (no ws fallback): %v", err)
		}
		if memNeedsWakeSyncReadAhead(memPath, "", 2<<20) {
			t.Fatalf("memNeedsWakeSyncReadAhead (no ws) = true after fallback warm, want false")
		}
	}
}

func TestSelectWakeWorkingSetSplitsTruncatedResidentHotPagesLowAndHigh(t *testing.T) {
	dir := t.TempDir()
	memPath := filepath.Join(dir, memName)
	const totalPages = 16
	if err := os.WriteFile(memPath, bytes.Repeat([]byte{0x77}, totalPages*int(warmPageSize)), 0o600); err != nil {
		t.Fatal(err)
	}
	// Ensure all 16 pages are resident in page cache.
	if _, err := os.ReadFile(memPath); err != nil {
		t.Fatal(err)
	}
	wsPath := filepath.Join(dir, WorkingSetName)
	var sb strings.Builder
	// Pages 0..7 are R, page 8 is W, pages 9..15 are R.
	for i := 0; i < totalPages; i++ {
		if i == 8 {
			fmt.Fprintf(&sb, "W %x\n", i*int(warmPageSize))
		} else {
			fmt.Fprintf(&sb, "R %x\n", i*int(warmPageSize))
		}
	}
	if err := os.WriteFile(wsPath, []byte(sb.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	// Cap maxPages=5: must include W 8000 (1) + 2 lowest R (0, 1000) + 2 highest R (e000, f000).
	data, trimmed, err := selectWakeWorkingSetBytes(wsPath, memPath, 5, 2)
	if err != nil || !trimmed {
		t.Fatalf("selectWakeWorkingSetBytes = trimmed=%v err=%v, want true, nil", trimmed, err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	want := []string{"R 0", "R 1000", "W 8000", "R e000", "R f000"}
	if len(lines) != len(want) {
		t.Fatalf("got %v, want %v", lines, want)
	}
	for i := range want {
		if lines[i] != want[i] {
			t.Fatalf("line[%d] = %q, want %q (all=%v)", i, lines[i], want[i], lines)
		}
	}
}
