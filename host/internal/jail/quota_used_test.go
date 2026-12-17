//go:build linux

package jail

import (
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// xfs_quota's `quota -p -N -b` line counts KiB in its second field; no line is nothing used.
func TestParseQuotaUsedReadsXFSQuotasLine(t *testing.T) {
	for out, want := range map[string]int64{
		"/dev/nvme1n1   1048576          0   2097152   00 [--------] /srv\n": 1 << 30,
		"":   0,
		"\n": 0,
	} {
		if got, err := parseQuotaUsed(out); err != nil || got != want {
			t.Errorf("parseQuotaUsed(%q) = %d, %v; want %d", out, got, err, want)
		}
	}
	if _, err := parseQuotaUsed("/dev/x  many 0 0\n"); err == nil {
		t.Error("a line without a block count was read")
	}
}

// Verify fsDiskQuota matches Linux <linux/dqblk_xfs.h> struct fs_disk_quota ABI byte-for-byte.
func TestFSDiskQuotaABIMatchesLinuxHeader(t *testing.T) {
	var q fsDiskQuota
	if got := unsafe.Sizeof(q); got != 112 {
		t.Fatalf("sizeof(fsDiskQuota) = %d, want 112", got)
	}
	if got := unsafe.Offsetof(q.ID); got != 4 {
		t.Fatalf("offsetof(ID) = %d, want 4", got)
	}
	if got := unsafe.Offsetof(q.BlkHardLimit); got != 8 {
		t.Fatalf("offsetof(BlkHardLimit) = %d, want 8", got)
	}
	if got := unsafe.Offsetof(q.BCount); got != 40 {
		t.Fatalf("offsetof(BCount) = %d, want 40", got)
	}
	for in, want := range map[int64]uint64{
		0:        0,
		1:        1,
		512:      1,
		513:      2,
		10 << 30: 20971520,
	} {
		if got := bytesToXFSBlocks(in); got != want {
			t.Fatalf("bytesToXFSBlocks(%d) = %d, want %d", in, got, want)
		}
	}
}

// mountOf caches the mount target and block source by filesystem device ID so repeated jail launches and checkpoints
// do not fork+exec findmnt for every VM directory on the same filesystem.
func TestMountOfCachesByDevice(t *testing.T) {
	d1 := t.TempDir()
	d2 := filepath.Join(d1, "sub")
	if err := os.MkdirAll(d2, 0o750); err != nil {
		t.Fatal(err)
	}
	mountMu.Lock()
	prevCache := mountCache
	mountCache = map[uint64]mountInfo{}
	mountMu.Unlock()
	prevFn := findMountInfoFn
	t.Cleanup(func() {
		findMountInfoFn = prevFn
		mountMu.Lock()
		mountCache = prevCache
		mountMu.Unlock()
	})
	var calls atomic.Int32
	findMountInfoFn = func(path string) (mountInfo, error) {
		calls.Add(1)
		return mountInfo{target: "/srv", source: "/dev/nvme1n1"}, nil
	}
	m1, err := mountOf(d1)
	if err != nil || m1 != "/srv" {
		t.Fatalf("first mountOf = %q, %v", m1, err)
	}
	m2, err := mountOf(d2)
	if err != nil || m2 != "/srv" {
		t.Fatalf("second mountOf = %q, %v", m2, err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("findMountInfo called %d times for two dirs on the same device, want 1", got)
	}
}

// projectLimit uses direct quotactl per project ID (never blocking unrelated projects behind a global lock),
// deduplicates unchanged limits, and falls back to xfs_quota only when quotactl returns ENOSYS/ENOTBLK/ENODEV.
func TestProjectLimitPerProjectParallelAndFallback(t *testing.T) {
	dir := t.TempDir()
	mountMu.Lock()
	prevCache := mountCache
	mountCache = map[uint64]mountInfo{}
	mountMu.Unlock()
	projSlotsMu.Lock()
	prevSlots := projSlots
	projSlots = map[uint32]*projQuotaState{}
	projSlotsMu.Unlock()
	prevMount, prevSet, prevCLI := findMountInfoFn, quotaSetLimitFn, xfsQuotaSetCLIFn
	t.Cleanup(func() {
		findMountInfoFn, quotaSetLimitFn, xfsQuotaSetCLIFn = prevMount, prevSet, prevCLI
		mountMu.Lock()
		mountCache = prevCache
		mountMu.Unlock()
		projSlotsMu.Lock()
		projSlots = prevSlots
		projSlotsMu.Unlock()
	})
	findMountInfoFn = func(string) (mountInfo, error) {
		return mountInfo{target: "/srv", source: "/dev/nvme1n1"}, nil
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	var setCalls atomic.Int32
	quotaSetLimitFn = func(source string, proj uint32, bytes int64) error {
		setCalls.Add(1)
		if proj == 100001 {
			close(entered)
			<-release
		}
		return nil
	}
	done1 := make(chan error, 1)
	go func() { done1 <- projectLimit(dir, 100001, 16<<30) }()
	<-entered
	// Project 100002 must complete immediately while project 100001 is in flight (no global lock).
	if err := projectLimit(dir, 100002, 16<<30); err != nil {
		t.Fatalf("proj 100002 blocked or failed: %v", err)
	}
	close(release)
	if err := <-done1; err != nil {
		t.Fatalf("proj 100001 failed: %v", err)
	}
	// Duplicate call with same limit is a no-op (cached per project).
	if err := projectLimit(dir, 100002, 16<<30); err != nil {
		t.Fatalf("duplicate proj 100002 failed: %v", err)
	}
	if got := setCalls.Load(); got != 2 {
		t.Fatalf("quotactlSetLimit calls = %d, want 2 (100001 once, 100002 once)", got)
	}
	// ENOSYS falls back to xfs_quota CLI.
	var cliCalls atomic.Int32
	quotaSetLimitFn = func(string, uint32, int64) error { return unix.ENOSYS }
	xfsQuotaSetCLIFn = func(target string, proj uint32, bytes int64) error {
		cliCalls.Add(1)
		return nil
	}
	if err := projectLimit(dir, 100003, 32<<30); err != nil {
		t.Fatalf("fallback proj 100003 failed: %v", err)
	}
	if got := cliCalls.Load(); got != 1 {
		t.Fatalf("xfs_quota CLI fallback calls = %d, want 1", got)
	}
}
