//go:build linux

package vm

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blink-new/blinkvm/host/internal/fc"
	"github.com/blink-new/blinkvm/host/internal/jail"
)

// Condition 1(a) & 1(d): Two MAP_PRIVATE mappings over hard-linked paths to the same shared golden mem inode never
// cross-contaminate writes, and nothing written in box A ever mutates box B or the shared golden file on disk.
func TestSharedGoldenMapPrivateCoWIsolatesWritesAndPreservesGolden(t *testing.T) {
	dir := t.TempDir()
	goldenMem := filepath.Join(dir, memName)
	orig := bytes.Repeat([]byte("BLINKVM-GOLDEN-PAGE-"), 512) // > 8 KiB (2+ pages)
	orig = orig[:8192]
	if err := os.WriteFile(goldenMem, orig, 0o440); err != nil {
		t.Fatal(err)
	}
	linkA := filepath.Join(dir, "jail-a-base.mem")
	linkB := filepath.Join(dir, "jail-b-base.mem")
	if err := os.Link(goldenMem, linkA); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(goldenMem, linkB); err != nil {
		t.Fatal(err)
	}
	var stG, stA, stB unix.Stat_t
	if err := unix.Lstat(goldenMem, &stG); err != nil {
		t.Fatal(err)
	}
	if err := unix.Lstat(linkA, &stA); err != nil {
		t.Fatal(err)
	}
	if err := unix.Lstat(linkB, &stB); err != nil {
		t.Fatal(err)
	}
	if stA.Ino != stG.Ino || stB.Ino != stG.Ino {
		t.Fatalf("hard links did not share golden inode: golden=%d A=%d B=%d", stG.Ino, stA.Ino, stB.Ino)
	}

	fa, err := os.Open(linkA)
	if err != nil {
		t.Fatal(err)
	}
	defer fa.Close()
	fb, err := os.Open(linkB)
	if err != nil {
		t.Fatal(err)
	}
	defer fb.Close()

	// Firecracker maps snapshot memory PROT_READ|PROT_WRITE with MAP_PRIVATE over a read-only fd.
	mapA, err := unix.Mmap(int(fa.Fd()), 0, len(orig), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE)
	if err != nil {
		t.Fatalf("mmap A: %v", err)
	}
	defer unix.Munmap(mapA)
	mapB, err := unix.Mmap(int(fb.Fd()), 0, len(orig), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE)
	if err != nil {
		t.Fatalf("mmap B: %v", err)
	}
	defer unix.Munmap(mapB)

	// Box A writes a secret pattern into page 0 and page 1.
	for i := range mapA {
		mapA[i] = 0xEE
	}

	// Box B still sees exact original golden bytes.
	if !bytes.Equal(mapB, orig) {
		t.Fatalf("Box A write leaked into Box B mapping!")
	}
	// Shared golden file on disk still holds exact original bytes.
	onDisk, err := os.ReadFile(goldenMem)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(onDisk, orig) {
		t.Fatalf("Box A write mutated shared golden mem file on disk!")
	}
	// Opening linkA read-write as an unprivileged/read-only file is refused when mode is 0440 (no write bits).
	if os.Geteuid() != 0 {
		if f, err := os.OpenFile(linkA, os.O_RDWR, 0); err == nil {
			f.Close()
			t.Fatalf("expected O_RDWR open on 0440 shared golden link to fail")
		}
	}
}

// Condition 1(b) & 1(d): verifySharedGoldenStat enforces exact root:<teamGID> mode 0440 regular file; cross-team GID,
// writable bits, world-readable bits, non-root UID, or symlinks are all refused (failing closed to jail.Copy).
func TestSharedGoldenStatEnforcesDomainGIDAndReadOnlyMode(t *testing.T) {
	const teamAGID = 810001
	const teamBGID = 810002

	good := unix.Stat_t{Mode: unix.S_IFREG | 0o440, Uid: 0, Gid: teamAGID}
	if !verifySharedGoldenStat(good, teamAGID) {
		t.Fatal("valid 0:teamAGID 0440 regular file was rejected")
	}
	cases := []struct {
		name string
		st   unix.Stat_t
		gid  int
	}{
		{"wrong team GID (cross-team)", good, teamBGID},
		{"zero target GID", good, 0},
		{"non-root UID", unix.Stat_t{Mode: unix.S_IFREG | 0o440, Uid: 1000, Gid: teamAGID}, teamAGID},
		{"group-writable 0660", unix.Stat_t{Mode: unix.S_IFREG | 0o660, Uid: 0, Gid: teamAGID}, teamAGID},
		{"owner-writable 0640", unix.Stat_t{Mode: unix.S_IFREG | 0o640, Uid: 0, Gid: teamAGID}, teamAGID},
		{"world-readable 0444", unix.Stat_t{Mode: unix.S_IFREG | 0o444, Uid: 0, Gid: teamAGID}, teamAGID},
		{"symlink", unix.Stat_t{Mode: unix.S_IFLNK | 0o440, Uid: 0, Gid: teamAGID}, teamAGID},
		{"directory", unix.Stat_t{Mode: unix.S_IFDIR | 0o440, Uid: 0, Gid: teamAGID}, teamAGID},
	}
	for _, tc := range cases {
		if verifySharedGoldenStat(tc.st, tc.gid) {
			t.Errorf("%s: unexpectedly accepted", tc.name)
		}
	}
}

func TestWriteZeroRunsFromHolesMatchesSparseLayout(t *testing.T) {
	dir := t.TempDir()
	memPath := filepath.Join(dir, memName)
	f, err := os.Create(memPath)
	if err != nil {
		t.Fatal(err)
	}
	const size = 32 << 20
	if err := f.Truncate(size); err != nil {
		f.Close()
		t.Fatal(err)
	}
	// Data at [0, 1 MiB) and [16 MiB, 17 MiB); holes at [1 MiB, 16 MiB) and [17 MiB, 32 MiB).
	blk := bytes.Repeat([]byte{0x42}, 1<<20)
	if _, err := f.WriteAt(blk, 0); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if _, err := f.WriteAt(blk, 16<<20); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	zrPath := filepath.Join(dir, ZeroRunsFile)
	n, err := WriteZeroRunsFromHoles(memPath, zrPath)
	if err != nil {
		t.Fatalf("WriteZeroRunsFromHoles: %v", err)
	}
	runs, err := readRuns(zrPath)
	if err != nil {
		t.Fatalf("readRuns: %v", err)
	}
	if n != len(runs) {
		t.Fatalf("returned %d runs, file had %d", n, len(runs))
	}
	// On sparse-capable filesystems (tmpfs/ext4/xfs), both holes must be covered and never overlap data spans.
	for _, r := range runs {
		if r[0]%4096 != 0 || r[1]%4096 != 0 || r[1] <= r[0] {
			t.Fatalf("unaligned or empty zero run: %x..%x", r[0], r[1])
		}
		if r[0] < (1<<20) || (r[0] < (17<<20) && r[1] > (16<<20)) {
			t.Fatalf("zero run %x..%x overlaps non-zero data!", r[0], r[1])
		}
	}
	if len(runs) > 0 {
		// Verify holes cover the 15 MiB middle hole or trailing hole.
		b, _ := os.ReadFile(zrPath)
		if !strings.Contains(string(b), "100000 ") {
			t.Fatalf("expected middle hole starting at 0x100000 in zero-runs.list, got:\n%s", b)
		}
	}
}

// Condition 2 (RAM guard): warmer never pushes MemAvailable below 2 GiB, stops immediately if MemAvailable drops mid-warm,
// and skips already-resident page-cache pages via mincore.
func TestWarmGoldenMemRAMGuardAndMincoreSkip(t *testing.T) {
	origAvail := memAvailableBytesFn
	origRate := warmMaxBytesPerSec
	warmMaxBytesPerSec = 0 // disable pacing inside unit test so it runs in milliseconds
	t.Cleanup(func() {
		memAvailableBytesFn = origAvail
		warmMaxBytesPerSec = origRate
	})

	dir := t.TempDir()
	memPath := filepath.Join(dir, memName)
	const fileSize = 20 << 20 // > warmRAMCheckInterval (4 MiB) so mid-warm RAM-floor check executes
	wf, err := os.Create(memPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wf.Write(bytes.Repeat([]byte{0x7a}, fileSize)); err != nil {
		_ = wf.Close()
		t.Fatal(err)
	}
	// Flush dirty pages so posix_fadvise(FADV_DONTNEED) can evict clean page-cache pages deterministically.
	if err := wf.Sync(); err != nil {
		_ = wf.Close()
		t.Fatal(err)
	}
	if err := wf.Close(); err != nil {
		t.Fatal(err)
	}
	g := &Golden{Dir: dir}
	g.InitWake()

	// 1. At or below WarmMinFreeMemBytes (2 GiB): warms 0 bytes.
	memAvailableBytesFn = func() int64 { return WarmMinFreeMemBytes }
	if got := warmMemBudget(DefaultGoldenWarmMaxBytes); got != 0 {
		t.Fatalf("budget at 2 GiB floor = %d, want 0", got)
	}
	n, err := WarmGoldenMem(context.Background(), g, DefaultGoldenWarmMaxBytes)
	if err != nil || n != 0 {
		t.Fatalf("WarmGoldenMem at 2 GiB floor = %d, %v; want 0, nil", n, err)
	}

	// 2. Just above floor (2.5 GiB): caps budget at (0.5 GiB)/2 = 256 MiB.
	memAvailableBytesFn = func() int64 { return WarmMinFreeMemBytes + (512 << 20) }
	if got := warmMemBudget(DefaultGoldenWarmMaxBytes); got != 256<<20 {
		t.Fatalf("budget at 2.5 GiB = %d, want %d", got, 256<<20)
	}

	// 3. Drop page cache for our test file (FADV_DONTNEED) and verify first warm reads from file, while second warm
	//    skips already-resident pages via mincore with 0 ReadAt bytes, and FADV_DONTNEED reclaims them cleanly.
	memAvailableBytesFn = func() int64 { return 8 << 30 }
	f, err := os.Open(memPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	_ = unix.Fadvise(int(f.Fd()), 0, fileSize, unix.FADV_DONTNEED)

	s1, err := warmFile(context.Background(), f, g, fileSize, true)
	if err != nil {
		t.Fatalf("first warmFile: %v", err)
	}
	if s1.readBytes+s1.residentBytes != fileSize {
		t.Fatalf("first warmFile total=%d (read=%d resident=%d), want %d", s1.readBytes+s1.residentBytes, s1.readBytes, s1.residentBytes, fileSize)
	}

	// Second warm immediately after: every page is resident in page cache -> mincore skips all ReadAt I/O.
	s2, err := warmFile(context.Background(), f, g, fileSize, true)
	if err != nil {
		t.Fatalf("second warmFile: %v", err)
	}
	if s2.readBytes != 0 || s2.residentBytes != fileSize {
		t.Fatalf("second warmFile read=%d resident=%d, want 0, %d (mincore should skip cached pages)", s2.readBytes, s2.residentBytes, fileSize)
	}

	// Verify warmed pages are clean reclaimable page cache (not mlocked): FADV_DONTNEED drops them immediately
	// on block-backed filesystems (tmpfs keeps file contents in RAM by definition).
	var sfs unix.Statfs_t
	isTmpfs := unix.Fstatfs(int(f.Fd()), &sfs) == nil && sfs.Type == unix.TMPFS_MAGIC
	if err := unix.Fadvise(int(f.Fd()), 0, fileSize, unix.FADV_DONTNEED); err != nil {
		t.Fatalf("FADV_DONTNEED: %v", err)
	}
	if !isTmpfs {
		res := newResidencyMap(f, fileSize)
		if res == nil {
			t.Fatal("newResidencyMap returned nil")
		}
		reclaimed := !res.allResident(0, fileSize)
		res.close()
		if !reclaimed {
			t.Fatal("warmed pages were not reclaimable via FADV_DONTNEED")
		}
	}

	// 4. Mid-warm RAM drop below 2 GiB stops immediately at the 4 MiB check without error.
	var checks atomic.Int32
	memAvailableBytesFn = func() int64 {
		if checks.Add(1) >= 2 {
			return WarmMinFreeMemBytes - 1
		}
		return 8 << 30
	}
	s3, err := warmFile(context.Background(), f, g, fileSize, true)
	if err != nil {
		t.Fatalf("mid-warm RAM drop err: %v", err)
	}
	if s3.readBytes+s3.residentBytes >= fileSize {
		t.Fatalf("mid-warm RAM drop did not stop early: got %d of %d", s3.readBytes+s3.residentBytes, fileSize)
	}
}

func TestWarmPacerAndConcurrencyCap(t *testing.T) {
	// Rate pacer enforces throughput bound and respects context cancellation.
	p := &warmPacer{rate: 10 << 20} // 10 MiB/s -> 1 MiB takes ~100 ms
	t0 := time.Now()
	if err := p.wait(context.Background(), 1<<20); err != nil {
		t.Fatalf("pacer wait: %v", err)
	}
	if elapsed := time.Since(t0); elapsed < 50*time.Millisecond {
		t.Fatalf("pacer did not throttle 1 MiB at 10 MiB/s: elapsed=%v", elapsed)
	}

	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := p.wait(cctx, 10<<20); err == nil {
		t.Fatal("expected pacer wait to abort on canceled context")
	}

	// Host-wide warmGoldenSem blocks a second concurrent warm until context expires or slot frees.
	warmGoldenSem <- struct{}{}
	defer func() { <-warmGoldenSem }()
	g := &Golden{Dir: t.TempDir()}
	g.InitWake()
	bctx, bcancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer bcancel()
	if _, err := WarmGoldenMem(bctx, g, 1<<20); err == nil {
		t.Fatal("expected WarmGoldenMem to respect host-wide semaphore and timeout")
	}
}

func TestRetiredGoldenBlocksStaleWorkingSetPersist(t *testing.T) {
	dir := t.TempDir()
	g := &Golden{Dir: dir}
	g.SetDomainGID(os.Getgid())
	g.Retire()
	if !g.IsRetired() {
		t.Fatal("expected g.IsRetired() == true after Retire()")
	}
	spans := []memSpan{{off: 0, length: 4096}}
	g.wake.mu.Lock()
	err := persistGoldenWorkingSetLocked(g, spans, map[uint64]bool{0: false})
	g.wake.mu.Unlock()
	if err != nil {
		t.Fatalf("persistGoldenWorkingSetLocked on retired golden: %v", err)
	}
	if fileExists(filepath.Join(dir, WorkingSetName)) {
		t.Fatal("retired golden must never write working-set.list into recreated directory")
	}
}

func TestExtractHTMLBundlePath(t *testing.T) {
	cases := []struct {
		name string
		html string
		want string
	}{
		{"expo entry bundle with escaped amp", `<script src="/node_modules/expo-router/entry.bundle?platform=web&amp;dev=true" defer></script>`, "/node_modules/expo-router/entry.bundle?platform=web&dev=true"},
		{"vite module entry", `<script type="module" src="/src/main.tsx"></script>`, "/src/main.tsx"},
		{"external CDN script ignored", `<script src="https://cdn.example.com/a.js"></script>`, ""},
		{"protocol-relative ignored", `<script src="//cdn.example.com/a.js"></script>`, ""},
		{"no script", `<html><body>ok</body></html>`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := extractHTMLBundlePath([]byte(tc.html)); got != tc.want {
				t.Fatalf("extractHTMLBundlePath = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestCreateBurstWindowLifecycle(t *testing.T) {
	cg := t.TempDir()
	ioMaxPath := filepath.Join(cg, "io.max")
	if err := os.WriteFile(ioMaxPath, []byte(jail.GP3.Line("8:0")), 0o644); err != nil {
		t.Fatal(err)
	}
	allBudgets, err := LoadRaiseBudgets("", 2)
	if err != nil {
		t.Fatal(err)
	}
	b := &RaiseBudget{VM: "owner:1/vm:v1", Owner: "owner:1", PerVM: time.Minute, PerOwner: time.Minute, Window: time.Hour, all: allBudgets}
	in := &Instance{
		ID:             "v1",
		Jail:           &jail.Jail{Cgroup: cg},
		createBurstDur: 40 * time.Millisecond,
		iso: &Isolation{
			IODev:      "8:0",
			DirectIO:   "1",
			GuestIO:    jail.GP3,
			SnapshotIO: jail.IOLimit{RBps: 4 << 30, WBps: 4 << 30, RIOps: 200000, WIOps: 200000},
			Raise:      b,
		},
	}
	// Deferred burst on a ready clone does not fire during refill Activate before ArmCreateBurst.
	in.startCreateBurst()
	if got, _ := os.ReadFile(ioMaxPath); string(got) != jail.GP3.Line("8:0") {
		t.Fatalf("deferred create burst fired prematurely during refill: io.max = %q", string(got))
	}
	// ArmCreateBurst (called after refill Pause) arms the window for the user's claim Resume.
	in.ArmCreateBurst()
	in.startCreateBurst()
	if got, _ := os.ReadFile(ioMaxPath); string(got) != in.iso.SnapshotIO.Line("8:0") {
		t.Fatalf("io.max after ArmCreateBurst + startCreateBurst = %q, want %q", string(got), in.iso.SnapshotIO.Line("8:0"))
	}
	// EndWakeWindow from a tiny first exec must NOT prematurely close a create-burst window.
	in.EndWakeWindow()
	if got, _ := os.ReadFile(ioMaxPath); string(got) != in.iso.SnapshotIO.Line("8:0") {
		t.Fatalf("EndWakeWindow prematurely closed create-burst window: io.max = %q", string(got))
	}
	// Closing the window (timer/Pause/Destroy) restores GuestIO.
	in.endWindow(false)
	if got, _ := os.ReadFile(ioMaxPath); string(got) != jail.GP3.Line("8:0") {
		t.Fatalf("io.max after endWindow = %q, want %q", string(got), jail.GP3.Line("8:0"))
	}

	// Without DirectIO="1" under WindowDirectReads, startCreateBurst must refuse to raise.
	in2 := &Instance{
		ID:          "v2",
		Jail:        &jail.Jail{Cgroup: cg},
		createBurst: 40 * time.Millisecond,
		iso: &Isolation{
			IODev:      "8:0",
			DirectIO:   "writes",
			GuestIO:    jail.GP3,
			SnapshotIO: jail.IOLimit{RBps: 4 << 30, WBps: 4 << 30, RIOps: 200000, WIOps: 200000},
			Raise:      b,
		},
	}
	in2.startCreateBurst()
	if got, _ := os.ReadFile(ioMaxPath); string(got) != jail.GP3.Line("8:0") {
		t.Fatalf("startCreateBurst raised without DirectIO=1: io.max = %q", string(got))
	}
}

func TestWakeWindowDefaultAndKeepUntilTimer(t *testing.T) {
	if got := sharedDefaults(SharedConfig{}).WakeWindow; got != time.Second {
		t.Fatalf("sharedDefaults WakeWindow = %v, want 1s", got)
	}
	cg := t.TempDir()
	ioMaxPath := filepath.Join(cg, "io.max")
	snapIO := jail.IOLimit{RBps: 4 << 30, WBps: 4 << 30, RIOps: 200000, WIOps: 200000}
	allBudgets, err := LoadRaiseBudgets("", 2)
	if err != nil {
		t.Fatal(err)
	}

	// Default wake (non-Pixel templates): provisional charge is 1 s and EndWakeWindow ends the raised boost early.
	bDefault := &RaiseBudget{VM: "owner:1/vm:w0", Owner: "owner:1", PerVM: time.Minute, PerOwner: time.Minute, Window: time.Hour, all: allBudgets}
	if err := os.WriteFile(ioMaxPath, []byte(snapIO.Line("8:0")), 0o644); err != nil {
		t.Fatal(err)
	}
	ok0, at0 := bDefault.takeWait(context.Background(), 50*time.Millisecond)
	if !ok0 {
		t.Fatal("default takeWait failed")
	}
	allBudgets.mu.Lock()
	prov0 := allBudgets.used(bDefault.VM, at0.Add(time.Millisecond), time.Hour)
	allBudgets.mu.Unlock()
	if prov0 < time.Second-2*time.Millisecond || prov0 > time.Second+2*time.Millisecond {
		t.Fatalf("default provisional charge = %v, want 1s", prov0)
	}
	in0 := &Instance{
		ID:                "w0",
		Jail:              &jail.Jail{Cgroup: cg},
		raisedAt:          at0,
		winOpen:           true,
		winKeepUntilTimer: false,
		iso: &Isolation{
			IODev:      "8:0",
			DirectIO:   "1",
			GuestIO:    jail.GP3,
			SnapshotIO: snapIO,
			Raise:      bDefault,
		},
	}
	in0.openWindow(time.Second)
	in0.EndWakeWindow()
	if got, _ := os.ReadFile(ioMaxPath); string(got) != jail.GP3.Line("8:0") {
		t.Fatalf("default EndWakeWindow did not close raised wake window early: io.max = %q", string(got))
	}

	// Opt-in extended wake (Pixel computer): provisional charge covers 2 s and EndWakeWindow keeps SnapshotIO until timer.
	if err := os.WriteFile(ioMaxPath, []byte(snapIO.Line("8:0")), 0o644); err != nil {
		t.Fatal(err)
	}
	b := &RaiseBudget{VM: "owner:1/vm:w1", Owner: "owner:1", PerVM: time.Minute, PerOwner: time.Minute, Window: time.Hour, all: allBudgets}
	ok, at := b.takeWaitFor(context.Background(), 50*time.Millisecond, 2*time.Second)
	if !ok {
		t.Fatal("takeWaitFor failed")
	}
	allBudgets.mu.Lock()
	provExt := allBudgets.used(b.VM, at.Add(time.Millisecond), time.Hour)
	allBudgets.mu.Unlock()
	if provExt < 2*time.Second-2*time.Millisecond || provExt > 2*time.Second+2*time.Millisecond {
		t.Fatalf("extended provisional charge = %v, want 2s", provExt)
	}
	in := &Instance{
		ID:                "w1",
		Jail:              &jail.Jail{Cgroup: cg},
		raisedAt:          at,
		winOpen:           true,
		winKeepUntilTimer: true,
		iso: &Isolation{
			IODev:      "8:0",
			DirectIO:   "1",
			GuestIO:    jail.GP3,
			SnapshotIO: snapIO,
			Raise:      b,
		},
	}
	in.openWindow(50 * time.Millisecond)
	// Fast first post-resume command calling EndWakeWindow must keep SnapshotIO until the timer (or Pause/Destroy).
	in.EndWakeWindow()
	if got, _ := os.ReadFile(ioMaxPath); string(got) != snapIO.Line("8:0") {
		t.Fatalf("EndWakeWindow prematurely closed opt-in extended wake window: io.max = %q", string(got))
	}
	// Timer expiry lowers io.max back to GuestIO and releases the raise slot.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if got, _ := os.ReadFile(ioMaxPath); string(got) == jail.GP3.Line("8:0") {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got, _ := os.ReadFile(ioMaxPath); string(got) != jail.GP3.Line("8:0") {
		t.Fatalf("wake window timer did not lower io.max: got %q, want %q", string(got), jail.GP3.Line("8:0"))
	}

	// Pause/Destroy (endWindow(false)) still lowers io.max immediately even when winKeepUntilTimer is true.
	ok2, at2 := b.takeWaitFor(context.Background(), 50*time.Millisecond, 2*time.Second)
	if !ok2 {
		t.Fatal("second takeWaitFor failed")
	}
	if err := os.WriteFile(ioMaxPath, []byte(snapIO.Line("8:0")), 0o644); err != nil {
		t.Fatal(err)
	}
	in2 := &Instance{
		ID:                "w2",
		Jail:              &jail.Jail{Cgroup: cg},
		raisedAt:          at2,
		winOpen:           true,
		winKeepUntilTimer: true,
		iso: &Isolation{
			IODev:      "8:0",
			DirectIO:   "1",
			GuestIO:    jail.GP3,
			SnapshotIO: snapIO,
			Raise:      b,
		},
	}
	in2.openWindow(time.Minute)
	in2.endWindow(false)
	if got, _ := os.ReadFile(ioMaxPath); string(got) != jail.GP3.Line("8:0") {
		t.Fatalf("endWindow(false) did not immediately lower io.max: got %q", string(got))
	}
}

func TestPlaceBoundedWorkingSetShortened(t *testing.T) {
	origAvail := memAvailableBytesFn
	t.Cleanup(func() { memAvailableBytesFn = origAvail })

	srcDir := t.TempDir()
	wsPath := filepath.Join(srcDir, WorkingSetName)
	var sb strings.Builder
	for i := 0; i < 10; i++ {
		fmt.Fprintf(&sb, "R %x\n", i*4096)
	}
	if err := os.WriteFile(wsPath, []byte(sb.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	// Shortened prefix: 4 pages out of 10.
	data, truncated, err := boundedWorkingSetBytes(wsPath, 4)
	if err != nil || !truncated {
		t.Fatalf("boundedWorkingSetBytes(4) = truncated=%v err=%v, want true, nil", truncated, err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 4 || lines[0] != "R 0" || lines[3] != "R 3000" {
		t.Fatalf("shortened lines = %v, want 4 entries R 0..R 3000", lines)
	}

	// Full list fits: truncated == false.
	dataAll, truncatedAll, err := boundedWorkingSetBytes(wsPath, 10)
	if err != nil || truncatedAll || len(dataAll) != len(sb.String()) {
		t.Fatalf("boundedWorkingSetBytes(10) = len=%d truncated=%v err=%v", len(dataAll), truncatedAll, err)
	}

	// At or below 2 GiB floor: placeBoundedWorkingSet skips placement cleanly without touching jail.
	memAvailableBytesFn = func() int64 { return WarmMinFreeMemBytes }
	j := &jail.Jail{Dir: t.TempDir(), GID: os.Getgid()}
	placed, err := placeBoundedWorkingSet(j, wsPath, jail.Copy)
	if err != nil || placed {
		t.Fatalf("placeBoundedWorkingSet at 2 GiB floor = (%v, %v), want (false, nil)", placed, err)
	}

	// Above floor with shortened budget (2 GiB + 8 pages -> budget 4 pages): writes directly via PlaceBytes
	// without reflinking across filesystems (requires root for Chown(0, GID)).
	if os.Geteuid() == 0 {
		memAvailableBytesFn = func() int64 { return WarmMinFreeMemBytes + 8*warmPageSize }
		placed, err = placeBoundedWorkingSet(j, wsPath, jail.Copy)
		if err != nil || !placed {
			t.Fatalf("placeBoundedWorkingSet shortened = (%v, %v), want (true, nil)", placed, err)
		}
		dst := j.HostPath("image/" + WorkingSetName)
		got, err := os.ReadFile(dst)
		if err != nil {
			t.Fatalf("read placed working-set.list: %v", err)
		}
		if gotLines := strings.Split(strings.TrimSpace(string(got)), "\n"); len(gotLines) != 4 {
			t.Fatalf("placed working-set.list has %d lines, want 4", len(gotLines))
		}
		var st unix.Stat_t
		if err := unix.Lstat(dst, &st); err != nil {
			t.Fatal(err)
		}
		if st.Uid != 0 || int(st.Gid) != j.GID || st.Mode&0o7777 != 0o440 {
			t.Fatalf("placed working-set.list stat uid=%d gid=%d mode=%o, want 0:%d 0440", st.Uid, st.Gid, st.Mode&0o7777, j.GID)
		}
	}
}

func TestGoldenProbeHTTPTarget(t *testing.T) {
	cases := []struct {
		name     string
		script   string
		wantPort int
		wantPath string
	}{
		{
			"waitForPort bare TCP",
			"#!/bin/sh\nuntil sh -c 'nc -z 127.0.0.1 5173' >/dev/null 2>&1; do sleep 0.2; done\n",
			5173, "/",
		},
		{
			"sdk waitForURL localhost:3000",
			"#!/bin/sh\nuntil sh -c '(command -v curl >/dev/null && curl -fsS -o /dev/null --max-time 2 '\\''http://localhost:3000/'\\'') || (command -v wget >/dev/null && wget -q -O /dev/null -T 2 '\\''http://localhost:3000/'\\'')' >/dev/null 2>&1; do\n  sleep 0.2\ndone\n",
			3000, "/",
		},
		{
			"e2b waitForURL health path",
			"#!/bin/sh\nready() { as_user '/bin/sh -c '\\''exec /bin/bash -l -c \"$0\"'\\'' '\\''curl -sf http://127.0.0.1:8080/healthz'\\''' >/dev/null 2>&1; }\n",
			8080, "/healthz",
		},
		{
			"non-loopback URL skipped",
			"#!/bin/sh\nuntil sh -c 'curl -sf http://10.0.0.1:3000/' >/dev/null 2>&1; do sleep 0.2; done\n",
			0, "",
		},
		{
			"ambiguous multiple URLs skipped",
			"#!/bin/sh\nuntil sh -c 'curl -sf http://localhost:3000/a && curl -sf http://localhost:3001/b' >/dev/null 2>&1; do sleep 0.2; done\n",
			0, "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, path := goldenProbeHTTPTarget(tc.script)
			if p != tc.wantPort || path != tc.wantPath {
				t.Fatalf("goldenProbeHTTPTarget() = (%d, %q), want (%d, %q)", p, path, tc.wantPort, tc.wantPath)
			}
		})
	}
}

func TestBuildWorkingSetPagesCapsWriteEntries(t *testing.T) {
	spans := []memSpan{{off: 0, length: 10 * warmPageSize}}
	written := map[uint64]bool{}
	for i := 0; i < 10; i++ {
		written[uint64(i)*uint64(warmPageSize)] = true
	}
	pages := buildWorkingSetPages(spans, written, 3)
	if len(pages) != 10 {
		t.Fatalf("got %d pages, want 10", len(pages))
	}
	wCount, rCount := 0, 0
	for _, isW := range pages {
		if isW {
			wCount++
		} else {
			rCount++
		}
	}
	if wCount != 3 || rCount != 7 {
		t.Fatalf("writes=%d reads=%d, want 3, 7", wCount, rCount)
	}
}

func TestTryStartWakeSpanRecordExpandsPastProbeForTeamGoldensOnly(t *testing.T) {
	dir := t.TempDir()
	// Simulate an existing /health-only working-set.list written by probeTeamGoldenWorkingSet (updates == 1).
	if err := os.WriteFile(filepath.Join(dir, WorkingSetName), []byte("R 0\n"), 0o600); err != nil {
		t.Fatalf("write working-set: %v", err)
	}
	cmd := exec.Command("sleep", "5")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start dummy proc: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	// 1. Single-team golden (domainGID > 0): allows up to maxTrafficLearnBoxes real sandboxes to expand working-set.list.
	teamGolden := &Golden{Dir: dir}
	teamGolden.InitWake()
	teamGolden.SetDomainGID(810001)
	teamGolden.wake.updates.Store(1)

	in := &Instance{golden: teamGolden, mapped: filepath.Join(dir, "mem"), Proc: &fc.Process{Cmd: cmd}}
	for i := int32(0); i < maxTrafficLearnBoxes; i++ {
		finish, ok := in.TryStartWakeSpanRecord(false)
		if !ok {
			t.Fatalf("team golden box #%d: TryStartWakeSpanRecord(false) = false, want true", i+1)
		}
		in.MarkTrafficLearned()
		finish()
	}
	// Once maxTrafficLearnBoxes sandboxes have learned, fast ready wakes stop recording.
	if finish, ok := in.TryStartWakeSpanRecord(false); ok {
		finish()
		t.Fatalf("team golden past maxTrafficLearnBoxes: TryStartWakeSpanRecord(false) = true, want false")
	}

	// 2. Non-team / platform golden (domainGID == 0): updates == 1 still blocks fast wakes (no cross-team learning).
	platGolden := &Golden{Dir: dir}
	platGolden.InitWake()
	platGolden.wake.updates.Store(1)
	inPlat := &Instance{golden: platGolden, mapped: filepath.Join(dir, "mem"), Proc: &fc.Process{Cmd: cmd}}
	if finish, ok := inPlat.TryStartWakeSpanRecord(false); ok {
		finish()
		t.Fatalf("platform golden with updates=1: TryStartWakeSpanRecord(false) = true, want false")
	}
}

func TestArmCreateBurstConsumesDurationOnce(t *testing.T) {
	in := &Instance{createBurstDur: 2 * time.Second}
	in.ArmCreateBurst()
	if in.createBurst != 2*time.Second || in.createBurstDur != 0 {
		t.Fatalf("after first ArmCreateBurst: createBurst=%v createBurstDur=%v, want 2s, 0", in.createBurst, in.createBurstDur)
	}
	in.createBurst = 0
	in.ArmCreateBurst()
	if in.createBurst != 0 {
		t.Fatalf("second ArmCreateBurst re-armed createBurst=%v, want 0", in.createBurst)
	}
}
