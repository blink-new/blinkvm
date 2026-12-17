// Package vm creates golden snapshots and restores single-use clones from them.
package vm

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blink-new/blinkvm/host/internal/fc"
	"github.com/blink-new/blinkvm/host/internal/jail"
	vmnet "github.com/blink-new/blinkvm/host/internal/net"
	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/protocol"
	"github.com/blink-new/blinkvm/host/internal/secretproxy"
	"github.com/blink-new/blinkvm/host/internal/vsockport"
)

const (
	rootfsName = "rootfs.ext4"
	vsockName  = "v.sock"
	stateName  = "vmstate"
	memName    = "mem"
)

// memSpan is a contiguous [off, off+length) byte range inside a snapshot memory file.
type memSpan struct {
	off    int64
	length int64
}

var nextWorkingSetGen atomic.Uint64

// goldenWake holds the per-golden learned post-resume working set behind a pointer so shallow copies of Golden
// (such as RecordWorkingSet's smallPageView) share one synchronized state without copying a sync.Mutex.
type goldenWake struct {
	mu             sync.Mutex
	spans          atomic.Pointer[[]memSpan]
	updates        atomic.Int32
	trafficLearned atomic.Int32  // real sandboxes of a single-team golden that recorded post-create working sets (excludes initial /health probe)
	workingSetGen  atomic.Uint64 // monotonic generation from nextWorkingSetGen when working-set.list is present/persisted
	recording      atomic.Bool
	warming        atomic.Bool
	retired        atomic.Bool
	domainGID      atomic.Int64 // >0 for single-team goldens whose immutable files are owned 0:<gid> mode 0440
}

// Golden is a snapshot every clone of one size restores from.
type Golden struct {
	Dir    string
	VCPUs  int
	MemMiB int
	// Extents of the golden disk and memory file before and after MakeGolden rewrote them; a reflink of either costs
	// about 20 µs per extent. Zero when unknown.
	RootfsExtentsBefore, RootfsExtents, MemExtentsBefore, MemExtents int
	// Disks, when set, holds copies of the golden disk made ahead of time; an unjailed clone takes one instead of
	// making a reflink while a request waits.
	Disks *DiskStock
	// E2bMeta holds immutable E2B template metadata observed once during golden boot (nil for non-E2B or older goldens).
	E2bMeta *protocol.E2bMeta
	// ProbePort and ProbePath, when non-zero, identify the template's loopback HTTP ready target extracted from
	// /etc/e2b/start during golden boot so a background clone can record working-set.list for first-request prepopulate.
	ProbePort int
	ProbePath string
	// wake caches the bounded post-resume memory working set observed after waking a ready clone of this golden,
	// so subsequent ready clones pre-warm only those ranges in the host page cache (memwarm_linux.go).
	wake *goldenWake
	// VolumeSlots is the number of pre-provisioned Writeback volume drives (0 = plain golden, 4 = volumes-v1).
	VolumeSlots int
}

// InitWake initializes g's shared wake-span state if not already set; call before publishing g across goroutines.
func (g *Golden) InitWake() {
	if g != nil && g.wake == nil {
		w := &goldenWake{}
		if g.Dir != "" && fileExists(filepath.Join(g.Dir, WorkingSetName)) {
			w.workingSetGen.Store(nextWorkingSetGen.Add(1))
		}
		g.wake = w
	}
}

// SetDomainGID records the trust-domain group id for a single-team custom golden so persisted working-set.list files
// are owned 0:<gid> mode 0440.
func (g *Golden) SetDomainGID(gid int) {
	if g == nil || gid <= 0 {
		return
	}
	g.InitWake()
	g.wake.domainGID.Store(int64(gid))
}

// Retire marks g deleted/replaced under g.wake.mu so any in-flight working-set persist finishes before the caller
// removes g.Dir and no subsequent stale probe or wake-span recorder can write into a recreated golden directory.
func (g *Golden) Retire() {
	if g == nil || g.wake == nil {
		return
	}
	g.wake.mu.Lock()
	g.wake.retired.Store(true)
	g.wake.mu.Unlock()
}

// IsRetired reports whether g has been retired (deleted or replaced).
func (g *Golden) IsRetired() bool {
	return g != nil && g.wake != nil && g.wake.retired.Load()
}

// WorkingSetGen returns the monotonic generation of working-set.list persisted on g (0 before any persist).
func (g *Golden) WorkingSetGen() uint64 {
	if g == nil || g.wake == nil {
		return 0
	}
	return g.wake.workingSetGen.Load()
}

// cloneDisk puts the clone's own copy of the golden disk at dst.
func (g *Golden) cloneDisk(dst string) error {
	if g.Disks != nil {
		return g.Disks.Take(dst)
	}
	return Clone(filepath.Join(g.Dir, rootfsName), dst)
}

// RootfsPath is the golden disk every clone copies.
func (g *Golden) RootfsPath() string { return filepath.Join(g.Dir, rootfsName) }

// AllocatedBytes is what a file holds on disk: its allocated blocks, not its apparent size. A template's disk is sparse
// (its free space is holes), and a reflinked copy of it holds the same blocks, so this, not its size, is what a VM's
// disk takes on the host until the guest writes into a hole.
func AllocatedBytes(path string) (int64, error) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return 0, err
	}
	return st.Blocks * 512, nil
}

// Footprint is what a VM restored from g with a private image holds on disk: most is the most it can ever hold (its
// disk's size and its image copies' sizes), start what its copies hold when it starts (a reflinked copy is charged its
// source's blocks), both in bytes.
func (g *Golden) Footprint() (most, start int64, err error) {
	for _, n := range []string{rootfsName, memName, stateName} {
		var st unix.Stat_t
		if err := unix.Stat(filepath.Join(g.Dir, n), &st); err != nil {
			return 0, 0, err
		}
		most += st.Size
		start += st.Blocks * 512
	}
	return most, start, nil
}

// Clone copies a file with a reflink (instant and copy-on-write on XFS and Btrfs).
func Clone(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return err
	}
	defer out.Close()
	if err := unix.IoctlFileClone(int(out.Fd()), int(in.Fd())); err != nil {
		return fmt.Errorf("reflink %s: %w (the work directory must be on XFS or Btrfs)", src, err)
	}
	return nil
}

// bootArgsWith is BootArgs with the guest's first process set, when one is given, and the extra arguments.
func bootArgsWith(init string, extra []string) string {
	a := BootArgs()
	if init != "" {
		a += " init=" + init
	}
	for _, x := range extra {
		a += " " + x
	}
	return a
}

// FanoutArg on a job VM's kernel command line starts the guest's fan-out agent (blink-guest, vsock port 10790): its
// systemd unit has ConditionKernelCommandLine=blink.fanout, so a VM booted without it has nothing listening there.
const FanoutArg = "blink.fanout"

// BootArgs is the guest kernel command line: static networking (no DHCP), the console, and a reset that ends the VMM.
// The inotify limits are set here, before the first process, so every template's guest has them whatever its init,
// and a golden snapshotted after boot carries them into each clone. The kernel's own default scales with memory (about
// 31,800 watches in a 2 GiB guest), which a dev server's file watcher (Vite, webpack, Next.js) runs out of in a real
// project (ENOSPC on watch). A limit costs nothing until watches are taken.
func BootArgs() string {
	return strings.Join([]string{
		"console=ttyS0", "reboot=k", "panic=1", "quiet", "loglevel=3",
		"i8042.noaux", "i8042.nomux", "i8042.nopnp", "i8042.dumbkbd", "8250.nr_uarts=1",
		"root=/dev/vda", "rw", "rootfstype=ext4", "rootflags=noinit_itable",
		"ip=" + netslot.GuestIP + "::" + netslot.GatewayIP + ":255.255.255.252:runner:eth0:off",
		"random.trust_cpu=on", "systemd.show_status=false", "memhp_default_state=online_movable",
		"sysctl.fs.inotify.max_user_watches=" + strconv.Itoa(GuestInotifyWatches),
		"sysctl.fs.inotify.max_user_instances=" + strconv.Itoa(GuestInotifyInstances),
	}, " ")
}

// GuestInotifyWatches and GuestInotifyInstances are every guest's inotify limits (BootArgs).
const (
	GuestInotifyWatches   = 524288
	GuestInotifyInstances = 8192
)

// GoldenOptions configures a golden boot.
type GoldenOptions struct {
	Kernel     string
	BaseRootfs string
	Dir        string
	VCPUs      int
	MemMiB     int
	Slot       *netslot.Slot
	Timeout    time.Duration
	// Warm are shell commands run as the runner user in the golden VM before the snapshot.
	Warm []string
	// WarmTimeout bounds them all together.
	WarmTimeout time.Duration
	// WorkingSet are the commands a clone runs while its working set is recorded (working-set.list next to the
	// memory file, for pre-population); none skips the recording.
	WorkingSet []string
	// Init is the guest's first process when the root filesystem has no /sbin/init of its own (a sandbox template
	// made from a container image); empty uses the kernel's default.
	Init string
	// Args are extra kernel arguments, such as FanoutArg on a host that lets jobs fan out.
	Args []string
	// FreePageReporting gives the VM a balloon device through which the guest hands freed memory back to the host: for
	// sandboxes that stay warm (section 4.13). A CI runner, destroyed after its job, does not need it.
	FreePageReporting bool
	// AgentPort is a guest port the golden must have open before its snapshot (a sandbox template's data-plane agent):
	// it is waited for up to AgentPortWait (DefaultAgentPortWait when zero) after the control agent is ready, and a guest
	// that never opens it fails the golden with ErrNoAgentPort. 0 checks nothing.
	AgentPort     uint32
	AgentPortWait time.Duration
	// SharedGolden, when true on a single-team MakeTeamGolden build (never first-create or platform goldens), prepares
	// zero-runs.list and 0:<domainGID> 0440 ownership so clones of that team can share read-only host page cache.
	SharedGolden bool
	// RootfsTargetBytes, when > 0, expands the golden's cloned sparse ext4 rootfs offline to at least this size before
	// boot so sandboxes get thin-provisioned free space without rebuilding templates or allocating host blocks.
	RootfsTargetBytes int64
	// VolumeSlots > 0 builds a volumes-v1 golden snapshot with N Writeback placeholder drives (vol0..vol<N-1>) at
	// vols/vol<i> and vsock at run/v.sock so cloned jails keep a root-owned 0555 root and vols/ directory.
	VolumeSlots int
}

// DefaultAgentPortWait is how long a golden waits for its data-plane agent's port after the control agent is ready.
const DefaultAgentPortWait = 15 * time.Second

// ErrNoAgentPort fails a golden whose guest never opened GoldenOptions.AgentPort: a template without its data-plane
// agent, whose sandboxes could never report themselves idle (issue 510).
var ErrNoAgentPort = errors.New("the guest never opened its data-plane agent's port")

// MakeGolden boots a fresh VM, waits until the guest agent reports it warm, and snapshots it. The VM never runs again
// after the snapshot, so its state is used only by clones (each of which gets fresh randomness from VMGenID).
func MakeGolden(ctx context.Context, o GoldenOptions) (*Golden, map[string]time.Duration, error) {
	t := map[string]time.Duration{}
	start := time.Now()
	// A golden left by an earlier daemon is rebuilt from scratch: its vsock socket file would refuse the new VMM
	// ("Address in use"), and its snapshot is stale.
	if err := os.RemoveAll(o.Dir); err != nil {
		return nil, nil, err
	}
	if err := os.MkdirAll(o.Dir, 0o750); err != nil {
		return nil, nil, err
	}
	goldenRootfs := filepath.Join(o.Dir, rootfsName)
	if err := Clone(o.BaseRootfs, goldenRootfs); err != nil {
		return nil, nil, err
	}
	if o.RootfsTargetBytes > 0 {
		expStart := time.Now()
		if expanded, err := ExpandRootfs(ctx, goldenRootfs, o.RootfsTargetBytes); err != nil {
			return nil, nil, fmt.Errorf("expand golden rootfs: %w", err)
		} else if expanded {
			t["expand_rootfs"] = time.Since(expStart)
		}
	}
	vsockRel := vsockName
	var extraDrives []fc.ExtraDrive
	if o.VolumeSlots > 0 {
		if err := os.MkdirAll(filepath.Join(o.Dir, "run"), 0o750); err != nil {
			return nil, nil, err
		}
		vsockRel = volumeVsockName
		var err error
		extraDrives, err = prepareGoldenVolumeDrives(o.Dir, o.VolumeSlots)
		if err != nil {
			return nil, nil, fmt.Errorf("prepare golden volume drives: %w", err)
		}
	}
	console, _ := os.Create(filepath.Join(o.Dir, "golden-console.log"))
	defer console.Close()
	p, err := fc.Start(ctx, fc.StartOptions{Dir: o.Dir, NetNS: o.Slot.NS, Console: console})
	if err != nil {
		return nil, nil, err
	}
	defer p.Kill()
	if err := p.Boot(ctx, fc.BootConfig{
		KernelPath: o.Kernel, BootArgs: bootArgsWith(o.Init, o.Args), RootfsPath: rootfsName,
		VCPUs: o.VCPUs, MemMiB: o.MemMiB, TapName: o.Slot.Tap, GuestMAC: netslot.GuestMAC,
		VsockUDS: vsockRel, VsockCID: 3, BlockIOAsync: true, FreePageReporting: o.FreePageReporting,
		ExtraDrives: extraDrives,
	}); err != nil {
		return nil, nil, fmt.Errorf("boot: %w", err)
	}
	t["boot_api"] = time.Since(start)
	e2bMeta, err := waitGoldenReady(ctx, filepath.Join(o.Dir, vsockRel), p.Exited(), start, o.Timeout, console.Name(), t)
	if err != nil {
		return nil, t, err
	}
	t["warm"] = time.Since(start)
	if o.AgentPort != 0 {
		wait := o.AgentPortWait
		if wait <= 0 {
			wait = DefaultAgentPortWait
		}
		if err := vsockport.Wait(ctx, filepath.Join(o.Dir, vsockRel), o.AgentPort, wait, 50*time.Millisecond); err != nil {
			return nil, t, fmt.Errorf("%w (%v); see %s", ErrNoAgentPort, err, console.Name())
		}
		t["agent_port"] = time.Since(start)
	}
	if len(o.Warm) > 0 {
		if err := warmGuest(ctx, filepath.Join(o.Dir, vsockRel), o.Warm, o.WarmTimeout); err != nil {
			return nil, t, fmt.Errorf("warm-up: %w (see %s)", err, console.Name())
		}
		t["warm_commands"] = time.Since(start)
	}
	if err := p.Pause(ctx); err != nil {
		return nil, t, err
	}
	snapStart := time.Now()
	if err := p.Snapshot(ctx, filepath.Join(o.Dir, stateName), filepath.Join(o.Dir, memName)); err != nil {
		return nil, t, err
	}
	t["snapshot"] = time.Since(snapStart)
	p.Kill()
	<-p.Exited()
	if o.VolumeSlots > 0 {
		if err := WriteVolumeLayout(o.Dir); err != nil {
			return nil, t, err
		}
	}
	g := &Golden{Dir: o.Dir, VCPUs: o.VCPUs, MemMiB: o.MemMiB, E2bMeta: e2bMeta, VolumeSlots: o.VolumeSlots, wake: &goldenWake{}}
	if err := finishGolden(g, t, false); err != nil {
		return nil, t, err
	}
	if len(o.WorkingSet) > 0 {
		ws := time.Now()
		work := o.Dir + ".working-set"
		_, _, err := RecordWorkingSet(ctx, g, RestoreOptions{ID: "clone", WorkRoot: work, Slot: o.Slot}, o.WorkingSet)
		_ = os.RemoveAll(work)
		if err != nil {
			return nil, t, fmt.Errorf("record the working set: %w", err)
		}
		t["working_set"] = time.Since(ws)
	}
	t["total"] = time.Since(start)
	return g, t, nil
}

func waitGoldenReady(
	ctx context.Context,
	uds string,
	exited <-chan struct{},
	start time.Time,
	timeout time.Duration,
	consolePath string,
	t map[string]time.Duration,
) (*protocol.E2bMeta, error) {
	deadline := time.Now().Add(timeout)
	var firstPong time.Duration
	for {
		ev, err := ping(ctx, uds)
		if err == nil && firstPong == 0 {
			firstPong = time.Since(start)
			t["agent_up"] = firstPong
		}
		if err == nil && ev.Ready {
			return ev.E2bMeta, nil
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("guest agent not ready after %s (last error: %v); see %s", timeout, err, consolePath)
		}
		select {
		case <-exited:
			return nil, fmt.Errorf("VM exited during golden boot; see %s", consolePath)
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// maxGoodGoldenExtents is the extent count at or below which finishGolden keeps a rootfs as-is instead of rewriting
// the entire multi-GiB image: 512 extents cover a 600 GiB sparse ext4's ~320 flex_bg bitmap extents plus image data
// (~6 ms to reflink on NVMe XFS) versus 6–19 s to rewrite a 3–5 GiB rootfs (which cannot coalesce 2 GiB-apart bitmaps).
const maxGoodGoldenExtents = 512

// finishGolden readies a golden's files for cloning once its VM is gone (MakeGolden, SharedHost.MakeTeamGolden).
// When memCompacted is true, the caller already wrote mem as a compact sparse file (WriteCompactSparseFile) so
// fallocate --dig-holes and Rewrite(mem) are skipped.
func finishGolden(g *Golden, t map[string]time.Duration, memCompacted bool) error {
	// The disk is sparse and the golden VM wrote into it, so a fragmented source can have thousands of extents, and every
	// clone's reflink pays for each one. When copySparse already laid it out with MinHole coalescing it lands well below
	// maxGoodGoldenExtents and needs no second multi-GiB write.
	rootfs := filepath.Join(g.Dir, rootfsName)
	ext, extErr := Extents(rootfs)
	g.RootfsExtentsBefore = ext
	if extErr != nil || ext == 0 || ext > maxGoodGoldenExtents {
		rewrite := time.Now()
		if err := Rewrite(rootfs, MinHole); err != nil {
			return err
		}
		t["rewrite_rootfs"] = time.Since(rewrite)
		g.RootfsExtents, _ = Extents(rootfs)
	} else {
		g.RootfsExtents = ext
	}
	mem := filepath.Join(g.Dir, memName)
	if memCompacted {
		g.MemExtents, _ = Extents(mem)
		g.MemExtentsBefore = g.MemExtents
		return nil
	}
	// Zero pages read back as holes, so clones fault them in without touching the disk.
	holes := time.Now()
	if out, err := exec.Command("fallocate", "--dig-holes", mem).CombinedOutput(); err != nil {
		return fmt.Errorf("dig holes: %v: %s", err, out)
	}
	t["dig_holes"] = time.Since(holes)
	// Digging holes leaves an extent per run of non-zero pages; a VM that maps its own reflinked copy of the memory
	// file pays for each. Large zero regions stay holes; small ones are written back as zeros.
	g.MemExtentsBefore, _ = Extents(mem)
	rewrite := time.Now()
	if err := Rewrite(mem, MinHole); err != nil {
		return err
	}
	t["rewrite_mem"] = time.Since(rewrite)
	g.MemExtents, _ = Extents(mem)
	return nil
}

// dialGuest connects to the guest agent through Firecracker's vsock proxy.
func dialGuest(ctx context.Context, uds string) (net.Conn, *bufio.Reader, error) {
	return dialGuestAttempt(ctx, uds, 2*time.Second)
}

// dialGuestRetryTimeout escalates the per-attempt vsock CONNECT deadline (25 -> 50 -> 100 -> 250 ms) inside retry
// loops (Restore, Reconnect) so a CONNECT dropped during Firecracker's post-restore vsock TRANSPORT_RESET window
// retries in ~25 ms instead of stalling for 250 ms, while slower replies still succeed on later attempts.
func dialGuestRetryTimeout(attempt int) time.Duration {
	switch attempt {
	case 0:
		return 25 * time.Millisecond
	case 1:
		return 50 * time.Millisecond
	case 2:
		return 100 * time.Millisecond
	default:
		return 250 * time.Millisecond
	}
}

func newDialGuestRetry() func(context.Context, string) (net.Conn, *bufio.Reader, error) {
	attempt := 0
	return func(ctx context.Context, uds string) (net.Conn, *bufio.Reader, error) {
		to := dialGuestRetryTimeout(attempt)
		attempt++
		return dialGuestAttempt(ctx, uds, to)
	}
}

// dialGuestRetry uses a short per-attempt deadline for a single retry attempt.
func dialGuestRetry(ctx context.Context, uds string) (net.Conn, *bufio.Reader, error) {
	return dialGuestAttempt(ctx, uds, 250*time.Millisecond)
}

func dialGuestAttempt(ctx context.Context, uds string, attemptTimeout time.Duration) (net.Conn, *bufio.Reader, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", uds)
	if err != nil {
		return nil, nil, err
	}
	deadline := time.Now().Add(attemptTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = c.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) })
	if _, err := fmt.Fprintf(c, "CONNECT %d\n", protocol.GuestPort); err != nil {
		stop()
		c.Close()
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, err
	}
	r := bufio.NewReader(c)
	line, err := readGuestString(r)
	if !stop() {
		c.Close()
		return nil, nil, ctx.Err()
	}
	if err != nil || !strings.HasPrefix(line, "OK ") {
		c.Close()
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, fmt.Errorf("vsock connect: %q %v", line, err)
	}
	_ = c.SetDeadline(time.Time{})
	return c, r, nil
}

// warmGuest runs the warm-up commands and waits for the guest to report them done.
func warmGuest(ctx context.Context, uds string, cmds []string, limit time.Duration) error {
	if limit <= 0 {
		limit = 20 * time.Minute
	}
	c, r, err := dialGuest(ctx, uds)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(limit))
	if err := json.NewEncoder(c).Encode(protocol.Request{Op: "warm", Commands: cmds}); err != nil {
		return err
	}
	for {
		line, err := readGuestLine(r)
		if err != nil {
			return err
		}
		var ev protocol.Event
		if json.Unmarshal(line, &ev) != nil {
			continue
		}
		switch ev.Kind {
		case "warm":
			fmt.Printf("golden warm: exit %d %s\n", ev.Code, ev.Detail)
		case "warmed":
			if ev.Code != 0 {
				return fmt.Errorf("%d warm-up command(s) failed", ev.Code)
			}
			return nil
		case "error":
			return fmt.Errorf("%s", ev.Detail)
		}
	}
}

func ping(ctx context.Context, uds string) (protocol.Event, error) {
	c, r, err := dialGuest(ctx, uds)
	if err != nil {
		return protocol.Event{}, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if err := json.NewEncoder(c).Encode(protocol.Request{Op: "ping"}); err != nil {
		return protocol.Event{}, err
	}
	// One buffer's worth at most (ReadSlice): a guest that never ends its answer cannot make the daemon hold more.
	line, err := r.ReadSlice('\n')
	if err != nil {
		return protocol.Event{}, err
	}
	var ev protocol.Event
	return ev, json.Unmarshal(line, &ev)
}

// Instance is one running single-use VM.
type Instance struct {
	ID      string
	Dir     string
	Slot    *netslot.Slot
	Proc    *fc.Process
	Timings map[string]time.Duration
	Events  chan protocol.Event
	// OwnDiskCap is the disk cap the VM got in place of the host's (SharedHost.Launch, LaunchOptions.GuestIO); zero when
	// it has the host's.
	OwnDiskCap jail.IOLimit
	// Jail is the VM's jail; nil for an unjailed VM.
	Jail *jail.Jail
	// NoClockStamp sends each exec without the host's time, so the agent leaves the guest's clock as it is: for a
	// measurement of what the guest's own clock does (odr-hostd clockprobe).
	NoClockStamp    bool
	noAgent         bool         // restored without a guest agent (RestoreOptions.NoAgent)
	quietTook       atomic.Int64 // how long the last request to hold the guest's stall warnings took (ns)
	vsock           string
	raMu            sync.Mutex
	tryReadAhead    func() (time.Duration, bool)
	cancelReadAhead func()
	// release runs after Destroy (a shared host's VM gives back its slot here).
	release func()
	// weightMu guards activeWeight and onCPUWeight; lock order is weightMu -> SharedHost.mu.
	weightMu     sync.Mutex
	activeWeight bool
	onCPUWeight  func(active bool) error
	// checkpointable VMs were loaded with dirty-page tracking; memSource is the memory file a Checkpoint copies and
	// merges into (the image, then the last checkpoint); vcpus and memMiB describe the VM for its Local.
	checkpointable bool
	linkedGolden   bool   // true only when startJailed actually hard-linked the shared golden image (jail.Link)
	prepopulated   bool   // true when working-set.list was placed for VMM KVM_PRE_FAULT_MEMORY prepopulate
	workingSetGen  uint64 // golden working-set.list generation observed when prepopulated (0 when not prepopulated)
	golden         *Golden
	preWake        atomic.Pointer[map[uint64]struct{}]
	preWakeAt      atomic.Int64
	mapped         string // the memory file the VMM maps (its page map is scanned against it)
	memSource      string
	vcpus, memMiB  int
	// listDir holds the zero-runs and working-set lists that describe memSource (the image's, then the last
	// checkpoint's); checkpoints of a jailed VM it took, which Destroy keeps or lets go.
	listDir     string
	checkpoints []heldCheckpoint
	// raisedAt is when the VM's disk cap was last raised for its own snapshot I/O; capStuck marks a cap that could not
	// be put back, which keeps the VM paused. winOpen is a wake's raised window, which winTimer ends; windowRaised is
	// how long it lasted (snapshotio_linux.go).
	raisedAt            time.Time
	capStuck            atomic.Bool
	slotHeld            atomic.Bool // restoreIO kept the raise slot held on SetIOMax error until lowerLater takes it over
	winMu               sync.Mutex
	winOpen             bool
	winKeepUntilTimer   bool // true on create-burst windows so a tiny first exec does not close the window before a bundle fetch
	pendingWindow       time.Duration
	createBurst         time.Duration // armed on paused team-template clones; opened once when Resume starts the VM
	createBurstDur      time.Duration // configured CreateBurstWindow duration for ArmCreateBurst on ready-pool clones
	winTimer            *time.Timer
	windowRaised        atomic.Int64
	driveLimitMu        sync.Mutex
	driveLimitConfirmed fc.DriveLimit
	volumeSlots         int
	boundVolumes        map[int]jail.BoundVolumeDevice
	checkpointVolumes   []CheckpointVolumeMeta
	volumeGateErr       error
	lost                atomic.Value  // why the VM was lost while its cap stayed raised (string), for ExitReason
	runGen              atomic.Uint64 // counts pauses, resumes and checkpoints, so a late resume knows nothing came between
	// runMu makes Pause, Resume and Activate one step each against a late resume's check of runGen and its resume
	// (lowerLater), so no pause lands between them (issue 572). Taken after ckMu, never before it.
	runMu     sync.Mutex
	metricsAt int64 // how much of the VMM's metrics file BlockCounters has read
	iso       *Isolation
	// ckMu orders a jailed VM's checkpoints and BindTeam against its Destroy; destroyed refuses checkpoints after it.
	// claimed guarantees an unclaimed public ready clone can be bound to at most one team, ever (one-way claim).
	ckMu         sync.Mutex
	destroyed    bool
	claimed      atomic.Bool
	needFull     bool
	lastDiskStat diskStat
	// vmmLog keeps the VMM's last error lines, for ExitReason.
	vmmLog *vmmLog
	conn   net.Conn
	reader *bufio.Reader
	mu     sync.Mutex
	// freed runs once the slot is reset and free (DestroyThen).
	freed          func()
	destroyOnce    sync.Once
	destroyMu      sync.Mutex
	destroyStarted bool
	destroyErr     error
	// gone is closed once the VMM has exited and, jailed, its cgroup holds no process (Gone).
	goneOnce sync.Once
	gone     chan struct{}
}

// goneGrace is how long Destroy waits, after its own wait for the exit, for Gone to close before it holds the slot.
var goneGrace = 200 * time.Millisecond

// goneEvery is how often a jailed VM's cgroup is read for its last process after its VMM exited.
var goneEvery = 50 * time.Millisecond

// Gone is closed once the VM's VMM has exited and, when jailed, its cgroup holds no process: only then may its network
// slot go to another VM, or its memory be counted free (issue 486). Destroy sends the kill; a VMM in uninterruptible
// sleep, or one freeing a large guest's memory, can outlive Destroy's wait, and Gone closes when it is really gone.
// DiskPath is the VM's own disk on the host: a reflink of its golden's (or its checkpoint's), in its jail when jailed.
func (in *Instance) DiskPath() string { return filepath.Join(in.Dir, rootfsName) }

func (in *Instance) Gone() <-chan struct{} {
	in.goneOnce.Do(func() {
		if in.Proc == nil {
			in.gone = make(chan struct{})
			close(in.gone)
			return
		}
		var populated func() bool
		if in.Jail != nil {
			populated = in.Jail.Populated
		}
		in.gone = watchGone(in.Proc.Exited(), populated, goneEvery)
	})
	return in.gone
}

// watchGone closes the channel it returns once exited is closed and, when populated is set, it reports no process left.
func watchGone(exited <-chan struct{}, populated func() bool, every time.Duration) chan struct{} {
	gone := make(chan struct{})
	go func() {
		<-exited
		for populated != nil && populated() {
			time.Sleep(every)
		}
		close(gone)
	}()
	return gone
}

// RestoreOptions says how to restore one clone.
type RestoreOptions struct {
	ID        string
	Golden    *Golden
	WorkRoot  string
	Slot      *netslot.Slot
	HugePages string
	Console   bool
	// Isolation jails the VM (architecture section 4.8); nil keeps today's unjailed VMM.
	Isolation *Isolation
	// Checkpointable loads the VM with dirty-page tracking, so Checkpoint can write only what it owns.
	Checkpointable bool
	// Paused loads the VM without running it, and without its guest agent's connection: Activate starts it.
	Paused bool
	// Ahead is a VMM started before the request in this slot (StartAhead); the clone uses it, and its directory,
	// instead of starting one. Ignored unless it has the golden's vCPU count; jailed VMs never use one.
	Ahead *VMMAhead
	// NoPrepopulate stops the engine's VMM from pre-populating the image's working set at load. On bare metal a
	// create waiting on a request is faster without it (the guest's own first touches are cheap there); clones
	// prepared ahead of requests, and every clone on a nested host, keep it.
	NoPrepopulate bool
	// fromCheckpoint says the image is a checkpoint (vm.Wake), whose clock mark the VMM applies.
	fromCheckpoint bool
	// noCheckpoint keeps Wake from forcing Checkpointable true (used for one-level fan-out children).
	noCheckpoint bool
	// beforeResume runs between the load (paused) and the resume: a jailed wake restores the guest's disk cap there,
	// so the guest never runs under the raised one.
	beforeResume func(*Instance) error
	// afterResume runs once the VM resumed (a jailed wake opens its raised window there).
	afterResume func(*Instance)
	// linkImage hard-links the image into the jail even when Isolation.PrivateImage: a wake from a checkpoint its
	// domain keeps, which is read-only and charged to the domain once.
	linkImage bool
	// copyImage reflinks the image privately into the jail whatever linkImage says (LaunchOptions.CopyImage).
	copyImage bool
	// createBurst runs in-cgroup async FADV_WILLNEED readahead on the clone's private image/base.mem working set when
	// NoPrepopulate is true on a fresh create miss.
	createBurst bool
	// wakePrepopulateEBS marks a raised wake whose backing disk is EBS (rather than local NVMe), capping cold
	// (non-resident) KVM_PRE_FAULT_MEMORY pages to MaxEBSWakeColdPages while keeping all resident pages.
	wakePrepopulateEBS bool
	// wakeRaised marks a StateLocal wake whose cgroup io.max is raised to SnapshotIO (eligible for bounded
	// synchronous parallel pread on local NVMe before LoadSnapshot).
	wakeRaised bool
	// NoAgent restores without connecting to a guest agent: only for checks that run an idle kernel
	// (odr-isolation checkpoint-check). Exec and Start do not work on such a VM.
	NoAgent bool
	// onRelease runs once the VM's VMM has exited (strictly after <-Gone in Destroy, or immediately if start fails
	// before a VMM exists), so slot/disk reservations are never freed while a VMM lingers after a failed load.
	onRelease func()
	// Volumes binds persistent EBS block devices into vols/vol0..vol3 before LoadSnapshot (volumes-v1 layout).
	Volumes []VolumeBinding
}

// imagePlacement is how a VM's read-only image (its memory and VM state) enters its jail: privately reflinked (charged
// to the VM's own project, deleted with it) on a host shared by teams, or when copy asks for it; hard-linked otherwise,
// and for a wake from a checkpoint the domain keeps (link), which is read-only and charged to the domain once.
func imagePlacement(private, link, copy bool) jail.How {
	if copy || (private && !link) {
		return jail.Copy
	}
	return jail.Link
}

// Isolation is how a VM is confined, and for which team.
type Isolation struct {
	// Jails is the host's jail configuration (jail.KindNative in production).
	Jails jail.Config
	// Team is the VM's trust domain: its group, and the cgroup its own cgroup sits under. On a host shared by teams
	// every team is its own trust domain.
	Team int
	// TeamName is the team's name, written into each checkpoint it keeps, so a restart serves the checkpoint only while
	// the owner map still gives its domain to that team (jail.PlanKept).
	TeamName string
	// Limits are the VM's own cgroup values (memory.max, pids.max, io.max).
	Limits jail.Limits
	// PrivateImage gives the VM its own reflinked copy of the image's memory and state, deleted with the VM, so no
	// page is shared with another VM (a host shared by teams, rule 3). Otherwise the image is hard-linked.
	PrivateImage bool
	// Cores gives the VMM its team's core-scheduling cookie (rule 4); nil leaves core scheduling off.
	Cores *jail.CoreCookies
	// Ports are the team's outbound ports (rule 5). The policy fails closed: no ports and no AllPorts is an error.
	Ports []vmnet.Port
	// AllPorts lets every port the slot policy allows: on a host with one owner, or on a shared host for a trust domain
	// its config opens (DomainOpen).
	AllPorts bool
	// DomainOpen says the VM's trust domain is one a shared host's config opens to every port (SharedConfig.Trusted
	// with AllPorts): the only way AllPorts reaches a slot inside a domain.
	DomainOpen bool
	// DiskQuota caps the bytes the VM's jail may hold (0: no cap; needs XFS with prjquota).
	DiskQuota int64
	// IODev is the disk the caps apply to ("major:minor"); GuestIO is the guest's cap, SnapshotIO the owner's snapshot
	// budget its VMM's own checkpoint and wake I/O may use while the vCPUs are stopped, and Raise bounds that time.
	// Empty IODev: no caps (snapshotio_linux.go).
	IODev      string
	GuestIO    jail.IOLimit
	SnapshotIO jail.IOLimit
	Raise      *RaiseBudget
	// DriveLimit is the guest's disk cap the VMM holds on every drive, confirmed before every resume; zero: none.
	DriveLimit fc.DriveLimit
	// OnRaisedPast is told when a window's cap could not be put back (true) and when it finally is (false).
	OnRaisedPast func(vm string, raised bool)
	// Metrics has the VMM write its metrics into the jail (BlockCounters; benchmarks only).
	Metrics bool
	// KeptProject and KeptQuota are the trust domain's quota project and limit for its checkpoints kept after their
	// VMs end (jail.DomainProject). With a DiskQuota and no KeptProject, a local checkpoint is removed with its VM.
	KeptProject uint32
	KeptQuota   int64
	// KeepGID is the owning team's persistent domain GID used for kept checkpoints when the VMM runs under a per-slot
	// ephemeral GID (public ready pool clones bound to a team at claim). Zero defaults to in.Jail.GID.
	KeepGID int
	// Unclaimed is true while a public ready clone sits unclaimed in its per-slot ephemeral domain; checkpoints and
	// kept-checkpoint publication fail closed and the network slot stays closed with all ports denied until BindTeam.
	Unclaimed bool
	// DirectIO is ODR_DIRECT_IO for a VMM with patch 0007 ("1": aligned reads and writes bypass the host's page cache,
	// "writes": aligned writes only, "": buffered). A VMM without the patch runs buffered.
	DirectIO string
	// DirectIOStats has the VMM count its direct requests and buffered fallbacks into DirectIOStatsFile (tests only).
	DirectIOStats bool
	// onKept registers a checkpoint published mid-process into the trust domain's kept directory (Instance.KeepLocal).
	onKept func(team, vmID, name, key string, gen int64, l Local)
}

// pipeWriter hides an *os.File behind an io.Writer, so the VMM gets a pipe the daemon drains instead of a file
// outside its jail.
type pipeWriter struct{ f *os.File }

func (w pipeWriter) Write(b []byte) (int, error) { return w.f.Write(b) }

// startJailed builds the VM's jail, places its disk and image in it, starts its VMM inside and gives it its team's
// core cookie and ports. The snapshot is loaded by the caller with the paths it returns.
func startJailed(ctx context.Context, in *Instance, o RestoreOptions) (state, mem string, err error) {
	iso := o.Isolation
	t0 := time.Now()
	// A VM joins its own team's namespace only: a slot of another team's would put it beside that team's VMs.
	if o.Slot.Team != iso.Team {
		return "", "", fmt.Errorf("slot %d belongs to team %d, not team %d", o.Slot.Index, o.Slot.Team, iso.Team)
	}
	volumeSlots := 0
	if o.Golden != nil {
		volumeSlots = o.Golden.VolumeSlots
		if volumeSlots == 0 && HasVolumeLayout(o.Golden.Dir) {
			volumeSlots = jail.MaxVolumeSlots
		}
	}
	if len(o.Volumes) > 0 && volumeSlots == 0 {
		return "", "", fmt.Errorf("cannot attach persistent volumes to a non-volumes-v1 golden")
	}
	jailsCfg := iso.Jails
	vsockRel := vsockName
	if volumeSlots > 0 {
		jailsCfg.ReadOnlyRoot = true
		vsockRel = volumeVsockName
	}
	j, err := jail.Open(jailsCfg, o.Slot.Index, iso.Team, o.Slot.NSPath(), iso.Limits)
	if err != nil {
		return "", "", err
	}
	in.Jail, in.Dir, in.vsock, in.iso = j, j.Dir, j.HostPath(vsockRel), iso
	fail := func(e error) (string, string, error) {
		in.stopReadAhead()
		uerr := in.UnlinkAllVolumes()
		rerr := j.Release()
		in.Jail = nil
		if gerr := errors.Join(uerr, rerr); gerr != nil {
			in.volumeGateErr = gerr
			return "", "", &LingeringError{Err: e, VolumeGateErr: gerr}
		}
		return "", "", e
	}
	if volumeSlots > 0 {
		if err := in.prepareVolumesBeforeLoad(o, volumeSlots); err != nil {
			return fail(err)
		}
	}
	if iso.DiskQuota > 0 {
		if err := j.DiskQuota(iso.DiskQuota); err != nil {
			return fail(err)
		}
	}
	how := imagePlacement(iso.PrivateImage, o.linkImage, o.copyImage)
	in.linkedGolden = !o.fromCheckpoint && how == jail.Link
	// The image's paths inside every jail are fixed by the jail layout (architecture section 7). Place rootfs, vmstate
	// and base memory concurrently because they are distinct source inodes with independent reflink locks.
	if err := os.MkdirAll(j.HostPath("image"), 0o711); err != nil {
		return fail(err)
	}
	var rootErr, stateErr, memErr error
	var diskDur time.Duration
	var placeWG sync.WaitGroup
	placeWG.Add(3)
	go func() {
		defer placeWG.Done()
		_, rootErr = j.Place(filepath.Join(o.Golden.Dir, rootfsName), rootfsName, jail.Own)
		diskDur = time.Since(t0)
	}()
	go func() {
		defer placeWG.Done()
		state, stateErr = j.Place(filepath.Join(o.Golden.Dir, stateName), "image/state", how)
	}()
	go func() {
		defer placeWG.Done()
		mem, memErr = j.Place(filepath.Join(o.Golden.Dir, memName), "image/base.mem", how)
	}()
	placeWG.Wait()
	if err := errors.Join(rootErr, stateErr, memErr); err != nil {
		return fail(err)
	}
	in.Timings["disk"] = diskDur
	// An image with its zero regions absent lists them next to its memory file, where the VMM looks (patch 0004).
	if zr := filepath.Join(o.Golden.Dir, ZeroRunsFile); fileExists(zr) {
		if _, err = j.Place(zr, "image/"+ZeroRunsFile, how); err != nil {
			return fail(err)
		}
	}
	// A checkpoint's clock mark, which the VMM reads next to the state (patch 0008).
	if ac := filepath.Join(o.Golden.Dir, AdvanceClockFile); fileExists(ac) {
		if _, err = j.Place(ac, "image/"+AdvanceClockFile, how); err != nil {
			return fail(err)
		}
	}
	// The daemon's own copies of the lists that describe the memory file, read by the VM's checkpoints through the
	// jail (jailLists): they stay with the VM, whatever happens to the image or checkpoint it came from.
	hasWS := false
	for _, name := range []string{ZeroRunsFile, WorkingSetName} {
		if src := filepath.Join(o.Golden.Dir, name); fileExists(src) {
			if _, err = j.Place(src, jailLists+"/"+name, how); err != nil {
				return fail(err)
			}
			if name == WorkingSetName {
				hasWS = true
			}
		}
	}

	wsSrc := filepath.Join(o.Golden.Dir, WorkingSetName)
	wsPath := j.HostPath(jailLists + "/" + WorkingSetName)
	if !hasWS {
		wsPath = ""
	}
	memHostPath := j.HostPath("image/base.mem")

	// On a cold raised local-NVMe StateLocal wake, warm Tier-1 working-set pages into Linux page cache via bounded
	// parallel pread inside j.Cgroup (overlapped with fc.StartCmd) BEFORE placeBoundedWakeWorkingSet + LoadSnapshot.
	// Once those pages are resident, placeBoundedWakeWorkingSet selects up to MaxWakePrepopulateBytes (32 MiB) as hot
	// pages for KVM_PRE_FAULT_MEMORY with 0 disk faults instead of trimming cold wakes to 8 MiB (MaxNVMeWakeColdPages).
	var waitSyncRA func() (time.Duration, bool)
	wantWakeRA := o.fromCheckpoint
	wantCreateRA := o.createBurst && !o.fromCheckpoint && o.NoPrepopulate
	if wantWakeRA && o.wakeRaised && !o.wakePrepopulateEBS && j.Cgroup != "" {
		syncLimit := MaxNVMeWakeSyncReadAheadBytes
		if o.Golden != nil && o.Golden.MemMiB > 0 {
			if quarter := (int64(o.Golden.MemMiB) << 20) / 4; quarter > 0 && quarter < syncLimit {
				syncLimit = quarter
			}
		}
		syncCap := warmMemBudget(syncLimit)
		adviseCap := warmMemBudget(MaxWakeReadAheadBytes)
		if syncCap > 0 && memNeedsWakeSyncReadAhead(memHostPath, wsPath, syncCap) {
			var cancelSync func()
			waitSyncRA, cancelSync = startJailedWakeReadAheadSync(
				ctx, j.Cgroup, memHostPath, wsPath, syncCap, adviseCap, wakeSyncReadAheadTimeout,
			)
			if cancelSync != nil {
				in.raMu.Lock()
				in.cancelReadAhead = cancelSync
				in.raMu.Unlock()
			}
		}
	}

	// Place image/working-set.list now when not deferring for sync pread (golden restores, already-warm wakes, EBS,
	// unraised wakes, or environments without WakeReadAheadBin).
	placeWS := func() error {
		if !hasWS || o.NoPrepopulate {
			return nil
		}
		wsGen := o.Golden.WorkingSetGen()
		var placed bool
		var perr error
		if o.fromCheckpoint {
			placed, _, perr = placeBoundedWakeWorkingSet(j, wsSrc, memHostPath, how, o.wakePrepopulateEBS)
		} else {
			placed, perr = placeBoundedWorkingSet(j, wsSrc, how)
		}
		if perr != nil {
			return perr
		}
		in.prepopulated = placed
		if placed {
			if wsGen == 0 {
				wsGen = 1
			}
			in.workingSetGen = wsGen
		}
		return nil
	}
	if waitSyncRA == nil {
		if err := placeWS(); err != nil {
			return fail(err)
		}
		// Kick off async FADV_WILLNEED inside j.Cgroup for non-sync StateLocal wakes (already warm, EBS, or unraised)
		// and fresh create-burst misses before fc.StartCmd while staying accounted to the VM's io.max and domain ceiling.
		if (wantWakeRA || wantCreateRA) && j.Cgroup != "" && wsPath != "" {
			raLimit := MaxWakeReadAheadBytes
			if wantWakeRA && o.wakePrepopulateEBS {
				raLimit = MaxEBSWakeReadAheadBytes
			}
			if wantCreateRA {
				raLimit = DefaultWorkingSetMaxBytes
			}
			raCap := warmMemBudget(raLimit)
			if raCap > 0 {
				tryFn, cancelFn := startJailedWakeReadAheadAsync(j.Cgroup, memHostPath, wsPath, raCap)
				in.raMu.Lock()
				in.tryReadAhead = tryFn
				in.cancelReadAhead = cancelFn
				in.raMu.Unlock()
			}
		}
	}
	in.Timings["image"] = time.Since(t0)
	// The VMM prints into a pipe the daemon drains: its last error lines are kept for ExitReason.
	in.vmmLog = &vmmLog{}
	var out io.Writer = in.vmmLog
	if o.Console {
		f, _ := os.Create(filepath.Join(o.WorkRoot, o.ID+"-console.log"))
		if f != nil {
			out = io.MultiWriter(pipeWriter{f}, in.vmmLog)
		}
	}
	cmd := j.Command(out, "--api-sock", j.VMMPath("run/api.sock"), "--level", "Warning")
	if OpRuns != "" && VMMFeatures(iso.Jails.VMM)[FeatureOpRuns] {
		cmd.Env = append(cmd.Env, "ODR_OP_RUNS="+OpRuns)
	}
	if VMMFeatures(iso.Jails.VMM)[FeatureOpRuns] {
		if OpRunBehind != "" {
			cmd.Env = append(cmd.Env, "ODR_OP_RUN_BEHIND="+OpRunBehind)
		}
		if OpRunAhead != "" {
			cmd.Env = append(cmd.Env, "ODR_OP_RUN_AHEAD="+OpRunAhead)
		}
		if OpRunCharge != "" {
			cmd.Env = append(cmd.Env, "ODR_OP_RUN_CHARGE="+OpRunCharge)
		}
	}
	if iso.DirectIO != "" && VMMFeatures(iso.Jails.VMM)[FeatureDirectIO] {
		cmd.Env = append(cmd.Env, "ODR_DIRECT_IO="+iso.DirectIO)
		if iso.DirectIOStats {
			// Tests only: the VMM rewrites this file on every buffered fallback, from its disk thread.
			cmd.Env = append(cmd.Env, "ODR_DIRECT_IO_STATS=/"+DirectIOStatsFile)
		}
	}
	p, err := fc.StartCmd(ctx, cmd, j.Dir, j.HostPath("run/api.sock"), j.Start)
	if err != nil {
		var se *fc.StartError
		if errors.As(err, &se) && se.Exited != nil {
			// VMM was SIGKILLed but has not exited yet: leave j.Release() to Restore/RestorePaused after <-se.Exited.
			in.stopReadAhead()
			if waitSyncRA != nil {
				_, _ = waitSyncRA()
			}
			in.Jail = j
			return "", "", err
		}
		return fail(err)
	}
	in.Proc = p
	if iso.Cores != nil {
		if err := iso.Cores.Apply(iso.Team, cmd.Process.Pid); err != nil {
			j.Kill(cmd.Process)
			<-p.Exited()
			return fail(err)
		}
	}
	s := o.Slot.Net()
	if s == nil {
		j.Kill(cmd.Process)
		<-p.Exited()
		return fail(fmt.Errorf("slot %d has no policy handle", o.Slot.Index))
	}
	var perr error
	switch {
	case iso.Unclaimed:
		perr = s.DenyAllPorts()
	case iso.AllPorts && o.Slot.Team != 0 && !iso.DomainOpen:
		perr = fmt.Errorf("team %d's slot cannot allow every port: a shared host opens only the team's ports", iso.Team)
	case iso.AllPorts:
		perr = s.AllowAllPorts()
	case len(iso.Ports) > 0:
		perr = s.Assign(iso.Ports)
	default:
		perr = fmt.Errorf("no outbound ports for team %d: set Ports, or AllPorts on a host with one owner", iso.Team)
	}
	if perr != nil {
		j.Kill(cmd.Process)
		<-p.Exited()
		return fail(perr)
	}
	in.Timings["vmm"] = time.Since(t0)
	if waitSyncRA != nil {
		dur, _ := waitSyncRA()
		in.raMu.Lock()
		in.cancelReadAhead = nil
		in.raMu.Unlock()
		if dur > 0 {
			in.Timings["readahead"] = dur
		}
		if err := ctx.Err(); err != nil {
			j.Kill(cmd.Process)
			<-p.Exited()
			return fail(err)
		}
		// Now that Tier-1 sync pread populated image/base.mem in page cache, place image/working-set.list so
		// placeBoundedWakeWorkingSet sees resident pages and passes up to MaxWakePrepopulateBytes (32 MiB) to
		// Firecracker's LoadSnapshot KVM_PRE_FAULT_MEMORY.
		if err := placeWS(); err != nil {
			j.Kill(cmd.Process)
			<-p.Exited()
			return fail(err)
		}
	}
	return state, mem, nil
}

// start prepares the clone's disk and image and starts its VMM, jailed or not, and returns the paths to load.
func start(ctx context.Context, in *Instance, o RestoreOptions) (state, mem string, err error) {
	vmm := "firecracker"
	if o.Isolation != nil && o.Isolation.Jails.VMM != "" {
		vmm = o.Isolation.Jails.VMM
	}
	if err := CheckImage(o.Golden.Dir, vmm); err != nil {
		return "", "", err
	}
	// A checkpoint's clock mark moves the guest's clock on by the time since it was taken: only a wake may load one. A
	// template's image with a stray mark would start every clone that far ahead.
	if !o.fromCheckpoint && fileExists(filepath.Join(o.Golden.Dir, AdvanceClockFile)) {
		return "", "", fmt.Errorf("refusing image %s: it has a checkpoint's clock mark (%s); wake it with vm.Wake", o.Golden.Dir, AdvanceClockFile)
	}
	if o.Isolation != nil {
		return startJailed(ctx, in, o)
	}
	t0 := time.Now()
	ahead := o.Ahead
	if ahead != nil && (ahead.VCPUs != o.Golden.VCPUs || ahead.Slot != o.Slot || o.Console) {
		ahead.Discard()
		ahead = nil
	}
	if ahead != nil {
		// The VMM started ahead already runs in its own directory: the clone lives there.
		in.Dir = ahead.Dir
	}
	in.vsock = filepath.Join(in.Dir, vsockName)
	if o.Golden != nil && (o.Golden.VolumeSlots > 0 || HasVolumeLayout(o.Golden.Dir)) {
		slots := o.Golden.VolumeSlots
		if slots <= 0 {
			slots = jail.MaxVolumeSlots
		}
		if err := os.MkdirAll(filepath.Join(in.Dir, "run"), 0o750); err != nil {
			return "", "", err
		}
		if _, err := prepareGoldenVolumeDrives(in.Dir, slots); err != nil {
			return "", "", err
		}
		in.volumeSlots = slots
		in.vsock = filepath.Join(in.Dir, volumeVsockName)
	}
	if err := os.MkdirAll(in.Dir, 0o750); err != nil {
		return "", "", err
	}
	if err := o.Golden.cloneDisk(filepath.Join(in.Dir, rootfsName)); err != nil {
		if ahead != nil {
			ahead.Discard()
		}
		return "", "", err
	}
	if err := writePrepopulateList(in.Dir, o.Golden.Dir, !o.NoPrepopulate); err != nil {
		if ahead != nil {
			ahead.Discard()
		}
		return "", "", err
	}
	in.Timings["disk"] = time.Since(t0)
	if ahead != nil {
		in.Proc = ahead.Proc
		in.vmmLog = ahead.Log
		in.Timings["vmm"] = time.Since(t0)
		return filepath.Join(o.Golden.Dir, stateName), filepath.Join(o.Golden.Dir, memName), nil
	}
	in.vmmLog = &vmmLog{}
	so := fc.StartOptions{Dir: in.Dir, NetNS: o.Slot.NS, Env: []string{prepopulateEnv(in.Dir)},
		Console: in.vmmLog}
	if o.Console {
		if f, _ := os.Create(filepath.Join(in.Dir, "console.log")); f != nil {
			so.Console = io.MultiWriter(f, in.vmmLog)
		}
	}
	p, err := fc.Start(ctx, so)
	if err != nil {
		return "", "", err
	}
	in.Proc = p
	in.Timings["vmm"] = time.Since(t0)
	return filepath.Join(o.Golden.Dir, stateName), filepath.Join(o.Golden.Dir, memName), nil
}

// taps gives the VM its slot's tap in place of the one the golden snapshot recorded.
func taps(s *netslot.Slot) map[string]string {
	if s == nil || s.Tap == "" {
		return nil
	}
	return map[string]string{"eth0": s.Tap}
}

// Restore prepares the clone's disk, starts a VMM in the slot's namespace, loads and resumes the snapshot, and
// connects to the guest agent. The guest is then waiting for Start.
func Restore(ctx context.Context, o RestoreOptions) (*Instance, error) {
	restoring.Add(1)
	defer restoring.Add(-1)
	t0 := time.Now()
	in := &Instance{ID: o.ID, Dir: filepath.Join(o.WorkRoot, o.ID), Slot: o.Slot, Timings: map[string]time.Duration{}, Events: make(chan protocol.Event, 64), release: o.onRelease}
	state, mem, err := start(ctx, in, o)
	if err != nil {
		var se *fc.StartError
		if errors.As(err, &se) && se.Exited != nil {
			hasVols := in.volumeSlots > 0 || len(in.boundVolumes) > 0
			cleanup := func() error {
				var errs []error
				if uerr := in.UnlinkAllVolumes(); uerr != nil {
					errs = append(errs, uerr)
				}
				if in.Jail != nil {
					if hasVols {
						if cerr := in.Jail.VerifyCgroupEmpty(); cerr != nil {
							errs = append(errs, cerr)
						}
					}
					if rerr := in.Jail.Release(); rerr != nil {
						errs = append(errs, rerr)
					}
				}
				return errors.Join(errs...)
			}
			rel := in.release
			in.release = nil
			le := &LingeringError{Err: err, hasVolumes: hasVols}
			le.gone = holdUntilExited(se.Exited, func() error {
				cerr := cleanup()
				if cerr != nil {
					le.setGateErr(cerr)
				}
				return cerr
			}, rel)
			return nil, le
		}
		if in.release != nil {
			in.release()
			in.release = nil
		}
		return nil, err
	}
	p := in.Proc
	in.setMemory(o, mem)
	if o.Isolation != nil && o.Isolation.Metrics && in.Jail != nil {
		if err := in.openMetrics(ctx); err != nil {
			return nil, in.destroyFailed(fmt.Errorf("VMM metrics: %w", err))
		}
	}
	// A VM whose VMM must hold the guest's disk cap or verify volume bindings loads paused: every check completes
	// before vCPUs ever run.
	limited := o.Isolation != nil && o.Isolation.DriveLimit != (fc.DriveLimit{})
	verifyVolumes := in.volumeSlots > 0 || len(in.boundVolumes) > 0
	if err := p.Load(ctx, fc.LoadOptions{
		StatePath: state, MemPath: mem, Resume: !o.Paused && o.beforeResume == nil && !limited && !verifyVolumes, ClockRealtime: true,
		HugePages: o.HugePages, Taps: taps(o.Slot), TrackDirtyPages: o.Checkpointable,
	}); err != nil {
		return nil, in.destroyFailed(fmt.Errorf("load snapshot: %w", err))
	}
	// Record wake-readahead timing if it already finished during VMM start + LoadSnapshot, without stalling Restore
	// on Go helper startup/exit; the helper is bounded by wakeReadAheadTimeout and cleaned up by stopReadAhead on Pause/Destroy.
	in.recordReadAheadIfDone()
	if verifyVolumes {
		if err := in.VerifyVolumesBeforeResume(ctx); err != nil {
			return nil, in.destroyFailed(err)
		}
	}
	if o.beforeResume != nil || limited || verifyVolumes {
		in.Timings["loaded"] = time.Since(t0)
		if o.beforeResume != nil {
			if err := o.beforeResume(in); err != nil {
				return nil, in.destroyFailed(err)
			}
		}
		if !o.Paused {
			if err := in.resumeVM(ctx); err != nil {
				return nil, in.destroyFailed(fmt.Errorf("resume: %w", err))
			}
			if o.afterResume != nil {
				o.afterResume(in)
			}
		}
	}
	in.Timings["restored"] = time.Since(t0)
	if o.NoAgent {
		in.noAgent = true
		return in, nil
	}
	if o.Paused {
		return in, nil // Activate resumes it and connects to its agent
	}
	c, r, err := waitDialGuest(ctx, in.vsock, p.Exited(), 2*time.Second, newDialGuestRetry())
	if err != nil {
		return nil, in.destroyFailed(fmt.Errorf("guest agent unreachable after restore: %w", err))
	}
	in.conn, in.reader = c, r
	in.Timings["agent"] = time.Since(t0)
	in.trackRecent()
	return in, nil
}

// LingeringError is a restore or launch that failed after its VMM started: the VMM may outlive the error (a kill's
// bounded wait, a startup cleanup still running), and Gone closes once it has exited and, jailed, its jail is empty.
// A caller that caps how many VMs a host holds (pool.Config.MaxVMs) counts the failed VM until then.
type LingeringError struct {
	Err           error
	gone          <-chan struct{}
	VolumeGateErr error

	hasVolumes bool
	gateMu     sync.Mutex
	asyncGate  error
}

func (e *LingeringError) Error() string { return e.Err.Error() }
func (e *LingeringError) Unwrap() error { return e.Err }

// Gone closes once the failed VM's VMM has exited and its jail is released.
func (e *LingeringError) Gone() <-chan struct{} { return e.gone }

func (e *LingeringError) setGateErr(err error) {
	e.gateMu.Lock()
	e.asyncGate = err
	e.gateMu.Unlock()
}

// GetVolumeGateErr returns any pre-slot-reuse volume teardown gate error recorded synchronously or during deferred
// lingering cleanup. If this was a volume-backed VM whose lingering VMM has not yet exited, it fails closed.
func (e *LingeringError) GetVolumeGateErr() error {
	if e == nil {
		return nil
	}
	if e.VolumeGateErr != nil {
		return e.VolumeGateErr
	}
	e.gateMu.Lock()
	asyncErr := e.asyncGate
	e.gateMu.Unlock()
	if asyncErr != nil {
		return asyncErr
	}
	if e.hasVolumes && e.gone != nil {
		select {
		case <-e.gone:
			e.gateMu.Lock()
			asyncErr = e.asyncGate
			e.gateMu.Unlock()
			return asyncErr
		default:
			return errors.New("vmm_still_exiting: volume teardown gate not yet verified")
		}
	}
	return nil
}

// VolumeGateErrOf extracts the pre-slot-reuse volume teardown gate error from a *LingeringError, if any.
func VolumeGateErrOf(err error) error {
	var le *LingeringError
	if errors.As(err, &le) {
		return le.GetVolumeGateErr()
	}
	return nil
}

// destroyFailed destroys a VM whose restore or launch failed after its VMM started, and returns err as a
// *LingeringError whose Gone is the VM's own (Instance.Gone) and whose VolumeGateErr records any teardown gate failure.
func (in *Instance) destroyFailed(err error) error {
	_ = in.Destroy()
	return &LingeringError{Err: err, gone: in.Gone(), VolumeGateErr: in.VolumeGateErr()}
}

// holdUntilExited keeps a VMM that outlived its failed start counted (slotHeld) and its jail and slot (release, rel)
// held until it exits; the channel it returns closes once both are released.
func holdUntilExited(exited <-chan struct{}, release func() error, rel func()) <-chan struct{} {
	slotHeld.Add(1)
	gone := make(chan struct{})
	go func() {
		<-exited
		if release != nil {
			_ = release()
		}
		if rel != nil {
			rel()
		}
		slotHeld.Add(-1)
		close(gone)
	}()
	return gone
}

// waitDialGuest retries dialing the restored guest agent with stepped backoff (100 µs up to 1 ms) and exits promptly
// when ctx ends or the VMM process terminates.
func waitDialGuest(
	ctx context.Context,
	uds string,
	exited <-chan struct{},
	timeout time.Duration,
	dial func(context.Context, string) (net.Conn, *bufio.Reader, error),
) (net.Conn, *bufio.Reader, error) {
	deadline := time.Now().Add(timeout)
	wait := 100 * time.Microsecond
	timer := time.NewTimer(wait)
	defer timer.Stop()
	var lastErr error
	for {
		c, r, err := dial(ctx, uds)
		if err == nil {
			return c, r, nil
		}
		lastErr = err
		select {
		case <-exited:
			return nil, nil, fmt.Errorf("VM exited: %w", lastErr)
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		default:
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			return nil, nil, lastErr
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(min(wait, rem))
		select {
		case <-exited:
			return nil, nil, fmt.Errorf("VM exited: %w", lastErr)
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-timer.C:
		}
		wait = min(wait*2, time.Millisecond)
	}
}

// setMemory records the memory file the VM is loaded from. A jailed VM's is kept as a path inside its jail, opened
// only through the jail (Jail.OpenFile), and the page map is matched against the host's name for it.
func (in *Instance) setMemory(o RestoreOptions, mem string) {
	in.checkpointable, in.vcpus, in.memMiB, in.listDir = o.Checkpointable, o.Golden.VCPUs, o.Golden.MemMiB, o.Golden.Dir
	in.golden = o.Golden
	in.memSource, in.mapped = mem, mem
	if in.Jail != nil {
		in.memSource = jailRel(in.Jail, mem)
		in.mapped = in.Jail.HostPath(in.memSource)
		in.listDir = jailLists
	}
}

// Start sends the runner configuration and streams the guest's events into Events until the guest disconnects.
func (in *Instance) Start(req protocol.Request) error {
	req.Op = "start"
	if req.UnixNano == 0 {
		req.UnixNano = time.Now().UnixNano()
	}
	if err := json.NewEncoder(in.conn).Encode(req); err != nil {
		return err
	}
	go func() {
		defer close(in.Events)
		for {
			line, err := readGuestLine(in.reader)
			if err != nil {
				return
			}
			var ev protocol.Event
			if json.Unmarshal(line, &ev) == nil {
				in.Events <- ev
			}
		}
	}()
	return nil
}

// Ping checks the guest agent on the open connection (used by benchmarks that restore without starting a runner).
func (in *Instance) Ping() (protocol.Event, error) {
	in.mu.Lock()
	defer in.mu.Unlock()
	_ = in.conn.SetDeadline(time.Now().Add(2 * time.Second))
	defer in.conn.SetDeadline(time.Time{})
	if err := json.NewEncoder(in.conn).Encode(protocol.Request{Op: "ping"}); err != nil {
		return protocol.Event{}, err
	}
	line, err := readGuestLine(in.reader)
	if err != nil {
		return protocol.Event{}, err
	}
	var ev protocol.Event
	return ev, json.Unmarshal(line, &ev)
}

// Destroy kills the VMM and deletes the clone's disk; nothing of it survives.
// DestroyThen is Destroy, then freed once the VM's network slot is reset and free for another VM: at once when the VMM
// ended within the kill's wait, later (from another goroutine) when it outlived it (issue 486).
func (in *Instance) DestroyThen(freed func()) error {
	in.destroyMu.Lock()
	if !in.destroyStarted {
		in.freed = freed
	}
	in.destroyMu.Unlock()
	return in.Destroy()
}

func (in *Instance) Destroy() error {
	in.destroyOnce.Do(func() {
		in.destroyMu.Lock()
		in.destroyStarted = true
		freed := in.freed
		in.freed = nil
		in.destroyMu.Unlock()
		in.destroyErr = in.destroy(freed)
	})
	return in.destroyErr
}

func (in *Instance) setActiveWeight(active bool) {
	in.weightMu.Lock()
	defer in.weightMu.Unlock()
	if in.activeWeight == active || in.onCPUWeight == nil {
		return
	}
	if err := in.onCPUWeight(active); active && err != nil {
		// adjustTeamVCPUs rolls back on +vcpus write failure; keep activeWeight false so a later pause/destroy never underflows.
		return
	}
	in.activeWeight = active
}

// clearActiveWeight removes this VM's active weight (if set) and detaches onCPUWeight so a concurrent resume racing
// Destroy can never re-add vCPUs for a destroyed VM.
func (in *Instance) clearActiveWeight() {
	in.weightMu.Lock()
	defer in.weightMu.Unlock()
	fn := in.onCPUWeight
	was := in.activeWeight
	in.onCPUWeight = nil
	in.activeWeight = false
	if was && fn != nil {
		_ = fn(false)
	}
}

func (in *Instance) recordReadAheadIfDone() {
	in.raMu.Lock()
	tryFn := in.tryReadAhead
	in.raMu.Unlock()
	if tryFn == nil {
		return
	}
	if dur, done := tryFn(); done {
		if dur > 0 {
			in.Timings["readahead"] = dur
		}
		in.raMu.Lock()
		in.tryReadAhead = nil
		in.cancelReadAhead = nil
		in.raMu.Unlock()
	}
}

func (in *Instance) stopReadAhead() {
	in.raMu.Lock()
	cancel := in.cancelReadAhead
	in.cancelReadAhead = nil
	in.tryReadAhead = nil
	in.raMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (in *Instance) destroy(freed func()) error {
	in.stopReadAhead()
	in.stopWindowTimer()
	in.clearActiveWeight()
	if in.conn != nil {
		_ = in.conn.Close()
	}
	if in.Proc != nil {
		if in.Jail != nil {
			in.Jail.Kill(in.Proc.Cmd.Process) // the whole cgroup, so nothing the VMM started survives
		} else {
			in.Proc.Kill()
		}
		select {
		case <-in.Proc.Exited():
		case <-time.After(5 * time.Second):
		}
	}
	gone := in.Gone()
	var err error
	if in.Jail != nil {
		// A checkpoint leaves the jail only once nothing of the VM runs: the VMM, and anything in its cgroup.
		exited := in.Proc == nil
		for deadline := time.Now().Add(5 * time.Second); !exited && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			select {
			case <-in.Proc.Exited():
				exited = !in.Jail.Populated()
			default:
			}
		}
		if in.volumeSlots > 0 || len(in.boundVolumes) > 0 {
			var gateErrs []error
			if !exited {
				gateErrs = append(gateErrs, errors.New("VMM did not exit cleanly before volume release"))
			}
			if cgErr := in.Jail.VerifyCgroupEmpty(); cgErr != nil {
				gateErrs = append(gateErrs, cgErr)
			}
			if ulErr := in.UnlinkAllVolumes(); ulErr != nil {
				gateErrs = append(gateErrs, ulErr)
			}
			in.volumeGateErr = errors.Join(gateErrs...)
		}
		err = in.keepCheckpoints(exited, in.iso)  // local checkpoints leave the jail for the domain's directory
		err = errors.Join(err, in.Jail.Release()) // the disk, the private image copies, the sockets, fork checkpoints
	} else {
		err = discard(in.Dir)
	}
	// The slot is reset and given back only once the VMM is gone (issue 486): one that outlived the wait keeps it,
	// logged, until a watcher sees it go. A jailed VM's jail is emptied again then, since its cgroup could not go
	// while a process held it.
	settle := func() error {
		in.endWindow(true)
		if in.Slot != nil && in.release == nil {
			if resetErr := in.Slot.Reset(); resetErr != nil {
				// Fence and retire the slot rather than returning a slot whose conntrack, proxy, or DNS
				// rules could not be cleared to the shared pool.
				log.Printf("error: vm %s: slot %d reset failed; retiring slot: %v", in.ID, in.Slot.Index, resetErr)
				freed = nil
				return resetErr
			}
		}
		if in.release != nil {
			in.release()
			in.release = nil
		}
		if freed != nil {
			freed()
			freed = nil
		}
		return nil
	}
	select {
	case <-gone: // the watcher closes it just after the exit Destroy waited for
		err = errors.Join(err, settle())
	case <-time.After(goneGrace):
		slotHeld.Add(1)
		log.Printf("error: vm %s: its VMM did not end within the kill's wait; its network slot is held until it does", in.ID)
		go func() {
			<-gone
			if in.Jail != nil {
				_ = in.Jail.Release()
			}
			e := settle()
			slotHeld.Add(-1)
			if e != nil {
				log.Printf("error: vm %s: its VMM ended, but its network slot was retired: %v", in.ID, e)
				return
			}
			log.Printf("vm %s: its VMM ended; its network slot is free again", in.ID)
		}()
	}
	return errors.Join(err)
}

// slotHeld counts network slots held for VMMs that outlived their kill (issue 486).
var slotHeld atomic.Int64

// SlotsHeld is how many network slots are held now for VMMs that outlived their kill: each goes back once its VMM is
// gone (Instance.Gone).
func SlotsHeld() int { return int(slotHeld.Load()) }

// ExitReason says how the VM's VMM ended: its exit status and the last error it logged (a vCPU's KVM_EXIT_FAIL_ENTRY,
// for one). "" while it runs.
func (in *Instance) ExitReason() string {
	if in.Proc == nil {
		return ""
	}
	select {
	case <-in.Proc.Exited():
	default:
		return ""
	}
	why := "exit status 0"
	if err := in.Proc.ExitErr(); err != nil {
		why = err.Error()
	}
	if lost, ok := in.lost.Load().(string); ok {
		why = lost + "; " + why
	}
	if in.vmmLog != nil {
		if l := in.vmmLog.last(); l != "" {
			why += ": " + l
		}
	}
	return why
}

// RestorePaused prepares a clone and loads its snapshot without resuming it: a VM held paused costs host memory only
// for the pages it already touched, and starts in about a millisecond when handed out (Activate).
func RestorePaused(ctx context.Context, o RestoreOptions) (*Instance, error) {
	restoring.Add(1)
	defer restoring.Add(-1)
	t0 := time.Now()
	in := &Instance{ID: o.ID, Dir: filepath.Join(o.WorkRoot, o.ID), Slot: o.Slot, Timings: map[string]time.Duration{}, Events: make(chan protocol.Event, 64), release: o.onRelease}
	state, mem, err := start(ctx, in, o)
	if err != nil {
		var se *fc.StartError
		if errors.As(err, &se) && se.Exited != nil {
			hasVols := in.volumeSlots > 0 || len(in.boundVolumes) > 0
			cleanup := func() error {
				var errs []error
				if uerr := in.UnlinkAllVolumes(); uerr != nil {
					errs = append(errs, uerr)
				}
				if in.Jail != nil {
					if hasVols {
						if cerr := in.Jail.VerifyCgroupEmpty(); cerr != nil {
							errs = append(errs, cerr)
						}
					}
					if rerr := in.Jail.Release(); rerr != nil {
						errs = append(errs, rerr)
					}
				}
				return errors.Join(errs...)
			}
			rel := in.release
			in.release = nil
			le := &LingeringError{Err: err, hasVolumes: hasVols}
			le.gone = holdUntilExited(se.Exited, func() error {
				cerr := cleanup()
				if cerr != nil {
					le.setGateErr(cerr)
				}
				return cerr
			}, rel)
			return nil, le
		}
		if in.release != nil {
			in.release()
			in.release = nil
		}
		return nil, err
	}
	in.setMemory(o, mem)
	if err := in.Proc.Load(ctx, fc.LoadOptions{
		StatePath: state, MemPath: mem, Resume: false, HugePages: o.HugePages, Taps: taps(o.Slot),
		TrackDirtyPages: o.Checkpointable,
	}); err != nil {
		_ = in.Destroy()
		return nil, fmt.Errorf("load snapshot: %w", err)
	}
	if in.volumeSlots > 0 || len(in.boundVolumes) > 0 {
		if err := in.VerifyVolumesBeforeResume(ctx); err != nil {
			_ = in.Destroy()
			return nil, err
		}
	}
	in.Timings["paused"] = time.Since(t0)
	return in, nil
}

// Activate resumes a paused clone and connects to its guest agent.
// MappedFile is the memory file the VMM maps the guest's memory from: a golden image, shared with every clone of it,
// or the VM's own checkpoint.
func (in *Instance) MappedFile() string { return in.mapped }

func (in *Instance) Activate(ctx context.Context) error {
	in.runMu.Lock()
	in.runGen.Add(1)
	err := in.resumeVM(ctx)
	in.runMu.Unlock()
	if err != nil {
		return err
	}
	if err := in.Reconnect(ctx); err != nil {
		return err
	}
	in.trackRecent()
	return nil
}

// Reconnect opens a new connection to the guest agent of a running clone. A snapshot resets the VM's vsock device, so
// a VM that keeps running after Checkpoint needs it before its next Exec.
func (in *Instance) Reconnect(ctx context.Context) error {
	in.mu.Lock()
	defer in.mu.Unlock()
	return in.reconnectLocked(ctx)
}

func (in *Instance) exitedChan() <-chan struct{} {
	if in.Proc == nil {
		return nil
	}
	return in.Proc.Exited()
}

// reconnectLocked is Reconnect with in.mu held. Uses waitDialGuest with a short per-attempt deadline so a CONNECT
// dropped during vsock TRANSPORT_RESET retries promptly and exits immediately if ctx ends or the VMM exits.
func (in *Instance) reconnectLocked(ctx context.Context) error {
	if in.conn != nil {
		_ = in.conn.Close()
		in.conn = nil
		in.reader = nil
	}
	c, r, err := waitDialGuest(ctx, in.vsock, in.exitedChan(), 5*time.Second, newDialGuestRetry())
	if err != nil {
		return fmt.Errorf("guest agent unreachable after resume: %w", err)
	}
	in.conn, in.reader = c, r
	return nil
}

// DefaultExecTimeout is how long Exec waits for a command's reply.
const DefaultExecTimeout = 10 * time.Minute

// ErrExecTimeout is a command whose reply did not come within its timeout. The command keeps running in the guest.
var ErrExecTimeout = errors.New("the command did not finish within its timeout")

// Exec runs one command in the guest over vsock and returns its result, waiting DefaultExecTimeout at most.
func (in *Instance) Exec(command string) (protocol.Event, error) {
	return in.ExecContext(context.Background(), command, DefaultExecTimeout)
}

// ExecTimeout runs one command in the guest and waits for its reply at most timeout (DefaultExecTimeout if 0 or less).
func (in *Instance) ExecTimeout(command string, timeout time.Duration) (protocol.Event, error) {
	return in.ExecContext(context.Background(), command, timeout)
}

// ExecContext runs one command in the guest and waits for its reply until timeout (DefaultExecTimeout if 0 or less)
// or until ctx ends, whichever is first; ctx's end returns ctx's error.
//
// The agent answers each request on the connection it came on, and serves each connection on its own. So an exec uses
// the clone's open connection when no other exec holds it, and a connection of its own otherwise: execs never wait on
// one another. A call that times out or fails on the open connection ends it and opens a new one before returning, so
// the command's late reply goes to the closed connection and is never read as the next call's answer. The command
// itself keeps running in the guest.
func (in *Instance) ExecContext(ctx context.Context, command string, timeout time.Duration) (protocol.Event, error) {
	defer in.endWindow(false) // a wake's raised window ends when its first command returns
	if timeout <= 0 {
		timeout = DefaultExecTimeout
	}
	if in.mu.TryLock() {
		defer in.mu.Unlock()
		if in.conn == nil {
			if err := in.reconnectLocked(ctx); err != nil {
				return protocol.Event{}, execError(ctx, err, timeout)
			}
		}
		ev, err := exchange(ctx, in.conn, in.reader, command, timeout, !in.NoClockStamp)
		if err != nil {
			rctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if rerr := in.reconnectLocked(rctx); rerr != nil {
				err = errors.Join(err, rerr)
			}
		}
		return ev, execError(ctx, err, timeout)
	}
	return in.ExecOwnConnection(ctx, command, timeout)
}

// ExecOwnConnection runs one command in the guest on a connection of its own, never the clone's open connection: a
// started CI runner's open connection carries the runner's events. It waits for the reply as ExecContext does.
func (in *Instance) ExecOwnConnection(ctx context.Context, command string, timeout time.Duration) (protocol.Event, error) {
	if timeout <= 0 {
		timeout = DefaultExecTimeout
	}
	c, r, err := dialGuest(ctx, in.vsock)
	if err != nil {
		return protocol.Event{}, err
	}
	defer c.Close()
	ev, err := exchange(ctx, c, r, command, timeout, !in.NoClockStamp)
	return ev, execError(ctx, err, timeout)
}

// execError names why an exec failed: ctx's end, the timeout, or the connection's error.
func execError(ctx context.Context, err error, timeout time.Duration) error {
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return fmt.Errorf("%w (%s)", ErrExecTimeout, timeout)
	}
	return err
}

// exchange sends one exec request on c and reads its reply, giving up at the timeout or when ctx ends. stamp sends the
// host's time with it, which the agent sets the guest's clock to first.
func exchange(ctx context.Context, c net.Conn, r *bufio.Reader, command string, timeout time.Duration, stamp bool) (protocol.Event, error) {
	_ = c.SetDeadline(time.Now().Add(timeout))
	defer c.SetDeadline(time.Time{})
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) })
	defer stop()
	var now int64
	if stamp {
		now = time.Now().UnixNano()
	}
	if err := json.NewEncoder(c).Encode(protocol.Request{Op: "exec", Commands: []string{command}, UnixNano: now}); err != nil {
		return protocol.Event{}, err
	}
	line, dropped, err := readGuestLineOrDrop(r)
	if dropped {
		// The command ran; only its answer was too long to hold: said so, with the connection still in step.
		return protocol.Event{Kind: "error", Detail: fmt.Sprintf("the command's answer was over %d bytes and was dropped", maxGuestLine)}, err
	}
	if err != nil {
		return protocol.Event{}, err
	}
	var ev protocol.Event
	return ev, json.Unmarshal(line, &ev)
}

// Pause stops a running clone's vCPUs, keeping its guest agent connection for the next Exec.
func (in *Instance) Pause(ctx context.Context) error {
	return in.pause(ctx, false)
}

// PauseFreezingClock pauses the VM as Pause does and, when its VMM carries engine patch 0010, has its guest's clock
// stand still until the next resume, as a snapshot's does: a ready clone's claim then finds no timer due from its time
// in the pool. It reports whether the clock was frozen; a VMM without the patch pauses as Pause does. The guest's wall
// clock is behind by the time paused when it resumes, so the caller sets it after the resume.
func (in *Instance) PauseFreezingClock(ctx context.Context) (bool, error) {
	if !VMMFeatures(in.runningVMMBinary())[FeaturePauseFreezeClock] {
		return false, in.pause(ctx, false)
	}
	err := in.pause(ctx, true)
	if err == nil {
		return true, nil
	}
	// Refused as an unknown field, the request never reached a pause (the VM runs an older VMM than the check read):
	// it pauses plainly, keeping time as before, so a ready-pool refill never fails for the freeze. Any other error may
	// leave a pause half done, so it goes to the caller, who destroys the clone.
	if refusedFreezeField(err) {
		log.Printf("vm %s: frozen pause refused (%v); pausing with the clock running", in.ID, err)
		return false, in.pause(ctx, false)
	}
	return false, err
}

// refusedFreezeField says whether a frozen pause was refused by a VMM without engine patch 0010: its API rejects the
// request body's unknown odr_freeze_clock field (400) before it acts on the request.
func refusedFreezeField(err error) bool {
	s := err.Error()
	return strings.Contains(s, ": 400 ") && strings.Contains(s, "unknown field") && strings.Contains(s, "odr_freeze_clock")
}

// runningVMMBinary is the VMM binary this VM runs, for its feature check: its trust domain's own copy, which a binary
// replaced in place on the host leaves as it was until the domain's copy is made again; else the configured one. That
// copy is the host's file outside the jail. The jail's own link to it is never run: the jailed VMM may rename it.
func (in *Instance) runningVMMBinary() string {
	if in.Jail != nil && in.Jail.Config().VMM != "" {
		if p := in.Jail.DomainVMM(); fileExists(p) {
			return p
		}
	}
	return in.vmmBinary()
}

func (in *Instance) pause(ctx context.Context, freezeClock bool) error {
	in.runMu.Lock()
	defer in.runMu.Unlock()
	in.stopReadAhead()
	in.runGen.Add(1)
	in.quietStalls(ctx)
	var err error
	if freezeClock {
		err = in.Proc.PauseFreezingClock(ctx)
	} else {
		err = in.Proc.Pause(ctx)
	}
	if err == nil {
		in.setActiveWeight(false)
		in.endWindowPaused()
	}
	return err
}

// LinkedGolden reports whether this clone hard-linked a shared single-team golden image (opt-in jail.Link).
func (in *Instance) LinkedGolden() bool { return in != nil && in.linkedGolden }

// Prepopulated reports whether working-set.list was placed for VMM KVM_PRE_FAULT_MEMORY prepopulate on restore.
func (in *Instance) Prepopulated() bool { return in != nil && in.prepopulated }

// WorkingSetGen reports the golden working-set.list generation placed on restore (0 if not prepopulated).
func (in *Instance) WorkingSetGen() uint64 {
	if in == nil {
		return 0
	}
	return in.workingSetGen
}

// GoldenWorkingSetGen reports the current persisted working-set.list generation on this instance's golden.
func (in *Instance) GoldenWorkingSetGen() uint64 {
	if in == nil || in.golden == nil {
		return 0
	}
	return in.golden.WorkingSetGen()
}

// QuietTook is how long the last request to hold the guest's stall warnings before a pause took (0: none was made).
func (in *Instance) QuietTook() time.Duration { return time.Duration(in.quietTook.Load()) }

// HoldStallsOnPause makes every pause ask the guest agent to hold its kernel's stall and soft-lockup warnings first
// (quietStalls). On by default on arm64 hosts only: on x86-64 the VMM's KVM_KVMCLOCK_CTRL already tells the guest's
// kernel about a pause. A measurement may turn it on elsewhere (odr-hostd clockprobe --hold-stalls).
var HoldStallsOnPause = runtime.GOARCH == "arm64"

// quietStalls asks the guest agent to hold its kernel's RCU stall and soft-lockup warnings across the pause about to
// come (issue 576: on arm64 nothing tells the guest's kernel about a pause, and a grace period it interrupted looks
// stalled, every vCPU stuck, for the whole of it). The agent gives them back by itself 2 s after it next runs. On its
// own connection, so a command running on the VM's open one never delays a pause; an agent that does not answer within
// 300 ms, or an image whose agent has no such request, is paused all the same. QuietTook says how long the last one
// took.
func (in *Instance) quietStalls(ctx context.Context) {
	if !HoldStallsOnPause || in.noAgent || in.vsock == "" {
		return
	}
	t0 := time.Now()
	defer func() { in.quietTook.Store(int64(time.Since(t0))) }()
	cctx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	c, r, err := dialGuest(cctx, in.vsock)
	if err != nil {
		return
	}
	defer c.Close()
	if dl, ok := cctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	if err := json.NewEncoder(c).Encode(protocol.Request{Op: "quiet-stalls"}); err != nil {
		return
	}
	_, _ = readGuestLine(r)
}

// InstallCA sends ONLY the sandbox's public ephemeral egress CA certificate PEM to the guest agent
// over vsock so the guest trusts the host secret egress proxy (issue 59). The CA private key never
// leaves host RAM.
func (in *Instance) InstallCA(ctx context.Context, certPEM []byte) error {
	if _, err := secretproxy.ValidatePublicCertPEM(certPEM); err != nil {
		return fmt.Errorf("invalid CA certificate PEM: %w", err)
	}
	if in.noAgent || in.vsock == "" {
		return errors.New("guest agent unavailable for CA installation")
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	c, r, err := dialGuest(cctx, in.vsock)
	if err != nil {
		return err
	}
	defer c.Close()
	if dl, ok := cctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	if err := json.NewEncoder(c).Encode(protocol.Request{Op: "install-ca", CACertPEM: string(certPEM)}); err != nil {
		return err
	}
	line, err := readGuestLine(r)
	if err != nil {
		return err
	}
	var ev protocol.Event
	if err := json.Unmarshal(line, &ev); err != nil {
		return err
	}
	if ev.Kind == "error" {
		return fmt.Errorf("guest install-ca failed: %s", ev.Detail)
	}
	return nil
}

// Resume restarts a paused clone whose agent connection is already open.
func (in *Instance) Resume(ctx context.Context) error {
	in.runMu.Lock()
	defer in.runMu.Unlock()
	in.runGen.Add(1)
	return in.resumeVM(ctx)
}

// SnapshotTo saves a running clone as a directory any clone can restore from, the same layout as a golden snapshot
// (rootfs.ext4, vmstate, mem): suspend a long session to disk, move it to another host, or fork it by restoring several
// clones from one directory. The clone is paused for the snapshot and resumed afterwards unless keepPaused is set.
// Each clone restored from the result gets fresh kernel randomness (VMGenID); state in the clone's own processes, such
// as tokens it holds, is copied to every fork.
func (in *Instance) SnapshotTo(ctx context.Context, dir string, keepPaused bool) error {
	if in.checkpointable {
		// A full snapshot clears the VMM's dirty-page record; the VM's next Checkpoint would miss pages.
		return errors.New("a checkpointable VM takes Checkpoint, never a full snapshot")
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	// Its pause and resume are one step against a late resume, as Pause and Resume are (runMu).
	in.runMu.Lock()
	defer in.runMu.Unlock()
	in.runGen.Add(1)
	in.quietStalls(ctx)
	if err := in.Proc.Pause(ctx); err != nil {
		return err
	}
	in.setActiveWeight(false)
	resume := func() {
		if !keepPaused {
			_ = in.resumeVM(ctx)
		}
	}
	if err := in.Proc.Snapshot(ctx, filepath.Join(dir, stateName), filepath.Join(dir, memName)); err != nil {
		resume()
		return err
	}
	// The disk must match the memory exactly: copy it while the VM is still paused. Firecracker has flushed it.
	if err := Clone(filepath.Join(in.Dir, rootfsName), filepath.Join(dir, rootfsName)); err != nil {
		resume()
		return err
	}
	resume()
	return nil
}

// VsockPath is the VM's vsock socket on the host (Firecracker's proxy: "CONNECT <port>" reaches a guest port).
func (in *Instance) VsockPath() string { return in.vsock }

// Open lifts the closed-network rule placed by LaunchOptions.Closed on the instance's slot inside its trust domain's
// network namespace, allowing traffic once the guest agent finishes sys.clone.
func (in *Instance) Open() error {
	if in.Slot == nil || in.Slot.Net() == nil {
		return nil
	}
	return in.Slot.Net().Release()
}

// maxGuestLine is the most one line from a guest agent may hold: the guest is the team's code, and a line that never
// ends must not make the daemon hold more.
const maxGuestLine = 16 << 20

// readGuestLine reads one line from a guest agent, through its newline, refusing one longer than maxGuestLine.
func readGuestLine(r *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		chunk, err := r.ReadSlice('\n')
		if len(line)+len(chunk) > maxGuestLine {
			return nil, fmt.Errorf("a guest agent line over %d bytes", maxGuestLine)
		}
		line = append(line, chunk...)
		if err == bufio.ErrBufferFull {
			continue
		}
		return line, err
	}
}

func readGuestString(r *bufio.Reader) (string, error) {
	b, err := readGuestLine(r)
	return string(b), err
}

// readGuestLineOrDrop is readGuestLine for an answer that may be long: past maxGuestLine it reads the rest of the line
// without keeping it and says so (dropped), so the next answer starts where it should.
func readGuestLineOrDrop(r *bufio.Reader) (line []byte, dropped bool, err error) {
	for {
		chunk, err := r.ReadSlice('\n')
		if !dropped && len(line)+len(chunk) > maxGuestLine {
			dropped, line = true, nil
		}
		if !dropped {
			line = append(line, chunk...)
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if dropped {
			return nil, true, err
		}
		return line, false, err
	}
}
