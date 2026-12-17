//go:build linux

package vm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blink-new/blinkvm/host/internal/fc"
	"github.com/blink-new/blinkvm/host/internal/guestmux"
	"github.com/blink-new/blinkvm/host/internal/jail"
	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/protocol"
	"github.com/blink-new/blinkvm/host/internal/vsockport"
)

// A sandbox team's own template (POST /v1/templates) holds the team's files, and its golden boot runs them: the
// image's /bin/sh, mount and whatever odr-init calls. So on a host shared by teams the golden boots as the team's VMs
// run, jailed in the team's trust domain: its cgroup under the domain's, its network namespace with no port open, its
// core-scheduling cookie, its own user. Its snapshot then serves that team's sandboxes only (the caller keys it by the
// team), which is the rule for every shared page: an image is shared only inside one trust domain.

// ErrNotSandboxDomain refuses a team golden for a key that is not a sandbox team's domain (SandboxDomain).
var ErrNotSandboxDomain = errors.New("a team's golden boots only in a sandbox team's domain (sbx:<team>)")

// MakeTeamGolden boots o.BaseRootfs in the trust domain of team (a SandboxDomain key), waits for the guest agent and
// its data-plane port, snapshots it, and leaves the golden in o.Dir, owned by root, as MakeGolden does on a host with
// one trust domain. Nothing of it stays in the jail. The VM gets no network: every port of its slot stays closed.
func (h *SharedHost) MakeTeamGolden(ctx context.Context, team string, o GoldenOptions) (*Golden, map[string]time.Duration, error) {
	if !strings.HasPrefix(team, SandboxDomainPrefix) || !IsDomainKey(team) {
		return nil, nil, fmt.Errorf("%w, not %q", ErrNotSandboxDomain, team)
	}
	if h.cookies == nil {
		if err := jail.SiblingThreadsStillOff(); err != nil {
			return nil, nil, err
		}
	}
	t := map[string]time.Duration{}
	start := time.Now()
	gid, err := h.Domain(team)
	if err != nil {
		return nil, nil, err
	}
	vcpus := o.VCPUs
	if vcpus <= 0 {
		vcpus = 1
	}
	if err := h.adjustTeamVCPUs(gid, +vcpus); err != nil {
		return nil, nil, err
	}
	defer func() { _ = h.adjustTeamVCPUs(gid, -vcpus) }()
	st, err := os.Stat(o.BaseRootfs)
	if err != nil {
		return nil, nil, err
	}
	idx := h.slot()
	// Closed from creation to teardown: the golden boots the team's own image, before any egress policy, and talks to
	// the host over vsock only.
	slot, err := netslot.CreateForClosed(gid, idx)
	if err != nil {
		h.giveBack(idx)
		return nil, nil, err
	}
	h.mu.Lock()
	h.owners[idx] = slotOwner{team: team, vm: "golden"}
	h.mu.Unlock()
	defer func() {
		slot.Destroy()
		h.mu.Lock()
		delete(h.owners, idx)
		h.mu.Unlock()
		h.giveBack(idx)
	}()
	limits := jail.Limits{
		"memory.max":      strconv.FormatInt(int64(o.MemMiB+h.cfg.MemHeadroomMiB)<<20, 10),
		"memory.swap.max": "0",
		"pids.max":        strconv.Itoa(h.cfg.PIDs),
		"cpu.weight":      strconv.Itoa(vmCPUWeight(h.cfg.CPUWeight, vcpus)),
	}
	if o.VCPUs > 0 {
		limits["cpu.max"] = fmt.Sprintf("%d 100000", o.VCPUs*1000*(100+h.cfg.CPUHeadroomPct))
	}
	if h.jobCPUs != "" {
		limits["cpuset.cpus"] = h.jobCPUs
	}
	// The guest's disk cap, and its share of the team's ceiling, from the first instruction: the team's own image runs
	// before any agent answers. A host that cannot cap the disk boots nothing.
	if err := os.MkdirAll(o.Dir, 0o700); err != nil {
		return nil, nil, err
	}
	dev, err := jail.BlockDevice(o.Dir)
	if err != nil {
		return nil, nil, fmt.Errorf("the disk cap for team %s's template: %w", team, err)
	}
	limits["io.max"] = h.cgroupCap.Line(dev)
	if err := h.ceiling(gid, dev, 1); err != nil {
		h.leave(gid, dev)
		return nil, nil, fmt.Errorf("the disk ceiling for team %s: %w", team, err)
	}
	defer h.leave(gid, dev)
	jailsCfg := h.cfg.Jails
	vsockRel := vsockName
	if o.VolumeSlots > 0 {
		jailsCfg.ReadOnlyRoot = true
		vsockRel = volumeVsockName
	}
	j, err := jail.Open(jailsCfg, idx, gid, slot.NSPath(), limits)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = j.Release() }()
	var extraDrives []fc.ExtraDrive
	if o.VolumeSlots > 0 {
		for s := 0; s < o.VolumeSlots; s++ {
			if _, err := j.PlaceVolumePlaceholder(s); err != nil {
				return nil, nil, fmt.Errorf("place volume placeholder %d: %w", s, err)
			}
			name := fmt.Sprintf("vol%d", s)
			extraDrives = append(extraDrives, fc.ExtraDrive{
				ID:         name,
				PathOnHost: "vols/" + name,
				ReadOnly:   false,
				CacheType:  "Writeback",
				IOEngine:   "Async",
			})
		}
	}
	// Room for the disk the guest writes while it boots and for the snapshot (its memory, its state).
	if err := j.DiskQuota(st.Size() + int64(o.MemMiB)<<20 + h.cfg.DiskHeadroom); err != nil {
		return nil, nil, err
	}
	if err := os.MkdirAll(j.HostPath("image"), 0o711); err != nil {
		return nil, nil, err
	}
	kernel, err := j.Place(o.Kernel, "image/vmlinux", jail.Bind) // read-only, from any file system
	if err != nil {
		return nil, nil, err
	}
	if _, err := j.Place(o.BaseRootfs, rootfsName, jail.Own); err != nil {
		return nil, nil, err
	}
	// Prefer a bounded per-checkpoint tmpfs for the golden snapshot when the host has ample RAM (at least 2 GiB
	// headroom beyond this snapshot and any concurrent golden tmpfs snapshots). Writing the 2 GiB mem dump to RAM
	// and streaming only its non-zero spans to disk avoids a 2 GiB synchronous writeback plus a 2 GiB readback.
	tmpfsMiB := o.MemMiB + 64
	var ck *jail.Checkpoint
	var releaseTmpfs func()
	usedTmpfs := false
	if rel := h.reserveTmpfsSnap(tmpfsMiB); rel != nil {
		if tck, terr := j.NewTmpfsCheckpoint("golden", int64(tmpfsMiB)<<20); terr == nil {
			ck = tck
			releaseTmpfs = rel
			usedTmpfs = true
		} else {
			rel()
		}
	}
	if ck == nil {
		ck, err = j.NewCheckpoint("golden")
		if err != nil {
			return nil, nil, err
		}
	}
	defer func() {
		if ck != nil {
			_ = ck.Remove()
		}
		if releaseTmpfs != nil {
			releaseTmpfs()
		}
	}()
	log := &vmmLog{}
	cmd := j.Command(log, "--api-sock", j.VMMPath("run/api.sock"), "--level", "Warning")
	p, err := fc.StartCmd(ctx, cmd, j.Dir, j.HostPath("run/api.sock"), j.Start)
	if err != nil {
		return nil, nil, err
	}
	stop := func() {
		j.Kill(cmd.Process)
		<-p.Exited()
	}
	defer stop()
	if h.cookies != nil {
		if err := h.cookies.Apply(gid, cmd.Process.Pid); err != nil {
			return nil, nil, err
		}
	}
	if err := p.Boot(ctx, fc.BootConfig{
		KernelPath: kernel, BootArgs: bootArgsWith(o.Init, o.Args), RootfsPath: rootfsName,
		VCPUs: o.VCPUs, MemMiB: o.MemMiB, TapName: slot.Tap, GuestMAC: netslot.GuestMAC,
		VsockUDS: vsockRel, VsockCID: 3, BlockIOAsync: true, FreePageReporting: o.FreePageReporting,
		ExtraDrives: extraDrives,
	}); err != nil {
		return nil, t, fmt.Errorf("boot: %w (%s)", err, log.last())
	}
	t["boot_api"] = time.Since(start)
	uds := j.HostPath(vsockRel)
	deadline := time.Now().Add(o.Timeout)
	var e2bMeta *protocol.E2bMeta
	for {
		ev, err := ping(ctx, uds)
		if err == nil && ev.Ready {
			e2bMeta = ev.E2bMeta
			break
		}
		if time.Now().After(deadline) {
			return nil, t, fmt.Errorf("guest agent not ready after %s (last error: %v; %s)", o.Timeout, err, log.last())
		}
		select {
		case <-p.Exited():
			return nil, t, fmt.Errorf("VM exited during golden boot (%s)", log.last())
		case <-ctx.Done():
			return nil, t, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	t["warm"] = time.Since(start)
	var probePort int
	var probePath string
	if o.AgentPort != 0 {
		wait := o.AgentPortWait
		if wait <= 0 {
			wait = DefaultAgentPortWait
		}
		if err := vsockport.Wait(ctx, uds, o.AgentPort, wait, 50*time.Millisecond); err != nil {
			return nil, t, fmt.Errorf("%w (%v)", ErrNoAgentPort, err)
		}
		t["agent_port"] = time.Since(start)
		// Flush dirty ext4 pages before snapshotting so resumed clones do not trigger ext4 journal/writeback storms
		// after sitting paused past jbd2's 5 s commit interval. For templates without a warm start hook, drop
		// unmapped boot-time page cache ("page"); for templates whose start hook already warmed a service (e.g.
		// agent-browser-v1 Chrome + CLI, Vite, Next.js, Jupyter), keep clean file-backed page cache ("none") so
		// clones avoid hundreds of ms of post-restore rootfs.ext4 major page faults, while reportOrder=9 still
		// hands back truly free 2 MiB blocks as sparse zero-runs.
		if o.AgentPort == guestmux.Port {
			dctx, dcancel := context.WithTimeout(ctx, 15*time.Second)
			mc, derr := guestmux.Dial(dctx, uds)
			dcancel()
			if derr == nil {
				dropCaches := goldenReclaimDropCaches(e2bMeta)
				syncStart := time.Now()
				sctx, scancel := context.WithTimeout(ctx, 15*time.Second)
				if _, rerr := mc.Unary(sctx, "sys.reclaim", map[string]any{"dropCaches": dropCaches, "compact": false, "reportOrder": 9}); rerr != nil && sctx.Err() == nil {
					_, _ = mc.Unary(sctx, "sys.sync", nil)
				}
				scancel()
				t["sync"] = time.Since(syncStart)
				if e2bMeta != nil && e2bMeta.HasStartHook && e2bMeta.StartReady && !e2bMeta.ProbeError {
					hctx, hcancel := context.WithTimeout(ctx, 5*time.Second)
					if hook, herr := readGuestStartHook(hctx, mc); herr == nil {
						probePort, probePath = goldenProbeHTTPTarget(hook)
					}
					hcancel()
				}
				if maybeWarmGoldenHTTP(ctx, mc, e2bMeta, t) {
					fctx, fcancel := context.WithTimeout(ctx, 15*time.Second)
					_, _ = mc.Unary(fctx, "sys.sync", nil)
					fcancel()
				}
				_ = mc.Close()
			}
		}
	}
	if err := p.Pause(ctx); err != nil {
		return nil, t, err
	}
	// The vCPUs are stopped: raise the VMM's snapshot I/O cap (for the XFS fallback) and give its cgroup room for the
	// tmpfs memory dump so cgroup OOM never kills Firecracker mid-snapshot.
	if j.Cgroup != "" {
		_ = jail.SetIOMax(j.Cgroup, dev, h.cfg.SnapshotIO)
		if usedTmpfs {
			_ = jail.SetMemoryMax(j.Cgroup, int64(o.MemMiB+h.cfg.MemHeadroomMiB+tmpfsMiB+64)<<20)
		}
	}
	snap := time.Now()
	if err := p.Snapshot(ctx, ck.Inside+"/"+stateName, ck.Inside+"/"+memName); err != nil {
		return nil, t, fmt.Errorf("snapshot: %w (%s)", err, log.last())
	}
	t["snapshot"] = time.Since(snap)
	stop()
	stop = func() {}
	// Out of the jail through descriptors only: the VMM owned the jail's root and could have renamed anything there.
	if err := ck.Seal(stateName, memName); err != nil {
		return nil, t, err
	}
	if err := os.RemoveAll(o.Dir); err != nil {
		return nil, t, err
	}
	if err := os.MkdirAll(o.Dir, 0o700); err != nil {
		return nil, t, err
	}
	src, dir, err := ck.Dup()
	if err != nil {
		return nil, t, err
	}
	if err := copyOut(filepath.Join(dir, stateName), filepath.Join(o.Dir, stateName)); err != nil {
		src.Close()
		return nil, t, err
	}
	copyMem := time.Now()
	if err := compactCopyOut(filepath.Join(dir, memName), filepath.Join(o.Dir, memName), MinHole); err != nil {
		src.Close()
		return nil, t, err
	}
	t["copy_mem"] = time.Since(copyMem)
	src.Close()
	// Release the checkpoint (and unmount tmpfs RAM) immediately before any rootfs work.
	_ = ck.Remove()
	ck = nil
	if releaseTmpfs != nil {
		releaseTmpfs()
		releaseTmpfs = nil
	}
	disk, err := j.OpenFile(rootfsName)
	if err != nil {
		return nil, t, err
	}
	err = cloneOutFile(disk, filepath.Join(o.Dir, rootfsName))
	disk.Close()
	if err != nil {
		return nil, t, err
	}
	if o.VolumeSlots > 0 {
		if err := WriteVolumeLayout(o.Dir); err != nil {
			return nil, t, err
		}
	}
	g := &Golden{Dir: o.Dir, VCPUs: o.VCPUs, MemMiB: o.MemMiB, E2bMeta: e2bMeta, ProbePort: probePort, ProbePath: probePath, VolumeSlots: o.VolumeSlots, wake: &goldenWake{}}
	if err := finishGolden(g, t, true); err != nil {
		return nil, t, err
	}
	hasZeroRuns := VMMFeatures(h.cfg.Jails.VMM)[FeatureZeroRuns]
	if o.SharedGolden {
		if err := PrepareSharedTeamGolden(o.Dir, gid, hasZeroRuns); err != nil {
			return nil, t, fmt.Errorf("prepare shared team golden %s: %w", team, err)
		}
	} else if hasZeroRuns {
		// Private-copy goldens still benefit from zero-runs.list (patch 0004 maps sparse holes as anonymous zero
		// pages without faulting or charging disk blocks), while mem/vmstate remain 0600 root-owned.
		if _, err := WriteZeroRunsFromHoles(filepath.Join(o.Dir, memName), filepath.Join(o.Dir, ZeroRunsFile)); err != nil {
			return nil, t, fmt.Errorf("write zero-runs for team golden %s: %w", team, err)
		}
	}
	g.SetDomainGID(gid)
	t["total"] = time.Since(start)
	return g, t, nil
}

// EnsureGoldenZeroRuns writes zero-runs.list from sparse holes of dir/mem when absent and the VMM supports patch 0004.
// Does not chown/chmod mem or allocate a domain GID, so non-opted-in goldens stay strictly private (0600 root-owned).
func (h *SharedHost) EnsureGoldenZeroRuns(dir string) error {
	if h == nil || dir == "" || !VMMFeatures(h.cfg.Jails.VMM)[FeatureZeroRuns] {
		return nil
	}
	zrPath := filepath.Join(dir, ZeroRunsFile)
	if fileExists(zrPath) {
		return nil
	}
	_, err := WriteZeroRunsFromHoles(filepath.Join(dir, memName), zrPath)
	return err
}

// PrepareTeamGoldenFiles prepares an existing single-team golden on disk (such as one loaded after a daemon upgrade or
// restart) for same-team read-only hard-link sharing: writes zero-runs.list from sparse holes if absent and sets
// ownership 0:<domainGID> mode 0440 on the immutable golden files. Never fails fatally for non-sandbox keys or missing
// VMM zero-runs support; Launch re-verifies every file before linking and fails closed to jail.Copy.
func (h *SharedHost) PrepareTeamGoldenFiles(team, dir string, g *Golden) error {
	if !strings.HasPrefix(team, SandboxDomainPrefix) || !IsDomainKey(team) {
		return fmt.Errorf("%w, not %q", ErrNotSandboxDomain, team)
	}
	gid, err := h.Domain(team)
	if err != nil {
		return err
	}
	if err := PrepareSharedTeamGolden(dir, gid, VMMFeatures(h.cfg.Jails.VMM)[FeatureZeroRuns]); err != nil {
		return err
	}
	if g != nil {
		g.InitWake()
		g.wake.domainGID.Store(int64(gid))
	}
	return nil
}

// PrepareSharedTeamGolden prepares the immutable files of a single-team golden directory so VMs in the same trust
// domain (gid) may hard-link them read-only (0:<gid> mode 0440) without allocating zero-hole pages into the shared mem
// inode. When hasZeroRuns is true and zero-runs.list is absent, it derives zero-runs.list from the sparse holes of mem.
func PrepareSharedTeamGolden(dir string, gid int, hasZeroRuns bool) error {
	if gid <= 0 {
		return fmt.Errorf("invalid trust domain gid %d", gid)
	}
	memPath := filepath.Join(dir, memName)
	zrPath := filepath.Join(dir, ZeroRunsFile)
	if hasZeroRuns && !fileExists(zrPath) {
		if _, err := WriteZeroRunsFromHoles(memPath, zrPath); err != nil {
			return err
		}
	}
	for _, name := range []string{memName, stateName, ZeroRunsFile, WorkingSetName} {
		p := filepath.Join(dir, name)
		var st unix.Stat_t
		if err := unix.Lstat(p, &st); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			return err
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG {
			return fmt.Errorf("shared golden %s is not a regular file", p)
		}
		if err := os.Chown(p, 0, gid); err != nil {
			return err
		}
		if err := os.Chmod(p, 0o440); err != nil {
			return err
		}
	}
	return nil
}

// verifySharedGoldenStat checks that a stat record represents a regular file owned by root:<gid> with exact mode 0440.
func verifySharedGoldenStat(st unix.Stat_t, gid int) bool {
	if gid <= 0 {
		return false
	}
	return st.Mode&unix.S_IFMT == unix.S_IFREG &&
		st.Uid == 0 &&
		st.Gid == uint32(gid) &&
		st.Mode&0o7777 == 0o440
}

// verifySharedGoldenFile reports whether path is a regular file (never a symlink) owned by root:<gid> with exact
// permissions 0440 so VMs in trust domain gid can read-map it via MAP_PRIVATE while never writing back to it.
func verifySharedGoldenFile(path string, gid int) bool {
	if gid <= 0 {
		return false
	}
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return false
	}
	return verifySharedGoldenStat(st, gid)
}

// sameDevice reports whether paths a and b reside on the same filesystem (required for hard links without EXDEV).
func sameDevice(a, b string) bool {
	var sa, sb unix.Stat_t
	if err := unix.Stat(a, &sa); err != nil {
		return false
	}
	if err := unix.Stat(b, &sb); err != nil {
		return false
	}
	return sa.Dev == sb.Dev
}

// canLinkSharedGolden reports whether a single-team golden directory satisfies every isolation invariant required to
// hard-link its immutable image files into a jail belonging to trust domain gid instead of reflinking a cold copy:
//   - the VMM supports patch 0004 (zero-runs) and zero-runs.list is present (preventing zero-hole page allocation);
//   - goldenDir and jailsRoot live on the same filesystem;
//   - mem, vmstate, zero-runs.list, and (if present) working-set.list are regular files owned 0:<gid> mode 0440.
//
// Any failure returns false so Launch fails closed to jail.Copy (private reflink).
func canLinkSharedGolden(goldenDir, jailsRoot string, gid int, vmmBin string) bool {
	if goldenDir == "" || jailsRoot == "" || gid <= 0 {
		return false
	}
	if !VMMFeatures(vmmBin)[FeatureZeroRuns] {
		return false
	}
	if !sameDevice(goldenDir, jailsRoot) {
		return false
	}
	for _, req := range []string{memName, stateName, ZeroRunsFile} {
		if !verifySharedGoldenFile(filepath.Join(goldenDir, req), gid) {
			return false
		}
	}
	ws := filepath.Join(goldenDir, WorkingSetName)
	if fileExists(ws) && !verifySharedGoldenFile(ws, gid) {
		return false
	}
	return true
}

// ProbeTeamGoldenWorkingSet restores one short-lived closed-network clone of g in team's trust domain, sends one
// loopback HTTP GET to (g.ProbePort, g.ProbePath), scans /proc/<pid>/pagemap for the pages touched by the warm service,
// persists them atomically to g.Dir/working-set.list (0:<gid> mode 0440), and destroys the clone. Best-effort: skips
// silently when host MemAvailable lacks headroom (WarmMinFreeMemBytes + g.MemMiB) or when working-set.list already
// exists. Runs off the golden-creation hot path so it adds zero latency to MakeTeamGolden.
func (h *SharedHost) ProbeTeamGoldenWorkingSet(ctx context.Context, team string, g *Golden, workRoot string) error {
	if h == nil || g == nil || g.Dir == "" || g.ProbePort <= 0 || g.IsRetired() {
		return nil
	}
	if !strings.HasPrefix(team, SandboxDomainPrefix) || !IsDomainKey(team) {
		return fmt.Errorf("%w, not %q", ErrNotSandboxDomain, team)
	}
	if fileExists(filepath.Join(g.Dir, WorkingSetName)) {
		return nil
	}
	needAvail := WarmMinFreeMemBytes + int64(g.MemMiB)<<20
	if avail := memAvailableBytesFn(); avail > 0 && avail <= needAvail {
		return nil
	}
	if !h.probeActive.CompareAndSwap(false, true) {
		return nil
	}
	defer h.probeActive.Store(false)
	g.InitWake()
	if !g.wake.recording.CompareAndSwap(false, true) {
		return nil
	}
	defer g.wake.recording.Store(false)
	if g.IsRetired() {
		return nil
	}

	pctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	in, err := h.Launch(pctx, LaunchOptions{
		ID:            "ws-probe-" + filepath.Base(g.Dir),
		Team:          team,
		Golden:        g,
		WorkRoot:      workRoot,
		MemMiB:        g.MemMiB,
		VCPUs:         g.VCPUs,
		Closed:        true,
		LinkGolden:    false,
		CreateBurst:   true,
		NoPrepopulate: true,
	})
	if err != nil {
		return err
	}
	defer func() { _ = in.Destroy() }()

	if mc, err := guestmux.Dial(pctx, in.vsock); err == nil {
		warmGoldenHTTPWithBundle(pctx, mc, g.ProbePort, g.ProbePath)
		_ = mc.Close()
	}
	if err := in.Pause(pctx); err != nil {
		return err
	}
	if in.Proc == nil || in.Proc.Cmd == nil || in.Proc.Cmd.Process == nil {
		return nil
	}
	pages, err := residentPages(in.Proc.Cmd.Process.Pid, in.mapped)
	if err != nil || len(pages) == 0 {
		return err
	}
	offs := make([]uint64, 0, len(pages))
	for off := range pages {
		offs = append(offs, off)
	}
	g.wake.mu.Lock()
	defer g.wake.mu.Unlock()
	if g.wake.retired.Load() {
		return nil
	}
	spans := coalesceMemSpans(offs, nil, nil, DefaultWorkingSetMaxBytes)
	if len(spans) == 0 {
		return nil
	}
	g.wake.spans.Store(&spans)
	g.wake.updates.Add(1)
	return persistGoldenWorkingSetLocked(g, spans, pages)
}

// goldenReclaimDropCaches chooses the sys.reclaim dropCaches policy before snapshotting a team golden.
// Templates without a ready start hook drop unmapped boot-time page cache ("page"); templates whose start hook
// already warmed a service keep clean file-backed page cache ("none") so clones avoid post-restore rootfs.ext4
// major page faults while still syncing dirty ext4 pages and reporting free 2 MiB blocks via reportOrder=9.
func goldenReclaimDropCaches(e2bMeta *protocol.E2bMeta) string {
	if e2bMeta != nil && e2bMeta.HasStartHook && e2bMeta.StartReady && !e2bMeta.ProbeError {
		return "none"
	}
	return "page"
}

// reserveTmpfsSnap reserves needMiB of host RAM for a golden snapshot's tmpfs checkpoint when MemAvailable leaves at
// least 2 GiB free after all concurrent tmpfs snapshots. Returns a release func, or nil when RAM is tight.
func (h *SharedHost) reserveTmpfsSnap(needMiB int) func() {
	const minFreeAfterMiB = 2048
	availMiB := hostMemAvailableMiB()
	h.mu.Lock()
	if availMiB-h.tmpfsSnapMiB < needMiB+minFreeAfterMiB {
		h.mu.Unlock()
		return nil
	}
	h.tmpfsSnapMiB += needMiB
	h.mu.Unlock()
	released := false
	return func() {
		h.mu.Lock()
		if !released {
			released = true
			h.tmpfsSnapMiB -= needMiB
		}
		h.mu.Unlock()
	}
}

func hostMemAvailableMiB() int {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "MemAvailable:") {
			fs := strings.Fields(line)
			if len(fs) >= 2 {
				kb, err := strconv.ParseInt(fs[1], 10, 64)
				if err == nil && kb > 0 {
					return int(kb >> 10)
				}
			}
			break
		}
	}
	return 0
}

// copyOut copies src (reached through a descriptor the daemon holds) into dst, owned by root, mode 0600.
func copyOut(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	var st unix.Stat_t
	if err := unix.Fstat(int(in.Fd()), &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("%s is not a regular file", in.Name())
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(dst)
		return fmt.Errorf("copy %s: %w", dst, err)
	}
	if err := out.Sync(); err != nil {
		out.Close()
		os.Remove(dst)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(dst)
		return err
	}
	return nil
}

// compactCopyOut writes the non-zero spans of src into dst with holes >= minHole left sparse.
func compactCopyOut(src, dst string, minHole int64) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	return WriteCompactSparseFile(in, dst, minHole)
}

func cloneOutFile(in *os.File, dst string) error {
	var st unix.Stat_t
	if err := unix.Fstat(int(in.Fd()), &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("%s is not a regular file", in.Name())
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	if err := unix.IoctlFileClone(int(out.Fd()), int(in.Fd())); err != nil {
		return fmt.Errorf("reflink %s: %w", dst, err)
	}
	return out.Sync()
}
