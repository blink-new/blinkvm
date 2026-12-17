//go:build linux

package vm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blink-new/blinkvm/host/internal/fc"
	"github.com/blink-new/blinkvm/host/internal/jail"
)

// diskStat records a jailed VM rootfs's last synced stat metadata so consecutive checkpoints skip fdatasync when the
// disk was not written between them.
type diskStat struct {
	mtimeNS int64
	ctimeNS int64
	size    int64
	blocks  int64
	valid   bool
}

func diskStatOf(st unix.Stat_t) diskStat {
	return diskStat{
		mtimeNS: st.Mtim.Nano(),
		ctimeNS: st.Ctim.Nano(),
		size:    st.Size,
		blocks:  st.Blocks,
		valid:   true,
	}
}

// heldCheckpoint is a checkpoint a jailed VM took and returned to its caller; Destroy keeps the local ones and lets the
// fork ones go.
type heldCheckpoint struct {
	ck   *jail.Checkpoint
	fork bool
}

// checkpointFiles are the names a jailed checkpoint may hold once finished.
var checkpointFiles = []string{stateName, memName, rootfsName, ZeroRunsFile, WorkingSetName, ResetOnRestoreFile,
	AdvanceClockFile, GoldenLayoutFile, CheckpointVolumesFile}

// JailedWorkingSet is what a jailed VM's checkpoint lists for its wake to read ahead: "recent" (the pages the guest
// used since it last ran, from the kernel's idle page tracking), or "" for CheckpointWorkingSet's choice.
var JailedWorkingSet = "recent"

// jailLists is where a jailed VM's image lists sit for the daemon (startJailed places them): the zero runs and the
// working set describing the memory file it was loaded from. After a checkpoint, the lists are the checkpoint's.
const jailLists = "image/lists"

// checkpointJailed is checkpoint for a VM in a jail: the checkpoint goes to ckpt/<name> inside the jail, on the slot's
// quota. The VMM writes the state and the diff there; the daemon reads and writes only through descriptors it opened,
// and seals the directory as soon as the VMM's snapshot returns, so nothing the VMM does afterwards reaches it. There
// is no staging in /dev/shm: the jail cannot see it, and its pages would count against the VM's memory limit. A
// checkpoint that fails is removed at once; only one returned to the caller is the VM's.
// keepGID returns the trust-domain GID under which this jailed VM's checkpoints are sealed and kept. Fails closed while
// an unclaimed public ready clone has not yet been bound to a team. Caller holds in.ckMu.
func (in *Instance) keepGID() (int, error) {
	if in.iso != nil && in.iso.Unclaimed {
		return 0, errors.New("refusing to checkpoint or keep an unclaimed public ready clone")
	}
	if in.iso != nil && in.iso.KeepGID != 0 {
		return in.iso.KeepGID, nil
	}
	if in.Jail == nil {
		return 0, errors.New("the jailed VM has no jail")
	}
	return in.Jail.GID, nil
}

func (in *Instance) checkpointJailed(ctx context.Context, name string, keepRunning, fork, ephemeral bool) (Local, error) {
	t0 := time.Now()
	in.ckMu.Lock()
	defer in.ckMu.Unlock()
	if in.destroyed {
		return Local{}, ErrDestroyed
	}
	keepGID, err := in.keepGID()
	if err != nil {
		return Local{}, err
	}
	in.stopReadAhead()
	in.endWindow(false) // a wake's raised window ends before the VM's next pause raises again
	in.runGen.Add(1)
	j := in.Jail
	ck, err := j.NewCheckpoint(name)
	if err != nil {
		return Local{}, err
	}
	raised := false // the VM's disk cap is at its owner's snapshot budget (snapshotio_linux.go)
	fail := func(err error) (Local, error) {
		if raised {
			raised = false
			if _, rerr := in.restoreIO(); rerr != nil {
				in.lowerLater(rerr, false) // retried and reported; the VM stays as the failed checkpoint leaves it
				err = errors.Join(err, rerr)
			}
		}
		_ = ck.Remove()
		return Local{}, err
	}
	steps := map[string]time.Duration{}
	step := func(name string, t time.Time) { steps[name] = time.Since(t) }
	t := time.Now()
	disk, err := j.OpenFile(rootfsName)
	if err != nil {
		return fail(err)
	}
	defer disk.Close()
	// The checkpoint takes its memory and a reflink of the disk out of the VM's quota: one it has no room for is skipped
	// here, before the snapshot, so the VMM's record of the pages written since the last one stays whole.
	var preStat unix.Stat_t
	preStatOK := unix.Fstat(int(disk.Fd()), &preStat) == nil
	if preStatOK {
		if used, err := j.QuotaUsed(); err == nil && in.iso != nil && in.iso.DiskQuota > 0 {
			if err := in.checkpointRoom(in.iso.DiskQuota, used, int64(in.memMiB)<<20, preStat.Blocks*512); err != nil {
				return fail(err)
			}
		}
	}
	if !preStatOK || !in.lastDiskStat.valid || diskStatOf(preStat) != in.lastDiskStat {
		if err := unix.Fdatasync(int(disk.Fd())); err != nil {
			return fail(fmt.Errorf("flush the disk: %w", err))
		}
	}
	step("sync", t)
	// The pages the guest used since it last ran, for the working set a wake reads ahead: read before the pause, so the
	// pause does not wait for it.
	var recent map[uint64]bool
	if !fork && JailedWorkingSet == "recent" {
		t = time.Now()
		recent, _ = recentPages(in.Proc.Cmd.Process.Pid, in.mapped)
		step("recent", t)
	}
	in.quietStalls(ctx)
	tp := time.Now()
	if err := in.Proc.Pause(ctx); err != nil {
		return fail(err)
	}
	in.setActiveWeight(false)
	// Scan resident/written pages and reflink the memory file BEFORE taking the I/O raise slot: neither performs
	// guest block I/O, so keeping them outside raiseIO() shrinks raised-window burn on rapid fork bursts while
	// keeping vCPUs stopped across the entire snapshot.
	t = time.Now()
	resident, err := residentPages(in.Proc.Cmd.Process.Pid, in.mapped)
	if err != nil {
		return fail(fmt.Errorf("scan the written pages: %w", err))
	}
	written := writtenOf(resident)
	step("scan", t)
	t = time.Now()
	// The VMM writes its diff straight into a reflink of the memory file it was loaded from: the merge. After a
	// checkpoint that failed past its snapshot (needFull), it writes the whole memory instead.
	full := in.needFull
	if !full {
		if err := cloneInto(ck, memName, j, in.memSource, true); err != nil {
			return fail(err)
		}
	}
	// Only the VMM's snapshot write and its flush need the owner's raised I/O cap; restore the cap immediately after.
	raised = in.raiseIO()
	// The guest's counter is read at the start of the snapshot: the time now is when the checkpoint stops its clock.
	clockAt := time.Now().UnixNano()
	if err := in.Proc.SnapshotWith(ctx, fc.SnapshotOptions{
		StatePath: j.VMMPath(ckptPath(name, stateName)), MemPath: j.VMMPath(ckptPath(name, memName)), Diff: !full,
	}); err != nil {
		in.snapshotLost() // the VMM may have restarted its record of written pages
		return fail(fmt.Errorf("snapshot: %w", err))
	}
	step("memory", t)
	// The VMM's dirty-page record starts at this checkpoint now, so after a failure no later diff can build on it: the
	// next checkpoint writes the whole memory. Checkpointing stays on.
	failed := func(err error) (Local, error) {
		in.snapshotLost()
		return fail(err)
	}
	if err := ck.Seal(stateName, memName); err != nil {
		return failed(err)
	}
	if raised {
		// The diff is written to disk under the raised cap, so its writeback does not slow the guest once it resumes.
		t = time.Now()
		for _, name := range []string{memName, stateName} {
			if f, err := os.Open(filepath.Join(ck.Path(), name)); err == nil {
				err = f.Sync()
				f.Close()
				if err != nil {
					return failed(fmt.Errorf("flush %s: %w", name, err))
				}
			}
		}
		step("flush", t)
		raised = false
		d, err := in.restoreIO()
		if err != nil {
			in.lowerLater(err, false) // retried and reported like a window's; the VM stays paused
			return failed(err)
		}
		steps["raised"] = d
	}
	if f, err := ck.Create(AdvanceClockFile); err != nil {
		return failed(err)
	} else {
		_, err = f.WriteString(strconv.FormatInt(clockAt, 10))
		f.Close()
		if err != nil {
			return failed(err)
		}
	}
	if VMMFeatures(in.vmmBinary())[FeatureVsockResetOnRestore] {
		f, err := ck.Create(ResetOnRestoreFile)
		if err != nil {
			return failed(err)
		}
		f.Close()
	}
	if in.volumeSlots > 0 {
		if f, err := ck.Create(GoldenLayoutFile); err != nil {
			return failed(err)
		} else {
			_, err = f.WriteString(GoldenLayoutVolumesV1 + "\n")
			f.Close()
			if err != nil {
				return failed(err)
			}
		}
		if len(in.checkpointVolumes) > 0 {
			vb, merr := json.Marshal(in.checkpointVolumes)
			if merr != nil {
				return failed(merr)
			}
			if f, err := ck.Create(CheckpointVolumesFile); err != nil {
				return failed(err)
			} else {
				_, err = f.Write(vb)
				f.Close()
				if err != nil {
					return failed(err)
				}
			}
		}
	}
	t = time.Now()
	if err := cloneInto(ck, rootfsName, nil, "", false, disk); err != nil {
		return failed(err)
	}
	step("disk", t)
	var postStat unix.Stat_t
	postStatOK := unix.Fstat(int(disk.Fd()), &postStat) == nil
	if keepRunning {
		if err := in.resumeVM(ctx); err != nil {
			return failed(err)
		}
	}
	paused := time.Since(tp)
	t = time.Now()
	// The lists that describe the memory the VM was loaded from, read from its own jail, never from a path that
	// another VM's checkpoint could come to name.
	runsSrc, closeRuns, err := in.jailList(ZeroRunsFile)
	if err != nil {
		return failed(err)
	}
	defer closeRuns()
	wsSrc, closeWS, err := in.jailList(WorkingSetName)
	if err != nil {
		return failed(err)
	}
	defer closeWS()
	dir := ck.Path()
	inRuns, err := dataInRuns(filepath.Join(dir, memName), runsSrc)
	if err != nil {
		return failed(fmt.Errorf("written pages in the zero runs: %w", err))
	}
	written = unionSorted(written, inRuns)
	if err := writeZeroRuns(runsSrc, filepath.Join(dir, ZeroRunsFile), written); err != nil {
		return failed(err)
	}
	mode := CheckpointWorkingSet
	boundedWakeWS := false
	var picked map[uint64]bool
	var fallback map[uint64]bool
	switch {
	case fork:
		mode = ForkWorkingSet
		for _, off := range written {
			resident[off] = true
		}
	case JailedWorkingSet == "recent":
		// Bound the total working-set.list to MaxJailedRecentPages inside writeBoundedJailedWorkingSetWithFallback
		// without pre-truncating high-GPA entries so wake-critical prior/golden pages (e.g. blink-guest/vsock) that
		// overlap with recent are always preserved. Preserve live W bits from resident on recently-touched pages so
		// live blink-guest/vsock writes win over stale golden W entries, and pass resident as fallback slack so n=0
		// checkpoints still capture Activate-time pages when golden/working-set.list is absent or small.
		boundedWakeWS = true
		fallback = resident
		if len(recent) > 0 {
			picked = make(map[uint64]bool, len(recent))
			for off := range recent {
				picked[off] = resident[off]
			}
		} else {
			picked = resident
		}
	default:
		resident = nil
	}
	if boundedWakeWS {
		if err := writeBoundedJailedWorkingSetWithFallback(wsSrc, filepath.Join(dir, WorkingSetName), picked, fallback, MaxJailedRecentPages); err != nil {
			return failed(err)
		}
	} else if err := mergeWorkingSetWith(wsSrc, filepath.Join(dir, WorkingSetName), written, resident, mode); err != nil {
		return failed(err)
	}
	if err := ck.Seal(checkpointFiles...); err != nil {
		return failed(err)
	}
	step("lists", t)
	// Only now is the checkpoint the VM's: its next diff builds on it, and Destroy keeps or removes it.
	in.needFull = false
	if postStatOK {
		in.lastDiskStat = diskStatOf(postStat)
	}
	in.memSource, in.listDir = ckptPath(name, memName), ckptPath(name, "")
	in.checkpoints = append(in.checkpoints, heldCheckpoint{ck: ck, fork: ephemeral})
	return Local{Dir: j.HostPath(ckptPath(name, "")), VCPUs: in.vcpus, MemMiB: in.memMiB, Steps: steps, Team: keepGID,
		held: ck, parentID: in.ID, Paused: paused, OwnedBytes: int64(len(written)) * 4096, Took: time.Since(t0)}, nil
}

// checkpointNeed is what a checkpoint takes of the VM's quota: its memory file (a reflink is charged whole), a reflink
// of its disk (likewise) and a checkpoint's state and lists (64 MiB).
func checkpointNeed(memBytes, diskBytes int64) int64 { return memBytes + diskBytes + 64<<20 }

// checkpointRoom refuses, with ErrCheckpointNoRoom, a checkpoint of a VM with memBytes of memory and a disk holding
// diskBytes that its quota has no room for beside what its files hold now (used). It changes nothing on the VM: a
// skipped checkpoint leaves the VMM's record of written pages whole, so the next one is a diff as usual.
func (in *Instance) checkpointRoom(quota, used, memBytes, diskBytes int64) error {
	need := checkpointNeed(memBytes, diskBytes)
	if quota-used >= need {
		return nil
	}
	return fmt.Errorf("%w (%d MiB needed, %d MiB of %d MiB left)", ErrCheckpointNoRoom, need>>20, max(0, quota-used)>>20,
		quota>>20)
}

// snapshotLost records that the VMM's record of written pages may have restarted without a checkpoint to build on:
// the next checkpoint writes the whole memory (needFull), and checkpointing stays on. The caller holds ckMu.
func (in *Instance) snapshotLost() { in.needFull = true }

// jailList opens one of the lists describing the VM's memory source inside its jail and returns a path that reads it
// for as long as the returned func is not called; "" when the source has no such list.
func (in *Instance) jailList(name string) (string, func(), error) {
	f, err := in.Jail.OpenFile(filepath.Join(in.listDir, name))
	if errors.Is(err, unix.ENOENT) {
		return "", func() {}, nil
	}
	if err != nil {
		return "", nil, err
	}
	return "/proc/self/fd/" + fmt.Sprint(f.Fd()), func() { f.Close() }, nil
}

// ckptPath is a file of checkpoint name as the jail lays it out.
func ckptPath(name, file string) string { return filepath.Join("ckpt", name, file) }

// cloneInto reflinks into the checkpoint a file of the jail (opened through j, inside) or an open file (from), and
// gives it to the jail's user when the VMM must write into it.
func cloneInto(ck *jail.Checkpoint, name string, j *jail.Jail, inside string, forVMM bool, from ...*os.File) error {
	var src *os.File
	if len(from) > 0 {
		src = from[0]
	} else {
		f, err := j.OpenFile(inside)
		if err != nil {
			return err
		}
		defer f.Close()
		src = f
	}
	dst, err := ck.Create(name)
	if err != nil {
		return err
	}
	defer dst.Close()
	if err := unix.IoctlFileClone(int(dst.Fd()), int(src.Fd())); err != nil {
		return fmt.Errorf("reflink %s into the checkpoint: %w", name, err)
	}
	if forVMM {
		return dst.Chown(j.UID, j.GID)
	}
	return nil
}

// SetID updates the VM's identifier used when keeping jailed checkpoints (called before a pre-warmed per-team ready
// clone is handed to a sandbox under its assigned ID).
func (in *Instance) SetID(id string) {
	if id == "" {
		return
	}
	in.ckMu.Lock()
	in.ID = id
	in.ckMu.Unlock()
}

// SkipKeep marks an in-jail checkpoint handle so Destroy closes it with the jail instead of moving a duplicate copy
// into the trust domain's kept directory.
func (in *Instance) SkipKeep(l *Local) {
	if l == nil || l.held == nil {
		return
	}
	in.ckMu.Lock()
	for i := range in.checkpoints {
		if in.checkpoints[i].ck == l.held {
			in.checkpoints[i].fork = true
		}
	}
	in.ckMu.Unlock()
}

// KeepLocal durably publishes a copy of the sealed in-jail checkpoint l into the trust domain's kept directory while
// the VM remains alive and paused, leaving l intact inside the jail as the VM's memory source, and registers the live
// handle with the owning SharedHost until it is removed. The VM's cgroup is frozen across the reflink copy so no jailed
// thread executes while reading the sealed files.
func (in *Instance) KeepLocal(l *Local) (Local, error) {
	out, teamName, vmID, ckptName, entry, onKept, err := in.keepLocalLocked(l)
	if err != nil {
		return Local{}, err
	}
	if onKept != nil {
		onKept(teamName, vmID, ckptName, entry, jail.EntryGen(entry), out)
	}
	return out, nil
}

func (in *Instance) keepLocalLocked(l *Local) (Local, string, string, string, string, func(team, vmID, name, key string, gen int64, l Local), error) {
	in.ckMu.Lock()
	defer in.ckMu.Unlock()
	if in.destroyed || in.Jail == nil {
		return Local{}, "", "", "", "", nil, errors.New("the jailed VM is destroyed")
	}
	if l == nil || l.held == nil {
		return Local{}, "", "", "", "", nil, errors.New("no jailed checkpoint handle to keep")
	}
	cfg := in.Jail.Config()
	var proj uint32
	var limit int64
	teamName := ""
	var onKept func(team, vmID, name, key string, gen int64, l Local)
	if in.iso != nil {
		proj, limit, teamName, onKept = in.iso.KeptProject, in.iso.KeptQuota, in.iso.TeamName, in.iso.onKept
	}
	quotas := in.Jail.QuotaProject() != 0
	switch {
	case !jail.ServableName(in.ID):
		return Local{}, "", "", "", "", nil, fmt.Errorf("checkpoint %s: VM id %q is not one a restart adopts, so it is not kept", l.held.Name, in.ID)
	case quotas && proj == 0:
		return Local{}, "", "", "", "", nil, fmt.Errorf("checkpoint %s: its domain has no quota project, so it is not kept", l.held.Name)
	case quotas:
		if err := jail.DomainQuota(cfg, proj, limit); err != nil {
			return Local{}, "", "", "", "", nil, err
		}
	default:
		proj = 0
	}
	if in.Jail.Cgroup != "" {
		thaw, err := freezeCgroup(in.Jail.Cgroup)
		if err != nil {
			return Local{}, "", "", "", "", nil, fmt.Errorf("freeze jail before keeping checkpoint %s: %w", l.held.Name, err)
		}
		defer thaw()
	}
	keepGID, err := in.keepGID()
	if err != nil {
		return Local{}, "", "", "", "", nil, err
	}
	dir := jail.LocalDir(cfg, keepGID)
	rec := jail.KeptRecord{GID: keepGID, Team: teamName, VM: in.ID, Name: l.held.Name, VCPUs: in.vcpus, MemMiB: in.memMiB}
	kept, err := l.held.KeepCopy(dir, proj, limit, rec)
	if err != nil {
		return Local{}, "", "", "", "", nil, err
	}
	entry := kept.Entry()
	out := Local{
		Dir:    filepath.Join(dir, entry),
		VCPUs:  in.vcpus,
		MemMiB: in.memMiB,
		Team:   keepGID,
		held:   kept,
	}
	return out, teamName, in.ID, l.held.Name, entry, onKept, nil
}

func freezeCgroup(cg string) (func(), error) {
	freezePath := filepath.Join(cg, "cgroup.freeze")
	if err := os.WriteFile(freezePath, []byte("1"), 0); err != nil {
		return nil, err
	}
	thaw := func() { _ = os.WriteFile(freezePath, []byte("0"), 0) }
	eventsPath := filepath.Join(cg, "cgroup.events")
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		b, err := os.ReadFile(eventsPath)
		if err == nil {
			for _, line := range strings.Split(string(b), "\n") {
				if f := strings.Fields(line); len(f) == 2 && f[0] == "frozen" && f[1] == "1" {
					return thaw, nil
				}
			}
		}
		time.Sleep(time.Millisecond)
	}
	thaw()
	return nil, errors.New("timed out waiting for cgroup to freeze")
}

// ErrDestroyed refuses a step on a VM Destroy has begun ending.
var ErrDestroyed = errors.New("the VM is destroyed")

// ErrBusy refuses a quota raise while the VM takes a checkpoint: the caller tries again later.
var ErrBusy = errors.New("the VM is taking a checkpoint")

// ErrCheckpointNoRoom skips a checkpoint whose memory and disk the VM's quota has no room for: nothing was written, the
// VM keeps running as it was, and its next checkpoint holds everything this one would have.
var ErrCheckpointNoRoom = errors.New("no room in the VM's disk quota for a checkpoint")

// RaiseDiskQuota moves the jailed VM's disk cap to bytes while the VM is alive: never once Destroy has begun, after
// which its jail's quota project may go to another VM. A VM taking a checkpoint answers ErrBusy at once, so a scan of
// every VM's quota waits on none.
func (in *Instance) RaiseDiskQuota(bytes int64) error {
	if !in.ckMu.TryLock() {
		return ErrBusy
	}
	defer in.ckMu.Unlock()
	if in.destroyed || in.Jail == nil {
		return ErrDestroyed
	}
	if err := in.Jail.RaiseDiskQuota(bytes); err != nil {
		return err
	}
	if in.iso != nil {
		in.iso.DiskQuota = bytes
	}
	return nil
}

// keepCheckpoints runs in Destroy, before the jail is wiped: once every process of the VM has exited, each local
// checkpoint moves to its domain's directory, onto the domain's project and under its limit; a fork's checkpoint goes
// with the jail. A checkpoint that cannot be kept is removed, never left outside the jail without a handle.
func (in *Instance) keepCheckpoints(exited bool, iso *Isolation) error {
	in.ckMu.Lock()
	defer in.ckMu.Unlock()
	in.destroyed = true
	var errs []error
	cfg := in.Jail.Config()
	var proj uint32
	var limit int64
	if iso != nil {
		proj, limit = iso.KeptProject, iso.KeptQuota
	}
	quotas := in.Jail.QuotaProject() != 0
	for _, h := range in.checkpoints {
		if h.ck.Path() == "" { // the caller removed it
			continue
		}
		if h.fork {
			h.ck.Close()
			continue
		}
		var err error
		switch {
		case !jail.ServableName(in.ID):
			err = fmt.Errorf("checkpoint %s: VM id %q is not one a restart adopts, so it is not kept", h.ck.Name, in.ID)
		case !exited:
			err = fmt.Errorf("checkpoint %s: a process of the VM is still running, so it is not kept", h.ck.Name)
		case quotas && proj == 0:
			err = fmt.Errorf("checkpoint %s: its domain has no quota project, so it is not kept", h.ck.Name)
		case quotas:
			err = jail.DomainQuota(cfg, proj, limit)
		}
		if err == nil {
			if !quotas {
				proj = 0
			}
			keepGID, kerr := in.keepGID()
			if kerr != nil {
				err = kerr
			} else {
				// The daemon's record of whose checkpoint it is, beside it: what a restarted daemon adopts it by.
				rec := jail.KeptRecord{GID: keepGID, Team: iso.TeamName, VM: in.ID, Name: h.ck.Name, VCPUs: in.vcpus,
					MemMiB: in.memMiB, From: in.Jail.HostPath(ckptPath(h.ck.Name, ""))}
				err = h.ck.Keep(jail.LocalDir(cfg, keepGID), proj, limit, rec)
			}
		}
		if err != nil {
			errs = append(errs, err, h.ck.Remove())
		}
	}
	in.checkpoints = nil
	return errors.Join(errs...)
}

// wakeDir resolves where a wake reads its checkpoint, and refuses a wake across trust domains: a jailed checkpoint wakes
// only jailed and in the domain its handle records, an unjailed one only unjailed. done releases the directory after
// the restore.
func wakeDir(l Local, o *RestoreOptions) (dir string, done func(), err error) {
	if l.held == nil && o.Isolation == nil {
		return l.Dir, func() {}, nil
	}
	if l.held == nil || o.Isolation == nil {
		return "", nil, errors.New("a jailed checkpoint wakes only in a jail, and a jail wakes only a jailed checkpoint")
	}
	if l.held.GID != o.Isolation.Team {
		return "", nil, fmt.Errorf("the checkpoint belongs to trust domain %d, not %d", l.held.GID, o.Isolation.Team)
	}
	f, p, err := l.held.Dup()
	if err != nil {
		return "", nil, err
	}
	// A kept checkpoint is the domain's own, read-only and charged to it once: its image is linked, not copied.
	o.linkImage = l.held.Kept()
	return p, func() { f.Close() }, nil
}

// jailRel is a path the VMM uses, made relative to its jail's root.
func jailRel(j *jail.Jail, vmmPath string) string {
	if strings.HasPrefix(vmmPath, j.Dir) {
		vmmPath = strings.TrimPrefix(vmmPath, j.Dir)
	}
	return strings.TrimPrefix(filepath.Clean("/"+vmmPath), "/")
}
