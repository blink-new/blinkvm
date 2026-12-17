package vm

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blink-new/blinkvm/host/internal/fc"
	"github.com/blink-new/blinkvm/host/internal/jail"
)

// Local is a checkpoint on this host's disk: the local state of architecture section 4.13. Its directory has the
// layout of a golden (vmstate, mem, rootfs.ext4, working-set.list and, if the image had one, zero-runs.list), so a
// wake is a restore from it. Nothing in it changes after Checkpoint returns.
type Local struct {
	Dir        string
	VCPUs      int
	MemMiB     int
	OwnedBytes int64 // pages the VM had written since its load: what the checkpoint wrote into its copy of the image
	Took       time.Duration
	// Paused is how long the VM was stopped: from the pause to the resume (keepRunning) or to the end. Steps holds the
	// time of each step: sync (the disk's dirty pages, before the pause), scan, memory, disk (while paused), and lists.
	Paused time.Duration
	Steps  map[string]time.Duration
	// Team is the trust domain of a jailed VM's checkpoint (0: unjailed). It wakes only in that domain.
	Team int
	// held is a jailed checkpoint's directory, which the daemon holds open: it starts in the VM's jail and moves to the
	// domain's directory when the VM is destroyed, so Dir names where it was written, and Path where it is.
	held *jail.Checkpoint
	// parentID is the ID of the jailed VM that created this checkpoint, written by the daemon so fan-out launches
	// reject a checkpoint taken from a different VM even within the same trust domain.
	parentID string
}

// Footprint reports the checkpoint's maximum size (logical) and starting allocated bytes, duplicating the held
// descriptor on jailed checkpoints so a concurrent close cannot invalidate the path mid-stat.
func (l Local) Footprint() (most, start int64, err error) {
	if l.held != nil {
		f, dir, err := l.held.Dup()
		if err != nil {
			return 0, 0, err
		}
		defer f.Close()
		return (&Golden{Dir: dir, VCPUs: l.VCPUs, MemMiB: l.MemMiB}).Footprint()
	}
	return (&Golden{Dir: l.Dir, VCPUs: l.VCPUs, MemMiB: l.MemMiB}).Footprint()
}

// Path is where the checkpoint is now: Dir, or for a jailed VM's checkpoint a path through the daemon's open
// directory ("" once it went with its VM's jail).
func (l Local) Path() string {
	if l.held != nil {
		return l.held.Path()
	}
	return l.Dir
}

// Entry returns the kept entry key for a jailed checkpoint ("" for unjailed or unkept checkpoints).
func (l Local) Entry() string {
	if l.held != nil {
		return l.held.Entry()
	}
	return ""
}

// Close lets go of a jailed VM's checkpoint without deleting it: what a daemon does to every handle when it ends, so the
// next one adopts the checkpoint. Unjailed checkpoints hold nothing to close.
func (l Local) Close() {
	if l.held != nil {
		l.held.Close()
	}
}

// DropDisk unlinks rootfs.ext4 from an unkept in-jail checkpoint once KeepLocal has durably published the checkpoint
// outside the jail (or when discarding a pending in-jail checkpoint), leaving mem and its lists intact as in.memSource
// so the jail's XFS project quota only needs room for the live disk plus one active checkpoint copy (k=1).
func (l *Local) DropDisk() error {
	if l == nil || l.held == nil {
		return nil
	}
	return l.held.UnlinkFile(rootfsName)
}

// Remove deletes the checkpoint. Removing a running jailed VM's latest checkpoint ends that VM's checkpoints: its next
// diff has nothing to build on, and fails.
func (l Local) Remove() error {
	if l.held != nil {
		return l.held.Remove()
	}
	return os.RemoveAll(l.Dir)
}

// ErrNotCheckpointable is returned for a VM loaded without dirty-page tracking (RestoreOptions.Checkpointable).
var ErrNotCheckpointable = errors.New("this VM was not loaded as checkpointable")

// Checkpoint writes the VM's local state to dir, which must not exist yet. It flushes the VM's disk while the VM still
// runs, then pauses it and, while paused, reflinks the memory file the VM was loaded from to dir/mem, merges the VMM's
// diff snapshot (only the pages written since the load) into it, and reflinks the VM's disk. It resumes the VM if
// keepRunning, and then writes the zero runs and working set that describe the new file. For a jailed VM only dir's
// last element is used: the checkpoint goes to ckpt/<that name> inside the VM's jail (checkpoint_jailed.go). It makes no call to the
// guest: quiescing the guest first, and Reconnect after a resume (the snapshot resets the VM's vsock), are the
// caller's. On any error dir is removed; an error before the resume leaves
// the VM paused, and an error after the diff snapshot also leaves it no longer checkpointable.
//
// Never take a full snapshot of a checkpointable VM: it clears the VMM's dirty-page record, so the next diff would
// miss pages. Handing memory back (free page reporting) is safe: the VMM discards only pages the guest freed, a freed
// page written again is dirty and goes into the next diff, and one not written again keeps the content the
// checkpoint's file held, which the guest does not read before writing. It only makes OwnedBytes count it as not
// owned, and the zero runs come from the file's data extents, not from the page-map scan.
func (in *Instance) Checkpoint(ctx context.Context, dir string, keepRunning bool) (Local, error) {
	return in.checkpoint(ctx, dir, keepRunning, false, false)
}

// CheckpointForFanout checkpoints a running VM for bare-metal fan-out children: it keeps the parent running and keeps
// the bare-metal working set (like Checkpoint with keepRunning=true), and marks a jailed checkpoint ephemeral so it
// stays sealed inside the parent jail's ckpt/ directory and is wiped with the parent instead of promoted to the
// domain's kept checkpoint store.
func (in *Instance) CheckpointForFanout(ctx context.Context, dir string) (Local, error) {
	return in.checkpoint(ctx, dir, true, false, true)
}

// CheckpointForFork checkpoints a VM that keeps running, for children restored from it at once (a fork), on a nested
// host: the checkpoint's working set holds every page the parent had in memory, so the engine's VMM maps them into each
// child, copying the written ones, before it runs (ForkWorkingSet). On a nested host each page a child faults in costs
// an exit through the outer hypervisor, and this cut a child re-reading 2.7 GiB of its parent's page cache from 17.7 s
// to 2.9 s (plus 2.0 s to wake). On bare metal faults are cheap and the copies cost more than they save (2.4 s against
// 3.1 s): there, use Checkpoint (or CheckpointForFanout for fan-out children wiped with their parent).
func (in *Instance) CheckpointForFork(ctx context.Context, dir string) (Local, error) {
	return in.checkpoint(ctx, dir, true, true, true)
}

// ForkWorkingSet says how a fork's checkpoint lists the parent's pages: "resident-written" (the default) lists every
// page the parent had in memory, the ones it wrote as written, so each child maps them and copies the written ones
// before it runs; "resident" lists them all as read. Measured on a nested host with 4 children re-reading 2.7 GiB of
// the parent's page cache: 17.7 s a child with the image's list alone, 9.8 s with "resident", 2.9 s with
// "resident-written" (and 2.0 s more to wake, copying), against 1.5 s in the parent.
var ForkWorkingSet = "resident-written"

func (in *Instance) checkpoint(ctx context.Context, dir string, keepRunning, fork, ephemeral bool) (Local, error) {
	t0 := time.Now()
	if !in.checkpointable {
		return Local{}, ErrNotCheckpointable
	}
	if in.Jail != nil {
		return in.checkpointJailed(ctx, filepath.Base(dir), keepRunning, fork, ephemeral)
	}
	if err := os.Mkdir(dir, 0o750); err != nil {
		return Local{}, err
	}
	fail := func(err error) (Local, error) {
		_ = os.RemoveAll(dir)
		return Local{}, err
	}
	steps := map[string]time.Duration{}
	step := func(name string, t time.Time) { steps[name] = time.Since(t) }
	// The VMM writes the disk through the host's page cache. A reflink first writes the source's dirty pages back, so
	// writing them back now, while the guest runs, keeps that out of the pause.
	t := time.Now()
	disk := filepath.Join(in.Dir, rootfsName)
	if err := syncFile(disk); err != nil {
		return fail(fmt.Errorf("flush the disk: %w", err))
	}
	step("sync", t)
	in.quietStalls(ctx)
	tp := time.Now()
	if err := in.Proc.Pause(ctx); err != nil {
		return fail(err)
	}
	in.setActiveWeight(false)
	t = time.Now()
	// The VMM maps the file it was loaded from for its whole life, so the scan finds every page written since the load:
	// what the checkpoint's file owns beyond the image, whatever checkpoints came between.
	resident, err := residentPages(in.Proc.Cmd.Process.Pid, in.mapped)
	if err != nil {
		return fail(fmt.Errorf("scan the written pages: %w", err))
	}
	written := writtenOf(resident)
	step("scan", t)
	t = time.Now()
	mem := filepath.Join(dir, memName)
	if err := Clone(in.memSource, mem); err != nil {
		return fail(err)
	}
	// The diff goes to a sparse file in memory while the VM is paused, and into dir/mem after the resume, so the
	// pause does not wait for the disk.
	diffPath := mem
	if CheckpointStaging != "" {
		st, err := os.Stat(in.memSource)
		if err != nil {
			return fail(err)
		}
		diffPath = filepath.Join(CheckpointStaging, "odr-ckpt-"+filepath.Base(dir)+"-"+strconv.FormatInt(time.Now().UnixNano(), 36))
		f, err := os.OpenFile(diffPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			err = f.Truncate(st.Size())
			_ = f.Close()
		}
		if err != nil {
			_ = os.Remove(diffPath)
			return fail(fmt.Errorf("staging file: %w", err))
		}
		defer os.Remove(diffPath)
	}
	// The guest's counter is read at the start of the snapshot: the time now is when the checkpoint stops its clock.
	if err := os.WriteFile(filepath.Join(dir, AdvanceClockFile), []byte(strconv.FormatInt(time.Now().UnixNano(), 10)), 0o644); err != nil {
		return fail(err)
	}
	if err := in.Proc.SnapshotWith(ctx, fc.SnapshotOptions{StatePath: filepath.Join(dir, stateName), MemPath: diffPath, Diff: true}); err != nil {
		return fail(fmt.Errorf("diff snapshot: %w", err))
	}
	step("memory", t)
	if VMMFeatures(in.vmmBinary())[FeatureVsockResetOnRestore] {
		if err := os.WriteFile(filepath.Join(dir, ResetOnRestoreFile), nil, 0o644); err != nil {
			return fail(err)
		}
	}
	// From here the VMM's dirty-page record starts at this checkpoint, so a failure leaves nothing a later diff can
	// build on: the VM is no longer checkpointable.
	failed := func(err error) (Local, error) {
		in.checkpointable = false
		return fail(err)
	}
	t = time.Now()
	if err := Clone(disk, filepath.Join(dir, rootfsName)); err != nil {
		return failed(err)
	}
	step("disk", t)
	src := in.memSource
	// The next checkpoint is a diff against this one.
	in.memSource = mem
	l := Local{Dir: dir, VCPUs: in.vcpus, MemMiB: in.memMiB, Steps: steps}
	if keepRunning {
		if err := in.Proc.Resume(ctx); err != nil {
			return failed(err)
		}
	}
	l.Paused = time.Since(tp)
	if diffPath != mem {
		t = time.Now()
		if err := copyData(diffPath, mem); err != nil {
			return failed(fmt.Errorf("write the diff: %w", err))
		}
		step("write", t)
	}
	t = time.Now()
	srcDir := filepath.Dir(src)
	// A VMM that maps the zero runs as anonymous memory (engine/vmm patch 0004) hides the guest's writes there from
	// the page-map scan, but the diff snapshot wrote them into the holes of dir/mem: take them from its data extents.
	inRuns, err := dataInRuns(mem, filepath.Join(srcDir, ZeroRunsFile))
	if err != nil {
		return failed(fmt.Errorf("written pages in the zero runs: %w", err))
	}
	written = unionSorted(written, inRuns)
	if err := writeZeroRuns(filepath.Join(srcDir, ZeroRunsFile), filepath.Join(dir, ZeroRunsFile), written); err != nil {
		return failed(err)
	}
	mode := CheckpointWorkingSet
	if fork {
		mode = ForkWorkingSet
		// Every page the parent had in memory; the pages it wrote inside the image's zero runs are anonymous and
		// missing from the scan, but written ones are in written.
		for _, off := range written {
			resident[off] = true
		}
	} else {
		resident = nil
	}
	if err := mergeWorkingSetWith(filepath.Join(srcDir, WorkingSetName), filepath.Join(dir, WorkingSetName), written, resident, mode); err != nil {
		return failed(err)
	}
	if in.volumeSlots > 0 {
		if err := WriteVolumeLayout(dir); err != nil {
			return failed(fmt.Errorf("write checkpoint volume layout: %w", err))
		}
	}
	if len(in.checkpointVolumes) > 0 {
		vb, err := json.Marshal(in.checkpointVolumes)
		if err != nil {
			return failed(fmt.Errorf("marshal checkpoint volumes: %w", err))
		}
		if err := os.WriteFile(filepath.Join(dir, CheckpointVolumesFile), vb, 0o600); err != nil {
			return failed(fmt.Errorf("write checkpoint volumes: %w", err))
		}
	}
	step("lists", t)
	l.OwnedBytes = int64(len(written)) * 4096
	l.Took = time.Since(t0)
	return l, nil
}

// CheckpointStaging is a memory file system (tmpfs) where Checkpoint stages the diff while the VM is paused, costing
// the host memory equal to what the VM owns until the resume; "" writes it straight to the checkpoint's file.
var CheckpointStaging = "/dev/shm"

// copyData writes every data extent of the sparse file src into dst at the same offsets.
func copyData(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	buf := make([]byte, 1<<20)
	fd := int(in.Fd())
	for off := int64(0); ; {
		d, err := unix.Seek(fd, off, unix.SEEK_DATA)
		if errors.Is(err, unix.ENXIO) {
			break
		}
		if err != nil {
			_ = out.Close()
			return err
		}
		h, err := unix.Seek(fd, d, unix.SEEK_HOLE)
		if err != nil {
			_ = out.Close()
			return err
		}
		for p := d; p < h; {
			n, err := in.ReadAt(buf[:min(int64(len(buf)), h-p)], p)
			if n > 0 {
				if _, werr := out.WriteAt(buf[:n], p); werr != nil {
					_ = out.Close()
					return werr
				}
				p += int64(n)
			}
			if err != nil && n == 0 {
				_ = out.Close()
				return err
			}
		}
		off = h
	}
	return out.Close()
}

// syncFile writes a file's dirty pages back to its disk.
func syncFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return unix.Fdatasync(int(f.Fd()))
}

// Wake restores a local checkpoint into a new VM. The working set is read ahead from disk first, and the VM is loaded
// checkpointable again, so its next checkpoint holds only what it writes after this wake. o.Golden is ignored. A
// jailed VM's checkpoint wakes only jailed, in the same trust domain (o.Isolation.Team); on a shared host use
// SharedHost.Launch with From, which gives the VM its own slot, jail and cgroup.
func Wake(ctx context.Context, l Local, o RestoreOptions) (*Instance, error) {
	dir, done, err := wakeDir(l, &o)
	if err != nil {
		if o.onRelease != nil {
			o.onRelease()
		}
		return nil, err
	}
	defer done()
	t := time.Now()
	// A jailed VM's working set is read by its own VMM, inside its cgroup, while it is paused (snapshotio_linux.go):
	// never by the daemon, whose reads no cap counts.
	if o.Isolation == nil {
		readAhead(filepath.Join(dir, memName), filepath.Join(dir, WorkingSetName))
	}
	took := time.Since(t)
	o.Golden = &Golden{Dir: dir, VCPUs: l.VCPUs, MemMiB: l.MemMiB}
	o.fromCheckpoint = true
	if !o.noCheckpoint {
		o.Checkpointable = true
	}
	in, err := Restore(ctx, o)
	if in != nil {
		if _, ok := in.Timings["readahead"]; !ok {
			in.Timings["readahead"] = took
		}
	}
	return in, err
}

// WakePaused is Wake without resuming the guest VM so callers can flush wake markers before Instance.Resume runs.
// Unlike Wake, it preserves o.Checkpointable as supplied by the caller.
func WakePaused(ctx context.Context, l Local, o RestoreOptions) (*Instance, error) {
	dir, done, err := wakeDir(l, &o)
	if err != nil {
		if o.onRelease != nil {
			o.onRelease()
		}
		return nil, err
	}
	defer done()
	t := time.Now()
	if o.Isolation == nil {
		readAhead(filepath.Join(dir, memName), filepath.Join(dir, WorkingSetName))
	}
	took := time.Since(t)
	o.Golden = &Golden{Dir: dir, VCPUs: l.VCPUs, MemMiB: l.MemMiB}
	o.fromCheckpoint = true
	o.Paused = true
	in, err := Restore(ctx, o)
	if in != nil {
		if _, ok := in.Timings["readahead"]; !ok {
			in.Timings["readahead"] = took
		}
	}
	return in, err
}

// writtenPages returns the file offsets of the pages the VM no longer shares with its memory file: the pages it
// wrote. It scans the VMM's page map over its mappings of that file.
func writtenPages(pid int, memFile string) ([]uint64, error) {
	pages, err := residentPages(pid, memFile)
	if err != nil {
		return nil, err
	}
	return writtenOf(pages), nil
}

// writtenOf returns the written pages of a resident set, sorted.
func writtenOf(pages map[uint64]bool) []uint64 {
	var out []uint64
	for off, w := range pages {
		if w {
			out = append(out, off)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// residentPages maps the file offset of every page the VMM has in its mappings of memFile to whether the VM wrote it.
func residentPages(pid int, memFile string) (map[uint64]bool, error) {
	path, err := filepath.EvalSymlinks(memFile)
	if err != nil {
		return nil, err
	}
	maps, err := os.Open(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return nil, err
	}
	defer maps.Close()
	vmas, err := fileMappings(maps, path)
	if err != nil {
		return nil, err
	}
	pm, err := os.Open(fmt.Sprintf("/proc/%d/pagemap", pid))
	if err != nil {
		return nil, err
	}
	defer pm.Close()
	return touchedPages(pm, vmas)
}

// readRuns reads a zero-runs list as [start, end) file ranges. No file: no runs.
func readRuns(list string) ([][2]uint64, error) {
	f, err := os.Open(list)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var runs [][2]uint64
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 0 {
			continue
		}
		if len(fields) != 2 {
			return nil, fmt.Errorf("%s: bad line %q", list, sc.Text())
		}
		off, err1 := strconv.ParseUint(fields[0], 16, 64)
		n, err2 := strconv.ParseUint(fields[1], 16, 64)
		if err1 != nil || err2 != nil {
			return nil, fmt.Errorf("%s: bad line %q", list, sc.Text())
		}
		runs = append(runs, [2]uint64{off, off + n})
	}
	return runs, sc.Err()
}

// writeZeroRuns writes to dst the runs of src minus every written page (a written page holds data now). No src: no dst.
func writeZeroRuns(src, dst string, written []uint64) error {
	if _, err := os.Stat(src); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	runs, err := readRuns(src)
	if err != nil {
		return err
	}
	var sb strings.Builder
	for _, run := range runs {
		for _, r := range subtractPages(run[0], run[1], written) {
			fmt.Fprintf(&sb, "%x %x\n", r[0], r[1]-r[0])
		}
	}
	return os.WriteFile(dst, []byte(sb.String()), 0o644)
}

// dataInRuns returns the pages of file, inside the runs list names, that hold data: the image file has holes there,
// so a page with data was written since. A file system without SEEK_DATA reports every page as data, which only
// shrinks the runs.
func dataInRuns(file, list string) ([]uint64, error) {
	runs, err := readRuns(list)
	if err != nil || len(runs) == 0 {
		return nil, err
	}
	fd, err := unix.Open(file, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	var out []uint64
	for _, r := range runs {
		for cur := r[0]; cur < r[1]; {
			d, err := unix.Seek(fd, int64(cur), unix.SEEK_DATA)
			if errors.Is(err, unix.ENXIO) {
				break
			}
			if err != nil {
				return nil, err
			}
			if uint64(d) >= r[1] {
				break
			}
			h, err := unix.Seek(fd, d, unix.SEEK_HOLE)
			if err != nil {
				return nil, err
			}
			end := min(uint64(h), r[1])
			for p := uint64(d) &^ 4095; p < end; p += 4096 {
				out = append(out, p)
			}
			cur = end
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

// unionSorted merges two sorted page lists without duplicates.
func unionSorted(a, b []uint64) []uint64 {
	out := make([]uint64, 0, len(a)+len(b))
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		switch {
		case j == len(b) || (i < len(a) && a[i] < b[j]):
			out = append(out, a[i])
			i++
		case i == len(a) || b[j] < a[i]:
			out = append(out, b[j])
			j++
		default:
			out = append(out, a[i])
			i, j = i+1, j+1
		}
	}
	return out
}

// subtractPages splits [lo, hi) around the written pages inside it (written is sorted).
func subtractPages(lo, hi uint64, written []uint64) [][2]uint64 {
	var out [][2]uint64
	i := sort.Search(len(written), func(i int) bool { return written[i] >= lo })
	cur := lo
	for ; i < len(written) && written[i] < hi; i++ {
		if written[i] > cur {
			out = append(out, [2]uint64{cur, written[i]})
		}
		cur = written[i] + 4096
	}
	if cur < hi {
		out = append(out, [2]uint64{cur, hi})
	}
	return out
}

// CheckpointWorkingSet says which pages a checkpoint's working-set.list holds besides the image's own list: "base"
// adds none, "read" adds every page the VM wrote as R, "written" adds them as W. Measured on a nested host with NVMe
// (416 MiB written), "base" wakes fastest with either VMM: 145 ms from disk with the patched one, against 446 ms for
// "read" and 506 ms for "written", whose pre-population copies every written page before the guest runs. The other
// two stay for odr-hostd localbench.
var CheckpointWorkingSet = "base"

// mergeWorkingSet writes to dst the image's working set, with the written pages added as CheckpointWorkingSet says.
func mergeWorkingSet(src, dst string, written []uint64) error {
	return mergeWorkingSetWith(src, dst, written, nil, CheckpointWorkingSet)
}

// mergeWorkingSetWith is mergeWorkingSet for a given mode; "resident" and "resident-written" also list the resident
// pages (a fork's checkpoint).
func mergeWorkingSetWith(src, dst string, written []uint64, resident map[uint64]bool, mode string) error {
	pages := map[uint64]bool{}
	if b, err := os.ReadFile(src); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) != 2 {
				continue
			}
			off, err := strconv.ParseUint(f[1], 16, 64)
			if err != nil {
				continue
			}
			pages[off] = pages[off] || f[0] == "W"
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, off := range written {
		switch mode {
		case "written":
			pages[off] = true
		case "read":
			if _, ok := pages[off]; !ok {
				pages[off] = false
			}
		}
	}
	for off, w := range resident {
		pages[off] = pages[off] || (w && mode == "resident-written")
	}
	_, _, err := writeWorkingSet(dst, pages)
	return err
}

// WakeReadAhead says how Wake reads the checkpoint's working set before the load: "parallel" reads its coalesced
// ranges with 16 readers and waits for them, so the VMM's pre-population and the guest's first touches find them in
// the page cache; "advise" only asks the kernel to start reading (FADV_WILLNEED). A measurement knob until the wake
// measurements pick one.
var WakeReadAhead = "parallel"

// readAhead brings the working set's pages of the memory file into the page cache, in ranges coalesced across gaps of
// up to 16 pages.
func readAhead(memFile, list string) {
	b, err := os.ReadFile(list)
	if err != nil {
		return
	}
	var offs []uint64
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 {
			if off, err := strconv.ParseUint(f[1], 16, 64); err == nil {
				offs = append(offs, off)
			}
		}
	}
	sort.Slice(offs, func(i, j int) bool { return offs[i] < offs[j] })
	var ranges [][2]int64
	for i := 0; i < len(offs); {
		j := i + 1
		for j < len(offs) && offs[j] <= offs[j-1]+4096*16 {
			j++
		}
		ranges = append(ranges, [2]int64{int64(offs[i]), int64(offs[j-1] + 4096)})
		i = j
	}
	f, err := os.Open(memFile)
	if err != nil {
		return
	}
	defer f.Close()
	if WakeReadAhead != "parallel" {
		for _, r := range ranges {
			_ = unix.Fadvise(int(f.Fd()), r[0], r[1]-r[0], unix.FADV_WILLNEED)
		}
		return
	}
	work := make(chan [2]int64, len(ranges))
	for _, r := range ranges {
		work <- r
	}
	close(work)
	var wg sync.WaitGroup
	for w := 0; w < 16; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 1<<20)
			for r := range work {
				for p := r[0]; p < r[1]; {
					n, err := f.ReadAt(buf[:min(int64(len(buf)), r[1]-p)], p)
					if n <= 0 || err != nil && n == 0 {
						break
					}
					p += int64(n)
				}
			}
		}()
	}
	wg.Wait()
}

// vmmBinary is the VMM the VM runs: its jail's, or for an unjailed VM the first firecracker on the path, as fc.Start
// starts it.
func (in *Instance) vmmBinary() string {
	if in.Jail != nil && in.Jail.Config().VMM != "" {
		return in.Jail.Config().VMM
	}
	return "firecracker"
}
