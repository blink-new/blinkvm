//go:build linux

package vm

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/blink-new/blinkvm/host/internal/jail"
)

const (
	// DefaultWarmMemCacheBytes caps how much of a private-copy ready clone's snapshot memory file is read into the
	// host's clean page cache during refill when no larger golden warm budget is requested.
	DefaultWarmMemCacheBytes int64 = 64 << 20

	// DefaultGoldenWarmMaxBytes caps host-daemon page-cache warming of a shared single-team golden's mem file.
	// Always further bounded by (MemAvailable - WarmMinFreeMemBytes) / 2 so warming never pressures host RAM.
	DefaultGoldenWarmMaxBytes int64 = 1024 << 20

	// DefaultWorkingSetMaxBytes caps the learned post-create working set persisted to golden/working-set.list.
	DefaultWorkingSetMaxBytes int64 = 512 << 20

	// MaxWakePrepopulateBytes caps synchronous KVM_PRE_FAULT_MEMORY prepopulation on raised StateLocal wakes (32 MiB =
	// 8,192 pages, always further bounded by the 2 GiB MemAvailable floor). Resident pages cost 0 disk I/O and are
	// always included up to this cap; cold (non-resident) pages are further capped to MaxNVMeWakeColdPages /
	// MaxEBSWakeColdPages so LoadSnapshot returns fast while remaining #1852 hot pages prefetch asynchronously.
	MaxWakePrepopulateBytes int64 = 32 << 20

	// MaxNVMeWakeColdPages bounds non-resident (cold disk) pages pre-populated synchronously inside LoadSnapshot on
	// NVMe-backed hosts (8 MiB = 2,048 pages: kernel, vsock, blink-guest wake path) so LoadSnapshot never stalls on
	// single-threaded QD=1 faults for 32+ MiB of cold app/preview pages; remaining working-set pages are prefetched
	// asynchronously at deep NVMe queue depth via FADV_WILLNEED and demand-paged lazily.
	MaxNVMeWakeColdPages int = 2048

	// MaxEBSWakeColdPages bounds non-resident (cold disk) pages pre-populated on EBS-backed hosts (4 MiB = 1,024 pages)
	// so EBS gp3 wakes pre-fault hot guest kernel/vsock/agent pages without regressing LoadSnapshot latency (#1343).
	// Pages already resident in host page cache cost 0 disk I/O and are always included up to MaxWakePrepopulateBytes.
	MaxEBSWakeColdPages int = 1024

	// WarmMinFreeMemBytes is the hard MemAvailable floor (2 GiB) below which the host page-cache warmer refuses to
	// read additional pages, ensuring clean page-cache warming never pushes the host toward memory pressure.
	WarmMinFreeMemBytes int64 = 2 << 30

	// DefaultWarmMaxBytesPerSec caps actual disk ReadAt throughput of host-side page-cache warming (64 MiB/s) so
	// background warming never starves guest VMs on gp3 or NVMe volumes. Resident pages skipped via mincore pay 0.
	DefaultWarmMaxBytesPerSec int64 = 64 << 20

	maxWakeSpanUpdates       int32         = 12
	maxTrafficLearnBoxes     int32         = 2    // real sandboxes per single-team golden allowed to expand working-set.list past the initial /health probe
	maxWritePrepopulatePages int           = 2048 // 8 MiB cap on W (CoW) entries in persisted golden working-set.list
	minWakeIdle              time.Duration = 5 * time.Second
	warmPageSize             int64         = 4096
	warmMaxGap               int64         = 2 * warmPageSize
	warmBufSize              int           = 1 << 20
	warmRAMCheckInterval     int64         = 4 << 20
	highWindowBytes          int64         = 256 << 20
)

// memAvailableBytesFn reads host MemAvailable in bytes; tests override it to verify the 2 GiB RAM guard.
var memAvailableBytesFn = hostMemAvailableBytes

// warmMaxBytesPerSec bounds host-side page-cache warm disk reads (bytes/sec; <= 0 disables pacing in unit tests).
var warmMaxBytesPerSec = DefaultWarmMaxBytesPerSec

// warmGoldenSem serializes host-side page-cache warming to at most 1 active warm host-wide so concurrent creates or
// startup loads never pile up unbounded disk reads.
var warmGoldenSem = make(chan struct{}, 1)

// warmPacer rate-limits actual disk ReadAt bytes while imposing zero delay on pages already resident in page cache.
type warmPacer struct {
	rate  int64
	start time.Time
	bytes int64
}

func (p *warmPacer) wait(ctx context.Context, n int64) error {
	if p == nil || p.rate <= 0 || n <= 0 {
		return nil
	}
	if p.start.IsZero() {
		p.start = time.Now()
	}
	p.bytes += n
	want := time.Duration(float64(p.bytes) / float64(p.rate) * float64(time.Second))
	if sleep := want - time.Since(p.start); sleep > time.Millisecond {
		t := time.NewTimer(sleep)
		defer t.Stop()
		select {
		case <-t.C:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

// boundedWorkingSetBytes reads at most maxPages non-empty lines from wsPath, returning the serialized prefix and
// whether the file was truncated. Returns (nil, false, nil) if wsPath does not exist or has no entries.
func boundedWorkingSetBytes(wsPath string, maxPages int) ([]byte, bool, error) {
	if maxPages <= 0 {
		return nil, false, nil
	}
	f, err := os.Open(wsPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	defer f.Close()
	var buf bytes.Buffer
	count := 0
	truncated := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}
		if count >= maxPages {
			truncated = true
			break
		}
		buf.WriteString(line)
		buf.WriteByte('\n')
		count++
	}
	if err := sc.Err(); err != nil {
		return nil, false, err
	}
	if count == 0 {
		return nil, false, nil
	}
	return buf.Bytes(), truncated, nil
}

// placeBoundedWorkingSet places wsPath into j's image/working-set.list for KVM_PRE_FAULT_MEMORY prepopulation while
// enforcing the 2 GiB MemAvailable guard: returns (false, nil) when MemAvailable <= 2 GiB, places wsPath directly when
// its page count fits within warmMemBudget(DefaultWorkingSetMaxBytes), or writes a bounded prefix directly inside the
// jail via j.PlaceBytes (never reflinking across filesystems from /tmp).
func placeBoundedWorkingSet(j *jail.Jail, wsPath string, how jail.How) (bool, error) {
	budget := warmMemBudget(DefaultWorkingSetMaxBytes)
	maxPages := int(budget / warmPageSize)
	if maxPages <= 0 {
		return false, nil
	}
	data, truncated, err := boundedWorkingSetBytes(wsPath, maxPages)
	if err != nil || len(data) == 0 {
		return false, err
	}
	if !truncated {
		_, err := j.Place(wsPath, "image/"+WorkingSetName, how)
		return err == nil, err
	}
	_, err = j.PlaceBytes("image/"+WorkingSetName, data)
	return err == nil, err
}

// selectWakeWorkingSetBytes selects up to maxPages entries from wsPath for a waking checkpoint's KVM_PRE_FAULT_MEMORY
// prepopulation. Already-resident pages in memPath (checked via mincore with zero disk I/O) are always prioritized up
// to maxPages; cold (non-resident) pages are capped at maxColdPages (full maxPages on local NVMe, MaxEBSWakeColdPages
// on EBS gp3). Selected entries are emitted in ascending file-offset order so KVM_PRE_FAULT_MEMORY coalesces ranges.
func selectWakeWorkingSetBytes(wsPath, memPath string, maxPages, maxColdPages int) (data []byte, trimmed bool, err error) {
	if maxPages <= 0 {
		return nil, true, nil
	}
	raw, err := os.ReadFile(wsPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	type wsEntry struct {
		off  int64
		w    bool
		line string
	}
	var entries []wsEntry
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		off, perr := strconv.ParseUint(strings.TrimPrefix(fields[1], "0x"), 16, 63)
		if perr != nil || off%uint64(warmPageSize) != 0 {
			continue
		}
		entries = append(entries, wsEntry{off: int64(off), w: fields[0] == "W", line: fields[0] + " " + fields[1]})
	}
	if len(entries) == 0 {
		return nil, false, nil
	}
	// Fast path: when cold budget covers the entire list, no mincore scan needed.
	if len(entries) <= maxPages && maxColdPages >= len(entries) {
		return raw, false, nil
	}

	var res *residencyMap
	if memPath != "" {
		if mf, merr := os.Open(memPath); merr == nil {
			if st, serr := mf.Stat(); serr == nil && st.Size() > 0 {
				res = newResidencyMap(mf, st.Size())
			}
			_ = mf.Close()
		}
	}
	defer res.close()

	var hotWrite, hotRead, coldWrite, coldRead []wsEntry
	for _, e := range entries {
		if res != nil && res.pageResident(e.off) {
			if e.w {
				hotWrite = append(hotWrite, e)
			} else {
				hotRead = append(hotRead, e)
			}
		} else if e.w {
			coldWrite = append(coldWrite, e)
		} else {
			coldRead = append(coldRead, e)
		}
	}

	picked := make([]wsEntry, 0, min(len(entries), maxPages))
	// Prioritize resident writable wake-critical pages (W: blink-guest heap/stacks, vsock rings, kernel slab) first.
	if len(hotWrite) <= maxPages {
		picked = append(picked, hotWrite...)
	} else {
		trimmed = true
		lowW := maxPages / 2
		highW := maxPages - lowW
		picked = append(picked, hotWrite[:lowW]...)
		picked = append(picked, hotWrite[len(hotWrite)-highW:]...)
	}
	// Fill remaining resident budget from hotRead; when truncated (e.g. 64 MiB resident, 32 MiB KVM_PRE_FAULT_MEMORY
	// cap), split 50% low-GPA (guest kernel/vsock) + 50% high-GPA (blink-guest text/Go runtime).
	if rem := maxPages - len(picked); rem > 0 && len(hotRead) > 0 {
		if len(hotRead) <= rem {
			picked = append(picked, hotRead...)
		} else {
			trimmed = true
			lowR := rem / 2
			highR := rem - lowR
			picked = append(picked, hotRead[:lowR]...)
			picked = append(picked, hotRead[len(hotRead)-highR:]...)
		}
	} else if len(hotRead) > 0 {
		trimmed = true
	}
	coldLimit := maxColdPages
	if coldLimit < 0 {
		coldLimit = 0
	}
	coldPicked := 0
	// Prioritize writable wake-critical cold pages (W: blink-guest heap/stacks, vsock rings, kernel slab) before
	// read-only pages when capping synchronous cold prepopulation; remaining pages stay lazy-loaded + async-prefetched.
	for _, bucket := range [][]wsEntry{coldWrite, coldRead} {
		for _, e := range bucket {
			if len(picked) >= maxPages || coldPicked >= coldLimit {
				trimmed = true
				break
			}
			picked = append(picked, e)
			coldPicked++
		}
	}
	if len(picked) == 0 {
		return nil, trimmed, nil
	}
	sort.Slice(picked, func(i, j int) bool { return picked[i].off < picked[j].off })
	var buf bytes.Buffer
	buf.Grow(len(picked) * 16)
	for _, e := range picked {
		buf.WriteString(e.line)
		buf.WriteByte('\n')
	}
	return buf.Bytes(), trimmed, nil
}

// placeBoundedWakeWorkingSet places a checkpoint's working-set.list for synchronous KVM_PRE_FAULT_MEMORY prepopulation
// on a raised wake inside the 2 GiB MemAvailable guard: all resident pages up to budget plus cold pages up to
// MaxNVMeWakeColdPages (8 MiB on local NVMe) or MaxEBSWakeColdPages (4 MiB on EBS). Remaining working-set pages stay
// lazy-loaded and are prefetched asynchronously in the background via startJailedWakeReadAheadAsync.
func placeBoundedWakeWorkingSet(j *jail.Jail, wsPath, memPath string, how jail.How, isEBS bool) (placed bool, trimmed bool, err error) {
	budget := warmMemBudget(MaxWakePrepopulateBytes)
	maxPages := int(budget / warmPageSize)
	if maxPages <= 0 {
		return false, true, nil
	}
	maxCold := MaxNVMeWakeColdPages
	if isEBS {
		maxCold = MaxEBSWakeColdPages
	}
	if maxCold > maxPages {
		maxCold = maxPages
	}
	data, trimmed, err := selectWakeWorkingSetBytes(wsPath, memPath, maxPages, maxCold)
	if err != nil || len(data) == 0 {
		return false, trimmed, err
	}
	if !trimmed {
		_, err = j.Place(wsPath, "image/"+WorkingSetName, how)
		return err == nil, false, err
	}
	_, err = j.PlaceBytes("image/"+WorkingSetName, data)
	return err == nil, true, err
}

func hostMemAvailableBytes() int64 {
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
					return kb << 10
				}
			}
			break
		}
	}
	return 0
}

// warmMemBudget caps requested page-cache warm bytes so the warmer never consumes more than half of the host's
// MemAvailable headroom above WarmMinFreeMemBytes (2 GiB), and warms 0 bytes whenever MemAvailable <= 2 GiB.
func warmMemBudget(requested int64) int64 {
	if requested <= 0 {
		return 0
	}
	avail := memAvailableBytesFn()
	if avail <= 0 {
		// /proc/meminfo unavailable: keep conservative legacy cap.
		return min(requested, DefaultWarmMemCacheBytes)
	}
	if avail <= WarmMinFreeMemBytes {
		return 0
	}
	headroom := (avail - WarmMinFreeMemBytes) / 2
	if requested > headroom {
		return headroom
	}
	return requested
}

func hostRAMBelowFloor() bool {
	avail := memAvailableBytesFn()
	return avail > 0 && avail <= WarmMinFreeMemBytes
}

// warmStats reports bytes actively read from disk vs bytes already resident in Linux page cache (skipped via mincore).
type warmStats struct {
	readBytes     int64
	residentBytes int64
}

// residencyMap wraps a read-only private mmap of a snapshot memory file for zero-I/O mincore residency checks.
type residencyMap struct {
	data       []byte
	vec        []byte
	chunkStart int64
	chunkEnd   int64
	chunkVec   []byte
}

const mincoreChunkBytes int64 = 16 << 20 // 16 MiB = 4,096 pages = 4 KiB vector per mincore syscall

func newResidencyMap(f *os.File, size int64) *residencyMap {
	if size <= 0 {
		return nil
	}
	data, err := unix.Mmap(int(f.Fd()), 0, int(size), unix.PROT_READ, unix.MAP_PRIVATE)
	if err != nil {
		return nil
	}
	return &residencyMap{data: data, chunkStart: -1}
}

func (m *residencyMap) close() {
	if m != nil && len(m.data) > 0 {
		_ = unix.Munmap(m.data)
		m.data = nil
	}
}

// pageResident reports whether the 4 KiB page at off is already resident in host page cache, batching mincore into
// 16 MiB chunks so scanning a sorted working-set list issues a few dozen syscalls instead of one per entry.
func (m *residencyMap) pageResident(off int64) bool {
	if m == nil || off < 0 || off+warmPageSize > int64(len(m.data)) {
		return false
	}
	aligned := off &^ (warmPageSize - 1)
	if aligned < m.chunkStart || aligned >= m.chunkEnd {
		start := (aligned / mincoreChunkBytes) * mincoreChunkBytes
		end := min(start+mincoreChunkBytes, int64(len(m.data)))
		spanLen := end - start
		pages := int((spanLen + warmPageSize - 1) / warmPageSize)
		if pages <= 0 {
			return false
		}
		if cap(m.chunkVec) < pages {
			m.chunkVec = make([]byte, pages)
		} else {
			m.chunkVec = m.chunkVec[:pages]
		}
		addr := uintptr(unsafe.Pointer(&m.data[start]))
		_, _, errno := unix.Syscall(unix.SYS_MINCORE, addr, uintptr(spanLen), uintptr(unsafe.Pointer(&m.chunkVec[0])))
		if errno != 0 {
			m.chunkStart, m.chunkEnd = -1, 0
			return false
		}
		m.chunkStart, m.chunkEnd = start, start+int64(pages)*warmPageSize
	}
	idx := int((aligned - m.chunkStart) / warmPageSize)
	return idx >= 0 && idx < len(m.chunkVec) && m.chunkVec[idx]&1 != 0
}

// allResident reports whether every 4 KiB page overlapping [off, off+length) is already resident in host page cache.
func (m *residencyMap) allResident(off, length int64) bool {
	if m == nil || length <= 0 || off < 0 || off+length > int64(len(m.data)) {
		return false
	}
	alignedOff := off &^ (warmPageSize - 1)
	end := off + length
	spanLen := end - alignedOff
	pages := int((spanLen + warmPageSize - 1) / warmPageSize)
	if pages <= 0 {
		return false
	}
	if cap(m.vec) < pages {
		m.vec = make([]byte, pages)
	} else {
		m.vec = m.vec[:pages]
	}
	addr := uintptr(unsafe.Pointer(&m.data[alignedOff]))
	_, _, errno := unix.Syscall(unix.SYS_MINCORE, addr, uintptr(spanLen), uintptr(unsafe.Pointer(&m.vec[0])))
	if errno != 0 {
		return false
	}
	for _, b := range m.vec {
		if b&1 == 0 {
			return false
		}
	}
	return true
}

// openMemSource opens the clone's snapshot memory file read-only through its jail when jailed, or directly when
// unjailed. Descriptor-only open through Jail.OpenFile refuses symlinks and anything outside the jail.
func (in *Instance) openMemSource() (*os.File, error) {
	if in.Jail != nil {
		return in.Jail.OpenFile(in.memSource)
	}
	return os.Open(in.memSource)
}

// CapturePreWake snapshots the ready clone's resident pages right after it is paused in the ready pool so the first
// post-resume wake of its golden can prioritize newly faulted pages in WarmMemCache.
func (in *Instance) CapturePreWake() {
	if in == nil || in.golden == nil || in.golden.wake == nil || in.mapped == "" || in.Proc == nil || in.Proc.Cmd == nil || in.Proc.Cmd.Process == nil {
		return
	}
	in.preWakeAt.Store(time.Now().UnixNano())
	if in.golden.wake.updates.Load() >= maxWakeSpanUpdates {
		return
	}
	pages, err := residentPages(in.Proc.Cmd.Process.Pid, in.mapped)
	if err != nil || len(pages) == 0 {
		return
	}
	set := make(map[uint64]struct{}, len(pages))
	for off := range pages {
		set[off] = struct{}{}
	}
	in.preWake.Store(&set)
}

// ClearPreWake releases any pre-wake resident page snapshot held on the instance.
func (in *Instance) ClearPreWake() {
	if in != nil {
		in.preWake.Store(nil)
	}
}

// WarmGoldenMem reads up to maxBytes (further bounded by the 2 GiB MemAvailable floor, host-wide concurrency 1, and
// warmMaxBytesPerSec disk read rate) of an opt-in shared single-team golden's mem file into the host's clean page
// cache. Pages already resident in page cache are skipped via mincore with zero disk I/O or pacing delay. Concurrent
// warms of the same golden deduplicate automatically.
func WarmGoldenMem(ctx context.Context, g *Golden, maxBytes int64) (int64, error) {
	if g == nil || g.Dir == "" || maxBytes <= 0 || g.IsRetired() {
		return 0, nil
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	g.InitWake()
	if !g.wake.warming.CompareAndSwap(false, true) {
		return 0, nil
	}
	defer g.wake.warming.Store(false)

	select {
	case warmGoldenSem <- struct{}{}:
		defer func() { <-warmGoldenSem }()
	case <-ctx.Done():
		return 0, ctx.Err()
	}
	if g.IsRetired() {
		return 0, nil
	}

	budget := warmMemBudget(maxBytes)
	if budget <= 0 {
		return 0, nil
	}
	f, err := os.Open(filepath.Join(g.Dir, memName))
	if err != nil {
		return 0, err
	}
	defer f.Close()
	stats, err := warmFile(ctx, f, g, budget, true)
	return stats.readBytes + stats.residentBytes, err
}

// WarmMemCache reads up to maxBytes (bounded by the 2 GiB MemAvailable floor, host-wide concurrency 1, and
// warmMaxBytesPerSec) of the clone's snapshot memory file into the host's clean page cache (reclaimable under
// MemAvailable). Only clones that actually hard-linked an opt-in shared golden (in.linkedGolden) warm the shared golden
// inode; every private-copy clone warms its own private image/base.mem capped at DefaultWarmMemCacheBytes.
func (in *Instance) WarmMemCache(ctx context.Context, maxBytes int64) (int64, error) {
	if in == nil || maxBytes <= 0 {
		return 0, nil
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if in.linkedGolden && in.golden != nil && in.golden.wake != nil && in.golden.wake.domainGID.Load() > 0 && in.golden.Dir != "" {
		return WarmGoldenMem(ctx, in.golden, maxBytes)
	}
	if in.memSource == "" {
		return 0, nil
	}
	if maxBytes > DefaultWarmMemCacheBytes {
		maxBytes = DefaultWarmMemCacheBytes
	}
	select {
	case warmGoldenSem <- struct{}{}:
		defer func() { <-warmGoldenSem }()
	case <-ctx.Done():
		return 0, ctx.Err()
	}
	budget := warmMemBudget(maxBytes)
	if budget <= 0 {
		return 0, nil
	}
	f, err := in.openMemSource()
	if err != nil {
		return 0, err
	}
	defer f.Close()
	stats, err := warmFile(ctx, f, in.golden, budget, false)
	return stats.readBytes + stats.residentBytes, err
}

// warmFile warms f into clean host page cache up to budget bytes, skipping pages already resident via mincore and
// aborting immediately if MemAvailable drops to or below WarmMinFreeMemBytes. Priority spans (learned wake spans or
// persisted working-set.list) run first; when fillRemaining is true (shared golden warm), any remaining budget warms
// remaining non-zero data extents of the memory file.
func warmFile(ctx context.Context, f *os.File, g *Golden, budget int64, fillRemaining bool) (warmStats, error) {
	var total warmStats
	if budget <= 0 {
		return total, nil
	}
	st, err := f.Stat()
	if err != nil {
		return total, err
	}
	size := st.Size()
	if size <= 0 {
		return total, nil
	}
	res := newResidencyMap(f, size)
	defer res.close()
	pacer := &warmPacer{rate: warmMaxBytesPerSec}

	var prioritySpans []memSpan
	if g != nil && g.wake != nil {
		if sp := g.wake.spans.Load(); sp != nil && len(*sp) > 0 {
			prioritySpans = *sp
		}
	}
	if len(prioritySpans) == 0 && g != nil && g.Dir != "" {
		prioritySpans = loadWorkingSetSpans(filepath.Join(g.Dir, WorkingSetName), budget)
	}
	if len(prioritySpans) > 0 {
		s, rerr := readMemSpansWithRes(ctx, f, res, pacer, prioritySpans, budget)
		total.readBytes += s.readBytes
		total.residentBytes += s.residentBytes
		if rerr != nil {
			return total, rerr
		}
		if !fillRemaining || hostRAMBelowFloor() {
			return total, nil
		}
		rem := budget - (total.readBytes + total.residentBytes)
		if rem <= 0 {
			return total, nil
		}
		// Warm remaining non-zero extents; already-cached priority spans are skipped via mincore.
		buf := make([]byte, warmBufSize)
		s2, _, _, derr := readDataExtentsWithRes(ctx, f, res, pacer, buf, 0, size, rem)
		total.readBytes += s2.readBytes
		total.residentBytes += s2.residentBytes
		return total, derr
	}
	if fillRemaining {
		buf := make([]byte, warmBufSize)
		s, _, seekSupported, derr := readDataExtentsWithRes(ctx, f, res, pacer, buf, 0, size, budget)
		if !seekSupported {
			return readMemSpansWithRes(ctx, f, res, pacer, []memSpan{{off: 0, length: min(budget, size)}}, budget)
		}
		return s, derr
	}
	return warmFallbackExtentsWithRes(ctx, f, res, pacer, size, budget)
}

func loadWorkingSetSpans(wsPath string, maxBytes int64) []memSpan {
	f, err := os.Open(wsPath)
	if err != nil {
		return nil
	}
	defer f.Close()
	var offs []uint64
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) != 2 {
			continue
		}
		off, err := strconv.ParseUint(fields[1], 16, 64)
		if err != nil {
			continue
		}
		offs = append(offs, off)
	}
	if len(offs) == 0 {
		return nil
	}
	return coalesceMemSpans(offs, nil, nil, maxBytes)
}

// TryStartWakeSpanRecord claims the golden's single wake-span recording slot when this wake should teach or expand the
// golden's learned post-resume working set. Callers must invoke the returned finish function when done.
func (in *Instance) TryStartWakeSpanRecord(slow bool) (finish func(), ok bool) {
	if in == nil || in.golden == nil || in.golden.wake == nil || in.mapped == "" || in.Proc == nil || in.Proc.Cmd == nil || in.Proc.Cmd.Process == nil {
		return nil, false
	}
	w := in.golden.wake
	n := w.updates.Load()
	if n >= maxWakeSpanUpdates {
		return nil, false
	}
	needsWorkingSet := w.domainGID.Load() > 0 && in.golden.Dir != "" && !fileExists(filepath.Join(in.golden.Dir, WorkingSetName))
	// Single-team goldens whose initial working-set.list came from a /health-only probe (e.g. code-interpreter-v1)
	// still learn from their first real sandboxes so subsequent ready clones pre-fault the real service heap.
	needsTrafficLearn := w.domainGID.Load() > 0 && in.golden.Dir != "" && w.trafficLearned.Load() < maxTrafficLearnBoxes
	if !slow && !needsWorkingSet && !needsTrafficLearn {
		if n > 0 {
			return nil, false
		}
		pausedAt := in.preWakeAt.Load()
		if pausedAt == 0 || time.Since(time.Unix(0, pausedAt)) < minWakeIdle {
			return nil, false
		}
	}
	if !w.recording.CompareAndSwap(false, true) {
		return nil, false
	}
	return func() { w.recording.Store(false) }, true
}

// MarkTrafficLearned records that one real sandbox of a single-team golden completed post-create working-set
// recording, bounding real-traffic working-set updates to maxTrafficLearnBoxes sandboxes per golden.
func (in *Instance) MarkTrafficLearned() {
	if in == nil || in.golden == nil || in.golden.wake == nil {
		return
	}
	if in.golden.wake.domainGID.Load() > 0 {
		in.golden.wake.trafficLearned.Add(1)
	}
}

// RecordWakeSpans inspects the running clone's resident pages and merges newly faulted post-resume pages into its
// golden's learned wake spans (capped at maxBytes) so future ready clones pre-warm those exact ranges. For shared
// single-team goldens, it also persists working-set.list (as read-only R entries for service heap) so future ready
// clones pre-populate EPT via KVM_PRE_FAULT_MEMORY off the create path. Reports whether spans were recorded.
func (in *Instance) RecordWakeSpans(maxBytes int64) bool {
	if in == nil || in.golden == nil || in.golden.wake == nil || in.mapped == "" || maxBytes <= 0 || in.Proc == nil || in.Proc.Cmd == nil || in.Proc.Cmd.Process == nil {
		return false
	}
	select {
	case <-in.Proc.Exited():
		in.ClearPreWake()
		return false
	default:
	}
	post, err := residentPages(in.Proc.Cmd.Process.Pid, in.mapped)
	prePtr := in.preWake.Swap(nil)
	if err != nil || len(post) == 0 {
		return false
	}
	select {
	case <-in.Proc.Exited():
		return false
	default:
	}

	var pre map[uint64]struct{}
	if prePtr != nil {
		pre = *prePtr
	}
	delta := make([]uint64, 0, len(post))
	preRes := make([]uint64, 0, len(pre))
	for off := range post {
		if _, existed := pre[off]; existed {
			preRes = append(preRes, off)
		} else {
			delta = append(delta, off)
		}
	}

	w := in.golden.wake
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.updates.Load() >= maxWakeSpanUpdates {
		return false
	}
	var existing []uint64
	cur := w.spans.Load()
	if cur != nil {
		existing = expandMemSpans(*cur)
	}
	spans := coalesceMemSpans(delta, existing, preRes, maxBytes)
	if len(spans) == 0 {
		return false
	}
	unchanged := cur != nil && slices.Equal(*cur, spans)
	w.spans.Store(&spans)
	w.updates.Add(1)

	if in.golden.Dir != "" && w.domainGID.Load() > 0 {
		if !unchanged || !fileExists(filepath.Join(in.golden.Dir, WorkingSetName)) {
			_ = persistGoldenWorkingSetLocked(in.golden, spans, post)
		}
	}
	return true
}

func buildWorkingSetPages(spans []memSpan, written map[uint64]bool, maxWrites int) map[uint64]bool {
	pages := make(map[uint64]bool)
	wCount := 0
	for _, sp := range spans {
		for off := sp.off; off < sp.off+sp.length; off += warmPageSize {
			u := uint64(off)
			isW := written[u] && wCount < maxWrites
			if isW {
				wCount++
			}
			pages[u] = isW
		}
	}
	return pages
}

// persistGoldenWorkingSetLocked atomically writes golden/working-set.list (0:<domainGID> mode 0440) from spans so
// Firecracker's 0001-prepopulate patch fills EPT entries via KVM_PRE_FAULT_MEMORY on ready-pool clones. Service heap
// pages are recorded as R (shared read-only EPT mapping, zero private CoW RSS duplication while paused), capping W
// entries to maxWritePrepopulatePages (8 MiB) for hot boot/agent pages. Caller holds g.wake.mu.
func persistGoldenWorkingSetLocked(g *Golden, spans []memSpan, written map[uint64]bool) error {
	if g == nil || g.Dir == "" || g.wake == nil || g.wake.retired.Load() {
		return nil
	}
	gid := int(g.wake.domainGID.Load())
	if gid <= 0 {
		return nil
	}
	pages := buildWorkingSetPages(spans, written, maxWritePrepopulatePages)
	if len(pages) == 0 {
		return nil
	}
	dst := filepath.Join(g.Dir, WorkingSetName)
	tf, err := os.CreateTemp(g.Dir, WorkingSetName+".ws.*.tmp")
	if err != nil {
		return err
	}
	tmp := tf.Name()
	_ = tf.Close()
	if _, _, err := writeWorkingSet(tmp, pages); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Chown(tmp, 0, gid); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, 0o440); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if f, err := os.Open(tmp); err == nil {
		_ = f.Sync()
		_ = f.Close()
	}
	if g.wake.retired.Load() {
		_ = os.Remove(tmp)
		return nil
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("persist working-set.list: %w", err)
	}
	g.wake.workingSetGen.Store(nextWorkingSetGen.Add(1))
	return nil
}

func readMemSpans(ctx context.Context, f *os.File, spans []memSpan, maxBytes int64) (int64, error) {
	s, err := readMemSpansWithRes(ctx, f, nil, nil, spans, maxBytes)
	return s.readBytes + s.residentBytes, err
}

func readMemSpansWithRes(ctx context.Context, f *os.File, res *residencyMap, pacer *warmPacer, spans []memSpan, maxBytes int64) (warmStats, error) {
	buf := make([]byte, warmBufSize)
	var stats warmStats
	var sinceRAMCheck int64
	for _, sp := range spans {
		done := stats.readBytes + stats.residentBytes
		if done >= maxBytes {
			break
		}
		if err := ctx.Err(); err != nil {
			return stats, err
		}
		if hostRAMBelowFloor() {
			return stats, nil
		}
		rem := sp.length
		if rem > maxBytes-done {
			rem = maxBytes - done
		}
		off := sp.off
		for rem > 0 {
			if err := ctx.Err(); err != nil {
				return stats, err
			}
			chunk := int64(len(buf))
			if chunk > rem {
				chunk = rem
			}
			if sinceRAMCheck >= warmRAMCheckInterval {
				sinceRAMCheck = 0
				if hostRAMBelowFloor() {
					return stats, nil
				}
			}
			if res != nil && res.allResident(off, chunk) {
				stats.residentBytes += chunk
				sinceRAMCheck += chunk
				off += chunk
				rem -= chunk
				continue
			}
			n, err := f.ReadAt(buf[:chunk], off)
			stats.readBytes += int64(n)
			sinceRAMCheck += int64(n)
			off += int64(n)
			rem -= int64(n)
			if err != nil {
				if errors.Is(err, io.EOF) {
					break
				}
				return stats, err
			}
			if n == 0 {
				break
			}
			if perr := pacer.wait(ctx, int64(n)); perr != nil {
				return stats, perr
			}
		}
	}
	return stats, nil
}

// warmFallbackExtentsWithRes warms low and high non-zero data extents of f (up to maxBytes total) before wakeSpans is
// learned. On a typical guest snapshot, the low range covers kernel/init structures and the high range covers the
// top-of-memory heap and page-table regions, eliminating most post-resume major faults even on the very first ready clone.
func warmFallbackExtentsWithRes(ctx context.Context, f *os.File, res *residencyMap, pacer *warmPacer, size, maxBytes int64) (warmStats, error) {
	if size <= 0 || maxBytes <= 0 {
		return warmStats{}, nil
	}
	buf := make([]byte, warmBufSize)
	lowCap := maxBytes / 2
	if lowCap <= 0 {
		lowCap = maxBytes
	}
	sLow, lowEnd, seekSupported, err := readDataExtentsWithRes(ctx, f, res, pacer, buf, 0, size, lowCap)
	if err != nil {
		return sLow, err
	}
	if !seekSupported {
		spans := []memSpan{{off: 0, length: min(lowCap, size)}}
		if rem := maxBytes - spans[0].length; rem > 0 && spans[0].length < size {
			hiOff := max(spans[0].length, size-rem)
			spans = append(spans, memSpan{off: hiOff, length: size - hiOff})
		}
		return readMemSpansWithRes(ctx, f, res, pacer, spans, maxBytes)
	}
	rem := maxBytes - (sLow.readBytes + sLow.residentBytes)
	if rem <= 0 || lowEnd >= size || hostRAMBelowFloor() {
		return sLow, nil
	}
	highStart := size - highWindowBytes
	if highStart < lowEnd {
		highStart = lowEnd
	}
	sHigh, _, _, err := readDataExtentsWithRes(ctx, f, res, pacer, buf, highStart, size, rem)
	return warmStats{
		readBytes:     sLow.readBytes + sHigh.readBytes,
		residentBytes: sLow.residentBytes + sHigh.residentBytes,
	}, err
}

func readDataExtentsWithRes(ctx context.Context, f *os.File, res *residencyMap, pacer *warmPacer, buf []byte, start, end, limit int64) (stats warmStats, nextOff int64, seekSupported bool, err error) {
	fd := int(f.Fd())
	off := start
	var sinceRAMCheck int64
	for off < end && (stats.readBytes+stats.residentBytes) < limit {
		if err := ctx.Err(); err != nil {
			return stats, off, true, err
		}
		if hostRAMBelowFloor() {
			return stats, off, true, nil
		}
		dataOff, serr := unix.Seek(fd, off, unix.SEEK_DATA)
		if serr != nil {
			if errors.Is(serr, unix.ENXIO) {
				return stats, end, true, nil
			}
			if errors.Is(serr, unix.EINVAL) || errors.Is(serr, unix.ENOTSUP) || errors.Is(serr, unix.EOPNOTSUPP) {
				return stats, off, false, nil
			}
			return stats, off, true, serr
		}
		if dataOff >= end {
			return stats, end, true, nil
		}
		holeOff, herr := unix.Seek(fd, dataOff, unix.SEEK_HOLE)
		if herr != nil {
			if errors.Is(herr, unix.ENXIO) {
				holeOff = end
			} else if errors.Is(herr, unix.EINVAL) || errors.Is(herr, unix.ENOTSUP) || errors.Is(herr, unix.EOPNOTSUPP) {
				return stats, off, false, nil
			} else {
				return stats, off, true, herr
			}
		}
		if holeOff > end {
			holeOff = end
		}
		if holeOff <= dataOff {
			off = dataOff + warmPageSize
			continue
		}
		cur := dataOff
		for cur < holeOff && (stats.readBytes+stats.residentBytes) < limit {
			if err := ctx.Err(); err != nil {
				return stats, cur, true, err
			}
			rem := limit - (stats.readBytes + stats.residentBytes)
			chunk := min(int64(len(buf)), holeOff-cur, rem)
			if sinceRAMCheck >= warmRAMCheckInterval {
				sinceRAMCheck = 0
				if hostRAMBelowFloor() {
					return stats, cur, true, nil
				}
			}
			if res != nil && res.allResident(cur, chunk) {
				stats.residentBytes += chunk
				sinceRAMCheck += chunk
				cur += chunk
				continue
			}
			n, rerr := f.ReadAt(buf[:chunk], cur)
			stats.readBytes += int64(n)
			sinceRAMCheck += int64(n)
			cur += int64(n)
			if rerr != nil {
				if errors.Is(rerr, io.EOF) {
					return stats, end, true, nil
				}
				return stats, cur, true, rerr
			}
			if n == 0 {
				return stats, cur, true, nil
			}
			if perr := pacer.wait(ctx, int64(n)); perr != nil {
				return stats, cur, true, perr
			}
		}
		off = cur
	}
	return stats, off, true, nil
}

func expandMemSpans(spans []memSpan) []uint64 {
	var out []uint64
	for _, sp := range spans {
		for off := sp.off; off < sp.off+sp.length; off += warmPageSize {
			out = append(out, uint64(off))
		}
	}
	return out
}

// coalesceMemSpans selects unique 4 KiB page offsets in priority order (delta -> existing -> pre) up to maxBytes,
// sorts them, and merges contiguous pages (plus tiny gaps <= warmMaxGap when the gap fits within maxBytes).
func coalesceMemSpans(delta, existing, pre []uint64, maxBytes int64) []memSpan {
	maxPages := int(maxBytes / warmPageSize)
	if maxPages <= 0 {
		return nil
	}
	seen := make(map[uint64]struct{}, min(len(delta)+len(existing)+len(pre), maxPages))
	selected := make([]uint64, 0, min(len(delta)+len(existing)+len(pre), maxPages))
	addTier := func(tier []uint64) {
		if len(selected) >= maxPages || len(tier) == 0 {
			return
		}
		sorted := make([]uint64, len(tier))
		copy(sorted, tier)
		sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
		for _, raw := range sorted {
			off := (raw / uint64(warmPageSize)) * uint64(warmPageSize)
			if _, ok := seen[off]; ok {
				continue
			}
			seen[off] = struct{}{}
			selected = append(selected, off)
			if len(selected) >= maxPages {
				return
			}
		}
	}
	addTier(delta)
	addTier(existing)
	addTier(pre)
	if len(selected) == 0 {
		return nil
	}
	sort.Slice(selected, func(i, j int) bool { return selected[i] < selected[j] })

	var spans []memSpan
	curOff := int64(selected[0])
	curEnd := curOff + warmPageSize
	extraGapBudget := maxBytes - int64(len(selected))*warmPageSize
	for _, raw := range selected[1:] {
		off := int64(raw)
		gap := off - curEnd
		if gap == 0 {
			curEnd = off + warmPageSize
			continue
		}
		if gap > 0 && gap <= warmMaxGap && gap <= extraGapBudget {
			curEnd = off + warmPageSize
			extraGapBudget -= gap
			continue
		}
		spans = append(spans, memSpan{off: curOff, length: curEnd - curOff})
		curOff = off
		curEnd = off + warmPageSize
	}
	spans = append(spans, memSpan{off: curOff, length: curEnd - curOff})
	return spans
}
