package vm

import (
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// WakeReadAheadBin is the executable invoked inside a jailed VM's cgroup to issue async
// posix_fadvise(FADV_WILLNEED) on a waking checkpoint's private reflinked memory file.
// odr-hostd sets this to "/proc/self/exe" on Linux at startup; unit tests leave it empty
// unless explicitly testing the helper.
var WakeReadAheadBin string

// MaxWakeReadAheadBytes caps the total span advised by an asynchronous jailed wake readahead on local NVMe (128 MiB,
// bounded by the 2 GiB MemAvailable guard) so #1852's learned golden/preview hot pages warm at deep NVMe queue depth
// right after resume without blocking LoadSnapshot.
var MaxWakeReadAheadBytes int64 = 128 << 20

// MaxEBSWakeReadAheadBytes caps async wake readahead on EBS gp3 hosts (32 MiB) so speculative readahead never
// saturates gp3 bandwidth.
var MaxEBSWakeReadAheadBytes int64 = 32 << 20

// MaxNVMeWakeSyncReadAheadBytes caps the synchronous in-cgroup parallel pread warm on a cold local-NVMe StateLocal
// wake (64 MiB, further capped by warmMemBudget's 2 GiB MemAvailable floor and 25% of the VM's own MemMiB). Warming
// cold working-set pages at QD=8 before LoadSnapshot lets KVM_PRE_FAULT_MEMORY map up to 32 MiB from hot page cache
// and eliminates 500-1650 ms cold host_act_mux stalls without starving running co-tenants.
var MaxNVMeWakeSyncReadAheadBytes int64 = 64 << 20

// wakeFallbackSyncReadAheadBytes caps synchronous parallel pread when a checkpoint has no working-set.list (or fewer
// than wakeFallbackMinWorkingSetPages pages), warming low + high non-zero data extents via SEEK_DATA.
const (
	wakeFallbackSyncReadAheadBytes int64 = 32 << 20
	wakeFallbackMinWorkingSetPages int   = 256 // 1 MiB
)

const (
	// wakeReadAheadGapBytes merges adjacent working-set pages separated by up to 4 pages
	// (16 KiB) into one readahead extent without pulling large cold gaps.
	wakeReadAheadGapBytes int64 = 4 * 4096
	// wakeSyncReadAheadGapBytes merges adjacent working-set pages separated by up to 16 pages
	// (64 KiB) for parallel pread so NVMe reads larger contiguous extents instead of tiny 4 KiB I/Os.
	wakeSyncReadAheadGapBytes int64 = 16 * 4096
	// wakeSyncReadAheadChunkBytes bounds each worker ReadAt buffer (256 KiB; 8 workers = 2 MiB RSS total).
	wakeSyncReadAheadChunkBytes int64 = 256 << 10
	// wakeSyncReadAheadWorkers bounds parallel pread concurrency inside the waking VM's cgroup so NVMe queue depth
	// stays well below drive saturation and co-tenant VMs never slow down.
	wakeSyncReadAheadWorkers = 8
	// wakeSyncReadAheadTimeout is the hard wall-clock ceiling on synchronous pread during FromLocal so a busy host
	// never stalls snapshot load waiting for cold disk pages.
	wakeSyncReadAheadTimeout = 120 * time.Millisecond
	// wakeSyncSkipResidentPct skips spawning the sync pread helper when at least this percent of sampled sync pages
	// are already resident in Linux page cache (e.g. freshly evacuated z1 checkpoints).
	wakeSyncSkipResidentPct = 90
	// wakeReadAheadTimeout bounds how long the async in-cgroup FADV_WILLNEED helper may run in the background while
	// warming post-resume preview/app hot pages (always cancelled immediately on Pause/Destroy).
	wakeReadAheadTimeout = 1500 * time.Millisecond
)

type wsPageEntry struct {
	off int64
	w   bool
}

// parseWorkingSetEntries parses a working-set.list file into deduplicated, ascending page-aligned entries (W wins on
// duplicate offsets).
func parseWorkingSetEntries(wsPath string) ([]wsPageEntry, error) {
	b, err := os.ReadFile(wsPath)
	if err != nil {
		return nil, err
	}
	seen := make(map[int64]bool, 4096)
	var entries []wsPageEntry
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		raw := strings.TrimPrefix(f[1], "0x")
		off, perr := strconv.ParseUint(raw, 16, 63)
		if perr != nil || off%4096 != 0 {
			continue
		}
		if off > uint64((1<<62)-4096) {
			continue
		}
		o := int64(off)
		w := f[0] == "W"
		if prev, dup := seen[o]; dup {
			if w && !prev {
				seen[o] = true
			}
			continue
		}
		seen[o] = w
		entries = append(entries, wsPageEntry{off: o, w: w})
	}
	if len(entries) == 0 {
		return nil, nil
	}
	for i := range entries {
		entries[i].w = seen[entries[i].off]
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].off < entries[j].off })
	return entries, nil
}

// coalesceOffsets merges sorted unique 4 KiB offsets across gaps <= gapBytes and caps cumulative span bytes to
// maxBytes (if maxBytes > 0).
func coalesceOffsets(offs []int64, gapBytes, maxBytes int64) [][2]int64 {
	if len(offs) == 0 {
		return nil
	}
	if gapBytes < 0 {
		gapBytes = 0
	}
	var ranges [][2]int64
	var total int64
	for i := 0; i < len(offs); {
		start := offs[i]
		end := start + 4096
		j := i + 1
		for j < len(offs) && offs[j]-end <= gapBytes {
			end = offs[j] + 4096
			j++
		}
		length := end - start
		if maxBytes > 0 {
			rem := maxBytes - total
			if rem < 4096 {
				break
			}
			if length > rem {
				length = (rem / 4096) * 4096
				end = start + length
			}
		}
		ranges = append(ranges, [2]int64{start, end})
		total += length
		if maxBytes > 0 && total >= maxBytes {
			break
		}
		i = j
	}
	return ranges
}

// coalesceLowHighBytes coalesces sorted unique 4 KiB offsets across gaps <= gapBytes and bounds total span bytes to
// budgetBytes. When the coalesced ranges exceed budgetBytes, it splits budgetBytes 50% low-GPA (front) + 50% high-GPA
// (back) so both kernel/vsock and high-GPA guest-agent/service pages stay coalesced into large extents within budget.
func coalesceLowHighBytes(offs []int64, gapBytes, budgetBytes int64) ([][2]int64, int64) {
	if len(offs) == 0 || budgetBytes < 4096 {
		return nil, 0
	}
	budgetBytes = (budgetBytes / 4096) * 4096
	all := coalesceOffsets(offs, gapBytes, 0)
	var total int64
	for _, r := range all {
		total += r[1] - r[0]
	}
	if total <= budgetBytes {
		return all, total
	}
	lowCap := ((budgetBytes / 2) / 4096) * 4096
	if lowCap < 4096 {
		lowCap = 4096
	}
	highCap := budgetBytes - lowCap

	var low [][2]int64
	var lowUsed int64
	var lowEnd int64
	for _, r := range all {
		rem := lowCap - lowUsed
		if rem < 4096 {
			break
		}
		span := r[1] - r[0]
		if span > rem {
			r[1] = r[0] + rem
			span = rem
		}
		low = append(low, r)
		lowUsed += span
		lowEnd = r[1]
	}

	var highRev [][2]int64
	var highUsed int64
	for i := len(all) - 1; i >= 0; i-- {
		rem := highCap - highUsed
		if rem < 4096 {
			break
		}
		r := all[i]
		if r[1] <= lowEnd {
			break
		}
		if r[0] < lowEnd {
			r[0] = lowEnd
		}
		span := r[1] - r[0]
		if span < 4096 {
			continue
		}
		if span > rem {
			r[0] = r[1] - rem
			span = rem
		}
		highRev = append(highRev, r)
		highUsed += span
	}
	out := make([][2]int64, 0, len(low)+len(highRev))
	out = append(out, low...)
	for i := len(highRev) - 1; i >= 0; i-- {
		r := highRev[i]
		if len(out) > 0 && r[0] <= out[len(out)-1][1] {
			if r[1] > out[len(out)-1][1] {
				out[len(out)-1][1] = r[1]
			}
		} else {
			out = append(out, r)
		}
	}
	var used int64
	for _, r := range out {
		used += r[1] - r[0]
	}
	return out, used
}

// mergeSortedRanges merges two sorted range slices into sorted non-overlapping ranges without bridging new gaps.
func mergeSortedRanges(a, b [][2]int64) [][2]int64 {
	if len(a) == 0 {
		return b
	}
	if len(b) == 0 {
		return a
	}
	merged := make([][2]int64, 0, len(a)+len(b))
	i, j := 0, 0
	push := func(r [2]int64) {
		if r[1] <= r[0] {
			return
		}
		if len(merged) > 0 && r[0] <= merged[len(merged)-1][1] {
			if r[1] > merged[len(merged)-1][1] {
				merged[len(merged)-1][1] = r[1]
			}
			return
		}
		merged = append(merged, r)
	}
	for i < len(a) && j < len(b) {
		if a[i][0] <= b[j][0] {
			push(a[i])
			i++
		} else {
			push(b[j])
			j++
		}
	}
	for ; i < len(a); i++ {
		push(a[i])
	}
	for ; j < len(b); j++ {
		push(b[j])
	}
	return merged
}

// filterUncoveredOffsets returns sorted 4 KiB offsets from offs not already contained in sorted covered ranges.
func filterUncoveredOffsets(offs []int64, covered [][2]int64) []int64 {
	if len(offs) == 0 || len(covered) == 0 {
		return offs
	}
	out := make([]int64, 0, len(offs))
	ci := 0
	for _, off := range offs {
		for ci < len(covered) && covered[ci][1] <= off {
			ci++
		}
		if ci < len(covered) && off >= covered[ci][0] && off < covered[ci][1] {
			continue
		}
		out = append(out, off)
	}
	return out
}

// subtractRanges returns the sub-intervals of base not covered by sorted non-overlapping covered ranges.
func subtractRanges(base, covered [][2]int64) [][2]int64 {
	if len(base) == 0 || len(covered) == 0 {
		return base
	}
	out := make([][2]int64, 0, len(base))
	ci := 0
	for _, b := range base {
		cur, end := b[0], b[1]
		for ci < len(covered) && covered[ci][1] <= cur {
			ci++
		}
		for k := ci; k < len(covered) && covered[k][0] < end; k++ {
			if covered[k][0] > cur {
				out = append(out, [2]int64{cur, covered[k][0]})
			}
			if covered[k][1] > cur {
				cur = covered[k][1]
			}
			if cur >= end {
				break
			}
		}
		if cur < end {
			out = append(out, [2]int64{cur, end})
		}
	}
	return out
}

// selectWakeSyncRanges builds the Tier-1 synchronous pread ranges (capped to syncBytes, coalescing gaps <= syncGapBytes,
// prioritizing W ranges first and splitting any truncated W or R byte budget 50% low-GPA kernel + 50% high-GPA
// guest-agent/service pages) and the Tier-2 async FADV_WILLNEED ranges (capped to adviseBytes) from wsPath.
func selectWakeSyncRanges(wsPath string, syncGapBytes, syncBytes, adviseGapBytes, adviseBytes int64) (syncRanges, adviseRanges [][2]int64, wsPages int, err error) {
	if wsPath == "" {
		return nil, nil, 0, nil
	}
	entries, err := parseWorkingSetEntries(wsPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, 0, nil
		}
		return nil, nil, 0, err
	}
	wsPages = len(entries)
	if wsPages == 0 {
		return nil, nil, 0, nil
	}

	allOffs := make([]int64, len(entries))
	for i, e := range entries {
		allOffs[i] = e.off
	}
	if adviseBytes > 0 {
		adviseRanges = coalesceOffsets(allOffs, adviseGapBytes, adviseBytes)
	}
	if syncBytes < 4096 {
		return nil, adviseRanges, wsPages, nil
	}
	syncBytes = (syncBytes / 4096) * 4096
	full := coalesceOffsets(allOffs, syncGapBytes, 0)
	var fullBytes int64
	for _, r := range full {
		fullBytes += r[1] - r[0]
	}
	if fullBytes <= syncBytes {
		return full, adviseRanges, wsPages, nil
	}

	var writes, reads []int64
	for _, e := range entries {
		if e.w {
			writes = append(writes, e.off)
		} else {
			reads = append(reads, e.off)
		}
	}
	writeRanges, used := coalesceLowHighBytes(writes, syncGapBytes, syncBytes)
	rem := syncBytes - used
	var readRanges [][2]int64
	if rem >= 4096 && len(reads) > 0 {
		uncovered := filterUncoveredOffsets(reads, writeRanges)
		readRanges, _ = coalesceLowHighBytes(uncovered, syncGapBytes, rem)
	}
	syncRanges = mergeSortedRanges(writeRanges, readRanges)
	return syncRanges, adviseRanges, wsPages, nil
}

// coalesceWorkingSetRanges parses a working-set.list file ("R <hex>" / "W <hex>" page offsets),
// sorts and deduplicates valid page-aligned offsets, merges nearby pages across gaps up to
// gapBytes, and caps cumulative span length to maxBytes (if maxBytes > 0).
func coalesceWorkingSetRanges(wsPath string, gapBytes, maxBytes int64) ([][2]int64, error) {
	entries, err := parseWorkingSetEntries(wsPath)
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, nil
	}
	offs := make([]int64, len(entries))
	for i, e := range entries {
		offs[i] = e.off
	}
	return coalesceOffsets(offs, gapBytes, maxBytes), nil
}
