//go:build linux

package vm

import (
	"context"
	"errors"
	"io"
	"log"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// EnableSelfWakeReadAhead configures jailed raised wakes to invoke the running odr-hostd
// binary via /proc/self/exe inside the VM's cgroup for async FADV_WILLNEED readahead.
func EnableSelfWakeReadAhead() {
	WakeReadAheadBin = "/proc/self/exe"
}

// RunWakeReadAhead issues async FADV_WILLNEED on coalesced working-set ranges of memPath.
// Intended to run inside the waking VM's cgroup so all readahead I/O is accounted under
// the VM's io.max and its owner's domain ceiling.
func RunWakeReadAhead(memPath, wsPath string, maxBytes int64) error {
	ranges, err := coalesceWorkingSetRanges(wsPath, wakeReadAheadGapBytes, maxBytes)
	if err != nil {
		return err
	}
	if len(ranges) == 0 {
		return nil
	}
	f, err := os.Open(memPath)
	if err != nil {
		return err
	}
	defer f.Close()
	fd := int(f.Fd())
	for _, r := range ranges {
		_ = unix.Fadvise(fd, r[0], r[1]-r[0], unix.FADV_WILLNEED)
	}
	return nil
}

// fallbackDataExtentRanges returns up to maxBytes of non-zero data extents in f, split evenly between low offsets
// (guest kernel text/slab/vsock) and high offsets (guest agent/top-of-memory heap), skipping sparse zero holes via
// SEEK_DATA/SEEK_HOLE.
func fallbackDataExtentRanges(f *os.File, size, maxBytes int64) [][2]int64 {
	if f == nil || size <= 0 || maxBytes <= 0 {
		return nil
	}
	fd := int(f.Fd())
	collect := func(start, end, limit int64) (ranges [][2]int64, collected int64, nextOff int64, seekOK bool) {
		off := start
		for off < end && collected < limit {
			d, serr := unix.Seek(fd, off, unix.SEEK_DATA)
			if serr != nil {
				if errors.Is(serr, unix.ENXIO) {
					return ranges, collected, end, true
				}
				if errors.Is(serr, unix.EINVAL) || errors.Is(serr, unix.ENOTSUP) || errors.Is(serr, unix.EOPNOTSUPP) {
					return nil, 0, off, false
				}
				return ranges, collected, off, true
			}
			if d >= end {
				return ranges, collected, end, true
			}
			h, herr := unix.Seek(fd, d, unix.SEEK_HOLE)
			if herr != nil {
				if errors.Is(herr, unix.ENXIO) {
					h = end
				} else if errors.Is(herr, unix.EINVAL) || errors.Is(herr, unix.ENOTSUP) || errors.Is(herr, unix.EOPNOTSUPP) {
					return nil, 0, off, false
				} else {
					return ranges, collected, off, true
				}
			}
			if h > end {
				h = end
			}
			if h <= d {
				off = d + warmPageSize
				continue
			}
			span := h - d
			rem := limit - collected
			if span > rem {
				span = (rem / warmPageSize) * warmPageSize
				if span <= 0 {
					break
				}
				h = d + span
			}
			ranges = append(ranges, [2]int64{d, h})
			collected += span
			off = h
		}
		return ranges, collected, off, true
	}

	lowCap := maxBytes / 2
	if lowCap < warmPageSize {
		lowCap = maxBytes
	}
	lowRanges, lowBytes, lowEnd, seekOK := collect(0, size, lowCap)
	if !seekOK {
		endLow := min(lowCap, size)
		out := [][2]int64{{0, endLow}}
		if rem := maxBytes - endLow; rem >= warmPageSize && endLow < size {
			hiStart := max(endLow, size-rem)
			out = append(out, [2]int64{hiStart, size})
		}
		return out
	}
	rem := maxBytes - lowBytes
	if rem < warmPageSize || lowEnd >= size {
		return lowRanges
	}
	highStart := size - highWindowBytes
	if highStart < lowEnd {
		highStart = lowEnd
	}
	highRanges, _, _, _ := collect(highStart, size, rem)
	return append(lowRanges, highRanges...)
}

// memNeedsWakeSyncReadAhead checks via zero-I/O mincore whether memPath has enough cold pages in its Tier-1 sync
// working set to justify spawning the in-cgroup parallel pread helper. Returns false when >= wakeSyncSkipResidentPct%
// of target pages are already resident in host page cache (e.g. freshly evacuated z1 checkpoints).
func memNeedsWakeSyncReadAhead(memPath, wsPath string, syncBytes int64) bool {
	if memPath == "" || syncBytes <= 0 || hostRAMBelowFloor() {
		return false
	}
	f, err := os.Open(memPath)
	if err != nil {
		return false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Size() <= 0 {
		return false
	}
	size := st.Size()
	syncRanges, _, wsPages, err := selectWakeSyncRanges(wsPath, wakeSyncReadAheadGapBytes, syncBytes, 0, 0)
	if err != nil {
		return false
	}
	if wsPages < wakeFallbackMinWorkingSetPages {
		syncRanges = fallbackDataExtentRanges(f, size, min(syncBytes, wakeFallbackSyncReadAheadBytes))
	}
	if len(syncRanges) == 0 {
		return false
	}
	res := newResidencyMap(f, size)
	if res == nil {
		return true
	}
	defer res.close()

	var totalPages, residentPages int64
	for _, r := range syncRanges {
		start := max(int64(0), r[0])
		end := min(size, r[1])
		for off := start; off < end; off += warmPageSize {
			totalPages++
			if res.pageResident(off) {
				residentPages++
			}
		}
	}
	if totalPages == 0 {
		return false
	}
	return residentPages*100 < totalPages*wakeSyncSkipResidentPct
}

// RunWakeReadAheadSync warms memPath into Linux clean page cache inside the waking VM's cgroup:
//  1. Tier 1 (synchronous parallel ReadAt): reads up to syncBytes of cold Tier-1 working-set ranges (or low+high
//     non-zero data extents when working-set.list is absent/small) across up to wakeSyncReadAheadWorkers goroutines,
//     skipping already-resident chunks via mincore, aborting immediately if MemAvailable drops to WarmMinFreeMemBytes
//     (2 GiB) or when timeout elapses.
//  2. Tier 2 (non-blocking FADV_WILLNEED): advises any remaining working-set ranges up to adviseBytes so post-resume
//     app/preview pages warm in the background.
func RunWakeReadAheadSync(memPath, wsPath string, syncBytes, adviseBytes int64, timeout time.Duration) error {
	if memPath == "" {
		return nil
	}
	if hostRAMBelowFloor() {
		return nil
	}
	f, err := os.Open(memPath)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Size() <= 0 {
		return err
	}
	size := st.Size()

	syncRanges, adviseRanges, wsPages, err := selectWakeSyncRanges(
		wsPath,
		wakeSyncReadAheadGapBytes, syncBytes,
		wakeReadAheadGapBytes, adviseBytes,
	)
	if err != nil {
		return err
	}
	if syncBytes > 0 && wsPages < wakeFallbackMinWorkingSetPages {
		syncRanges = fallbackDataExtentRanges(f, size, min(syncBytes, wakeFallbackSyncReadAheadBytes))
	}

	res := newResidencyMap(f, size)
	defer res.close()

	var deadline time.Time
	if timeout > 0 {
		deadline = time.Now().Add(timeout)
	}

	// Check residency via 16 MiB batched pageResident instead of per-chunk SYS_MINCORE calls.
	chunkAllResident := func(off, length int64) bool {
		if res == nil || length <= 0 {
			return false
		}
		start := off &^ (warmPageSize - 1)
		end := off + length
		for p := start; p < end; p += warmPageSize {
			if !res.pageResident(p) {
				return false
			}
		}
		return true
	}

	syncTimedOut := false
	if syncBytes > 0 && len(syncRanges) > 0 {
		type chunk struct {
			off int64
			n   int64
		}
		var work []chunk
		for _, r := range syncRanges {
			start := max(int64(0), r[0])
			end := min(size, r[1])
			for off := start; off < end; off += wakeSyncReadAheadChunkBytes {
				n := min(wakeSyncReadAheadChunkBytes, end-off)
				if chunkAllResident(off, n) {
					continue
				}
				work = append(work, chunk{off: off, n: n})
			}
		}
		if len(work) > 0 {
			workers := min(wakeSyncReadAheadWorkers, len(work))
			ch := make(chan chunk, len(work))
			for _, w := range work {
				ch <- w
			}
			close(ch)
			var stop atomic.Bool
			var readTotal atomic.Int64
			var lastCheck atomic.Int64
			var wg sync.WaitGroup
			for w := 0; w < workers; w++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					buf := make([]byte, wakeSyncReadAheadChunkBytes)
					for item := range ch {
						if stop.Load() {
							return
						}
						if !deadline.IsZero() && time.Now().After(deadline) {
							stop.Store(true)
							return
						}
						n, rerr := f.ReadAt(buf[:item.n], item.off)
						if n > 0 {
							tot := readTotal.Add(int64(n))
							prev := lastCheck.Load()
							if tot-prev >= warmRAMCheckInterval && lastCheck.CompareAndSwap(prev, tot) {
								if hostRAMBelowFloor() {
									stop.Store(true)
									return
								}
							}
						}
						if rerr != nil && !errors.Is(rerr, io.EOF) {
							continue
						}
					}
				}()
			}
			wg.Wait()
			syncTimedOut = stop.Load()
		}
	}

	if adviseBytes > 0 && len(adviseRanges) > 0 && !syncTimedOut && (deadline.IsZero() || time.Now().Before(deadline)) && !hostRAMBelowFloor() {
		pendingAdvise := subtractRanges(adviseRanges, syncRanges)
		fd := int(f.Fd())
		for _, r := range pendingAdvise {
			start := max(int64(0), r[0])
			end := min(size, r[1])
			if end <= start {
				continue
			}
			if chunkAllResident(start, end-start) {
				continue
			}
			_ = unix.Fadvise(fd, start, end-start, unix.FADV_WILLNEED)
		}
	}
	return nil
}

// startJailedWakeReadAheadSync launches the in-cgroup wake-readahead helper in Tier-1 synchronous parallel pread +
// Tier-2 async FADV_WILLNEED mode. Callers overlap VMM startup with the helper and call wait() before
// placeBoundedWakeWorkingSet + LoadSnapshot, or cancel() on any failure path.
func startJailedWakeReadAheadSync(
	ctx context.Context,
	cgroupDir, memPath, wsPath string,
	syncBytes, adviseBytes int64,
	timeout time.Duration,
) (wait func() (time.Duration, bool), cancel func()) {
	if WakeReadAheadBin == "" || cgroupDir == "" || (syncBytes <= 0 && adviseBytes <= 0) {
		return nil, nil
	}
	cg, err := os.Open(cgroupDir)
	if err != nil {
		return nil, nil
	}
	if timeout <= 0 {
		timeout = wakeSyncReadAheadTimeout
	}
	t0 := time.Now()
	// Give the subprocess a 100 ms grace margin past its internal sync deadline so it exits cleanly on timeout instead
	// of getting SIGKILLed mid-exit, while still guaranteeing a hard upper bound on wait().
	raCtx, raCancel := context.WithTimeout(ctx, timeout+100*time.Millisecond)
	args := []string{
		"wake-readahead",
		"--sync", strconv.FormatInt(syncBytes, 10),
		"--timeout-ms", strconv.FormatInt(timeout.Milliseconds(), 10),
		"--",
		memPath, wsPath, strconv.FormatInt(adviseBytes, 10),
	}
	cmd := exec.CommandContext(raCtx, WakeReadAheadBin, args...)
	// GOMAXPROCS=2 keeps userspace CPU tiny while 8 goroutines issue blocking pread syscalls in parallel; GOGC=off
	// avoids GC pauses on short-lived helper runs.
	cmd.Env = []string{"GOMAXPROCS=2", "GOGC=off"}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		UseCgroupFD: true,
		CgroupFD:    int(cg.Fd()),
	}
	err = cmd.Start()
	_ = cg.Close()
	if err != nil {
		raCancel()
		return nil, nil
	}
	done := make(chan struct{})
	var dur time.Duration
	var waitErr error
	go func() {
		defer close(done)
		waitErr = cmd.Wait()
		dur = time.Since(t0)
	}()
	waitFn := func() (time.Duration, bool) {
		<-done
		cancelled := raCtx.Err() != nil
		raCancel()
		if waitErr != nil {
			if !cancelled {
				log.Printf("vm: wake-readahead-sync failed (%s): %v", memPath, waitErr)
			}
			return dur, false
		}
		return dur, true
	}
	cancelFn := func() {
		raCancel()
		<-done
	}
	return waitFn, cancelFn
}

// startJailedWakeReadAhead launches the in-cgroup wake-readahead helper asynchronously so
// kernel readahead on the cold reflinked base.mem overlaps with VMM startup and snapshot load.
// Callers must invoke either wait() or cancel() before tearing down or returning the jail.
func startJailedWakeReadAhead(ctx context.Context, cgroupDir, memPath, wsPath string) (wait func() (time.Duration, bool), cancel func()) {
	return startJailedWakeReadAheadWithCap(ctx, cgroupDir, memPath, wsPath, MaxWakeReadAheadBytes)
}

func startJailedWakeReadAheadWithCap(ctx context.Context, cgroupDir, memPath, wsPath string, maxBytes int64) (wait func() (time.Duration, bool), cancel func()) {
	if WakeReadAheadBin == "" || cgroupDir == "" || maxBytes <= 0 || !fileExists(wsPath) {
		return nil, nil
	}
	cg, err := os.Open(cgroupDir)
	if err != nil {
		return nil, nil
	}
	t0 := time.Now()
	raCtx, raCancel := context.WithTimeout(ctx, wakeReadAheadTimeout)
	cmd := exec.CommandContext(raCtx, WakeReadAheadBin, "wake-readahead", memPath, wsPath, strconv.FormatInt(maxBytes, 10))
	// Minimal single-threaded Go runtime env: avoids inheriting daemon env/secrets and minimizes threads under pids.max.
	cmd.Env = []string{"GOMAXPROCS=1", "GOGC=off"}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		UseCgroupFD: true,
		CgroupFD:    int(cg.Fd()),
	}
	err = cmd.Start()
	_ = cg.Close()
	if err != nil {
		raCancel()
		return nil, nil
	}
	done := make(chan struct{})
	var dur time.Duration
	var waitErr error
	go func() {
		defer close(done)
		waitErr = cmd.Wait()
		dur = time.Since(t0)
	}()
	waitFn := func() (time.Duration, bool) {
		<-done
		cancelled := raCtx.Err() != nil
		raCancel()
		if waitErr != nil {
			if !cancelled {
				log.Printf("vm: wake-readahead failed (%s): %v", memPath, waitErr)
			}
			return 0, false
		}
		return dur, true
	}
	cancelFn := func() {
		raCancel()
		<-done
	}
	return waitFn, cancelFn
}

// startJailedWakeReadAheadAsync launches the in-cgroup wake-readahead helper asynchronously with its own bounded
// timeout (wakeReadAheadTimeout) so Restore never stalls waiting for Go startup/exit after LoadSnapshot completes.
// tryTiming returns (dur, true) non-blockingly once the helper has exited (dur == 0 on error); cancel stops and reaps it.
func startJailedWakeReadAheadAsync(cgroupDir, memPath, wsPath string, maxBytes int64) (tryTiming func() (time.Duration, bool), cancel func()) {
	if WakeReadAheadBin == "" || cgroupDir == "" || maxBytes <= 0 || !fileExists(wsPath) {
		return nil, nil
	}
	cg, err := os.Open(cgroupDir)
	if err != nil {
		return nil, nil
	}
	t0 := time.Now()
	raCtx, raCancel := context.WithTimeout(context.Background(), wakeReadAheadTimeout)
	cmd := exec.CommandContext(raCtx, WakeReadAheadBin, "wake-readahead", memPath, wsPath, strconv.FormatInt(maxBytes, 10))
	// Minimal single-threaded Go runtime env: avoids inheriting daemon env/secrets and minimizes threads under pids.max.
	cmd.Env = []string{"GOMAXPROCS=1", "GOGC=off"}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		UseCgroupFD: true,
		CgroupFD:    int(cg.Fd()),
	}
	err = cmd.Start()
	_ = cg.Close()
	if err != nil {
		raCancel()
		return nil, nil
	}
	done := make(chan struct{})
	var dur time.Duration
	var waitErr error
	go func() {
		defer close(done)
		waitErr = cmd.Wait()
		dur = time.Since(t0)
		cancelled := raCtx.Err() != nil
		raCancel()
		if waitErr != nil && !cancelled {
			log.Printf("vm: wake-readahead failed (%s): %v", memPath, waitErr)
		}
	}()
	tryFn := func() (time.Duration, bool) {
		select {
		case <-done:
			if waitErr != nil {
				return 0, true
			}
			return dur, true
		default:
			return 0, false
		}
	}
	cancelFn := func() {
		raCancel()
		<-done
	}
	return tryFn, cancelFn
}
