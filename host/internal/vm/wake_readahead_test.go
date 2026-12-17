package vm

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestCoalesceWorkingSetRanges(t *testing.T) {
	t.Run("sorts_dedups_and_coalesces_within_gap", func(t *testing.T) {
		dir := t.TempDir()
		ws := filepath.Join(dir, WorkingSetName)
		content := "" +
			"R 5000\n" +
			"W 1000\n" +
			"R 1000\n" + // duplicate
			"R 2000\n" + // contiguous with 1000
			"R 10000\n" + // gap from 6000 is 0xa000 (10 pages > 4 pages) -> new range
			"bad line\n" +
			"R 1234\n" + // unaligned -> ignored
			"R 0x11000\n" // contiguous with 10000
		if err := os.WriteFile(ws, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		got, err := coalesceWorkingSetRanges(ws, wakeReadAheadGapBytes, 0)
		if err != nil {
			t.Fatal(err)
		}
		// 0x1000..0x3000 + gap 0x2000 (2 pages <= 4 pages) + 0x5000..0x6000 => [0x1000, 0x6000)
		// 0x10000..0x12000 => [0x10000, 0x12000)
		want := [][2]int64{
			{0x1000, 0x6000},
			{0x10000, 0x12000},
		}
		if len(got) != len(want) {
			t.Fatalf("got %d ranges %v, want %v", len(got), got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("range[%d] = %v, want %v", i, got[i], want[i])
			}
		}
	})

	t.Run("caps_total_bytes_to_maxBytes", func(t *testing.T) {
		dir := t.TempDir()
		ws := filepath.Join(dir, WorkingSetName)
		content := "R 1000\nR 2000\nR 3000\nR 20000\nR 21000\n"
		if err := os.WriteFile(ws, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		// Range 1 = 3 pages (0x3000), Range 2 = 2 pages (0x2000). Cap to 4 pages (0x4000).
		got, err := coalesceWorkingSetRanges(ws, wakeReadAheadGapBytes, 4*4096)
		if err != nil {
			t.Fatal(err)
		}
		want := [][2]int64{
			{0x1000, 0x4000},
			{0x20000, 0x21000},
		}
		if len(got) != len(want) {
			t.Fatalf("got %v, want %v", got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("range[%d] = %v, want %v", i, got[i], want[i])
			}
		}
	})

	t.Run("run_wake_readahead_succeeds_on_real_file", func(t *testing.T) {
		dir := t.TempDir()
		mem := filepath.Join(dir, memName)
		if err := os.WriteFile(mem, make([]byte, 128*1024), 0o644); err != nil {
			t.Fatal(err)
		}
		ws := filepath.Join(dir, WorkingSetName)
		if err := os.WriteFile(ws, []byte("R 0\nR 1000\nW 8000\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := RunWakeReadAhead(mem, ws, MaxWakeReadAheadBytes); err != nil {
			t.Fatalf("RunWakeReadAhead: %v", err)
		}
	})

	t.Run("start_jailed_graceful_fallback_when_disabled_or_non_cgroup", func(t *testing.T) {
		dir := t.TempDir()
		ws := filepath.Join(dir, WorkingSetName)
		if err := os.WriteFile(ws, []byte("R 0\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		mem := filepath.Join(dir, memName)
		if err := os.WriteFile(mem, make([]byte, 8192), 0o644); err != nil {
			t.Fatal(err)
		}
		prev := WakeReadAheadBin
		t.Cleanup(func() { WakeReadAheadBin = prev })

		// Disabled when WakeReadAheadBin is empty.
		WakeReadAheadBin = ""
		if w, c := startJailedWakeReadAhead(context.Background(), dir, mem, ws); w != nil || c != nil {
			t.Fatalf("expected nil hooks when WakeReadAheadBin is empty")
		}

		// Non-cgroup directory returns (nil, nil) cleanly without error or panic.
		WakeReadAheadBin = "/bin/true"
		if w, c := startJailedWakeReadAhead(context.Background(), dir, mem, ws); w != nil || c != nil {
			if c != nil {
				c()
			}
			t.Fatalf("expected nil hooks for non-cgroup directory")
		}

		// Async helper also falls back cleanly when disabled or given a non-cgroup directory.
		WakeReadAheadBin = ""
		if tryFn, cancelFn := startJailedWakeReadAheadAsync(dir, mem, ws, MaxWakeReadAheadBytes); tryFn != nil || cancelFn != nil {
			t.Fatalf("expected nil async hooks when disabled")
		}
		WakeReadAheadBin = "/bin/true"
		if tryFn, cancelFn := startJailedWakeReadAheadAsync(dir, mem, ws, MaxWakeReadAheadBytes); tryFn != nil || cancelFn != nil {
			if cancelFn != nil {
				cancelFn()
			}
			t.Fatalf("expected nil async hooks for non-cgroup directory")
		}
	})

	t.Run("instance_record_readahead_if_done_is_nonblocking_and_cleans_up", func(t *testing.T) {
		var ready bool
		var cancelled int
		in := &Instance{
			Timings: map[string]time.Duration{},
			tryReadAhead: func() (time.Duration, bool) {
				if !ready {
					return 0, false
				}
				return 14 * time.Millisecond, true
			},
			cancelReadAhead: func() { cancelled++ },
		}
		// While still running, recordReadAheadIfDone returns immediately without setting Timings["readahead"].
		in.recordReadAheadIfDone()
		if got := in.Timings["readahead"]; got != 0 {
			t.Fatalf("Timings[readahead] = %v while still running, want 0", got)
		}
		// Once done, recordReadAheadIfDone captures timing and clears hooks.
		ready = true
		in.recordReadAheadIfDone()
		if got := in.Timings["readahead"]; got != 14*time.Millisecond {
			t.Fatalf("Timings[readahead] = %v, want 14ms", got)
		}
		// Subsequent stopReadAhead is a no-op because hooks were cleared.
		in.stopReadAhead()
		if cancelled != 0 {
			t.Fatalf("stopReadAhead cancelled %d times after completion, want 0", cancelled)
		}

		// If stopReadAhead runs while still in flight, cancel is invoked once.
		in2 := &Instance{
			Timings:         map[string]time.Duration{},
			tryReadAhead:    func() (time.Duration, bool) { return 0, false },
			cancelReadAhead: func() { cancelled++ },
		}
		in2.stopReadAhead()
		in2.stopReadAhead()
		if cancelled != 1 {
			t.Fatalf("stopReadAhead cancelled %d times, want 1", cancelled)
		}
	})

	t.Run("select_wake_sync_ranges_prioritizes_writes_and_low_high_reads", func(t *testing.T) {
		dir := t.TempDir()
		ws := filepath.Join(dir, WorkingSetName)
		// 2 writable pages in the middle (0x100000, 0x200000), plus 6 low R pages and 6 high R pages.
		content := "" +
			"R 0\nR 1000\nR 2000\nR 3000\nR 4000\nR 5000\n" +
			"W 100000\nW 200000\n" +
			"R 500000\nR 501000\nR 502000\nR 503000\nR 504000\nR 505000\n"
		if err := os.WriteFile(ws, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		// Cap sync to 6 pages (24 KiB): must include BOTH W pages + 2 lowest R pages (0, 1000) + 2 highest R pages (504000, 505000).
		syncRanges, adviseRanges, wsPages, err := selectWakeSyncRanges(ws, 0, 6*4096, wakeReadAheadGapBytes, MaxWakeReadAheadBytes)
		if err != nil {
			t.Fatal(err)
		}
		if wsPages != 14 {
			t.Fatalf("wsPages = %d, want 14", wsPages)
		}
		if len(adviseRanges) == 0 {
			t.Fatalf("expected non-empty adviseRanges")
		}
		want := [][2]int64{
			{0x0, 0x2000},
			{0x100000, 0x101000},
			{0x200000, 0x201000},
			{0x504000, 0x506000},
		}
		if len(syncRanges) != len(want) {
			t.Fatalf("syncRanges = %v, want %v", syncRanges, want)
		}
		for i := range want {
			if syncRanges[i] != want[i] {
				t.Fatalf("syncRanges[%d] = %v, want %v", i, syncRanges[i], want[i])
			}
		}
	})

	t.Run("select_wake_sync_ranges_handles_missing_ws_cleanly", func(t *testing.T) {
		syncRanges, adviseRanges, wsPages, err := selectWakeSyncRanges(filepath.Join(t.TempDir(), "missing"), wakeSyncReadAheadGapBytes, 64<<20, wakeReadAheadGapBytes, 128<<20)
		if err != nil || len(syncRanges) != 0 || len(adviseRanges) != 0 || wsPages != 0 {
			t.Fatalf("missing ws = (%v, %v, %d, %v), want empty/nil", syncRanges, adviseRanges, wsPages, err)
		}
	})

	t.Run("select_wake_sync_ranges_coalesces_gaps_when_entries_exceed_sync_cap_and_preserves_high_gpa", func(t *testing.T) {
		dir := t.TempDir()
		ws := filepath.Join(dir, WorkingSetName)
		// 20 pages total (10 low-GPA + 10 high-GPA, each separated by 8 KiB gaps <= 64 KiB syncGapBytes).
		// Budget = 48 KiB (12 pages < 20 entries): must coalesce the 8 KiB gaps into 1 low range and 1 high range,
		// preserve high-GPA pages, and keep total span bytes <= 48 KiB.
		var sb strings.Builder
		for i := 0; i < 10; i++ {
			sb.WriteString("R ")
			sb.WriteString(strconv.FormatInt(int64(i)*3*4096, 16))
			sb.WriteByte('\n')
		}
		for i := 0; i < 10; i++ {
			sb.WriteString("R ")
			sb.WriteString(strconv.FormatInt(0x7f000000+int64(i)*3*4096, 16))
			sb.WriteByte('\n')
		}
		if err := os.WriteFile(ws, []byte(sb.String()), 0o644); err != nil {
			t.Fatal(err)
		}
		got, _, wsPages, err := selectWakeSyncRanges(ws, 64<<10, 12*4096, wakeReadAheadGapBytes, MaxWakeReadAheadBytes)
		if err != nil {
			t.Fatal(err)
		}
		if wsPages != 20 {
			t.Fatalf("wsPages = %d, want 20", wsPages)
		}
		var totalBytes int64
		hasLow, hasHigh := false, false
		for _, r := range got {
			totalBytes += r[1] - r[0]
			if r[0] == 0 && r[1] >= 6*4096 {
				hasLow = true
			}
			if r[0] >= 0x7f000000 && r[1]-r[0] >= 6*4096 {
				hasHigh = true
			}
		}
		if totalBytes > 12*4096 {
			t.Fatalf("totalBytes = %d, want <= %d (ranges=%v)", totalBytes, 12*4096, got)
		}
		if len(got) != 2 || !hasLow || !hasHigh {
			t.Fatalf("expected 2 coalesced ranges covering both low and high GPA, got %v", got)
		}
	})

	t.Run("subtract_ranges_removes_tier1_covered_spans", func(t *testing.T) {
		base := [][2]int64{{0, 100}, {200, 300}, {400, 500}}
		covered := [][2]int64{{20, 50}, {80, 220}, {400, 500}}
		got := subtractRanges(base, covered)
		want := [][2]int64{{0, 20}, {50, 80}, {220, 300}}
		if len(got) != len(want) {
			t.Fatalf("subtractRanges = %v, want %v", got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("subtractRanges[%d] = %v, want %v", i, got[i], want[i])
			}
		}
	})
}
