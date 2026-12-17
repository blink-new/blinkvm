package vm

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCapWakeWorkingSet(t *testing.T) {
	t.Run("prefers_recent_when_non_empty", func(t *testing.T) {
		recent := map[uint64]bool{0x2000: true, 0x4000: false}
		resident := map[uint64]bool{0x1000: true, 0x2000: false, 0x3000: true}
		got := capWakeWorkingSet(recent, resident, 10)
		if len(got) != 2 || !hasKey(got, 0x2000) || !hasKey(got, 0x4000) {
			t.Fatalf("got %v, want recent pages only", got)
		}
		for off, w := range got {
			if w {
				t.Fatalf("offset 0x%x marked writable, want read-only", off)
			}
		}
	})

	t.Run("falls_back_to_resident_and_normalizes_read_only", func(t *testing.T) {
		resident := map[uint64]bool{0x1000: true, 0x5000: false}
		for _, recent := range []map[uint64]bool{nil, {}} {
			got := capWakeWorkingSet(recent, resident, 10)
			if len(got) != 2 || !hasKey(got, 0x1000) || !hasKey(got, 0x5000) {
				t.Fatalf("got %v, want resident fallback", got)
			}
			if got[0x1000] {
				t.Fatalf("fallback entry 0x1000 remained writable, want read-only")
			}
		}
	})

	t.Run("caps_to_lowest_offsets_as_read_only", func(t *testing.T) {
		src := map[uint64]bool{0x9000: true, 0x1000: true, 0x5000: false, 0x3000: true, 0x7000: true}
		got := capWakeWorkingSet(nil, src, 3)
		if len(got) != 3 {
			t.Fatalf("len = %d, want 3", len(got))
		}
		for _, want := range []uint64{0x1000, 0x3000, 0x5000} {
			w, ok := got[want]
			if !ok {
				t.Fatalf("missing lowest offset 0x%x in %v", want, got)
			}
			if w {
				t.Fatalf("offset 0x%x marked writable, want read-only", want)
			}
		}
	})

	t.Run("returns_nil_when_both_empty", func(t *testing.T) {
		if got := capWakeWorkingSet(nil, nil, 10); got != nil {
			t.Fatalf("got %v, want nil", got)
		}
	})
}

func TestWriteBoundedJailedWorkingSetNeverGrowsAcrossCycles(t *testing.T) {
	dir := t.TempDir()
	ws := filepath.Join(dir, "ws0.list")
	if err := os.WriteFile(ws, []byte("W 1000\nR 2000\nR 3000\nR 4000\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	const maxPages = 4
	for cycle := 1; cycle <= 5; cycle++ {
		next := filepath.Join(dir, fmt.Sprintf("ws%d.list", cycle))
		base := uint64(cycle * 0x10000)
		picked := map[uint64]bool{
			base + 0x1000: false,
			base + 0x2000: false,
			base + 0x3000: false,
		}
		if err := writeBoundedJailedWorkingSet(ws, next, picked, maxPages); err != nil {
			t.Fatalf("cycle %d: %v", cycle, err)
		}
		b, err := os.ReadFile(next)
		if err != nil {
			t.Fatalf("cycle %d read: %v", cycle, err)
		}
		lines := nonEmptyLines(string(b))
		if len(lines) != maxPages {
			t.Fatalf("cycle %d wrote %d lines, want %d:\n%s", cycle, len(lines), maxPages, string(b))
		}
		// Freshly-picked pages must be present; remaining 1 slot carries forward lowest prior entry (W 1000).
		text := string(b)
		if !strings.Contains(text, "W 1000\n") {
			t.Fatalf("cycle %d lost lowest prior entry W 1000:\n%s", cycle, text)
		}
		for off := range picked {
			want := fmt.Sprintf("R %x\n", off)
			if !strings.Contains(text, want) {
				t.Fatalf("cycle %d missing freshly-picked %q:\n%s", cycle, want, text)
			}
		}
		ws = next
	}
}

func TestWriteBoundedJailedWorkingSetPreservesHighGPAWakeCriticalPages(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "prior.list")
	dst := filepath.Join(dir, "next.list")
	// Prior working set contains high-GPA blink-guest/vsock pages (0x1f000000+) and cold golden kernel pages (0x2000..0x4000).
	priorText := strings.Join([]string{
		"W 2000",
		"R 3000",
		"R 4000",
		"W 1f000000",
		"R 1f001000",
		"R 1f002000",
	}, "\n") + "\n"
	if err := os.WriteFile(src, []byte(priorText), 0o644); err != nil {
		t.Fatal(err)
	}

	// Workload touched 20 low-GPA pages (exceeding maxPages=8) PLUS the 3 high-GPA blink-guest/vsock pages.
	picked := map[uint64]bool{
		0x1f000000: false,
		0x1f001000: false,
		0x1f002000: false,
	}
	for i := uint64(1); i <= 20; i++ {
		picked[0x10000+i*0x1000] = false
	}

	const maxPages = 8
	if err := writeBoundedJailedWorkingSet(src, dst, picked, maxPages); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	lines := nonEmptyLines(text)
	if len(lines) != maxPages {
		t.Fatalf("wrote %d lines, want %d:\n%s", len(lines), maxPages, text)
	}
	// All 3 hot high-GPA prior pages must survive (with their W/R mode preserved) despite 20 lower-GPA picked pages.
	for _, want := range []string{"W 1f000000\n", "R 1f001000\n", "R 1f002000\n"} {
		if !strings.Contains(text, want) {
			t.Fatalf("high-GPA wake-critical page %q was evicted:\n%s", strings.TrimSpace(want), text)
		}
	}
	// Remaining 5 slots fill with lowest freshly picked pages (0x11000..0x15000).
	for i := uint64(1); i <= 5; i++ {
		want := fmt.Sprintf("R %x\n", 0x10000+i*0x1000)
		if !strings.Contains(text, want) {
			t.Fatalf("missing freshly picked page %q:\n%s", strings.TrimSpace(want), text)
		}
	}

	// When picked has NO overlap with prior, priorReserve (25% = 2 pages) still preserves lowest cold prior pages.
	dst2 := filepath.Join(dir, "next2.list")
	disjointPicked := map[uint64]bool{}
	for i := uint64(1); i <= 20; i++ {
		disjointPicked[0x10000+i*0x1000] = false
	}
	if err := writeBoundedJailedWorkingSet(src, dst2, disjointPicked, maxPages); err != nil {
		t.Fatal(err)
	}
	b2, err := os.ReadFile(dst2)
	if err != nil {
		t.Fatal(err)
	}
	text2 := string(b2)
	if len(nonEmptyLines(text2)) != maxPages {
		t.Fatalf("disjoint wrote %d lines, want %d:\n%s", len(nonEmptyLines(text2)), maxPages, text2)
	}
	for _, want := range []string{"W 2000\n", "R 3000\n"} {
		if !strings.Contains(text2, want) {
			t.Fatalf("cold prior reserve page %q was evicted:\n%s", strings.TrimSpace(want), text2)
		}
	}
}

func TestWriteBoundedJailedWorkingSetWithFallbackPreservesLiveWritesAndResidentSlack(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "n0.list")
	// Simulate n=0 when golden/working-set.list is absent (src == ""), recent only saw 2 pages (one written),
	// and resident holds Activate-time blink-guest pages at high GPA plus kernel pages at low GPA.
	picked := map[uint64]bool{
		0x50000: true,  // live written page (blink-guest heap/vsock)
		0x51000: false, // live recent read page
	}
	fallback := map[uint64]bool{
		0x1000:     false,
		0x2000:     false,
		0x3000:     false,
		0x50000:    true,
		0x51000:    false,
		0x1f000000: false,
		0x1f001000: false,
		0x1f002000: false,
	}
	if err := writeBoundedJailedWorkingSetWithFallback("", dst, picked, fallback, 6); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	if got := len(nonEmptyLines(text)); got != 6 {
		t.Fatalf("wrote %d lines, want 6:\n%s", got, text)
	}
	// Live written page must stay W; recent read page must stay R; slack must capture both low-GPA and high-GPA fallback pages.
	for _, want := range []string{"W 50000\n", "R 51000\n", "R 1000\n", "R 1f002000\n"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing expected entry %q:\n%s", strings.TrimSpace(want), text)
		}
	}
}

func TestWriteBoundedJailedWorkingSetWithFallbackSplitsOversizedFreshWritesLowHigh(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "oversized-writes.list")
	// More than maxJailedWakeWritePages (2048) live written pages: 2100 low-GPA workload writes + 4 high-GPA
	// blink-guest heap/vsock writes, with no golden working-set.list (src == "").
	picked := make(map[uint64]bool, 2104)
	for i := uint64(0); i < 2100; i++ {
		picked[0x10000+i*4096] = true
	}
	highOffs := []uint64{0x7f000000, 0x7f001000, 0x7f002000, 0x7f003000}
	for _, off := range highOffs {
		picked[off] = true
	}
	if err := writeBoundedJailedWorkingSetWithFallback("", dst, picked, nil, 4096); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	wCount := 0
	for _, line := range nonEmptyLines(text) {
		if strings.HasPrefix(line, "W ") {
			wCount++
		}
	}
	if wCount != maxJailedWakeWritePages {
		t.Fatalf("W count = %d, want %d", wCount, maxJailedWakeWritePages)
	}
	// Both lowest-GPA kernel writes and highest-GPA blink-guest writes must keep their W mark.
	for _, want := range []string{"W 10000\n", "W 7f000000\n", "W 7f003000\n"} {
		if !strings.Contains(text, want) {
			t.Fatalf("expected %q to keep W mark when fresh writes exceed wBudget", strings.TrimSpace(want))
		}
	}
}

func nonEmptyLines(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		if strings.TrimSpace(line) != "" {
			out = append(out, line)
		}
	}
	return out
}

func hasKey(m map[uint64]bool, k uint64) bool {
	_, ok := m[k]
	return ok
}
