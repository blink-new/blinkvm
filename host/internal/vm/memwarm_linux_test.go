//go:build linux

package vm

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestCoalesceMemSpansPriorityAndBudget(t *testing.T) {
	const pg = uint64(warmPageSize)

	// Delta pages take priority over existing and pre pages when maxBytes is tight, and merging small gaps never
	// exceeds maxBytes.
	delta := []uint64{10 * pg, 12 * pg}           // gap of 1 page (4 KiB <= warmMaxGap)
	existing := []uint64{20 * pg, 21 * pg}        // contiguous
	pre := []uint64{100 * pg, 101 * pg, 102 * pg} // should be cut off by maxBytes

	// Budget for exactly 4 pages (16 KiB): takes both delta pages + both existing pages, zero extra gap budget so
	// 10*pg and 12*pg stay split rather than exceeding maxBytes.
	spans := coalesceMemSpans(delta, existing, pre, 4*warmPageSize)
	var total int64
	for _, s := range spans {
		total += s.length
	}
	if total > 4*warmPageSize {
		t.Fatalf("total span bytes %d exceeded maxBytes %d: %+v", total, 4*warmPageSize, spans)
	}
	if len(spans) != 3 {
		t.Fatalf("got %d spans %+v, want 3 ([10], [12], [20..22))", len(spans), spans)
	}

	// With 1 page of slack (5 pages = 20 KiB) and no pre pages, the 1-page gap between 10*pg and 12*pg coalesces into
	// a single [10..13) span, still within 5*warmPageSize.
	spans = coalesceMemSpans(delta, existing, nil, 5*warmPageSize)
	total = 0
	for _, s := range spans {
		total += s.length
	}
	if total != 5*warmPageSize {
		t.Fatalf("got total %d, want %d: %+v", total, 5*warmPageSize, spans)
	}
	if len(spans) != 2 || spans[0] != (memSpan{off: int64(10 * pg), length: 3 * warmPageSize}) || spans[1] != (memSpan{off: int64(20 * pg), length: 2 * warmPageSize}) {
		t.Fatalf("unexpected coalesced spans: %+v", spans)
	}
}

func TestWarmMemCacheFallbackSparseAndLearnedSpans(t *testing.T) {
	dir := t.TempDir()
	memPath := filepath.Join(dir, "base.mem")
	f, err := os.Create(memPath)
	if err != nil {
		t.Fatal(err)
	}
	// Sparse 64 MiB file: 1 MiB data at offset 0, 1 MiB data at offset 60 MiB, holes everywhere else.
	if err := f.Truncate(64 << 20); err != nil {
		f.Close()
		t.Fatal(err)
	}
	chunk := make([]byte, 1<<20)
	for i := range chunk {
		chunk[i] = 0x5a
	}
	if _, err := f.WriteAt(chunk, 0); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if _, err := f.WriteAt(chunk, 60<<20); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	g := &Golden{Dir: dir}
	g.InitWake()
	in := &Instance{golden: g, memSource: memPath, mapped: memPath}

	// Fallback mode: reads low and high non-zero data extents without scanning the middle hole.
	n, err := in.WarmMemCache(context.Background(), 4<<20)
	if err != nil {
		t.Fatalf("fallback WarmMemCache: %v", err)
	}
	if n != 2<<20 {
		t.Fatalf("fallback read %d bytes, want %d (2 MiB of non-zero data)", n, 2<<20)
	}

	// Shallow copy (like RecordWorkingSet's view := *g) shares the same *goldenWake pointer without copying a lock.
	view := *g
	spans := []memSpan{
		{off: 0, length: 512 << 10},
		{off: 60 << 20, length: 512 << 10},
	}
	view.wake.spans.Store(&spans)
	if g.wake.spans.Load() != &spans {
		t.Fatal("shallow copy of Golden did not share wake span state")
	}
	n, err = in.WarmMemCache(context.Background(), 768<<10)
	if err != nil {
		t.Fatalf("learned WarmMemCache: %v", err)
	}
	if n != 768<<10 {
		t.Fatalf("learned read %d bytes, want %d", n, 768<<10)
	}

	// Cancelled context exits cleanly.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := in.WarmMemCache(ctx, 4<<20); err == nil {
		t.Fatal("expected error on cancelled context")
	}
}
