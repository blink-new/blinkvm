package stored

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestUploadThrottleWorkConservingAndWakeGated(t *testing.T) {
	dir := t.TempDir()
	written := map[string][]string{}
	u := &UploadThrottle{
		CgroupDir: dir,
		IODev:     "259:0",
		WakeIOBps: 4 << 20,
		WakeIOOps: 32,
		writeFile: func(path, data string) error {
			name := filepath.Base(path)
			written[name] = append(written[name], data)
			return nil
		},
	}

	u.applyIdleLocked(false)
	if got := last(written["cpu.idle"]); got != "1" {
		t.Fatalf("idle cpu.idle = %q, want 1", got)
	}
	if got := last(written["cpu.weight"]); got != "1" {
		t.Fatalf("idle cpu.weight = %q, want 1", got)
	}
	if got := last(written["io.weight"]); got != "1" {
		t.Fatalf("idle io.weight = %q, want 1", got)
	}
	if got := last(written["io.prio.class"]); got != "idle" {
		t.Fatalf("idle io.prio.class = %q, want idle", got)
	}
	if got := last(written["io.max"]); got != "259:0 rbps=max wbps=max riops=max wiops=max" {
		t.Fatalf("idle io.max = %q, want unlimited", got)
	}

	// Overlapping wakes hold io.max lowered until the last wake ends; duplicate end() calls are no-ops.
	end1 := u.BeginWake()
	wantWake := "259:0 rbps=4194304 wbps=4194304 riops=32 wiops=32"
	if got := last(written["io.max"]); got != wantWake {
		t.Fatalf("wake 1 io.max = %q, want %q", got, wantWake)
	}
	end2 := u.BeginWake()
	if len(written["io.max"]) != 2 {
		t.Fatalf("second overlapping wake should not rewrite io.max, got %v", written["io.max"])
	}
	end1()
	end1() // idempotent
	if got := last(written["io.max"]); got != wantWake {
		t.Fatalf("after end1 with wake 2 still active, io.max = %q, want %q", got, wantWake)
	}
	end2()
	if got := last(written["io.max"]); got != "259:0 rbps=max wbps=max riops=max wiops=max" {
		t.Fatalf("after all wakes ended, io.max = %q, want unlimited", got)
	}

	// Spot/drain flush lifts all CPU and I/O limits even while a wake is active, then restores cleanly.
	end3 := u.BeginWake()
	endFlush1 := u.BeginFlush()
	endFlush2 := u.BeginFlush()
	if got := last(written["cpu.idle"]); got != "0" {
		t.Fatalf("flush cpu.idle = %q, want 0", got)
	}
	if got := last(written["cpu.weight"]); got != "100" {
		t.Fatalf("flush cpu.weight = %q, want 100", got)
	}
	if got := last(written["io.weight"]); got != "100" {
		t.Fatalf("flush io.weight = %q, want 100", got)
	}
	if got := last(written["io.prio.class"]); got != "no-change" {
		t.Fatalf("flush io.prio.class = %q, want no-change", got)
	}
	if got := last(written["io.max"]); got != "259:0 rbps=max wbps=max riops=max wiops=max" {
		t.Fatalf("flush io.max = %q, want unlimited", got)
	}
	endFlush1()
	if got := last(written["cpu.idle"]); got != "0" {
		t.Fatalf("overlapping flush cpu.idle = %q, want 0", got)
	}
	ioWritesBefore := len(written["io.max"])
	endFlush2()
	if got := last(written["cpu.idle"]); got != "1" {
		t.Fatalf("post-flush cpu.idle = %q, want 1", got)
	}
	if got := last(written["io.prio.class"]); got != "idle" {
		t.Fatalf("post-flush io.prio.class = %q, want idle", got)
	}
	if got := last(written["io.max"]); got != wantWake {
		t.Fatalf("post-flush with wake 3 still active, io.max = %q, want %q", got, wantWake)
	}
	if len(written["io.max"]) != ioWritesBefore+1 {
		t.Fatalf("expected single io.max write restoring wake limit, got %d writes", len(written["io.max"])-ioWritesBefore)
	}
	end3()
	if got := last(written["io.max"]); got != "259:0 rbps=max wbps=max riops=max wiops=max" {
		t.Fatalf("final io.max = %q, want unlimited", got)
	}
}

func TestBackgroundUploadCommandClassification(t *testing.T) {
	for _, bg := range []string{"delta-checkpoint", "delta-digest", "delta-attach-signature", "delta-push"} {
		if !backgroundUploadCommands[bg] {
			t.Fatalf("expected %q to be classified as background upload", bg)
		}
	}
	for _, fg := range []string{"delta-pull", "head-get", "head-put", "state-collect"} {
		if backgroundUploadCommands[fg] {
			t.Fatalf("foreground command %q must NOT be throttled", fg)
		}
	}
	if !strings.Contains((&UploadThrottle{IODev: "259:0"}).ioMaxWake(), "rbps=4194304") {
		t.Fatalf("default WakeIOBps mismatch")
	}
}

func last(xs []string) string {
	if len(xs) == 0 {
		return ""
	}
	return xs[len(xs)-1]
}
