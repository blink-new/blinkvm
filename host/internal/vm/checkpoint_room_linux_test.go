//go:build linux

package vm

import (
	"errors"
	"testing"
)

// A jailed checkpoint takes its memory and a reflink of its disk out of the VM's quota. When a denied raise left the
// quota short, the checkpoint is skipped before its snapshot: the VMM's record of written pages is untouched, so the
// VM stays checkpointable and its next checkpoint is a diff holding everything since the last one. A failure past the
// snapshot (the record restarted) makes the next checkpoint write the whole memory, and never turns checkpointing off.
func TestADeniedRaiseSkipsTheCheckpointAndAFailurePastItMakesTheNextFull(t *testing.T) {
	const mib = int64(1) << 20
	in := &Instance{checkpointable: true, memMiB: 1024}
	need := checkpointNeed(1024*mib, 13<<30)
	if need != 1024*mib+13<<30+64*mib {
		t.Fatalf("a checkpoint of 1 GiB of memory and a 13 GiB disk needs %d MiB", need>>20)
	}
	// The budget denied the raise: 24 GiB used of a 30 GiB quota leaves 6 GiB, short of 14 GiB.
	err := in.checkpointRoom(30<<30, 24<<30, 1024*mib, 13<<30)
	if !errors.Is(err, ErrCheckpointNoRoom) || errors.Is(err, ErrNotCheckpointable) {
		t.Fatalf("a checkpoint the quota has no room for: %v", err)
	}
	if !in.checkpointable || in.needFull {
		t.Fatalf("after a skipped checkpoint: checkpointable %t, next one full %t (want a diff)", in.checkpointable, in.needFull)
	}
	if err := in.checkpointRoom(40<<30, 24<<30, 1024*mib, 13<<30); err != nil {
		t.Fatalf("a checkpoint that fits: %v", err)
	}
	in.snapshotLost()
	if !in.checkpointable || !in.needFull {
		t.Fatalf("after a checkpoint failed past its snapshot: checkpointable %t, next one full %t", in.checkpointable, in.needFull)
	}
}

// A quota raise waits on no checkpoint: one under way answers ErrBusy at once, and a VM being destroyed ErrDestroyed.
func TestAQuotaRaiseNeverWaitsOnACheckpoint(t *testing.T) {
	in := &Instance{}
	in.ckMu.Lock()
	if err := in.RaiseDiskQuota(1 << 30); !errors.Is(err, ErrBusy) {
		t.Fatalf("a raise during a checkpoint: %v", err)
	}
	in.ckMu.Unlock()
	in.destroyed = true
	if err := in.RaiseDiskQuota(1 << 30); !errors.Is(err, ErrDestroyed) {
		t.Fatalf("a raise after Destroy began: %v", err)
	}
}
