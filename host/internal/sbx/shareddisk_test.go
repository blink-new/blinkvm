package sbx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// sparseDisk makes a disk file of apparentMiB that holds heldMiB of data at its start, the rest holes: a template disk
// as template-rootfs.sh builds it (about 20 GiB, mostly free space).
func sparseDisk(t *testing.T, path string, apparentMiB, heldMiB int) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.Truncate(int64(apparentMiB) << 20); err != nil {
		t.Fatal(err)
	}
	writeMiB(t, f, 0, heldMiB)
}

// writeMiB writes n MiB of data into f at offset off MiB: a guest writing into its disk's holes.
func writeMiB(t *testing.T, f *os.File, off, n int) {
	t.Helper()
	buf := make([]byte, 1<<20)
	for i := range buf {
		buf[i] = 0xa5
	}
	for i := range n {
		if _, err := f.WriteAt(buf, int64(off+i)<<20); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Sync(); err != nil {
		t.Fatal(err)
	}
}

// A disk is counted by what it holds, never by its apparent size: a 20 GiB template disk holding 8 MiB counts 8 MiB
// (and a few blocks of the file system's own), and a disk that holds all of itself counts all of it.
func TestADiskCountsWhatItHoldsNotItsApparentSize(t *testing.T) {
	dir := t.TempDir()
	sparse := filepath.Join(dir, "sparse.ext4")
	sparseDisk(t, sparse, 20480, 8)
	st, err := os.Stat(sparse)
	if err != nil {
		t.Fatal(err)
	}
	got, err := allocatedMiBOf(sparse)
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() != 20480<<20 || got < 8 || got > 12 {
		t.Fatalf("a 20 GiB disk holding 8 MiB: apparent %d MiB, counted %d MiB", st.Size()>>20, got)
	}
	full := filepath.Join(dir, "full.ext4")
	sparseDisk(t, full, 16, 16)
	if got, err := allocatedMiBOf(full); err != nil || got < 16 || got > 17 {
		t.Fatalf("a 16 MiB disk holding all of itself: counted %d MiB (%v)", got, err)
	}
	if allocatedMiB(filepath.Join(dir, "missing")) != -1 {
		t.Fatal("a missing disk counted")
	}
}

// fakeBudget is a jailed host's disk budget of leftBytes.
type fakeBudget struct{ left, taken int64 }

func (b *fakeBudget) Take(n int64) bool {
	if n <= 0 || n > b.left {
		return false
	}
	b.left -= n
	b.taken += n
	return true
}

func (b *fakeBudget) Give(n int64) { b.left += n; b.taken -= n }

// A jailed VM's charge, which is also its quota, holds its disk whole and checkpoint room for what the disk holds: it
// starts at need(A) for the disk it was restored from, stays while the guest writes less than half the headroom, rises
// with the next measurement once it writes more (two bytes of checkpoint room for each byte), stops at what the budget
// holds, and goes back whole.
func TestAJailedVMsDiskChargeGrowsAsItWrites(t *testing.T) {
	const mib = int64(1) << 20
	disk := filepath.Join(t.TempDir(), "rootfs.ext4")
	sparseDisk(t, disk, 20480, 0)
	f, err := os.OpenFile(disk, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	measure := func() (int64, error) { return allocatedBytes(disk) }
	start, _ := measure()
	budget := &fakeBudget{left: 100 << 30}
	var quotas []int64
	d := &sharedDisk{budget: budget, k: 2, fixed: 20480*mib + 3*(512*mib) + 64*mib + 64*mib, headroom: 64 * mib, id: "sbx"}
	d.taken = d.need(start)
	if !budget.Take(d.taken) {
		t.Fatal("setup: the first charge")
	}
	first := d.taken
	if d.grow() != 0 {
		t.Fatal("a charge grew before the VM was attached")
	}
	d.attach(measure, func(q int64) error { quotas = append(quotas, q); return nil })
	if d.grow() != 0 || d.quota() != first {
		t.Fatalf("a VM that wrote nothing: quota %d MiB, want %d MiB", d.quota()>>20, first>>20)
	}
	// 8 MiB written, 16 MiB more of checkpoint room: under half the 64 MiB headroom, so the quota stays.
	writeMiB(t, f, 0, 8)
	if d.grow() != 0 {
		t.Fatalf("8 MiB written raised the quota to %d MiB", d.quota()>>20)
	}
	// 32 MiB written in all: 64 MiB more needed, past half the headroom, so it rises to need(A) at once.
	writeMiB(t, f, 8, 24)
	a, _ := measure()
	if add := d.grow(); add <= 0 || d.quota() != d.need(a) || len(quotas) != 1 || quotas[0] != d.need(a) ||
		budget.taken != d.need(a) {
		t.Fatalf("32 MiB written: added %d, quota %d MiB, need %d MiB, raises %v, budget %d MiB",
			add, d.quota()>>20, d.need(a)>>20, quotas, budget.taken>>20)
	}
	if got := d.quota() - first; got < 2*32*mib || got > 2*36*mib {
		t.Fatalf("32 MiB written grew the charge by %d MiB, want about 64 MiB (two checkpoint copies)", got>>20)
	}
	// A budget without room leaves the quota where it is; the guest's writes past it fail, never the host's disk.
	budget.left = 0
	before := d.quota()
	writeMiB(t, f, 32, 64)
	if d.grow() != 0 || d.quota() != before || len(quotas) != 1 {
		t.Fatalf("a full budget raised the quota to %d MiB", d.quota()>>20)
	}
	// Room again: the next measurement takes it.
	budget.left = 100 << 30
	if d.grow() <= 0 || len(quotas) != 2 {
		t.Fatalf("room again: quota %d MiB, raises %v", d.quota()>>20, quotas)
	}
	// A raise the VM's end refused gives back what it took.
	taken := budget.taken
	d.raise = func(int64) error { return errDiskVMGone }
	writeMiB(t, f, 96, 64)
	if d.grow() != 0 || budget.taken != taken {
		t.Fatalf("a refused raise kept %d MiB of budget", (budget.taken-taken)>>20)
	}
	d.give()
	d.give()
	if budget.taken != 0 {
		t.Fatalf("after give: %d MiB still taken", budget.taken>>20)
	}
	if d.grow() != 0 {
		t.Fatal("a given-back charge grew")
	}
}

// On an unjailed host a running checkpointable sandbox owes its disk twice, fixed when it starts: the live disk and
// the copy a checkpoint pins (sandboxDiskCharge doubles DiskMiB). Two v2 sandboxes are admitted only when the free
// space covers twice each disk beside their checkpoints' memory; what they write changes nothing they owe, and a
// running checkpoint (the Spot final one, through CheckpointByTeam, included) takes no disk check: it always proceeds.
func TestUnjailedCheckpointableSandboxesOweTheirDiskTwiceAndCheckpointsAlwaysProceed(t *testing.T) {
	const disk = 2 * 22803 // sandbox-default:2, checkpointable, on an unjailed host
	need := disk + 1000 + diskSlackMiB
	h, d := newDiskHarness(t, 1000+2*need, Options{Idle: -1, DiskReserveMiB: 1000, DiskMiB: map[string]int{"t2": disk}})
	var ids []string
	var clones []*idleClone
	for range 2 {
		c, err := h.m.Create(context.Background(), me, "t2", false)
		if err != nil {
			t.Fatalf("a v2 sandbox the disk holds twice: %v", err)
		}
		s, _ := h.m.get(me, c.ID)
		s.mu.Lock()
		clones = append(clones, s.clone.(*idleClone))
		s.mu.Unlock()
		ids = append(ids, c.ID)
	}
	if _, err := h.m.Create(context.Background(), me, "t2", false); !errors.Is(err, ErrDiskFull) {
		t.Fatalf("a third: %v", err)
	}
	if got := h.m.Disk().OwedMiB; got != 2*need {
		t.Fatalf("owed %d MiB, want %d (each disk twice, and its checkpoint)", got, 2*need)
	}
	// The guests write until the disk is full: what they owe does not move, and their checkpoints still proceed.
	d.other.Store(int64(2 * need))
	if got := h.m.Disk().OwedMiB; got != 2*need {
		t.Fatalf("after the guests wrote: owed %d MiB", got)
	}
	if _, err := h.m.Checkpoint(context.Background(), me, ids[0]); err != nil {
		t.Fatalf("a running checkpoint on a full disk: %v", err)
	}
	if err := h.m.CheckpointByTeam(context.Background(), me.Team, ids[1]); err != nil {
		t.Fatalf("the Spot final checkpoint on a full disk: %v", err)
	}
	if clones[0].runs.Load() != 1 || clones[1].runs.Load() != 1 {
		t.Fatalf("checkpoints taken: %d and %d, want 1 each", clones[0].runs.Load(), clones[1].runs.Load())
	}
	// One fewer byte of room than two disks twice: the second is refused.
	h2, _ := newDiskHarness(t, 1000+2*need-1, Options{Idle: -1, DiskReserveMiB: 1000, DiskMiB: map[string]int{"t2": disk}})
	if _, err := h2.m.Create(context.Background(), me, "t2", false); err != nil {
		t.Fatal(err)
	}
	if _, err := h2.m.Create(context.Background(), me, "t2", false); !errors.Is(err, ErrDiskFull) {
		t.Fatalf("a second v2 sandbox a MiB short of twice its disk: %v", err)
	}
}

// A jailed guest that writes its whole disk never makes its checkpoint fail for quota: its disk is held whole, so its
// writes never reach the checkpoints' room, and that room grows with what the disk holds while the budget has room.
// Because runningLocal's rootfs.ext4 is unlinked right after KeepLocal publishes it outside the jail (DropDisk), at
// every step the jail holds the live disk, the pinned runningLocal's memory (no disk copy), and the new checkpoint
// being taken: k=1 (one byte of checkpoint disk room per byte written) plus 2x memory and headroom covers every step
// up to a 100%-full disk.
func TestAJailedGuestWritingItsWholeDiskNeverFailsItsCheckpointForQuota(t *testing.T) {
	const mib = int64(1) << 20
	const diskMiB, memMiB, headroom = 512, 128, 192 * mib
	disk := filepath.Join(t.TempDir(), "rootfs.ext4")
	sparseDisk(t, disk, diskMiB, 8)
	f, err := os.OpenFile(disk, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	measure := func() (int64, error) { return allocatedBytes(disk) }
	a0, _ := measure()
	state := 1 * mib
	most := diskMiB*mib + memMiB*mib + state
	budget := &fakeBudget{left: 100 << 30}
	d := &sharedDisk{budget: budget, k: 1, fixed: most + headroom + 2*memMiB*mib, headroom: headroom, id: "sbx"}
	d.taken = d.need(a0)
	budget.Take(d.taken)
	d.attach(measure, func(int64) error { return nil })
	pinnedMem := memMiB * mib // runningLocal keeps mem + lists as in.memSource; its rootfs.ext4 is dropped after KeepLocal
	for written := 8; written < diskMiB; written += 16 {
		writeMiB(t, f, written, min(16, diskMiB-written))
		d.grow()
		a, _ := measure()
		used := a + memMiB*mib + state + pinnedMem // live disk, live mem/state, pinned runningLocal mem (no disk copy)
		need := memMiB*mib + a + 64*mib            // new checkpoint: mem, reflink of live disk, state + lists
		if room := d.quota() - used; room < need {
			t.Fatalf("%d of %d MiB written: %d MiB of quota left for a %d MiB checkpoint", written+16, diskMiB, room>>20, need>>20)
		}
	}
}
