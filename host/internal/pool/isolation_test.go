package pool

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
)

func TestTheDiskBudgetNeverHandsOutMoreThanTheDiskHolds(t *testing.T) {
	const gib = int64(1) << 30
	b := NewDiskBudget(160 * gib) // 150 GiB after the reserve
	if !b.Take(74 * gib) {
		t.Fatal("the first VM's full quota fits")
	}
	if !b.Take(74 * gib) {
		t.Fatal("the second VM's full quota fits")
	}
	// 2 GiB are left: a third VM is refused rather than given a disk it could not fill.
	if b.Take(74*gib) || b.Left() != 2*gib {
		t.Fatalf("a third VM must be refused; %d GiB left", b.Left()/gib)
	}
	b.Give(74 * gib)
	if !b.Take(74 * gib) {
		t.Fatal("a destroyed VM's quota comes back")
	}
	if NewDiskBudget(5*gib).Left() != 0 {
		t.Fatal("a disk smaller than the reserve has no budget")
	}
	var kept int64
	b2 := NewDiskBudget(110 * gib) // 100 GiB after reserve
	b2.WithKeptDelta(func() int64 { return kept })
	if !b2.Take(60 * gib) {
		t.Fatal("initial 60 GiB quota should fit")
	}
	b2.Give(60 * gib)
	// Checkpoint persisted on disk consumes 50 GiB after the sandbox VM exits.
	kept = 50 * gib
	if b2.Left() != 50*gib {
		t.Fatalf("left after kept checkpoints = %d GiB, want 50 GiB", b2.Left()/gib)
	}
	if b2.Take(60 * gib) {
		t.Fatal("quota exceeding remaining space after kept checkpoints must be refused")
	}
	if !b2.Take(50 * gib) {
		t.Fatal("quota fitting remaining space after kept checkpoints should fit")
	}
}

func TestSharedHostM8i4xlargeDiskBudgetAdmitsSevenCustomerVMsAndRefusesEighth(t *testing.T) {
	const gib = int64(1) << 30
	// A 596 GiB gp3 data volume on an m8i.4xlarge leaves ~545 GiB free after base rootfs, goldens and XFS metadata,
	// giving 535 GiB of DiskBudget after DiskReserveBytes (10 GiB).
	b := NewDiskBudget(545 * gib)
	if b.Capacity() != 535*gib || b.Left() != 535*gib {
		t.Fatalf("budget capacity=%d GiB left=%d GiB, want 535 GiB", b.Capacity()/gib, b.Left()/gib)
	}
	// Worst-case 2-vCPU customer VM: 64 GiB rootfs + 8 GiB memory copy = 72 GiB most, plus 2 GiB headroom = 74 GiB.
	const most = 72 * gib
	const start = 15 * gib
	wantQuota := SharedQuota(most)
	if wantQuota != 74*gib {
		t.Fatalf("SharedQuota(72 GiB) = %d GiB, want 74 GiB", wantQuota/gib)
	}

	releases := make([]func(), 0, 7)
	for i := 1; i <= 7; i++ {
		q, rel, err := b.ReserveForVM(false, most, start)
		if err != nil {
			t.Fatalf("customer VM %d refused on sized m8i.4xlarge disk: %v", i, err)
		}
		if q != wantQuota {
			t.Fatalf("customer VM %d quota = %d GiB, want %d GiB", i, q/gib, wantQuota/gib)
		}
		releases = append(releases, rel)
	}
	if b.Taken() != 7*wantQuota {
		t.Fatalf("taken = %d GiB, want %d GiB", b.Taken()/gib, (7*wantQuota)/gib)
	}
	if b.Left() != 17*gib {
		t.Fatalf("left = %d GiB, want 17 GiB", b.Left()/gib)
	}
	if b.Taken()+b.Left() != b.Capacity() || b.Taken() > b.Capacity() {
		t.Fatalf("budget invariant broken: taken=%d left=%d cap=%d", b.Taken(), b.Left(), b.Capacity())
	}

	// An 8th customer VM cannot fit the remaining 17 GiB and is strictly refused with zero overcommit.
	if _, _, err := b.ReserveForVM(false, most, start); err == nil {
		t.Fatal("8th customer VM must be refused when disk budget has 17 GiB left")
	}
	if b.Taken() != 7*wantQuota || b.Left() != 17*gib {
		t.Fatalf("refused 8th VM altered budget: taken=%d GiB left=%d GiB", b.Taken()/gib, b.Left()/gib)
	}

	// Double-calling release is idempotent and never inflates budget above Capacity.
	releases[0]()
	releases[0]()
	if b.Taken() != 6*wantQuota || b.Left() != 17*gib+wantQuota {
		t.Fatalf("after releasing 1 VM twice: taken=%d GiB left=%d GiB", b.Taken()/gib, b.Left()/gib)
	}
	// Freed slot allows one replacement customer VM.
	q, rel8, err := b.ReserveForVM(false, most, start)
	if err != nil || q != wantQuota {
		t.Fatalf("replacement VM after release: quota=%d err=%v", q, err)
	}
	rel8()
	for _, rel := range releases[1:] {
		rel()
	}
	if b.Taken() != 0 || b.Left() != b.Capacity() {
		t.Fatalf("after releasing all VMs: taken=%d GiB left=%d GiB cap=%d GiB", b.Taken()/gib, b.Left()/gib, b.Capacity()/gib)
	}
	// Excessive Give is clamped so left never exceeds Capacity.
	b.Give(100 * gib)
	if b.Left() != b.Capacity() || b.Taken() != 0 {
		t.Fatalf("over-Give inflated budget: left=%d GiB cap=%d GiB taken=%d", b.Left()/gib, b.Capacity()/gib, b.Taken())
	}
}

func TestDiskBudgetAvailableTracksTakenAndMeasuredFree(t *testing.T) {
	const gib = int64(1) << 30
	measured := 545 * gib
	b := NewDiskBudget(measured)
	b.MeasureWith(func() (int64, error) { return measured, nil })

	// 7 customer VMs reserve 518 GiB (leaving 17 GiB); none has written yet so measured free is still 545 GiB.
	for i := 0; i < 7; i++ {
		if !b.Take(74 * gib) {
			t.Fatalf("take %d failed", i+1)
		}
	}
	if got := b.Available(); got != 17*gib {
		t.Fatalf("Available before writes = %d GiB, want 17 GiB (never over-report reserved customer quota)", got/gib)
	}
	// Customer VMs write 400 GiB -> measured free drops to 145 GiB (135 GiB after reserve); Available stays 17 GiB.
	measured = 145 * gib
	if got := b.Available(); got != 17*gib {
		t.Fatalf("Available during writes = %d GiB, want 17 GiB", got/gib)
	}
	// An external writer shrinks measured free to 18 GiB (8 GiB after reserve) -> Available caps down to 8 GiB.
	measured = 18 * gib
	if got := b.Available(); got != 8*gib {
		t.Fatalf("Available under external disk pressure = %d GiB, want 8 GiB", got/gib)
	}
	// Measurement failure fails closed to 0.
	b.MeasureWith(func() (int64, error) { return 0, fmt.Errorf("statfs failed") })
	if got := b.Available(); got != 0 {
		t.Fatalf("Available on statfs error = %d, want 0", got)
	}
}

func TestDiskBudgetConcurrentTakeGiveNeverOvercommits(t *testing.T) {
	const gib = int64(1) << 30
	// Exact space for 7 x 74 GiB VMs + 10 GiB reserve + 5 GiB slack.
	b := NewDiskBudget(7*74*gib + DiskReserveBytes + 5*gib)
	const quota = 74 * gib

	var active atomic.Int64
	var maxActive atomic.Int64
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				if b.Take(quota) {
					cur := active.Add(1)
					for {
						prev := maxActive.Load()
						if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
							break
						}
					}
					if b.Taken() > b.Capacity() {
						t.Errorf("overcommitted disk: taken=%d > cap=%d", b.Taken(), b.Capacity())
					}
					active.Add(-1)
					b.Give(quota)
				}
			}
		}()
	}
	wg.Wait()
	if maxActive.Load() > 7 {
		t.Fatalf("admitted %d concurrent VMs, max allowed is 7", maxActive.Load())
	}
	if b.Taken() != 0 || b.Left() != b.Capacity() {
		t.Fatalf("budget leaked: taken=%d left=%d cap=%d", b.Taken(), b.Left(), b.Capacity())
	}
}
