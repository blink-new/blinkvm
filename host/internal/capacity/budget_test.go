package capacity

import (
	"sync"
	"sync/atomic"
	"testing"
)

func TestBudgetFloorsBorrowingAndConcurrency(t *testing.T) {
	capRes := Resources{VCPUs: 20, MemMiB: 20000, DiskMiB: 100000}
	ciFloor, sbxFloor := DefaultFloors(capRes)
	if ciFloor != (Resources{VCPUs: 12, MemMiB: 12000, DiskMiB: 60000}) {
		t.Fatalf("ci floor = %+v", ciFloor)
	}
	if sbxFloor != (Resources{VCPUs: 5, MemMiB: 5000, DiskMiB: 25000}) {
		t.Fatalf("sandbox floor = %+v", sbxFloor)
	}
	b := NewBudget(BudgetConfig{Cap: capRes, FloorCI: ciFloor, FloorSandbox: sbxFloor})
	// Sandboxes may take their 25% floor plus the 15% unreserved slack (40% = 8 vCPUs, 8000 MiB, 40000 MiB), never CI's 60%.
	if c, m, d := b.TryReserve(ClassSandbox, Resources{VCPUs: 8, MemMiB: 8000, DiskMiB: 40000}); !c || !m || !d {
		t.Fatalf("sandbox borrow refused: cpu=%v mem=%v disk=%v", c, m, d)
	}
	if c, m, d := b.TryReserve(ClassSandbox, Resources{VCPUs: 1, MemMiB: 1, DiskMiB: 1}); c || m || d {
		t.Fatalf("sandbox entered CI floor: cpu=%v mem=%v disk=%v", c, m, d)
	}
	// CI still gets its entire 60% floor immediately.
	if c, m, d := b.TryReserve(ClassCI, ciFloor); !c || !m || !d {
		t.Fatalf("CI floor blocked: cpu=%v mem=%v disk=%v", c, m, d)
	}
	if c, m, d := b.TryReserve(ClassCI, Resources{VCPUs: 1, MemMiB: 1, DiskMiB: 1}); c || m || d {
		t.Fatalf("CI oversubscribed host: cpu=%v mem=%v disk=%v", c, m, d)
	}
	b.Release(ClassSandbox, Resources{VCPUs: 8, MemMiB: 8000, DiskMiB: 40000})
	b.Release(ClassCI, ciFloor)

	// CI may borrow up to 75% (leaving sandboxes their 25% floor).
	if c, m, d := b.TryReserve(ClassCI, Resources{VCPUs: 15, MemMiB: 15000, DiskMiB: 75000}); !c || !m || !d {
		t.Fatalf("CI borrow refused: cpu=%v mem=%v disk=%v", c, m, d)
	}
	if c, m, d := b.TryReserve(ClassCI, Resources{VCPUs: 1, MemMiB: 1, DiskMiB: 1}); c || m || d {
		t.Fatalf("CI entered sandbox floor: cpu=%v mem=%v disk=%v", c, m, d)
	}
	b.Release(ClassCI, Resources{VCPUs: 15, MemMiB: 15000, DiskMiB: 75000})

	// Concurrent CI and sandbox reservations never oversubscribe any dimension.
	var held atomic.Int64
	held.Store(1000)
	cb := NewBudget(BudgetConfig{
		Cap:            capRes,
		FloorCI:        ciFloor,
		FloorSandbox:   sbxFloor,
		HeldMem:        func() int { return int(held.Load()) },
		DiskFree:       func() (int64, error) { return int64(110000) << 20, nil },
		DiskReserveMiB: 10000,
	})
	var wg sync.WaitGroup
	for g := range 8 {
		class := ClassSandbox
		if g%2 == 0 {
			class = ClassCI
		}
		unit := Resources{VCPUs: 2, MemMiB: 1500, DiskMiB: 7500}
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				if c, m, d := cb.TryReserve(class, unit); c && m && d {
					tot := cb.Used(ClassCI).add(cb.Used(ClassSandbox))
					if tot.VCPUs > capRes.VCPUs || tot.MemMiB+int(held.Load()) > capRes.MemMiB || tot.DiskMiB > capRes.DiskMiB {
						t.Errorf("oversubscribed: total=%+v held=%d cap=%+v", tot, held.Load(), capRes)
					}
					cb.Release(class, unit)
				}
			}
		}()
	}
	wg.Wait()
	if got := cb.Used(ClassCI).add(cb.Used(ClassSandbox)); got != (Resources{}) {
		t.Fatalf("leaked reservation: %+v", got)
	}
}

func TestBudgetClampsOverlappingFloorsAndRoutesOnFree(t *testing.T) {
	b := NewBudget(BudgetConfig{
		Cap:          Resources{VCPUs: 10, MemMiB: 1000, DiskMiB: 500},
		FloorCI:      Resources{VCPUs: 8, MemMiB: 800, DiskMiB: 400},
		FloorSandbox: Resources{VCPUs: 5, MemMiB: 500, DiskMiB: 300},
	})
	if got := b.Floor(ClassCI); got != (Resources{VCPUs: 8, MemMiB: 800, DiskMiB: 400}) {
		t.Fatalf("ci floor altered: %+v", got)
	}
	if got := b.Floor(ClassSandbox); got != (Resources{VCPUs: 2, MemMiB: 200, DiskMiB: 100}) {
		t.Fatalf("sandbox floor not clamped to remainder: %+v", got)
	}
	var ciCalls, sbxCalls atomic.Int32
	b.OnFree(ClassCI, func() { ciCalls.Add(1) })
	b.OnFree(ClassSandbox, func() { sbxCalls.Add(1) })
	b.TryReserve(ClassCI, Resources{VCPUs: 2})
	b.Release(ClassCI, Resources{VCPUs: 2})
	if ciCalls.Load() != 1 || sbxCalls.Load() != 0 {
		t.Fatalf("onFree counts ci=%d sbx=%d, want 1, 0", ciCalls.Load(), sbxCalls.Load())
	}
}

func TestBudgetHeadroomDynamicDiskSmallFloorsAndGuards(t *testing.T) {
	// Small hosts keep non-zero floors where capacity >= 3 without locking out a 1-unit or 2-unit host.
	ci1, sbx1 := DefaultFloors(Resources{VCPUs: 1})
	if ci1.VCPUs != 0 || sbx1.VCPUs != 0 {
		t.Fatalf("cap=1 floors = (%+v, %+v), want (0, 0)", ci1, sbx1)
	}
	ci2, sbx2 := DefaultFloors(Resources{VCPUs: 2})
	if ci2.VCPUs != 1 || sbx2.VCPUs != 0 {
		t.Fatalf("cap=2 floors = (%+v, %+v), want (1, 0)", ci2, sbx2)
	}
	ci3, sbx3 := DefaultFloors(Resources{VCPUs: 3})
	if ci3.VCPUs != 1 || sbx3.VCPUs != 1 {
		t.Fatalf("cap=3 floors = (%+v, %+v), want (1, 1)", ci3, sbx3)
	}

	// Dynamic disk floors scale with current usable space so kept checkpoints do not collapse sandbox disk room to 0.
	var freeMiB atomic.Int64
	freeMiB.Store(110000) // 100000 usable after 10000 reserve
	var heldMiB atomic.Int64
	b := NewBudget(BudgetConfig{
		Cap:                 Resources{VCPUs: 16, MemMiB: 1000},
		FloorCI:             Resources{VCPUs: 10, MemMiB: 600},
		FloorSandbox:        Resources{VCPUs: 4, MemMiB: 250},
		DiskFloorCIPct:      DefaultCIFloorPct,
		DiskFloorSandboxPct: DefaultSandboxFloorPct,
		HeldMem:             func() int { return int(heldMiB.Load()) },
		DiskFree:            func() (int64, error) { return freeMiB.Load() << 20, nil },
		DiskReserveMiB:      10000,
	})
	freeMiB.Store(60000) // 50000 usable: CI floor scales from 60000 down to 30000, leaving 20000 for sandboxes
	room, unusedOther, bounded := b.Snapshot(ClassSandbox)
	if !bounded || room.DiskMiB != 20000 || unusedOther.DiskMiB != 30000 {
		t.Fatalf("dynamic sandbox snapshot = room=%+v unusedOther=%+v bounded=%v", room, unusedOther, bounded)
	}
	if ciFloor := b.Floor(ClassCI).DiskMiB; ciFloor != 30000 {
		t.Fatalf("dynamic CI disk floor = %d, want 30000", ciFloor)
	}

	// Snapshot reports unused sandbox floor for ClassCI so idle mixed hosts are not mistaken for busy.
	ciRoom, sbxUnused, _ := b.Snapshot(ClassCI)
	if ciRoom.VCPUs != 12 || sbxUnused.VCPUs != 4 || ciRoom.MemMiB != 750 || sbxUnused.MemMiB != 250 {
		t.Fatalf("idle CI snapshot = room=%+v unusedOther=%+v", ciRoom, sbxUnused)
	}

	// Headroom returns signed negative margin when held memory pushes usage beyond cap.
	heldMiB.Store(500)
	head, _ := b.Headroom(ClassSandbox)
	if head.MemMiB != -100 {
		t.Fatalf("signed sandbox memory headroom = %d, want -100", head.MemMiB)
	}
	if got := b.Room(ClassSandbox).MemMiB; got != 0 {
		t.Fatalf("clamped sandbox room = %d, want 0", got)
	}

	// Negative reservations are rejected; negative and duplicate releases never push Used below zero.
	if c, m, d := b.TryReserve(ClassSandbox, Resources{VCPUs: -1}); c || m || d {
		t.Fatalf("negative reservation accepted: %v %v %v", c, m, d)
	}
	heldMiB.Store(0)
	var freedCalls atomic.Int32
	b.OnFree(ClassSandbox, func() { freedCalls.Add(1) })
	if c, m, d := b.TryReserve(ClassSandbox, Resources{VCPUs: 2, MemMiB: 100}); !c || !m || !d {
		t.Fatalf("valid reserve failed: %v %v %v", c, m, d)
	}
	b.Release(ClassSandbox, Resources{VCPUs: -2})
	if got := b.Used(ClassSandbox).VCPUs; got != 2 {
		t.Fatalf("negative release mutated Used: %d", got)
	}
	b.Release(ClassSandbox, Resources{VCPUs: 2, MemMiB: 100})
	b.Release(ClassSandbox, Resources{VCPUs: 2, MemMiB: 100}) // double release must clamp to 0 and skip OnFree
	if got := b.Used(ClassSandbox); got != (Resources{}) {
		t.Fatalf("double release produced %+v, want zero", got)
	}
	if freedCalls.Load() != 1 {
		t.Fatalf("OnFree count = %d, want 1", freedCalls.Load())
	}
}

func TestReserveOverGivesExtraVCPUsOnlyAndSaysWhenPastTheCap(t *testing.T) {
	b := NewBudget(BudgetConfig{Cap: Resources{VCPUs: 4, MemMiB: 1000}})
	if c, m, d := b.TryReserve(ClassSandbox, Resources{VCPUs: 4}); !c || !m || !d {
		t.Fatal("the cap's vCPUs should fit")
	}
	// No vCPU room left: a plain reservation is refused, one with extra room is taken and says it went past the cap.
	if c, _, _ := b.TryReserve(ClassSandbox, Resources{VCPUs: 2, MemMiB: 100}); c {
		t.Fatal("past the cap without extra room")
	}
	c, m, d, over := b.TryReserveOverWithWait(ClassSandbox, Resources{VCPUs: 2, MemMiB: 100}, 0, 4)
	if !c || !m || !d || !over {
		t.Fatalf("with 4 extra: cpu %v mem %v disk %v over %v", c, m, d, over)
	}
	if got := b.Used(ClassSandbox); got != (Resources{VCPUs: 6, MemMiB: 100}) {
		t.Fatalf("used = %+v", got)
	}
	// The extra room is spent as it is used: 6 of 4+4 leave 2.
	if c, _, _ := b.CheckOverWithWait(ClassSandbox, Resources{VCPUs: 3}, 0, 4); c {
		t.Fatal("3 vCPUs fit in 2 left")
	}
	// Memory stays bounded whatever the extra vCPU room.
	if _, m, _, _ := b.TryReserveOverWithWait(ClassSandbox, Resources{VCPUs: 1, MemMiB: 1000}, 0, 4); m {
		t.Fatal("memory past the cap")
	}
	// Under the cap a reservation with extra room is not over.
	b2 := NewBudget(BudgetConfig{Cap: Resources{VCPUs: 4, MemMiB: 1000}})
	if _, _, _, over := b2.TryReserveOverWithWait(ClassSandbox, Resources{VCPUs: 2}, 0, 4); over {
		t.Fatal("over within the cap")
	}
	if _, _, _, over := b2.TryReserveOverWithWait(ClassSandbox, Resources{VCPUs: 1}, 0, -1); over {
		t.Fatal("negative extra accepted")
	}
}

func TestReserveOverLeavesTheOtherClassesFloorAlone(t *testing.T) {
	b := NewBudget(BudgetConfig{
		Cap:          Resources{VCPUs: 8, MemMiB: 1000},
		FloorCI:      Resources{VCPUs: 4},
		FloorSandbox: Resources{VCPUs: 2},
	})
	if c, _, _ := b.TryReserve(ClassSandbox, Resources{VCPUs: 4}); !c {
		t.Fatal("setup")
	}
	// CI has a vCPU floor: no extra room for sandboxes, so CI keeps its 4.
	if c, _, _, _ := b.TryReserveOverWithWait(ClassSandbox, Resources{VCPUs: 2}, 0, 8); c {
		t.Fatal("extra room taken from CI's floor")
	}
	if c, _, _ := b.TryReserve(ClassCI, Resources{VCPUs: 4}); !c {
		t.Fatal("CI lost its floor")
	}
}

func TestSandboxPrimaryMixedBudgetProtectsSandboxHeadroom(t *testing.T) {
	ciFloor, sbxFloor := SplitFloors(Resources{VCPUs: 16, MemMiB: 60000}, 0, 50)
	if ciFloor != (Resources{}) {
		t.Fatalf("ciFloor = %+v, want zero", ciFloor)
	}
	if sbxFloor != (Resources{VCPUs: 8, MemMiB: 30000}) {
		t.Fatalf("sbxFloor = %+v, want 8 vCPUs / 30000 MiB", sbxFloor)
	}
	b := NewBudget(BudgetConfig{
		Cap:               Resources{VCPUs: 16, MemMiB: 60000},
		FloorCI:           ciFloor,
		FloorSandbox:      sbxFloor,
		ReserveForSandbox: Resources{VCPUs: 4, MemMiB: 8192},
	})

	// Empty host: sandboxes see 100% of capacity; CI sees at most 50% (above sbxFloor).
	if room := b.Room(ClassSandbox); room != (Resources{VCPUs: 16, MemMiB: 60000}) {
		t.Fatalf("empty sandbox room = %+v", room)
	}
	if room := b.Room(ClassCI); room != (Resources{VCPUs: 8, MemMiB: 30000}) {
		t.Fatalf("empty CI room = %+v", room)
	}

	// Sandboxes take 44000 MiB / 10 vCPUs (past 50% floor): CI must still leave ReserveForSandbox (8192 MiB / 4 vCPUs) free.
	if c, m, d := b.TryReserve(ClassSandbox, Resources{VCPUs: 10, MemMiB: 44000}); !c || !m || !d {
		t.Fatal("sandbox reservation failed")
	}
	// Remaining free is 6 vCPUs / 16000 MiB; after ReserveForSandbox (4 vCPUs / 8192 MiB), CI sees 2 vCPUs / 7808 MiB.
	roomCI, sbxRes, _ := b.Snapshot(ClassCI)
	if roomCI.VCPUs != 2 || roomCI.MemMiB != 7808 {
		t.Fatalf("busy CI room = %+v, want 2 vCPUs / 7808 MiB", roomCI)
	}
	if roomCI.VCPUs+sbxRes.VCPUs != 6 || roomCI.MemMiB+sbxRes.MemMiB != 16000 {
		t.Fatalf("room + reserve = (%+v + %+v), want exact free (6 vCPUs / 16000 MiB)", roomCI, sbxRes)
	}
	// A 4-vCPU / 16384-MiB CI VM is refused so burst sandbox headroom is preserved.
	if c, m, _ := b.TryReserve(ClassCI, Resources{VCPUs: 4, MemMiB: 16384}); c || m {
		t.Fatalf("4-vCPU CI VM admitted into sandbox headroom: cpu=%v mem=%v", c, m)
	}

	// Sandboxes fill up to 56000 MiB (only 4000 MiB free < 8192 MiB reserve): reported reserve must clamp to actual free (4000 MiB).
	if c, m, d := b.TryReserve(ClassSandbox, Resources{VCPUs: 4, MemMiB: 12000}); !c || !m || !d {
		t.Fatal("second sandbox reservation failed")
	}
	roomCI, sbxRes, _ = b.Snapshot(ClassCI)
	if roomCI.VCPUs != 0 || roomCI.MemMiB != 0 {
		t.Fatalf("nearly-full CI room = %+v, want 0", roomCI)
	}
	if sbxRes.VCPUs != 2 || sbxRes.MemMiB != 4000 {
		t.Fatalf("clamped reserve = %+v, want 2 vCPUs / 4000 MiB (actual free)", sbxRes)
	}
	// Because FloorCI.VCPUs == 0, sandbox wakes over the vCPU cap still succeed.
	if c, m, d, over := b.TryReserveOverWithWait(ClassSandbox, Resources{VCPUs: 4, MemMiB: 2048}, 0, 8); !c || !m || !d || !over {
		t.Fatalf("sandbox wake over vCPU cap failed with FloorCI=0: cpu=%v mem=%v disk=%v over=%v", c, m, d, over)
	}
}

func TestBudgetProtectsSandboxWakeReservedMemoryAndPhysicalCores(t *testing.T) {
	cap := Resources{VCPUs: 36, MemMiB: 65536} // 16-core m8id.4xlarge @ 2.3x vCPU overcommit, 64 GiB RAM
	ciFloor, sbxFloor := SplitFloors(cap, 0, 50)
	wakeMem := 16384 // 16 GiB held for waking local paged-out sandboxes
	activeCPU := 0.0
	b := NewBudget(BudgetConfig{
		Cap:                 cap,
		FloorCI:             ciFloor,
		FloorSandbox:        sbxFloor,
		DiskFloorSandboxPct: 50,
		ReserveForSandbox:   Resources{VCPUs: 4, MemMiB: 8192},
		SandboxWakeMem:      func() int { return wakeMem },
	})
	b.SetActiveVCPUs(16, func() float64 { return activeCPU })

	// 32 GiB live sandboxes + 16 GiB local wake reserve + 8 GiB fresh sandbox reserve = 56 GiB committed/reserved.
	// Only 8 GiB remains for CI: a 16 GiB CI job must be refused so local sandbox wakes cannot fail.
	if cpu, mem, _ := b.TryReserve(ClassSandbox, Resources{VCPUs: 8, MemMiB: 32768}); !cpu || !mem {
		t.Fatalf("sandbox 32 GiB reserve failed: cpu=%v mem=%v", cpu, mem)
	}
	if cpu, mem, _ := b.TryReserve(ClassCI, Resources{VCPUs: 4, MemMiB: 16384}); !cpu || mem {
		t.Fatalf("16 GiB CI should be refused by memory (16 GiB wake + 8 GiB reserve), got cpu=%v mem=%v", cpu, mem)
	}
	// An 8 GiB CI job fits in the remaining headroom.
	if cpu, mem, _ := b.TryReserve(ClassCI, Resources{VCPUs: 4, MemMiB: 8192}); !cpu || !mem {
		t.Fatalf("8 GiB CI should fit beside 32 GiB live + 16 GiB wake + 8 GiB reserve, got cpu=%v mem=%v", cpu, mem)
	}
	b.Release(ClassCI, Resources{VCPUs: 4, MemMiB: 8192})

	// Physical CPU bound: 16 physical cores with 50% sandbox floor caps total CI vCPUs to 8 physical cores
	// even though the overcommitted vCPU cap is 36.
	wakeMem = 0
	b.Release(ClassSandbox, Resources{VCPUs: 8, MemMiB: 32768})
	if cpu, mem, _ := b.TryReserve(ClassCI, Resources{VCPUs: 4, MemMiB: 4096}); !cpu || !mem {
		t.Fatalf("first 4-vCPU CI failed: cpu=%v mem=%v", cpu, mem)
	}
	if cpu, mem, _ := b.TryReserve(ClassCI, Resources{VCPUs: 4, MemMiB: 4096}); !cpu || !mem {
		t.Fatalf("second 4-vCPU CI failed: cpu=%v mem=%v", cpu, mem)
	}
	if cpu, mem, _ := b.TryReserve(ClassCI, Resources{VCPUs: 4, MemMiB: 4096}); cpu || !mem {
		t.Fatalf("third 4-vCPU CI should be refused by 8-core physical CI cap, got cpu=%v mem=%v", cpu, mem)
	}
	b.Release(ClassCI, Resources{VCPUs: 8, MemMiB: 8192})

	// Measured active CPU guard: with active fixed at 8.0 cores on a 16-core host and a 4-core sandbox reserve,
	// only ONE 4-vCPU CI VM may be admitted; a second consecutive 4-vCPU admission before the next sample must fail.
	activeCPU = 8.0
	if cpu, mem, _ := b.TryReserve(ClassCI, Resources{VCPUs: 4, MemMiB: 4096}); !cpu || !mem {
		t.Fatalf("first 4-vCPU CI with active=8.0 should fit (16 - 8 - 4 reserve = 4), got cpu=%v mem=%v", cpu, mem)
	}
	if cpu, mem, _ := b.TryReserve(ClassCI, Resources{VCPUs: 4, MemMiB: 4096}); cpu || !mem {
		t.Fatalf("second consecutive 4-vCPU CI with active still 8.0 must be refused atomically, got cpu=%v mem=%v", cpu, mem)
	}
	b.Release(ClassCI, Resources{VCPUs: 4, MemMiB: 4096})

	// Atomic wake memory reservation during adoption blocks concurrent CI admission before SandboxWakeMem updates,
	// while still counting reclaimable ready-clone/upload memory so recoverable stored sandboxes are never rejected.
	activeCPU = 0.0
	if cpu, mem, _ := b.TryReserve(ClassSandbox, Resources{VCPUs: 8, MemMiB: 32768}); !cpu || !mem {
		t.Fatalf("sandbox 32 GiB reserve failed: cpu=%v mem=%v", cpu, mem)
	}
	if !b.TryReserveSandboxWakeMem(16384, 0) {
		t.Fatal("TryReserveSandboxWakeMem(16384, 0) failed when 32 GiB was free")
	}
	if cpu, mem, _ := b.TryReserve(ClassCI, Resources{VCPUs: 4, MemMiB: 16384}); !cpu || mem {
		t.Fatalf("16 GiB CI must be refused while 16 GiB adoption wake memory is pinned, got cpu=%v mem=%v", cpu, mem)
	}
	b.ReleaseSandboxWakeMem(16384)
	// When the remaining 32 GiB is occupied by droppable ready clones (reclaimableMiB=16384), adopting a 16 GiB
	// stored sandbox still succeeds when reclaimableMiB is passed.
	if cpu, mem, _ := b.TryReserve(ClassSandbox, Resources{VCPUs: 4, MemMiB: 24576}); !cpu || !mem {
		t.Fatalf("ready-clone 24 GiB reserve failed: cpu=%v mem=%v", cpu, mem)
	}
	if b.TryReserveSandboxWakeMem(16384, 0) {
		t.Fatal("TryReserveSandboxWakeMem(16384, 0) should fail without reclaimable memory when only 8 GiB is free")
	}
	if !b.TryReserveSandboxWakeMem(16384, 16384) {
		t.Fatal("TryReserveSandboxWakeMem(16384, 16384) should succeed when 16 GiB ready clones are reclaimable")
	}
	b.ReleaseSandboxWakeMem(16384)
	b.Release(ClassSandbox, Resources{VCPUs: 12, MemMiB: 57344})

	// Measured active CPU guard under heavy sandbox load (10.5 active cores): refuses 4-vCPU CI immediately.
	activeCPU = 10.5
	if cpu, mem, _ := b.TryReserve(ClassCI, Resources{VCPUs: 4, MemMiB: 4096}); cpu || !mem {
		t.Fatalf("CI should be refused under 10.5 active physical cores with 4-core sandbox reserve, got cpu=%v mem=%v", cpu, mem)
	}
}

func TestBudgetProtectsSandboxWakeReservedVCPUsAndAdoption(t *testing.T) {
	wakeVCPUs := 0
	wakeMem := 0
	b := NewBudget(BudgetConfig{
		Cap:               Resources{VCPUs: 16, MemMiB: 65536},
		FloorCI:           Resources{VCPUs: 0, MemMiB: 0},
		FloorSandbox:      Resources{VCPUs: 8, MemMiB: 32768},
		ReserveForSandbox: Resources{VCPUs: 4, MemMiB: 8192},
		SandboxWakeVCPUs:  func() int { return wakeVCPUs },
		SandboxWakeMem:    func() int { return wakeMem },
	})

	// 8 live sandbox vCPUs + 8 paged-out sandbox wake vCPUs on a 16-vCPU (overcommit 1) host:
	// 4-vCPU CI must be refused so the paged sandbox never loses its wake vCPUs.
	if cpu, mem, _ := b.TryReserve(ClassSandbox, Resources{VCPUs: 8, MemMiB: 16384}); !cpu || !mem {
		t.Fatalf("sandbox 8-vCPU reserve failed: cpu=%v mem=%v", cpu, mem)
	}
	wakeVCPUs = 8
	if cpu, mem, _ := b.TryReserve(ClassCI, Resources{VCPUs: 4, MemMiB: 4096}); cpu || !mem {
		t.Fatalf("4-vCPU CI must be refused when 8 live + 8 wake sandbox vCPUs fill 16-vCPU cap, got cpu=%v mem=%v", cpu, mem)
	}

	// Atomic wake vCPU reservation during adoption blocks concurrent CI admission before SandboxWakeVCPUs updates,
	// while still honoring reclaimable ready-clone / wake-extra vCPUs.
	wakeVCPUs = 0
	if !b.TryReserveSandboxWake(8, 16384, 0, 0) {
		t.Fatal("TryReserveSandboxWake(8, 16384, 0, 0) failed when 8 vCPUs and 48 GiB were free")
	}
	if cpu, mem, _ := b.TryReserve(ClassCI, Resources{VCPUs: 4, MemMiB: 4096}); cpu || !mem {
		t.Fatalf("4-vCPU CI must be refused while 8 adoption wake vCPUs are pinned, got cpu=%v mem=%v", cpu, mem)
	}
	b.ReleaseSandboxWake(8, 16384)

	// With 12 live sandbox vCPUs (4 of them reclaimable ready clones), adopting an 8-vCPU stored sandbox fails
	// without reclaimableVCPUs=4 and succeeds with reclaimableVCPUs=4.
	if cpu, mem, _ := b.TryReserve(ClassSandbox, Resources{VCPUs: 4, MemMiB: 8192}); !cpu || !mem {
		t.Fatalf("ready-clone 4-vCPU reserve failed: cpu=%v mem=%v", cpu, mem)
	}
	if b.TryReserveSandboxWake(8, 8192, 0, 0) {
		t.Fatal("TryReserveSandboxWake(8, 8192, 0, 0) should fail when only 4 vCPUs are free")
	}
	if !b.TryReserveSandboxWake(8, 8192, 4, 8192) {
		t.Fatal("TryReserveSandboxWake(8, 8192, 4, 8192) should succeed when 4 ready-clone vCPUs are reclaimable")
	}
	b.ReleaseSandboxWake(8, 8192)
	b.Release(ClassSandbox, Resources{VCPUs: 12, MemMiB: 24576})

	// Atomic keep-check + reserve prevents concurrent CI admission from consuming reserved wake capacity:
	// with 32 GiB free and 16 GiB held for wakes, once a 4 GiB CI reservation lands, a 16 GiB sandbox create
	// checking keep=16 GiB must be refused atomically under b.mu (and vice versa).
	b2 := NewBudget(BudgetConfig{
		Cap:               Resources{VCPUs: 16, MemMiB: 32768},
		FloorCI:           Resources{VCPUs: 0, MemMiB: 0},
		FloorSandbox:      Resources{VCPUs: 8, MemMiB: 16384},
		ReserveForSandbox: Resources{VCPUs: 0, MemMiB: 0},
		SandboxWakeMem:    func() int { return 16384 },
	})
	if cpu, mem, _ := b2.TryReserve(ClassCI, Resources{VCPUs: 2, MemMiB: 4096}); !cpu || !mem {
		t.Fatalf("4 GiB CI should fit when 32 GiB free and 16 GiB wake held: cpu=%v mem=%v", cpu, mem)
	}
	if cpu, mem, _, _ := b2.TryReserveOverWithWaitAndKeep(
		ClassSandbox,
		Resources{VCPUs: 2, MemMiB: 16384},
		Resources{VCPUs: 0, MemMiB: 16384},
		0,
		0,
	); !cpu || mem {
		t.Fatalf("16 GiB create with 16 GiB wake keep must fail after 4 GiB CI landed, got cpu=%v mem=%v", cpu, mem)
	}
	b2.Release(ClassCI, Resources{VCPUs: 2, MemMiB: 4096})
	if cpu, mem, _, _ := b2.TryReserveOverWithWaitAndKeep(
		ClassSandbox,
		Resources{VCPUs: 2, MemMiB: 16384},
		Resources{VCPUs: 0, MemMiB: 16384},
		0,
		0,
	); !cpu || !mem {
		t.Fatalf("16 GiB create with 16 GiB wake keep should succeed when 32 GiB free, got cpu=%v mem=%v", cpu, mem)
	}
	if cpu, mem, _ := b2.TryReserve(ClassCI, Resources{VCPUs: 2, MemMiB: 4096}); !cpu || mem {
		t.Fatalf("4 GiB CI must be refused after 16 GiB create + 16 GiB wake reserve fill 32 GiB, got cpu=%v mem=%v", cpu, mem)
	}
}
