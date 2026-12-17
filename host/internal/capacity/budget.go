package capacity

import (
	"log"
	"math"
	"sync"
)

// Class identifies which workload holds a reservation in a host-wide Budget.
type Class int

const (
	// ClassCI accounts for runner VMs managed by internal/pool (including fan-out children).
	ClassCI Class = iota
	// ClassSandbox accounts for sandbox VMs and sandbox ready clones managed by internal/sbx.
	ClassSandbox
)

const (
	// DefaultCIFloorPct and DefaultSandboxFloorPct reserve guaranteed host shares for CI runner VMs and sandboxes on a
	// mixed host, leaving the remaining 15% free for either side to borrow above the other's floor (issue 395).
	DefaultCIFloorPct      = 60
	DefaultSandboxFloorPct = 25
)

// Resources counts the host-wide admission quantities shared across CI runner VMs and sandboxes.
// A zero field in BudgetConfig.Cap leaves that fixed ceiling unchecked.
type Resources struct {
	VCPUs   int
	MemMiB  int
	DiskMiB int
}

// Scale multiplies every resource dimension by n.
func (r Resources) Scale(n int) Resources {
	return Resources{VCPUs: r.VCPUs * n, MemMiB: r.MemMiB * n, DiskMiB: r.DiskMiB * n}
}

func (r Resources) add(o Resources) Resources {
	return Resources{VCPUs: r.VCPUs + o.VCPUs, MemMiB: r.MemMiB + o.MemMiB, DiskMiB: r.DiskMiB + o.DiskMiB}
}

func (r Resources) sub(o Resources) Resources {
	return Resources{VCPUs: r.VCPUs - o.VCPUs, MemMiB: r.MemMiB - o.MemMiB, DiskMiB: r.DiskMiB - o.DiskMiB}
}

func splitFloor(capVal, ciPct, sbxPct int) (int, int) {
	if capVal <= 0 {
		return 0, 0
	}
	ci := capVal * max(0, ciPct) / 100
	sbx := capVal * max(0, sbxPct) / 100
	// Avoid silently truncating a class floor to zero on small hosts that still have room for both classes plus slack.
	if capVal >= 2 && ciPct > 0 && ci == 0 {
		ci = 1
	}
	if capVal >= 3 && sbxPct > 0 && sbx == 0 && capVal-ci >= 1 {
		sbx = 1
	}
	return clampFloors(capVal, ci, sbx)
}

// SplitFloors splits cap into ciPct% CI and sbxPct% sandbox reserved floors.
func SplitFloors(cap Resources, ciPct, sbxPct int) (ci, sandbox Resources) {
	ci.VCPUs, sandbox.VCPUs = splitFloor(cap.VCPUs, ciPct, sbxPct)
	ci.MemMiB, sandbox.MemMiB = splitFloor(cap.MemMiB, ciPct, sbxPct)
	ci.DiskMiB, sandbox.DiskMiB = splitFloor(cap.DiskMiB, ciPct, sbxPct)
	return ci, sandbox
}

// DefaultFloors splits cap into the default 60% CI and 25% sandbox reserved floors.
func DefaultFloors(cap Resources) (ci, sandbox Resources) {
	return SplitFloors(cap, DefaultCIFloorPct, DefaultSandboxFloorPct)
}

// BudgetConfig sizes a shared host-wide Budget.
type BudgetConfig struct {
	Cap          Resources
	FloorCI      Resources
	FloorSandbox Resources
	// DiskFloorCIPct and DiskFloorSandboxPct, when positive with a zero fixed Cap.DiskMiB, derive the reserved disk
	// floors dynamically from the current usable disk space (freeMiB - DiskReserveMiB) instead of a fixed boot snapshot,
	// so accumulating local checkpoints scale both floors down rather than collapsing sandbox disk room to zero.
	DiskFloorCIPct      int
	DiskFloorSandboxPct int
	// ReserveForSandbox keeps at least this much free headroom (vCPUs, MemMiB, DiskMiB) available for burst sandbox
	// creates even when sandboxes are already using >= FloorSandbox; CI admission never dips into it, while sandboxes
	// can still consume 100% of free capacity when FloorCI is zero.
	ReserveForSandbox Resources
	// SandboxWakeMem optionally returns memory (MiB) reserved by the sandbox manager for waking local paged-out
	// sandboxes and pending resumes. Must be lock-free (e.g. atomic load) because Budget calls it under b.mu.
	SandboxWakeMem func() int
	// SandboxWakeVCPUs optionally returns vCPUs reserved by the sandbox manager for waking local paged-out sandboxes.
	// Must be lock-free (e.g. atomic load) because Budget calls it under b.mu.
	SandboxWakeVCPUs func() int
	// MaxCIPhysVCPUs, when positive, caps total admitted CI vCPUs against un-overcommitted physical cores so CPU-heavy
	// CI jobs cannot saturate physical cores and fail sandbox creates (sbx/door.go activeCPUFull).
	MaxCIPhysVCPUs int
	// PhysicalCores and ActiveVCPUs, when both set, gate CI vCPU admission against measured physical CPU utilization
	// minus ReserveForSandbox.VCPUs so CI never pushes active CPU past physical cores.
	PhysicalCores int
	ActiveVCPUs   func() float64
	// HeldMem optionally returns memory (MiB) pinned outside both managers, such as fenced jailed slots awaiting cleanup.
	HeldMem func() int
	// DiskFree optionally returns currently available bytes on the shared data disk. When readable, disk admission also
	// enforces freeMiB - DiskReserveMiB across both classes and the opposing class's unused floor.
	DiskFree       func() (int64, error)
	DiskReserveMiB int
}

// Budget is the single atomic host-wide admission tracker shared by CI runner VMs and sandboxes.
// Each class may use its own reserved floor at any time and borrow unreserved room above the other class's floor, while
// combined usage never exceeds Cap (less HeldMem for memory) or available disk space less DiskReserveMiB.
type Budget struct {
	cap               Resources
	floor             [2]Resources
	diskFloorPct      [2]int
	reserveForSandbox Resources
	heldMem           func() int
	diskFree          func() (int64, error)
	diskReserveMiB    int

	mu                      sync.Mutex
	used                    [2]Resources
	onFree                  [2][]func()
	sandboxWakeMem          func() int
	sandboxWakeVCPUs        func() int
	pendingSandboxWakeMem   int
	pendingSandboxWakeVCPUs int
	hasCIPhysCap            bool
	maxCIPhysVCPUs          int
	physCores               int
	activeVCPUs             func() float64
}

func clampFloors(capVal, ci, sbx int) (int, int) {
	ci = max(0, ci)
	sbx = max(0, sbx)
	if capVal > 0 {
		ci = min(ci, capVal)
		sbx = min(sbx, capVal-ci)
	}
	return ci, sbx
}

// NewBudget returns a host-wide admission budget enforcing cfg. If FloorCI + FloorSandbox exceeds a positive fixed Cap
// dimension, FloorCI is preserved first and FloorSandbox is trimmed to what remains.
func NewBudget(cfg BudgetConfig) *Budget {
	b := &Budget{
		cap:          Resources{VCPUs: max(0, cfg.Cap.VCPUs), MemMiB: max(0, cfg.Cap.MemMiB), DiskMiB: max(0, cfg.Cap.DiskMiB)},
		diskFloorPct: [2]int{max(0, cfg.DiskFloorCIPct), max(0, cfg.DiskFloorSandboxPct)},
		reserveForSandbox: Resources{
			VCPUs:   max(0, cfg.ReserveForSandbox.VCPUs),
			MemMiB:  max(0, cfg.ReserveForSandbox.MemMiB),
			DiskMiB: max(0, cfg.ReserveForSandbox.DiskMiB),
		},
		heldMem:          cfg.HeldMem,
		diskFree:         cfg.DiskFree,
		diskReserveMiB:   max(0, cfg.DiskReserveMiB),
		sandboxWakeMem:   cfg.SandboxWakeMem,
		sandboxWakeVCPUs: cfg.SandboxWakeVCPUs,
		hasCIPhysCap:     cfg.MaxCIPhysVCPUs > 0,
		maxCIPhysVCPUs:   max(0, cfg.MaxCIPhysVCPUs),
		physCores:        max(0, cfg.PhysicalCores),
		activeVCPUs:      cfg.ActiveVCPUs,
	}
	b.floor[ClassCI].VCPUs, b.floor[ClassSandbox].VCPUs = clampFloors(b.cap.VCPUs, cfg.FloorCI.VCPUs, cfg.FloorSandbox.VCPUs)
	b.floor[ClassCI].MemMiB, b.floor[ClassSandbox].MemMiB = clampFloors(b.cap.MemMiB, cfg.FloorCI.MemMiB, cfg.FloorSandbox.MemMiB)
	b.floor[ClassCI].DiskMiB, b.floor[ClassSandbox].DiskMiB = clampFloors(b.cap.DiskMiB, cfg.FloorCI.DiskMiB, cfg.FloorSandbox.DiskMiB)
	return b
}

// Cap returns the configured fixed ceilings.
func (b *Budget) Cap() Resources { return b.cap }

// SetSandboxWakeMem attaches a lock-free reader returning memory (MiB) reserved by the sandbox manager for waking
// local paged-out sandboxes and queued resumes.
func (b *Budget) SetSandboxWakeMem(fn func() int) {
	b.mu.Lock()
	b.sandboxWakeMem = fn
	b.mu.Unlock()
}

// SetSandboxWakeVCPUs attaches a lock-free reader returning vCPUs reserved by the sandbox manager for waking local
// paged-out sandboxes.
func (b *Budget) SetSandboxWakeVCPUs(fn func() int) {
	b.mu.Lock()
	b.sandboxWakeVCPUs = fn
	b.mu.Unlock()
}

// TryReserveSandboxWake atomically checks under b.mu that the host has enough vCPUs and memory for a local sandbox wake
// (respecting live CI/sandbox usage, CI floor, held memory, existing wake reservations, and reclaimable capacity such
// as wake vCPU slack, droppable ready clones, and preemptible uploads — matching sbx.Manager.roomForWakeLocked) and pins
// vcpus and memMiB against CI admission until ReleaseSandboxWake is called (after holdLocalLocked publishes them, or on
// abort).
func (b *Budget) TryReserveSandboxWake(vcpus, memMiB, reclaimableVCPUs, reclaimableMemMiB int) bool {
	if vcpus <= 0 && memMiB <= 0 {
		return true
	}
	held := b.sampleHeld()
	b.mu.Lock()
	defer b.mu.Unlock()
	wakeVCPUs := b.pendingSandboxWakeVCPUs
	if b.sandboxWakeVCPUs != nil {
		wakeVCPUs += max(0, b.sandboxWakeVCPUs())
	}
	wakeMem := b.pendingSandboxWakeMem
	if b.sandboxWakeMem != nil {
		wakeMem += max(0, b.sandboxWakeMem())
	}
	head, _ := b.headroomLocked(ClassSandbox, held, 0, false)
	if b.cap.VCPUs > 0 && vcpus > 0 {
		if head.VCPUs+max(0, reclaimableVCPUs)-wakeVCPUs < vcpus {
			return false
		}
	}
	if b.cap.MemMiB > 0 && memMiB > 0 {
		if head.MemMiB+max(0, reclaimableMemMiB)-wakeMem < memMiB {
			return false
		}
	}
	if vcpus > 0 {
		b.pendingSandboxWakeVCPUs += vcpus
	}
	if memMiB > 0 {
		b.pendingSandboxWakeMem += memMiB
	}
	return true
}

// ReleaseSandboxWake releases a pending wake reservation previously acquired with TryReserveSandboxWake.
func (b *Budget) ReleaseSandboxWake(vcpus, memMiB int) {
	if vcpus <= 0 && memMiB <= 0 {
		return
	}
	b.mu.Lock()
	if vcpus > 0 {
		b.pendingSandboxWakeVCPUs = max(0, b.pendingSandboxWakeVCPUs-vcpus)
	}
	if memMiB > 0 {
		b.pendingSandboxWakeMem = max(0, b.pendingSandboxWakeMem-memMiB)
	}
	b.mu.Unlock()
}

// TryReserveSandboxWakeMem is a memory-only wrapper around TryReserveSandboxWake.
func (b *Budget) TryReserveSandboxWakeMem(memMiB, reclaimableMiB int) bool {
	return b.TryReserveSandboxWake(0, memMiB, 0, reclaimableMiB)
}

// ReleaseSandboxWakeMem is a memory-only wrapper around ReleaseSandboxWake.
func (b *Budget) ReleaseSandboxWakeMem(memMiB int) {
	b.ReleaseSandboxWake(0, memMiB)
}

// SetActiveVCPUs configures physical-core bounds and a measured active-vCPU reader for CI admission on mixed hosts so
// CPU-intensive CI jobs cannot saturate physical cores and block sandbox creates.
func (b *Budget) SetActiveVCPUs(physCores int, activeFn func() float64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if physCores <= 0 {
		return
	}
	b.physCores = physCores
	b.activeVCPUs = activeFn
	sbxPhysFloor := physCores * b.diskFloorPct[ClassSandbox] / 100
	b.maxCIPhysVCPUs = max(0, physCores-max(sbxPhysFloor, b.reserveForSandbox.VCPUs))
	b.hasCIPhysCap = true
}

func (b *Budget) dynamicDiskFloor(freeDisk int, hasDisk bool) (ci, sbx int, ok bool) {
	if !hasDisk || (b.diskFloorPct[ClassCI] == 0 && b.diskFloorPct[ClassSandbox] == 0) {
		return 0, 0, false
	}
	usable := max(0, freeDisk-b.diskReserveMiB)
	ci, sbx = splitFloor(usable, b.diskFloorPct[ClassCI], b.diskFloorPct[ClassSandbox])
	return ci, sbx, true
}

// Floor returns the reserved floor for class (resolving dynamic disk floor percentages from current usable free disk).
func (b *Budget) Floor(class Class) Resources {
	f := b.floor[class]
	if b.cap.DiskMiB <= 0 {
		freeDisk, hasDisk := b.sampleDisk()
		if ci, sbx, ok := b.dynamicDiskFloor(freeDisk, hasDisk); ok {
			if class == ClassCI {
				f.DiskMiB = ci
			} else {
				f.DiskMiB = sbx
			}
		}
	}
	return f
}

// DiskBounded reports whether disk admission is active (via fixed Cap.DiskMiB or readable DiskFree).
func (b *Budget) DiskBounded() bool {
	if b.cap.DiskMiB > 0 {
		return true
	}
	_, ok := b.sampleDisk()
	return ok
}

// OnFree registers fn to run (outside the budget lock) whenever freedBy releases positive resources.
func (b *Budget) OnFree(freedBy Class, fn func()) {
	if fn == nil {
		return
	}
	b.mu.Lock()
	b.onFree[freedBy] = append(b.onFree[freedBy], fn)
	b.mu.Unlock()
}

// Used returns the resources currently reserved by class.
func (b *Budget) Used(class Class) Resources {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used[class]
}

// Room returns the non-negative headroom currently available to class without dipping into the other class's unused floor.
func (b *Budget) Room(class Class) Resources {
	room, _ := b.RoomAndDisk(class)
	return room
}

// RoomAndDisk atomically returns the non-negative headroom for class and whether disk admission is active from a single
// disk sample and lock acquisition.
func (b *Budget) RoomAndDisk(class Class) (room Resources, diskBounded bool) {
	room, _, diskBounded = b.Snapshot(class)
	return room, diskBounded
}

// Snapshot atomically returns class's non-negative headroom, the unused portion of the opposing class's floor held back
// from class, and whether disk admission is active from a single sample and lock acquisition.
func (b *Budget) Snapshot(class Class) (room, unusedOtherFloor Resources, diskBounded bool) {
	head, unused, bounded := b.SignedSnapshot(class)
	room = Resources{VCPUs: max(0, head.VCPUs), MemMiB: max(0, head.MemMiB), DiskMiB: max(0, head.DiskMiB)}
	return room, unused, bounded
}

// SignedSnapshot is Snapshot with signed headroom (negative when usage, held memory, or reserve exceeds the ceiling),
// so callers that add reclaimable capacity back never overcount past zero.
func (b *Budget) SignedSnapshot(class Class) (head, unusedOtherFloor Resources, diskBounded bool) {
	held := b.sampleHeld()
	freeDisk, hasDisk := b.sampleDisk()
	b.mu.Lock()
	defer b.mu.Unlock()
	head, unused := b.headroomLocked(class, held, freeDisk, hasDisk)
	return head, unused, b.cap.DiskMiB > 0 || hasDisk
}

// Headroom atomically returns class's signed headroom (negative when held memory, opposing usage, or reserve exceeds the
// ceiling) and whether disk admission is active, so reclaim math avoids needless evictions when margin is negative.
func (b *Budget) Headroom(class Class) (head Resources, diskBounded bool) {
	held := b.sampleHeld()
	freeDisk, hasDisk := b.sampleDisk()
	b.mu.Lock()
	defer b.mu.Unlock()
	head, _ = b.headroomLocked(class, held, freeDisk, hasDisk)
	return head, b.cap.DiskMiB > 0 || hasDisk
}

// TryReserve atomically reserves need for class when every bounded dimension fits, returning per-dimension fit flags.
func (b *Budget) TryReserve(class Class, need Resources) (cpuOK, memOK, diskOK bool) {
	return b.TryReserveWithWait(class, need, 0)
}

// TryReserveWithWait checks need (plus waitMemMiB queued ahead within class) and commits need atomically when all
// bounded dimensions fit.
func (b *Budget) TryReserveWithWait(class Class, need Resources, waitMemMiB int) (cpuOK, memOK, diskOK bool) {
	cpuOK, memOK, diskOK, _ = b.admit(class, need, Resources{}, waitMemMiB, 0, true)
	return cpuOK, memOK, diskOK
}

// CheckWithWait reports whether need (plus waitMemMiB) fits for class without reserving it.
func (b *Budget) CheckWithWait(class Class, need Resources, waitMemMiB int) (cpuOK, memOK, diskOK bool) {
	cpuOK, memOK, diskOK, _ = b.admit(class, need, Resources{}, waitMemMiB, 0, false)
	return cpuOK, memOK, diskOK
}

// TryReserveOverWithWait is TryReserveWithWait with extraVCPUs of vCPU room beyond class's headroom: vCPUs are
// time-shared, so a sandbox that exists (a wake) may share the CPU rather than be refused, while memory and disk stay
// bounded. over says need went past the strict vCPU headroom; the reservation then counts in full, so every later
// request sees the cap that much more taken. The extra room is given only while the other class has no vCPU floor (a
// host that runs only sandboxes): it never takes what the other class is guaranteed.
func (b *Budget) TryReserveOverWithWait(class Class, need Resources, waitMemMiB, extraVCPUs int) (cpuOK, memOK, diskOK, over bool) {
	return b.admit(class, need, Resources{}, waitMemMiB, extraVCPUs, true)
}

// TryReserveOverWithWaitAndKeep atomically verifies under b.mu that need + keep fits (plus waitMemMiB and extraVCPUs)
// and commits only need when every bounded dimension passes, preventing concurrent opposing-class admissions from
// slipping between a separate keep-check and reserve.
func (b *Budget) TryReserveOverWithWaitAndKeep(class Class, need, keep Resources, waitMemMiB, extraVCPUs int) (cpuOK, memOK, diskOK, over bool) {
	return b.admit(class, need, keep, waitMemMiB, extraVCPUs, true)
}

// CheckOverWithWait reports whether need (plus waitMemMiB) fits for class with extraVCPUs of vCPU room beyond its
// headroom, without reserving it.
func (b *Budget) CheckOverWithWait(class Class, need Resources, waitMemMiB, extraVCPUs int) (cpuOK, memOK, diskOK bool) {
	cpuOK, memOK, diskOK, _ = b.admit(class, need, Resources{}, waitMemMiB, extraVCPUs, false)
	return cpuOK, memOK, diskOK
}

func (b *Budget) admit(class Class, need, keep Resources, waitMemMiB, extraVCPUs int, commit bool) (cpuOK, memOK, diskOK, over bool) {
	if need.VCPUs < 0 || need.MemMiB < 0 || need.DiskMiB < 0 || keep.VCPUs < 0 || keep.MemMiB < 0 || keep.DiskMiB < 0 || waitMemMiB < 0 || extraVCPUs < 0 {
		return false, false, false, false
	}
	if b.floor[otherClass(class)].VCPUs > 0 {
		extraVCPUs = 0
	}
	held := b.sampleHeld()
	freeDisk, hasDisk := b.sampleDisk()
	b.mu.Lock()
	defer b.mu.Unlock()
	head, _ := b.headroomLocked(class, held, freeDisk, hasDisk)
	checkVCPUs := need.VCPUs + keep.VCPUs
	checkMemMiB := need.MemMiB + keep.MemMiB
	checkDiskMiB := need.DiskMiB + keep.DiskMiB
	cpuOK = b.cap.VCPUs <= 0 || checkVCPUs == 0 || checkVCPUs <= head.VCPUs+extraVCPUs
	over = b.cap.VCPUs > 0 && checkVCPUs > 0 && checkVCPUs > head.VCPUs
	memOK = b.cap.MemMiB <= 0 || checkMemMiB == 0 || checkMemMiB+waitMemMiB <= head.MemMiB
	diskOK = (b.cap.DiskMiB <= 0 && !hasDisk) || checkDiskMiB == 0 || checkDiskMiB <= head.DiskMiB
	if commit && cpuOK && memOK && diskOK {
		b.used[class] = b.used[class].add(need)
	}
	return cpuOK, memOK, diskOK, over
}

// Charge reserves r for class without checking that it fits: for a start its caller admits by rules of its own, which
// must still count toward what checked starts see (a standalone host's budget that bounds shaped sandboxes only).
// Headroom may go below zero; Release returns it as usual.
func (b *Budget) Charge(class Class, r Resources) {
	if r.VCPUs < 0 || r.MemMiB < 0 || r.DiskMiB < 0 {
		return
	}
	b.mu.Lock()
	b.used[class] = b.used[class].add(r)
	b.mu.Unlock()
}

// Release returns resources previously reserved by class and notifies listeners registered for class outside the lock.
// Negative inputs are rejected without mutating accounting, and releasing past zero is clamped and logged.
func (b *Budget) Release(class Class, r Resources) {
	if r.VCPUs == 0 && r.MemMiB == 0 && r.DiskMiB == 0 {
		return
	}
	if r.VCPUs < 0 || r.MemMiB < 0 || r.DiskMiB < 0 {
		log.Printf("error: capacity.Budget.Release(class=%d): ignoring negative release %+v", class, r)
		return
	}
	b.mu.Lock()
	u := b.used[class]
	if r.VCPUs > u.VCPUs || r.MemMiB > u.MemMiB || r.DiskMiB > u.DiskMiB {
		log.Printf("error: capacity.Budget.Release(class=%d): release %+v exceeds used %+v; clamping to zero", class, r, u)
	}
	freed := Resources{
		VCPUs:   min(r.VCPUs, u.VCPUs),
		MemMiB:  min(r.MemMiB, u.MemMiB),
		DiskMiB: min(r.DiskMiB, u.DiskMiB),
	}
	b.used[class] = u.sub(freed)
	var cbs []func()
	if (freed.VCPUs > 0 || freed.MemMiB > 0 || freed.DiskMiB > 0) && len(b.onFree[class]) > 0 {
		cbs = append([]func(){}, b.onFree[class]...)
	}
	b.mu.Unlock()
	for _, fn := range cbs {
		fn()
	}
}

func otherClass(c Class) Class {
	if c == ClassCI {
		return ClassSandbox
	}
	return ClassCI
}

func signedAvailDim(capVal, heldVal, ownUsed, otherUsed, otherFloor, minOtherReserve int) (avail, otherReserve int) {
	actualFree := capVal - heldVal - ownUsed - otherUsed
	wantReserve := max(max(0, otherFloor-otherUsed), max(0, minOtherReserve))
	// Report only the portion of the reserve backed by actual free headroom so callers adding room + otherReserve
	// never overcount capacity on a busy host.
	otherReserve = min(wantReserve, max(0, actualFree))
	return actualFree - wantReserve, otherReserve
}

func (b *Budget) headroomLocked(class Class, held, freeDisk int, hasDisk bool) (head, unusedOther Resources) {
	other := otherClass(class)
	ownU, otherU, otherF := b.used[class], b.used[other], b.floor[other]
	var minReserve Resources
	if class == ClassCI {
		minReserve = b.reserveForSandbox
		minReserve.VCPUs += b.pendingSandboxWakeVCPUs
		if b.sandboxWakeVCPUs != nil {
			minReserve.VCPUs += max(0, b.sandboxWakeVCPUs())
		}
		minReserve.MemMiB += b.pendingSandboxWakeMem
		if b.sandboxWakeMem != nil {
			minReserve.MemMiB += max(0, b.sandboxWakeMem())
		}
	}
	if b.cap.VCPUs > 0 {
		head.VCPUs, unusedOther.VCPUs = signedAvailDim(b.cap.VCPUs, 0, ownU.VCPUs, otherU.VCPUs, otherF.VCPUs, minReserve.VCPUs)
		if class == ClassCI {
			if b.hasCIPhysCap {
				head.VCPUs = min(head.VCPUs, b.maxCIPhysVCPUs-ownU.VCPUs)
			}
			if b.activeVCPUs != nil && b.physCores > 0 {
				// Subtract already-admitted CI vCPUs (ownU.VCPUs) in addition to the latest measured active reading so
				// consecutive CI admissions cannot double-spend the same pre-measurement physical CPU headroom.
				measHead := int(math.Floor(float64(b.physCores) - max(0.0, b.activeVCPUs()) - float64(ownU.VCPUs) - float64(b.reserveForSandbox.VCPUs)))
				head.VCPUs = min(head.VCPUs, measHead)
			}
		}
	}
	if b.cap.MemMiB > 0 {
		head.MemMiB, unusedOther.MemMiB = signedAvailDim(b.cap.MemMiB, held, ownU.MemMiB, otherU.MemMiB, otherF.MemMiB, minReserve.MemMiB)
	}
	freeOtherFloor := otherF.DiskMiB
	if ci, sbx, ok := b.dynamicDiskFloor(freeDisk, hasDisk); ok {
		if other == ClassCI {
			freeOtherFloor = ci
		} else {
			freeOtherFloor = sbx
		}
	}
	switch {
	case b.cap.DiskMiB > 0 && hasDisk:
		dCap, rCap := signedAvailDim(b.cap.DiskMiB, 0, ownU.DiskMiB, otherU.DiskMiB, otherF.DiskMiB, minReserve.DiskMiB)
		dFree, rFree := signedAvailDim(freeDisk-b.diskReserveMiB, 0, ownU.DiskMiB, otherU.DiskMiB, freeOtherFloor, minReserve.DiskMiB)
		if dFree < dCap {
			head.DiskMiB, unusedOther.DiskMiB = dFree, rFree
		} else {
			head.DiskMiB, unusedOther.DiskMiB = dCap, rCap
		}
	case b.cap.DiskMiB > 0:
		head.DiskMiB, unusedOther.DiskMiB = signedAvailDim(b.cap.DiskMiB, 0, ownU.DiskMiB, otherU.DiskMiB, otherF.DiskMiB, minReserve.DiskMiB)
	case hasDisk:
		head.DiskMiB, unusedOther.DiskMiB = signedAvailDim(freeDisk-b.diskReserveMiB, 0, ownU.DiskMiB, otherU.DiskMiB, freeOtherFloor, minReserve.DiskMiB)
	}
	return head, unusedOther
}

func (b *Budget) sampleHeld() int {
	if b.heldMem == nil {
		return 0
	}
	return max(0, b.heldMem())
}

func (b *Budget) sampleDisk() (int, bool) {
	if b.diskFree == nil {
		return 0, false
	}
	bytes, err := b.diskFree()
	if err != nil {
		return 0, false
	}
	return int(bytes >> 20), true
}
