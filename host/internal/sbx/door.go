package sbx

import (
	"context"
	"log"
	"time"

	"github.com/blink-new/blinkvm/host/internal/capacity"
)

// The door (issue 534, last round; issues 585 and 586): every VM start is admitted by one rule, fitsLocked, in the
// same locked step that counts it. A fresh create, a refill, a wake and a runner job VM start a VM; a create from a
// ready clone starts none but turns a ready clone, which owes its disk only, into a sandbox that owes its checkpoint
// too; a resume of a paused-in-memory sandbox starts none but takes back the disk-growth reservation released while it
// was paused. Creates, wakes, resumes and job VMs may make room by moving warm sandboxes to local (and wakes and
// resumes by dropping a ready clone) through admitVM; a refill never makes room: one that does not fit is skipped and
// tried again at the next pass.

// startKind names what is admitted.
type startKind int

const (
	startCreate startKind = iota // a fresh create: a new VM
	startWake                    // a wake from local: a new VM for an existing sandbox
	startRefill                  // a ready clone being made: a new VM that owes its disk only
	startReady                   // a create from a ready clone: no new VM, it comes to owe its checkpoint too
	startResume                  // a resume of a paused-in-memory sandbox: takes back its disk growth (issue 586)
	startJob                     // a runner pool's job VM on the shared disk (issue 585)
	startBoot                    // a team template's first boot: a new VM of the resources it names (vcpu, mem, diskMiB)
)

var startNames = [...]string{"create", "wake", "refill", "ready", "resume", "job", "boot"}

func (k startKind) String() string { return startNames[k] }

// start is one admission: what it adds toward Max, the host-wide vCPU budget, the memory cap and what the disk is owed.
type start struct {
	kind         startKind
	t            string
	team         string   // owning team when admitting a per-team ready clone on a jailed host
	self         *sandbox // the woken or resumed sandbox (startWake, startResume)
	imageDiskMiB int      // the original root disk size when waking or forking a shaped sandbox
	diskMiB      int      // the disk reservation added by startResume, startJob or startBoot
	// vcpu and mem are what a startBoot's VM takes (it has no template the host knows yet).
	vcpu, mem int
	// physID, when non-nil, receives the physPending reservation id recorded under CheckPhysicalMemory so callers
	// can drop it as soon as the VM pauses (ready clone) or exits (Destroy / move-to-local / failed create).
	physID *uint64
	// readyOnly marks a ready-only create's claim (readyWaitMs): its context carries that deadline, checked on every
	// admission pass. Any other claim keeps its old behaviour when its context ends.
	readyOnly bool
}

// needs is what s adds: a place, vCPUs, memory and disk.
func (m *Manager) needs(s start) (place bool, vcpu, mem, disk int) {
	switch s.kind {
	case startCreate, startWake:
		return true, m.vcpuOf(s.t), m.memOf(s.t), m.diskFor(s.t, s.imageDiskMiB)
	case startRefill:
		return true, m.vcpuOf(s.t), m.memOf(s.t), m.diskMiBOf(s.t)
	case startResume, startJob:
		return false, 0, 0, s.diskMiB
	case startBoot:
		return true, s.vcpu, s.mem, s.diskMiB
	default: // startReady: its place, vCPUs and memory are counted already
		return false, 0, 0, m.moveOf(s.t)
	}
}

// DefaultWakeCPUOvercommit is the vCPU cap's multiple a wake may take vCPUs up to (Options.WakeCPUOvercommit). The cap
// already holds the host's CPU overcommit (FAST_HOST_CPU_OVERCOMMIT, 2 on the sandbox fleet), so a woken sandbox gets
// at worst a quarter of its vCPUs' time when every sandbox on the host is busy.
const DefaultWakeCPUOvercommit = 2

// wakeExtraVCPUsLocked is the vCPU room a start of kind has beyond the Budget's vCPU cap: a wake of a local sandbox
// (WakeCPUOvercommit, issue 746) gets the cap times the factor less one, within 90% of what a nested host's VMs may
// hold (VMVCPULimit; past 90% nearVMLimit moves every warm sandbox to local); any other start none. The Budget gives
// it only on a host whose CI class has no vCPU floor.
func (m *Manager) wakeExtraVCPUsLocked(kind startKind) int {
	// The Budget gives none while CI has a vCPU floor (TryReserveOverWithWait): nor is any counted here, so a wake
	// that cannot fit moves no warm sandbox for room it would never get.
	if kind != startWake || m.o.Budget == nil || m.o.Budget.Floor(capacity.ClassCI).VCPUs > 0 {
		return 0
	}
	c := m.o.Budget.Cap().VCPUs
	f := m.o.WakeCPUOvercommit
	if f == 0 {
		f = DefaultWakeCPUOvercommit
	}
	if c <= 0 || f <= 1 {
		return 0
	}
	extra := int(float64(c) * (f - 1))
	if lim := m.o.VMVCPULimit; lim > 0 {
		extra = min(extra, max(0, lim*9/10-c))
	}
	return extra
}

// DefaultPhysSettleWindow is how long a newly admitted VM or ReserveMem hold's size stays subtracted from
// MemAvailableMiB so concurrent bursts cannot all pass the same pre-fault reading (issue 1154).
const DefaultPhysSettleWindow = 15 * time.Second

type physAdmission struct {
	id    uint64
	mib   int
	until time.Time
}

func (m *Manager) physSettleWindow() time.Duration {
	if m.o.PhysSettleWindow > 0 {
		return m.o.PhysSettleWindow
	}
	return DefaultPhysSettleWindow
}

// physPendingLocked prunes expired admitted-but-not-yet-resident entries and returns the remaining MiB under m.mu.
func (m *Manager) physPendingLocked(now time.Time) int {
	if len(m.physPending) == 0 {
		return 0
	}
	n, total := 0, 0
	for _, p := range m.physPending {
		if p.until.After(now) {
			m.physPending[n] = p
			n++
			total += p.mib
		}
	}
	m.physPending = m.physPending[:n]
	return total
}

// recordPhysPendingLocked records mib as admitted-but-not-yet-resident for PhysSettleWindow and returns its entry id.
func (m *Manager) recordPhysPendingLocked(mib int) uint64 {
	if !m.o.CheckPhysicalMemory || mib <= 0 {
		return 0
	}
	now := m.clock()
	m.physPendingLocked(now)
	m.physPendingID++
	id := m.physPendingID
	m.physPending = append(m.physPending, physAdmission{id: id, mib: mib, until: now.Add(m.physSettleWindow())})
	return id
}

// dropPhysPendingLocked removes a pending entry by id once a ReserveMem hold releases, a ready clone pauses,
// a golden boot exits, or a non-lingering sandbox VMM exits.
func (m *Manager) dropPhysPendingLocked(id uint64) {
	if id == 0 || len(m.physPending) == 0 {
		return
	}
	for i, p := range m.physPending {
		if p.id == id {
			m.physPending = append(m.physPending[:i], m.physPending[i+1:]...)
			return
		}
	}
}

// physMemNeed is the physical memory a start s may come to touch once admitted: for startReady it is the ready clone's
// full VM size (even though budget already counted it), since claiming it activates a previously paused clone.
func (m *Manager) physMemNeed(s start) int {
	switch s.kind {
	case startCreate, startWake, startReady, startRefill:
		return m.memOf(s.t)
	case startBoot:
		return s.mem
	default:
		return 0
	}
}

// physMemShortLocked checks whether admitting needMiB would push projected host physical MemAvailable below
// MemReserveMiB, taking a fresh MemAvailable reading and subtracting admitted-but-not-yet-resident memory (issue 1154).
// Falls back to legacy MemoryLow() when MemAvailableMiB / MemReserveMiB are unset. Caller holds m.mu.
func (m *Manager) physMemShortLocked(needMiB int) (shortMiB int, low bool) {
	if !m.o.CheckPhysicalMemory {
		return 0, false
	}
	if m.o.MemAvailableMiB != nil && m.o.MemReserveMiB > 0 {
		avail := m.o.MemAvailableMiB()
		pending := m.physPendingLocked(m.clock())
		projected := avail - pending - needMiB
		if projected < m.o.MemReserveMiB {
			return m.o.MemReserveMiB - projected, true
		}
		return 0, false
	}
	if m.o.MemoryLow != nil && m.o.MemoryLow() {
		return max(needMiB, 1), true
	}
	return 0, false
}

// physMemHeadroomLocked returns the physical memory available without eviction under CheckPhysicalMemory.
// bounded is false when CheckPhysicalMemory is off or neither MemAvailableMiB nor MemoryLow is configured.
func (m *Manager) physMemHeadroomLocked() (roomMiB int, bounded bool) {
	if !m.o.CheckPhysicalMemory {
		return 0, false
	}
	if m.o.MemAvailableMiB != nil && m.o.MemReserveMiB > 0 {
		avail := m.o.MemAvailableMiB()
		pending := m.physPendingLocked(m.clock())
		return max(0, avail-m.o.MemReserveMiB-pending), true
	}
	if m.o.MemoryLow != nil && m.o.MemoryLow() {
		return 0, true
	}
	return 0, false
}

// physMemLowLocked reports whether physical host memory is insufficient for s on a memory-overcommitted sandbox host.
// Gates creates, wakes, ready-clone claims, refills, and template boots (issue 1154). Caller holds m.mu.
func (m *Manager) physMemLowLocked(s start) bool {
	switch s.kind {
	case startCreate, startWake, startReady, startRefill, startBoot:
		_, low := m.physMemShortLocked(m.physMemNeed(s))
		return low
	default:
		return false
	}
}

// startVCPUs is the vCPUs s runs with once admitted. Unlike needs, startReady also returns the ready clone's vCPUs
// because claiming a paused ready clone activates it.
func (m *Manager) startVCPUs(s start) int {
	switch s.kind {
	case startBoot:
		return s.vcpu
	case startCreate, startReady, startRefill, startWake:
		return m.vcpuOf(s.t)
	default:
		return 0
	}
}

// activeCPUFull reports whether admitting s would push measured active vCPUs past the host's physical cores.
// Only new starts (create, ready-clone claim, refill, template boot) are gated; wakes and resumes of existing
// sandboxes are never refused here. When the host is effectively idle (active < 0.5 vCPUs), any start that fits the
// static budget is admitted monotonically — including shapes equal to or wider than PhysicalCores.
// A refill (a ready clone the host makes for itself) passes the same rule as a create, with the clones still being
// made counted as active (their restores and warm commands may not show in the measured figure yet): the host's own
// stock never takes the cores a caller's create needs, which a refill admitted up to the physical cores did. The
// caller holds m.mu.
func (m *Manager) activeCPUFull(s start) bool {
	if !m.o.EnforceActiveVCPUs || m.o.ActiveVCPUs == nil || m.o.PhysicalCores <= 0 {
		return false
	}
	active := max(0.0, m.o.ActiveVCPUs())
	phys := float64(m.o.PhysicalCores)
	switch s.kind {
	case startRefill:
		load := active + float64(m.fillingVCPUsLocked())
		if load < 0.5 {
			return false
		}
		return load+float64(m.startVCPUs(s)) > phys
	case startCreate, startReady, startBoot:
		if active < 0.5 {
			return false
		}
		return active+float64(m.startVCPUs(s)) > phys
	default:
		return false
	}
}

// tryAdmitLocked checks the one rule every VM start passes (Max, vCPUs, memory beside waiting resumes, and disk) and,
// when all hold and Budget is configured, reserves s's resources from Budget atomically under m.mu.
// A startReady whose ready list emptied concurrently skips reservation so no disk headroom leaks.
func (m *Manager) tryAdmitLocked(s start) (placeOK, cpuOK, memOK, diskOK bool) {
	if s.kind == startReady && m.readyCountForLocked(s.team, s.t) == 0 {
		return true, true, true, true
	}
	place, vcpu, mem, disk := m.needs(s)
	// A create or a golden's boot leaves the local sandboxes' room for their wakes (issue 746).
	heldPlaces, heldVCPU, heldMem := m.keptForWakesLocked(s)
	placeOK = !place || m.count+heldPlaces < m.o.Max
	cpuOK = !m.activeCPUFull(s)
	memOK = (m.o.MemCapMiB <= 0 || mem == 0 || m.memUsed+m.heldMem()+m.waitNeed+heldMem+mem <= m.o.MemCapMiB) && !m.physMemLowLocked(s)
	diskOK = true
	if free, ok := m.diskFreeLocked(); ok {
		diskOK = free-m.diskReserve()-m.diskOwedLocked() >= disk
	}
	if m.o.Budget == nil || s.kind == startJob {
		return placeOK, cpuOK, memOK, diskOK
	}
	need := capacity.Resources{VCPUs: vcpu, MemMiB: mem, DiskMiB: disk}
	if m.unchecked(s) {
		if placeOK && cpuOK && memOK && diskOK {
			m.o.Budget.Charge(capacity.ClassSandbox, need)
		}
		return placeOK, cpuOK, memOK, diskOK
	}
	extra := m.wakeExtraVCPUsLocked(s.kind)
	keep := capacity.Resources{VCPUs: heldVCPU, MemMiB: heldMem}
	if placeOK && cpuOK && memOK && diskOK {
		// Check room beside local wake holds and commit `need` under a single Budget mutex so concurrent CI
		// admission cannot slip between the wake-room check and reservation commit.
		bCPU, bMem, bDisk, over := m.o.Budget.TryReserveOverWithWaitAndKeep(capacity.ClassSandbox, need, keep, m.waitNeed, extra)
		if over && bCPU && bMem && bDisk {
			m.wakesOverCap++
			id := ""
			if s.self != nil {
				id = s.self.id
			}
			log.Printf("sandbox vcpu: wake of %s admitted past the vCPU cap (%d vCPUs, up to %d over; %d so far)", id, vcpu, extra, m.wakesOverCap)
		}
		return true, bCPU, bMem, bDisk
	}
	bCPU, bMem, bDisk := m.o.Budget.CheckOverWithWait(capacity.ClassSandbox, capacity.Resources{VCPUs: vcpu + heldVCPU, MemMiB: mem + heldMem, DiskMiB: disk}, m.waitNeed, extra)
	return placeOK, cpuOK && bCPU, memOK && bMem, diskOK && bDisk
}

func (m *Manager) checkAdmitLocked(s start) (placeOK, cpuOK, memOK, diskOK bool) {
	place, vcpu, mem, disk := m.needs(s)
	// A create or a golden's boot leaves the local sandboxes' room for their wakes (issue 746).
	heldPlaces, heldVCPU, heldMem := m.keptForWakesLocked(s)
	placeOK = !place || m.count+heldPlaces < m.o.Max
	cpuOK = !m.activeCPUFull(s)
	memOK = (m.o.MemCapMiB <= 0 || mem == 0 || m.memUsed+m.heldMem()+m.waitNeed+heldMem+mem <= m.o.MemCapMiB) && !m.physMemLowLocked(s)
	diskOK = true
	if free, ok := m.diskFreeLocked(); ok {
		diskOK = free-m.diskReserve()-m.diskOwedLocked() >= disk
	}
	if m.o.Budget != nil && s.kind != startJob && !m.unchecked(s) {
		bCPU, bMem, bDisk := m.o.Budget.CheckOverWithWait(capacity.ClassSandbox, capacity.Resources{VCPUs: vcpu + heldVCPU, MemMiB: mem + heldMem, DiskMiB: disk}, m.waitNeed, m.wakeExtraVCPUsLocked(s.kind))
		cpuOK = cpuOK && bCPU
		memOK = memOK && bMem
		diskOK = diskOK && bDisk
	}
	return placeOK, cpuOK, memOK, diskOK
}

// unchecked says the budget does not admit s: on a ShapeBudget host, only shaped starts are checked against it.
func (m *Manager) unchecked(s start) bool { return m.o.ShapeBudget && !isShapedTemplate(s.t) }

func (m *Manager) fitsLocked(s start) (placeOK, memOK, diskOK bool) {
	placeOK, cpuOK, mOK, diskOK := m.checkAdmitLocked(s)
	return placeOK, mOK && cpuOK, diskOK
}

// passLocked counts an admission that fitsLocked granted (for the test that every VM start passed the door); the
// caller holds m.mu.
func (m *Manager) passLocked(s start) {
	if m.doorPasses == nil {
		m.doorPasses = map[startKind]int{}
	}
	m.doorPasses[s.kind]++
}

// admitVM admits a create or a wake (or a create from a ready clone), making room by moving warm sandboxes to local
// when that can make enough, and runs commit under m.mu in the same step that finds room. A request that even every
// move could not make room for is refused at once, and nothing moves for it. One short of disk that the ready clones
// being made would cover once they pause and it may end them (fillingDiskLocked) waits for them instead, no new one
// starting meanwhile (m.reserving), but for at most readyFillWaitCap in all while nothing else is on its way: a fill
// not done by then has likely hung, and the request is refused rather than held until readyFillTimeout ends it.
func (m *Manager) admitVM(ctx context.Context, s start, commit func()) error {
	_, needVCPU, needMem, needDisk := m.needs(s)
	// Once this request must make room, the refill waits until it is done: what it frees is its own. Counted in the
	// same locked step that finds the host short, and released when it is admitted or gives up.
	making := false
	defer func() {
		if making {
			m.mu.Lock()
			m.reserving--
			m.mu.Unlock()
			m.poke() // the refill waited for this request
		}
	}()
	var lockWaitStart time.Time
	var fillWaited time.Duration // spent waiting on ready-clone fills alone (readyFillWaitCap)
	for {
		m.mu.Lock()
		// A ready-only create's claim whose deadline passed takes nothing, also on a pass after room was made for it.
		if s.readyOnly {
			if err := ctx.Err(); err != nil {
				m.mu.Unlock()
				return err
			}
		}
		// Read under m.mu (it reads localHeld), and fixed for the call: the waking caller holds s.mu, which every change
		// to its own hold needs (review of #1356: read after the unlock below, it raced the map's writers).
		keeps := m.keepsRoomLocked(s)
		if m.stopping {
			m.mu.Unlock()
			return ErrStopping
		}
		if m.activeCPUFull(s) {
			// Warm sandboxes and ready clones are paused and use zero CPU, so preempting uploads, dropping ready clones,
			// or moving warm sandboxes cannot lower measured active vCPUs; refuse immediately before touching anything.
			active := m.o.ActiveVCPUs()
			m.mu.Unlock()
			log.Printf("sandbox vcpu: refused %d vCPUs (measured active %.2f / %d physical cores)", m.startVCPUs(s), active, m.o.PhysicalCores)
			return ErrHostFull
		}
		place, cpuOK, mem, disk := m.tryAdmitLocked(s)
		if place && cpuOK && mem && disk {
			if s.kind != startReady || m.readyCountForLocked(s.team, s.t) > 0 {
				m.passLocked(s)
				pid := m.recordPhysPendingLocked(m.physMemNeed(s))
				if s.physID != nil {
					*s.physID = pid
				}
				commit()
			}
			if s.self != nil {
				delete(m.cannotWake, s.self.id)
			}
			m.mu.Unlock()
			return nil
		}
		// A create or a wake short of memory first takes what stored uploads hold (ReserveMem): they stop and go up
		// later, and it is checked again before anything moves.
		if !mem && m.memOutside > 0 && preemptsOutside(s.kind) {
			after := m.preemptOutsideLocked()
			m.mu.Unlock()
			after()
			continue
		}
		if err := ctx.Err(); err != nil {
			m.mu.Unlock()
			return err
		}
		if !making {
			making = true
			m.reserving++
		}
		used, waiting := m.memUsed, m.waitNeed
		movingVCPU, moving := m.vcpuMoving, m.memMoving
		movingDisk, movingWrite := m.diskRelieving, m.diskRelievingWrite
		all := m.snapshotLiveLocked(s.self)
		readyVCPU, readyMiB, readyDisk := m.readyVCPULocked(s), m.readyMemLocked(s), m.readyDiskLocked(s)
		cpuRoom, cpuCapped, memRoom, memCapped, diskRoom, diskBounded := m.allRoomsLocked(waiting, s)
		physShort, physLow := 0, false
		if !mem {
			if need := m.physMemNeed(s); need > 0 {
				physShort, physLow = m.physMemShortLocked(need)
			}
		}
		freedCh := m.freedChanLocked()
		m.mu.Unlock()
		// Nothing moves for a request that cannot fit even if every movable warm sandbox (including in-flight moves and
		// transiently locked warm sandboxes) went local: each move frees its vCPUs, its counted memory, and on the disk
		// what its VM owed beyond the checkpoint it writes.
		scanVCPU, scanMem, scanDisk, busyVCPU, busyMem, busyDisk := m.scanMovableWithBusy(all)
		movVCPU := movingVCPU + scanVCPU
		movMem := moving + scanMem
		movDisk := movingDisk + scanDisk
		// A warm sandbox moved to local keeps its room for its wake: a create or a golden's boot gains no place, vCPU
		// or memory (room) from moves, only disk, and physical memory when that is short (physMovMem, physBusyMem).
		physMovMem, physBusyMem := movMem, busyMem
		if keeps {
			movVCPU, movMem, busyVCPU, busyMem = 0, 0, 0, 0
		}
		if !cpuOK && cpuCapped && cpuRoom+readyVCPU+movVCPU+busyVCPU < needVCPU {
			m.mu.Lock()
			if m.stopping {
				m.mu.Unlock()
				return ErrStopping
			}
			if err := ctx.Err(); err != nil {
				m.mu.Unlock()
				return err
			}
			curCPU, _ := m.cpuRoomLocked()
			_, keptVCPU, _ := m.keptForWakesLocked(s)
			curCPU += m.wakeExtraVCPUsLocked(s.kind) - keptVCPU
			if curCPU > cpuRoom || (!keeps && m.vcpuMoving > movingVCPU) || m.readyVCPULocked(s) > readyVCPU {
				m.mu.Unlock()
				continue
			}
			m.mu.Unlock()
			log.Printf("sandbox vcpu: refused %d vCPUs (room %d, not enough to free)", needVCPU, cpuRoom)
			return ErrHostFull
		}
		if !mem && physLow && readyMiB == 0 && physMovMem == 0 && physBusyMem == 0 {
			m.mu.Lock()
			if m.stopping {
				m.mu.Unlock()
				return ErrStopping
			}
			if err := ctx.Err(); err != nil {
				m.mu.Unlock()
				return err
			}
			if !m.physMemLowLocked(s) || m.memMoving > moving || m.readyMemLocked(s) > readyMiB {
				m.mu.Unlock()
				continue
			}
			m.mu.Unlock()
			log.Printf("sandbox memory: refused %d MiB (host physical memory below reserve, nothing to free)", m.physMemNeed(s))
			return ErrHostFull
		}
		if !mem && memCapped && memRoom+readyMiB+movMem+busyMem < needMem {
			m.mu.Lock()
			if m.stopping {
				m.mu.Unlock()
				return ErrStopping
			}
			if err := ctx.Err(); err != nil {
				m.mu.Unlock()
				return err
			}
			curMem, _ := m.memRoomLocked(m.waitNeed)
			_, _, keptMem := m.keptForWakesLocked(s)
			curMem -= keptMem
			if curMem > memRoom || m.memUsed < used || (!keeps && m.memMoving > moving) || m.waitNeed < waiting || m.readyMemLocked(s) > readyMiB {
				m.mu.Unlock()
				continue
			}
			m.mu.Unlock()
			log.Printf("sandbox memory: refused %d MiB (committed %d, room %d, not enough to free)", needMem, used, memRoom)
			return ErrHostFull
		}
		if !disk && diskBounded && diskRoom+readyDisk+movDisk+busyDisk < needDisk {
			m.mu.Lock()
			if m.stopping {
				m.mu.Unlock()
				return ErrStopping
			}
			if err := ctx.Err(); err != nil {
				m.mu.Unlock()
				return err
			}
			curRoom := m.diskAvailForLocked(s.kind)
			curReadyDisk := m.readyDiskLocked(s)
			if curRoom > diskRoom || m.diskRelieving > movingDisk || m.diskRelievingWrite > movingWrite || curReadyDisk > readyDisk {
				m.mu.Unlock()
				continue
			}
			// Moves on their way, and the ready clones being made that s may end once they pause, may still cover it. A
			// wait on those fills alone (no move or drop on its way) lasts at most readyFillWaitCap in all; past it they
			// no longer count, and s is refused as it was before they did.
			fillOnly := m.movingCount == 0
			fill := m.fillingDiskLocked(s)
			if fillOnly && fillWaited >= readyFillWaitCap {
				fill = 0
			}
			if (!fillOnly || fill > 0) && curRoom+curReadyDisk+m.diskRelieving+scanDisk+busyDisk+m.diskRelievingWrite+fill >= needDisk {
				ch := m.freedChanLocked()
				if fill > 0 {
					// The fills it waits on finish sooner without their warm-ups (warmReadyPorts).
					m.yieldAllReadyWarmsLocked()
				}
				m.mu.Unlock()
				if !fillOnly {
					select {
					case <-ch:
						continue
					case <-ctx.Done():
						return ctx.Err()
					}
				}
				waitStart := time.Now()
				timer := time.NewTimer(readyFillWaitCap - fillWaited)
				select {
				case <-ch:
				case <-timer.C:
				case <-ctx.Done():
					timer.Stop()
					return ctx.Err()
				}
				timer.Stop()
				fillWaited += time.Since(waitStart)
				continue
			}
			notify := m.o.OnDiskPressure
			err := m.diskRefusedLocked(s)
			m.mu.Unlock()
			if notify != nil && s.kind != startRefill {
				notify()
			}
			return err
		}
		// Up to reliefAtOnce moves at once cover the memory and vCPUs still short (issue 575); compute shortfalls from
		// signed headroom so hostBudget configurations with MemCapMiB == 0 work accurately.
		shortMem, shortVCPU := 0, 0
		if !mem {
			if memCapped && !keeps {
				shortMem = max(0, needMem-memRoom)
			}
			if physLow {
				shortMem = max(shortMem, max(physShort, m.physMemNeed(s)))
			}
		}
		if !cpuOK && cpuCapped && !keeps {
			shortVCPU = max(0, needVCPU-cpuRoom)
		}
		// A create or a golden's boot short of nothing moves could free (a place, room) moves nothing: a move would only
		// page a warm sandbox out for room it keeps.
		relieve := !(keeps && shortMem == 0 && shortVCPU == 0 && disk)
		if ctx.Err() == nil && ((m.canDropReady(s) && m.dropReadyFor(s)) || (relieve && m.relieveForVCPU(ctx, s.self, shortMem, shortVCPU))) {
			if m.madeRoom != nil {
				m.madeRoom()
			}
			continue
		}
		waitBusyLock := func() (retry bool, err error) {
			if busyVCPU == 0 && busyMem == 0 && busyDisk == 0 {
				return false, nil
			}
			now := time.Now()
			if lockWaitStart.IsZero() {
				lockWaitStart = now
			}
			if now.Sub(lockWaitStart) >= m.busyLockWait() {
				return false, nil
			}
			t := time.NewTimer(busyRetryInterval)
			select {
			case <-freedCh:
				t.Stop()
				return true, nil
			case <-t.C:
				return true, nil
			case <-ctx.Done():
				t.Stop()
				return false, ctx.Err()
			}
		}
		m.mu.Lock()
		if m.stopping {
			m.mu.Unlock()
			return ErrStopping
		}
		if err := ctx.Err(); err != nil {
			m.mu.Unlock()
			return err
		}
		pNow, cNow, mNow, dNow := m.checkAdmitLocked(s)
		curCPU, curCPUCap, curMem, curMemCap, curDisk, curDiskBound := m.allRoomsLocked(m.waitNeed, s)
		freedCh = m.freedChanLocked()
		if !disk {
			if dNow {
				m.mu.Unlock()
				continue
			}
			if m.movingCount > 0 && (!curDiskBound || curDisk+m.readyDiskLocked(s)+m.diskRelieving+busyDisk+m.diskRelievingWrite >= needDisk) {
				m.mu.Unlock()
				select {
				case <-freedCh:
					continue
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			if busyDisk > 0 {
				m.mu.Unlock()
				if retry, err := waitBusyLock(); err != nil {
					return err
				} else if retry {
					continue
				}
				m.mu.Lock()
			}
			notify := m.o.OnDiskPressure
			err := m.diskRefusedLocked(s)
			m.mu.Unlock()
			if notify != nil && s.kind != startRefill {
				notify()
			}
			return err
		}
		if !cpuOK {
			if cNow {
				m.mu.Unlock()
				continue
			}
			if m.vcpuMoving > 0 && (!curCPUCap || curCPU+m.readyVCPULocked(s)+m.vcpuMoving+busyVCPU >= needVCPU) {
				m.mu.Unlock()
				select {
				case <-freedCh:
					continue
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			m.mu.Unlock()
			if busyVCPU > 0 {
				if retry, err := waitBusyLock(); err != nil {
					return err
				} else if retry {
					continue
				}
			}
			log.Printf("sandbox vcpu: refused %d vCPUs (room %d)", needVCPU, curCPU)
			return ErrHostFull
		}
		if !mem {
			if mNow {
				m.mu.Unlock()
				continue
			}
			if m.memMoving > 0 && (!curMemCap || curMem+m.readyMemLocked(s)+m.memMoving+busyMem >= needMem) {
				m.mu.Unlock()
				select {
				case <-freedCh:
					continue
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			used = m.memUsed
			m.mu.Unlock()
			if busyMem > 0 {
				if retry, err := waitBusyLock(); err != nil {
					return err
				} else if retry {
					continue
				}
			}
			log.Printf("sandbox memory: refused %d MiB (committed %d, room %d)", needMem, used, curMem)
			return ErrHostFull
		}
		if pNow {
			m.mu.Unlock()
			continue
		}
		// A move frees no place for a create or a golden's boot: the moved sandbox keeps it for its wake (issue 746).
		if !keeps && m.movingCount > 0 && m.count-m.readyCountLocked(s)-m.movingCount < m.o.Max {
			m.mu.Unlock()
			select {
			case <-freedCh:
				continue
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		m.mu.Unlock()
		if busyVCPU > 0 || busyMem > 0 || busyDisk > 0 {
			if retry, err := waitBusyLock(); err != nil {
				return err
			} else if retry {
				continue
			}
		}
		return ErrFull
	}
}

func (m *Manager) diskAvailLocked() int {
	return m.diskAvailForLocked(startCreate)
}

func (m *Manager) diskAvailForLocked(kind startKind) int {
	_, _, _, _, diskRoom, _ := m.allRoomsLocked(0, start{kind: kind})
	return diskRoom
}

func (m *Manager) readyVCPULocked(s start) int {
	if !m.canDropReady(s) {
		return 0
	}
	n := 0
	m.forEachDroppableReadyLocked(s, func(t string, count int) {
		n += count * m.vcpuOf(t)
	})
	return n
}

// canDropReady lets wakes, resumes, shaped starts and jailed starts reclaim idle ready clones.
func (m *Manager) canDropReady(s start) bool {
	return s.kind == startWake || s.kind == startResume ||
		((s.kind == startCreate || s.kind == startReady || s.kind == startBoot) &&
			(m.isShared() || isShapedTemplate(s.t)))
}

// forEachDroppableReadyLocked visits the ready clones a start may end (canDropReady): every one, except the single
// clone a create from its team's own ready clone (startReady) is about to pop (spare clones beyond 1 remain droppable
// so burst pools never self-starve their own template). A fresh create or a fork never takes a ready clone, so it may
// end all of its own team's too rather than be refused. The caller holds m.mu.
func (m *Manager) forEachDroppableReadyLocked(s start, fn func(template string, count int)) {
	own := teamTemplate{team: s.team, template: s.t}
	protected := own
	if s.kind == startReady && len(m.teamReady[own]) == 0 && s.team != "" && m.canClaimPublicReadyLocked(s.t) {
		protected = teamTemplate{team: "", template: s.t}
	}
	for t, list := range m.ready {
		n := len(list)
		if s.kind == startReady && t == s.t {
			n--
		}
		if n > 0 {
			fn(t, n)
		}
	}
	for k, list := range m.teamReady {
		n := len(list)
		if s.kind == startReady && k == protected {
			n--
		}
		if n > 0 {
			fn(k.template, n)
		}
	}
}

// fillingDiskLocked is the disk the ready clones being made now hold that s may end once they are ready (canDropReady):
// a clone being made owes its disk (diskOwedLocked) but is droppable only once it pauses, which wakes the starts that
// wait (prepareForPhys). The caller holds m.mu.
func (m *Manager) fillingDiskLocked(s start) int {
	if !m.canDropReady(s) {
		return 0
	}
	n := 0
	m.forEachFillingLocked(func(t string, count int) { n += count * m.diskMiBOf(t) })
	return n
}

func (m *Manager) readyMemLocked(s start) int {
	if !m.canDropReady(s) {
		return 0
	}
	n := 0
	m.forEachDroppableReadyLocked(s, func(t string, count int) {
		n += count * m.memOf(t)
	})
	return n
}

func (m *Manager) readyDiskLocked(s start) int {
	if !m.canDropReady(s) {
		return 0
	}
	n := 0
	m.forEachDroppableReadyLocked(s, func(t string, count int) {
		n += count * m.diskMiBOf(t)
	})
	return n
}

func (m *Manager) readyCountLocked(s start) int {
	if !m.canDropReady(s) {
		return 0
	}
	n := 0
	m.forEachDroppableReadyLocked(s, func(_ string, count int) {
		n += count
	})
	return n
}

func (m *Manager) snapshotLiveLocked(self *sandbox) []*sandbox {
	all := make([]*sandbox, 0, len(m.live))
	for _, s := range m.live {
		if s != self {
			all = append(all, s)
		}
	}
	return all
}

// scanMovableWithBusy measures unlocked movable candidates plus transiently locked warm sandboxes (those with a
// positive cached movableMem that are not already tracked in Manager.memMoving). It never blocks on s.mu.
func (m *Manager) scanMovableWithBusy(all []*sandbox) (movVCPU, movMem, movDisk, busyVCPU, busyMem, busyDisk int) {
	now := m.clock()
	for _, s := range all {
		if !s.mu.TryLock() {
			if bm := int(s.movableMem.Load()); bm > 0 {
				busyVCPU += m.vcpuOf(s.template)
				busyMem += bm
				busyDisk += int(s.movableDisk.Load())
			}
			continue
		}
		m.syncMovable(s)
		if !s.moving && movable(s, now) {
			movVCPU += m.vcpuOf(s.template)
			movMem += m.countedOf(s)
			// A paused sandbox with diskCredit already released its disk growth (issue 586), so moving it to local
			// writes up to moveOf and releases moveOf: net worst-case disk freed is only any uncredited disk growth.
			movDisk += max(0, m.imageDiskOf(s)-s.diskCredit)
		}
		s.mu.Unlock()
	}
	return movVCPU, movMem, movDisk, busyVCPU, busyMem, busyDisk
}

func (m *Manager) scanMovable(all []*sandbox) (mem, disk int) {
	_, mem, disk, _, _, _ = m.scanMovableWithBusy(all)
	return mem, disk
}

// movable is what moving every movable sandbox but self to local would free, including moves already in flight: the
// memory they count, and on the disk what their VMs owe beyond the checkpoints the moves write. It never waits on a
// lock.
func (m *Manager) movable(self *sandbox) (mem, disk int) {
	m.mu.Lock()
	moving, movingDisk := m.memMoving, m.diskRelieving
	all := m.snapshotLiveLocked(self)
	m.mu.Unlock()
	_, scanMem, scanDisk, _, busyMem, busyDisk := m.scanMovableWithBusy(all)
	return moving + scanMem + busyMem, movingDisk + scanDisk + busyDisk
}
