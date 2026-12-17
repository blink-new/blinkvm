package sbx

import (
	"context"
	"errors"
	"log"
	"math"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/blink-new/blinkvm/host/internal/capacity"
)

// The memory guard: a sandbox that exists is never killed for memory, and one the host cannot hold is refused.
//
//  1. Every VM is counted at what it can use before the host next gets to decide: running sandboxes, ready clones and
//     clones being made at their size's full memory; paused sandboxes at what their VM holds after the pause, which
//     cannot grow, and a resume is admitted against the cap before the VM runs (memhold.go). Local sandboxes own none.
//  2. A create, a refill or a wake from local that would pass MemCapMiB first moves warm sandboxes to local, longest
//     warm first; if that is not enough it is refused with ErrHostFull, so the SDK goes to another host or the relay.
//     The refill never makes room: it only fills what is free.
//  3. The kernel's memory-pressure signal (Options.Pressure, from PSI) moves warm sandboxes to local at once, before
//     the kernel would kill anything.
//  4. If memory still runs out, the kernel's choice follows oom_score_adj: ready clones first, then warm and paused
//     sandboxes, then active ones, and the daemon last. A VM that dies while its sandbox should be running is reported
//     as a kill with the sandbox's ID, and the sandbox is ended.

// ErrHostFull refuses a create or a wake the host has no memory for.
var ErrHostFull = errors.New("host_full: this host has no memory for another sandbox; try another host")

// Kill preferences (oom_score_adj): the higher, the sooner the kernel picks it.
const (
	oomReady  = 900
	oomWarm   = 600
	oomActive = 300
	// OOMDaemon is the daemon's own: the kernel takes every VM before it.
	OOMDaemon = -900
)

// OOMScorer is a clone whose VM process can be given a kill preference.
type OOMScorer interface {
	SetOOMScore(adj int)
}

// Exiter is a clone that reports when its VM process ends, and how.
type Exiter interface {
	Exited() <-chan struct{}
	ExitReason() string
}

// Kill is a VM the host lost while its sandbox should have been running.
type Kill struct {
	ID     string    `json:"id"`
	At     time.Time `json:"at"`
	Reason string    `json:"reason"`
}

// MemoryReport is what a host says about its sandbox memory, for the controller's planner.
type MemoryReport struct {
	CapMiB       int `json:"capMiB"`
	CommittedMiB int `json:"committedMiB"`
	// WarmMiB is what warm and paused sandboxes hold: memory the host can free by moving them to local; on a jailed
	// host also what the per-team ready clones hold, which a create ends to make room.
	WarmMiB int `json:"warmMiB"`
	Local   int `json:"local"`
	Kills   int `json:"kills"`
	// FreeMiB is the memory a create could have now: what is left under the cap plus what moving warm sandboxes to
	// local frees. It is the guard's own figure, so a change to how the guard counts reaches the planner unedited.
	FreeMiB int `json:"freeMiB"`
	// ShapeFreeMiB, on a host that serves shapes, is the largest guest memory a shaped create could have now
	// (shapeRoomLocked): what is left under the cap, after queued resumes, plus what ending idle ready clones and
	// moving warm sandboxes to local frees, less the VMM's share; 0 when no place is free or reclaimable. It is read
	// with FreeVCPUs. An unshaped create on a host without jails may not end other templates' clones, so it keeps
	// FreeMiB.
	ShapeFreeMiB *int `json:"shapeFreeMiB,omitempty"`
	// ShapeDiskMiB, on a host that serves shapes and checks its disk, is the disk a shaped create could have now
	// beyond a checkpoint's slack, with what those clones and sandboxes owe there added back: a prepared shape fits
	// when it is at least its golden's root disk (ShapeBaseDiskMiB) plus its guest memory (diskFor). 0 when no place
	// is free or reclaimable.
	ShapeDiskMiB *int `json:"shapeDiskMiB,omitempty"`
	// FreeVCPUs is the sandbox CPU budget a shaped create could have now: what is left after the runner floor plus what
	// ending ready clones and moving warm sandboxes to local frees; 0 when no place is free or reclaimable.
	FreeVCPUs int `json:"freeVcpus"`
	// ActiveVCPUs is the host's measured active vCPU demand across running VMs (nil when unmeasured).
	ActiveVCPUs *float64 `json:"activeVcpus,omitempty"`
	// PhysicalCores is the host's physical CPU cores available to VMs (0 when unmeasured).
	PhysicalCores int `json:"physicalCores,omitempty"`
	// Committed memory by state: running sandboxes at their full size, paused ones (warm, or paused through the API or
	// by their lease) at what they hold, and the rest (ready clones, clones being made, wakes under way).
	ActiveMiB int `json:"activeMiB"`
	PausedMiB int `json:"pausedMiB"`
	OtherMiB  int `json:"otherMiB"`
	// Resumes that waited for memory, how long in all and at most, and those refused after waiting (memhold.go).
	ResumeWaits     int     `json:"resumeWaits"`
	ResumeWaitMs    float64 `json:"resumeWaitMs"`
	ResumeWaitMaxMs float64 `json:"resumeWaitMaxMs"`
	ResumesRefused  int     `json:"resumesRefused"`
	// WakesOverVcpuCap counts the wakes of local sandboxes admitted past the host's strict vCPU cap since it started
	// (WakeCPUOvercommit, issue 746): each shares the CPU with the sandboxes running.
	WakesOverVcpuCap int `json:"wakesOverVcpuCap"`
	// UnmovablePaused is the count of owner-paused non-local sandboxes that cannot currently move to local disk (e.g.,
	// non-checkpointable clones or those backing off after a failed move to local): surfaced in host state and deep
	// health so an unsaved paused sandbox never goes unnoticed.
	UnmovablePaused int `json:"unmovablePaused,omitempty"`
	// Lingering are VMs whose VMM outlived its kill: their memory and place stay counted, and their network slots held,
	// until they are gone (issue 486). Any is shown as degraded in the controller's deep health.
	Lingering int `json:"lingering"`
}

type killLog struct {
	mu    sync.Mutex
	kills []Kill
	total int
}

func (k *killLog) add(x Kill) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.total++
	k.kills = append(k.kills, x)
	if len(k.kills) > 64 {
		k.kills = k.kills[len(k.kills)-64:]
	}
}

// Kills returns the VMs the host lost while their sandboxes should have been running, newest last.
func (m *Manager) Kills() []Kill {
	m.killed.mu.Lock()
	defer m.killed.mu.Unlock()
	return append([]Kill(nil), m.killed.kills...)
}

// memOf is what one VM of a template may come to own: its memory plus the VMM's own (its process and the guest's
// page tables), about 1% of the guest's memory plus 16 MiB, so a full host keeps its reserve.
func (m *Manager) memOf(template string) int {
	mib := m.sizeOf(template).MemMiB
	return mib + mib/100 + 16
}

// usage reports the memory counted toward MemCapMiB, what warm and paused sandboxes hold of it (memory a move to
// local frees), and how many sandboxes are local. Warm and local are read with TryLock: a report never waits.
func (m *Manager) usage() (committed, warm, local int) {
	committed, warm, local, _, _, _ = m.usageByState()
	return committed, warm, local
}

// usageByState is usage with what running and paused sandboxes count, plus unmovable owner-paused non-local sandboxes.
func (m *Manager) usageByState() (committed, warm, local, active, paused, unmovablePaused int) {
	m.mu.Lock()
	committed = m.memUsed
	warm = m.memMoving
	baseOf := m.o.BaseOf
	all := m.snapshotLiveLocked(nil)
	m.mu.Unlock()
	now := m.clock()
	for _, s := range all {
		if !s.mu.TryLock() {
			continue
		}
		switch {
		case s.gone:
		case s.idle.state == StateLocal:
			local++
		case s.idle.state == StateWarm || s.paused:
			paused += m.countedOf(s)
		default:
			active += m.countedOf(s)
		}
		if movable(s, now) {
			warm += m.countedOf(s) // what a move to local can free
		} else if !s.gone && s.paused && (!s.leasePaused || leaseBack(s, now)) && s.idle.state != StateLocal && s.idle.inflight == 0 && s.idle.wakePending == "" {
			if _, canLocal := s.clone.(Localizer); canLocal {
				if now.Before(s.idle.localRetry) || s.idle.localFailed || (baseOf != nil && baseOf(s.template) != "") {
					unmovablePaused++
				}
			}
		}
		s.mu.Unlock()
	}
	return committed, warm, local, active, paused, unmovablePaused
}

// ReadyCapacity is the host capacity held by droppable ready clones on a jailed host and the host-wide free capacity
// after adding them back to the shared budget's signed headroom.
type ReadyCapacity struct {
	ReadyVCPUs  int
	ReadyMemMiB int
	FreeVCPUs   int
	FreeMemMiB  int
	HasVCPUs    bool
	HasMem      bool
}

// DroppableReadyCapacity returns the capacity held by idle ready clones that a create on a jailed host can drop
// (canDropReady(startCreate)), plus the budget's signed host-wide free vCPUs and memory after adding them back so
// wake CPU overcommit (negative headroom) never overcounts. Returns zero values on an unjailed host or without a
// Budget.
func (m *Manager) DroppableReadyCapacity() ReadyCapacity {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.isShared() || m.o.Budget == nil {
		return ReadyCapacity{}
	}
	s := start{kind: startCreate}
	rc := ReadyCapacity{
		ReadyVCPUs:  m.readyVCPULocked(s),
		ReadyMemMiB: m.readyMemLocked(s),
	}
	if rc.ReadyVCPUs == 0 && rc.ReadyMemMiB == 0 {
		return ReadyCapacity{}
	}
	head, unusedSbx, _ := m.o.Budget.SignedSnapshot(capacity.ClassCI)
	bc := m.o.Budget.Cap()
	if bc.VCPUs > 0 {
		rc.HasVCPUs = true
		rc.FreeVCPUs = max(0, head.VCPUs+unusedSbx.VCPUs+rc.ReadyVCPUs)
	}
	if bc.MemMiB > 0 {
		rc.HasMem = true
		rc.FreeMemMiB = max(0, head.MemMiB+unusedSbx.MemMiB+rc.ReadyMemMiB)
	}
	return rc
}

// Memory reports the host's sandbox memory.
func (m *Manager) Memory() MemoryReport {
	c, w, l, a, p, unmovablePaused := m.usageByState()
	m.killed.mu.Lock()
	k := m.killed.total
	m.killed.mu.Unlock()
	m.mu.Lock()
	// On a jailed host a create ends other teams' ready clones to make room (canDropReady), so their memory is free for
	// placement: a host holding only ready clones is not full. So is a warm sandbox's, which a move to local frees,
	// unless the host keeps local sandboxes' room for their wakes (KeepLocalRoom, issue 746): then neither the warm
	// sandboxes' nor the local ones' room is a create's.
	readyFree := 0
	if m.isShared() {
		readyFree = m.teamReadyMemLocked()
		w += readyFree
	}
	_, _, localMem := m.keptForWakesLocked(start{kind: startCreate})
	capMiB := m.o.MemCapMiB
	// What stored uploads hold (ReserveMem) is free for placement: a create or a wake that needs it stops the upload
	// and takes it (preemptOutsideLocked), so a host that is only uploading is never passed over as full. Admission
	// itself still counts it (heldMem).
	freeable := w + m.memOutside
	if m.o.KeepLocalRoom {
		freeable = readyFree + m.memOutside - localMem
	}
	free := max(0, capMiB-c-m.heldMem()+freeable)
	if m.o.Budget != nil && m.o.Budget.Cap().MemMiB > 0 {
		head, _ := m.o.Budget.Headroom(capacity.ClassSandbox)
		if capMiB <= 0 {
			capMiB = m.o.Budget.Cap().MemMiB
			free = max(0, head.MemMiB+freeable)
		} else {
			free = min(free, max(0, head.MemMiB+freeable))
		}
	}
	physRoom, physBounded := m.physMemHeadroomLocked()
	if physBounded {
		free = min(free, physRoom+w)
	}
	var activeVCPUs *float64
	var rawActive *float64
	if m.o.ActiveVCPUs != nil {
		raw := max(0.0, m.o.ActiveVCPUs())
		rawActive = &raw
		act := math.Round(raw*100) / 100
		activeVCPUs = &act
	}
	// FreeMiB keeps what any create can reach: an unshaped create on a host without jails may not end other
	// templates' ready clones (canDropReady). A shaped create's figures follow its own admission.
	freeVCPUs, shapeGuest, shapeDisk, diskBounded := m.shapeRoomLocked(physRoom, physBounded, rawActive)
	var shapeFreeMiB, shapeDiskMiB *int
	if m.ShapeLimits().VCPUs > 0 {
		shapeFreeMiB = &shapeGuest
		if diskBounded {
			shapeDiskMiB = &shapeDisk
		}
	}
	r := MemoryReport{CapMiB: capMiB, CommittedMiB: c, WarmMiB: w, Local: l, Kills: k,
		FreeMiB: free, ShapeFreeMiB: shapeFreeMiB, ShapeDiskMiB: shapeDiskMiB, FreeVCPUs: freeVCPUs,
		ActiveVCPUs: activeVCPUs, PhysicalCores: m.o.PhysicalCores,
		ActiveMiB: a, PausedMiB: p, OtherMiB: max(0, c-a-p),
		ResumeWaits: m.resumeWaits, ResumeWaitMs: msOf(m.resumeWaitTotal), ResumeWaitMaxMs: msOf(m.resumeWaitMax),
		ResumesRefused: m.resumesRefused, WakesOverVcpuCap: m.wakesOverCap, UnmovablePaused: unmovablePaused, Lingering: m.lingering}
	m.mu.Unlock()
	return r
}

// reclaimLocked is the vCPUs, memory, disk and places a shaped create's admission (admitVM) may reclaim beyond the
// room left: every ready clone a shaped start may take or end (including shaped ready clones — same-shape startReady
// pops 1 and may drop count-1 spares, and cross-shape startCreate drops all count), and every warm or paused sandbox
// it may move to local whose lock is free. It is read under m.mu with the room left, and nothing counted here can
// reach that room first: a ready clone leaves m.ready and a move starts (beginMoveLocked) only under m.mu, and a
// sandbox credits its disk (pauseDisk) only under its own lock. Drops, moves and pauses under way are left out, since
// what they free may be back in the room before they end; the next report has them. The caller holds m.mu; sandbox
// locks are only tried.
func (m *Manager) reclaimLocked() (vcpus, mib, disk, places int) {
	m.forEachDroppableReadyLocked(start{kind: startCreate, t: shapedReadyProbe}, func(t string, count int) {
		vcpus += count * m.vcpuOf(t)
		mib += count * m.memOf(t)
		disk += count * m.diskMiBOf(t)
		places += count
	})
	now := m.clock()
	for _, s := range m.live {
		// One whose lock is held is mid-step (pausing, crediting its disk, moving, answering a call): what it frees may
		// be in the room already, so it is left out as moves under way are; the next report has it.
		if !s.mu.TryLock() {
			continue
		}
		// A move frees disk for a create; with KeepLocalRoom its place, vCPUs and memory stay kept for the sandbox's
		// wake (issue 746).
		if !s.moving && movable(s, now) {
			disk += max(0, m.imageDiskOf(s)-s.diskCredit) // scanMovableWithBusy's movDisk
			if !m.o.KeepLocalRoom {
				vcpus += m.vcpuOf(s.template)
				mib += m.countedOf(s)
				places++
			}
		}
		s.mu.Unlock()
	}
	return vcpus, mib, disk, places
}

// shapeRoomLocked is the largest shaped create admission (admitVM) would take now, on the terms it checks, in one
// locked step: a place under Max, the vCPUs (when a budget bounds them; 0 otherwise), the guest memory and the disk,
// each free now or reclaimable (reclaimLocked). Memory is the guest's, before the VMM's share memOf adds, after what
// queued resumes hold back (waitNeed), and no more than the largest shape, so the controller compares a shape's memMiB
// with it as it is. The disk is what the room admission sees and the reclaimable add back leave beyond a checkpoint's
// slack, with no template's disk taken off: a prepared shape needs its root disk plus its guest memory of it (diskFor),
// which the controller checks per base. diskBounded is false when the disk is not checked, as admission then does not
// check it either. With no place free or reclaimable, every shaped create would get ErrFull, so it is none at all.
// The caller holds m.mu.
func (m *Manager) shapeRoomLocked(physRoom int, physBounded bool, active *float64) (vcpus, guestMiB, diskMiB int, diskBounded bool) {
	reclaimVCPUs, reclaimMiB, reclaimDisk, reclaimPlaces := m.reclaimLocked()
	cpuRoom, cpuCapped, memRoom, memCapped, diskRoom, diskBounded := m.allRoomsLocked(m.waitNeed, start{kind: startCreate})
	if diskBounded {
		diskMiB = max(0, diskRoom+reclaimDisk-diskSlackMiB)
	}
	// A jailed host's VMs take a share of its disk quota too, at restore: the figure is the lower of the two bounds.
	if q, ok := m.rt.(shapeQuota); ok {
		if quota, bounded := q.ShapeQuotaMiB(); bounded {
			if !diskBounded || quota < diskMiB {
				diskMiB = quota
			}
			diskBounded = true
		}
	}
	heldPlaces, _, _ := m.keptForWakesLocked(start{kind: startCreate}) // a local sandbox's place is kept for its wake (issue 746)
	if m.count+heldPlaces >= m.o.Max && reclaimPlaces == 0 {
		return 0, 0, 0, diskBounded
	}
	if cpuCapped {
		vcpus = max(0, cpuRoom+reclaimVCPUs)
	}
	if m.o.EnforceActiveVCPUs && active != nil && m.o.PhysicalCores > 0 && *active >= 0.5 {
		activeRoom := max(0, int(math.Floor(float64(m.o.PhysicalCores)-*active)))
		if cpuCapped {
			vcpus = min(vcpus, activeRoom)
		} else {
			vcpus = activeRoom
		}
	}
	limits := m.ShapeLimits()
	if limits.VCPUs == 0 {
		return vcpus, 0, diskMiB, diskBounded // a host without shapes reports only its vCPUs
	}
	guestMiB = limits.MemMiB
	if memCapped || physBounded {
		availMem := physRoom + reclaimMiB
		if memCapped {
			availMem = memRoom + reclaimMiB
			if physBounded {
				availMem = min(availMem, physRoom+reclaimMiB)
			}
		}
		guestMiB = min(guestMiB, guestMiBWithin(availMem))
	}
	return vcpus, guestMiB, diskMiB, diskBounded
}

// guestMiBWithin is the largest guest memory whose VM (memOf: the guest plus 1% plus 16 MiB) fits in room MiB.
func guestMiBWithin(room int) int {
	g := max(0, (room-16)*100/101)
	for g > 0 && g+g/100+16 > room {
		g--
	}
	for (g+1)+(g+1)/100+16 <= room {
		g++
	}
	return g
}

// shapeQuota is a runtime whose sandboxes take a share of a disk quota besides the local root (a jailed host's
// project quota: VMRuntime.ShapeQuotaMiB).
type shapeQuota interface {
	ShapeQuotaMiB() (miB int, bounded bool)
}

// shapedReadyProbe names a shaped template for reclaimLocked: any shaped name passes canDropReady alike.
const shapedReadyProbe = "default~1c512m"

// reserve counts one more VM of template t toward Max and its memory toward MemCapMiB in one step under m.mu, so
// concurrent creates and wakes never pass either. To make room it moves the longest-warm sandbox to local, and for a
// wake (self, a sandbox whose lock the caller holds: never moved, never waited on) it first drops a ready clone,
// stock the host can remake, since a sandbox that exists must come back. With neither it answers ErrHostFull (no
// memory) or ErrFull (no place).
//
// The VM is admitted against the disk in the same locked step, a create and a wake alike (diskguard.go): moving a warm
// sandbox to local makes room there too, since its VM owes more than its checkpoint takes. A wake the disk cannot hold
// is refused with a retryable ErrDiskFull; its sandbox stays local and intact.
func (m *Manager) reserve(ctx context.Context, team, t string, self *sandbox, imageDiskMiB int) error {
	_, err := m.reserveWithPhys(ctx, team, t, self, imageDiskMiB)
	return err
}

func (m *Manager) reserveWithPhys(ctx context.Context, team, t string, self *sandbox, imageDiskMiB int) (uint64, error) {
	k := startCreate
	if self != nil {
		k = startWake
	}
	diskMiB := m.diskFor(t, imageDiskMiB)
	var physID uint64
	err := m.admitVM(ctx, start{kind: k, t: t, team: team, self: self, imageDiskMiB: imageDiskMiB, physID: &physID}, func() {
		m.addVMWithDisk(t, 1, diskMiB)
		if self != nil {
			delete(m.localHeld, self) // its room is its VM's now, counted in the same step
			m.syncWakeMemLocked()
			self.physID = physID
		}
	})
	return physID, err
}

// localHold is what a local sandbox's wake takes back (localHeld). released says the room is given back
// (ReleasePausedRoom): it is no longer kept, and the wake takes room as any wake does.
type localHold struct {
	vcpus, memMiB int
	released      bool
}

// holdLocalLocked records the room local sandbox s's wake takes back: one place, its template's vCPUs and its VM's
// counted memory. The caller holds m.mu.
func (m *Manager) holdLocalLocked(s *sandbox) {
	m.localHeld[s] = localHold{vcpus: m.vcpuOf(s.template), memMiB: m.memOf(s.template)}
	m.syncWakeMemLocked()
}

// syncWakeMemLocked publishes the total vCPUs and memory (MiB) held for waking local sandboxes, paused-sandbox credits,
// and queued resumes into atomic counters so the shared capacity.Budget can read them lock-free during CI admission.
// The caller holds m.mu.
func (m *Manager) syncWakeMemLocked() {
	_, localVCPU, localMem := m.localReserveLocked()
	m.wakeReservedVCPUs.Store(int64(max(0, localVCPU)))
	total := localMem + max(0, m.creditKept) + max(0, m.waitNeed)
	m.wakeReservedMem.Store(int64(total))
}

// WakeReservedMemMiB returns the memory (MiB) currently reserved for waking local sandboxes, paused-sandbox credits,
// and queued resumes. Safe to call lock-free from capacity.Budget under b.mu.
func (m *Manager) WakeReservedMemMiB() int {
	return int(m.wakeReservedMem.Load())
}

// WakeReservedVCPUs returns the vCPUs currently reserved for waking local sandboxes. Safe to call lock-free from
// capacity.Budget under b.mu.
func (m *Manager) WakeReservedVCPUs() int {
	return int(m.wakeReservedVCPUs.Load())
}

// localReserveLocked is the room the local sandboxes hold for their wakes: places, vCPUs and memory. The caller holds
// m.mu.
func (m *Manager) localReserveLocked() (places, vcpus, memMiB int) {
	for s, h := range m.localHeld {
		if m.live[s.id] != s {
			delete(m.localHeld, s)
			continue
		}
		if h.released {
			continue
		}
		places++
		vcpus += h.vcpus
		memMiB += h.memMiB
	}
	return places, vcpus, memMiB
}

// ReleasePausedRoom gives back the room a sandbox paused through the API keeps for its wake once it is local, paused
// for PausedRoomFor, and current says the store holds it as it is (the report's storedCurrent): creates may take that
// room from then on, and the host reports it free. Its resume then runs here if room is free (after the room-making
// any wake does), else answers host_full, and the controller restores it on another host from the store (issue 1352).
// A sandbox paused by its lease, or whose only whole copy is this host's, keeps its room. A release lasts until the
// sandbox wakes; one that goes local again holds its room afresh. It returns how many it released. current runs with
// no lock held.
func (m *Manager) ReleasePausedRoom(current func(Info) bool) int {
	if !m.o.KeepLocalRoom || current == nil {
		return 0
	}
	m.mu.Lock()
	var cands []*sandbox
	for s, h := range m.localHeld {
		if !h.released && m.live[s.id] == s {
			cands = append(cands, s)
		}
	}
	m.mu.Unlock()
	now := m.clock()
	eligible := func(s *sandbox) bool {
		return !s.gone && s.paused && !s.leasePaused && s.idle.state == StateLocal && !s.pausedAt.IsZero() &&
			now.Sub(s.pausedAt) >= m.o.PausedRoomFor
	}
	n := 0
	for _, s := range cands {
		s.mu.Lock()
		ok := eligible(s)
		var info Info
		gen, ckN := s.gen, s.checkpointN
		if ok {
			info = m.infoOf(s)
		}
		s.mu.Unlock()
		if !ok || !current(info) {
			continue
		}
		s.mu.Lock()
		// Still the same paged-out state the store was asked about: no wake, no newer checkpoint meanwhile.
		if eligible(s) && s.gen == gen && s.checkpointN == ckN {
			m.mu.Lock()
			if h, held := m.localHeld[s]; held && !h.released {
				h.released = true
				m.localHeld[s] = h
				m.syncWakeMemLocked()
				n++
				m.freedLocked() // creates waiting for room try again (no memory was used less: memFreedSeq stays)
				log.Printf("sandbox %s: paused %s and held in the store: its room on this host is given back (%d vCPUs, %d MiB)",
					s.id, now.Sub(s.pausedAt).Round(time.Second), h.vcpus, h.memMiB)
			}
			m.mu.Unlock()
		}
		s.mu.Unlock()
	}
	return n
}

// keepsRoomLocked says start st may not take the room local sandboxes hold for their wakes: a create, a golden's
// boot or a refill (keepsLocalRoom), and the wake of a sandbox whose own room was given back (ReleasePausedRoom),
// which takes room as a create does: it gave up its claim, so it leaves the others' room alone, and paging warm
// sandboxes out frees none for it (review of #1356). The caller holds m.mu.
func (m *Manager) keepsRoomLocked(st start) bool {
	if m.keepsLocalRoom(st.kind) {
		return true
	}
	if !m.o.KeepLocalRoom || st.kind != startWake || st.self == nil {
		return false
	}
	h, ok := m.localHeld[st.self]
	return ok && h.released
}

// keepsLocalRoom says a start of kind may not take the room local sandboxes hold for their wakes (localHeld): a
// create (a fork too), a golden's boot and a refill (a create takes a ready clone with no room of its own, so a clone
// in a local sandbox's room would hand that room to a create). A wake takes its own.
func (m *Manager) keepsLocalRoom(kind startKind) bool {
	return m.o.KeepLocalRoom && (kind == startCreate || kind == startBoot || kind == startRefill)
}

// RoomForWake says whether this host has room for one more local sandbox, id of template t (one it would adopt from
// the store): its wake's place, vCPUs and memory beside what it keeps for its local sandboxes' wakes and its paused
// sandboxes' resumes, counting as free what a wake takes back (ready clones, memory uploads hold, the vCPUs a wake may
// take past the cap). Without KeepLocalRoom it always has (issue 1290). A sandbox with an older copy here is not
// checked: AdoptLocal ends that copy first, and its own check then counts the room the copy gave back (issue 1305).
func (m *Manager) RoomForWake(id, t string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.live[id] != nil {
		return true
	}
	return m.roomForWakeLocked(t)
}

func (m *Manager) roomForWakeLocked(t string) bool {
	if !m.o.KeepLocalRoom {
		return true
	}
	s := start{kind: startWake, t: t}
	_, vcpu, mem, _ := m.needs(s)
	heldPlaces, heldVCPU, heldMem := m.localReserveLocked()
	heldMem += max(0, m.creditKept)
	readyPlaces := 0
	m.forEachDroppableReadyLocked(s, func(_ string, n int) { readyPlaces += n })
	readyVCPU, readyMem := m.readyVCPULocked(s), m.readyMemLocked(s)
	if m.count+heldPlaces+1 > m.o.Max+readyPlaces {
		return false
	}
	if m.o.MemCapMiB > 0 && m.memUsed+m.heldMem()+m.waitNeed+heldMem+mem > m.o.MemCapMiB+readyMem+m.memOutside {
		return false
	}
	// A template the Budget does not admit (unshaped on a ShapeBudget host) is not checked against it, as its wake is
	// not (issue 1305).
	if m.o.Budget != nil && !m.unchecked(s) {
		head, _ := m.o.Budget.Headroom(capacity.ClassSandbox)
		c := m.o.Budget.Cap()
		if c.VCPUs > 0 && head.VCPUs+m.wakeExtraVCPUsLocked(startWake)+readyVCPU < vcpu+heldVCPU {
			return false
		}
		if c.MemMiB > 0 && head.MemMiB-m.waitNeed+readyMem+m.memOutside < mem+heldMem {
			return false
		}
	}
	return true
}

// keptForWakesLocked is the room a start of kind must leave for local sandboxes' wakes: localReserveLocked for a
// create or a golden's boot, none for any other start. The caller holds m.mu.
func (m *Manager) keptForWakesLocked(st start) (places, vcpus, memMiB int) {
	if !m.keepsRoomLocked(st) {
		return 0, 0, 0
	}
	places, vcpus, memMiB = m.localReserveLocked()
	// A paused sandbox uses no CPU. Where the room a wake may take past the vCPU cap covers every local sandbox's
	// (wakeExtraVCPUsLocked: a host with no CI vCPU floor), a create leaves them no vCPUs: kept idle, they only turned
	// creates away, for hours while unstored boxes' first full uploads waited for memory (issue 2059). Their memory
	// and places stay kept, and CI admission still counts their vCPUs (WakeReservedVCPUs). A wake whose own room was
	// given back still leaves them their vCPUs: it takes that over-cap room itself.
	if st.kind != startWake && vcpus > 0 && vcpus <= m.wakeExtraVCPUsLocked(startWake) {
		vcpus = 0
	}
	// A paused sandbox's credit is memory its resume takes back: kept too, or creates fill it and a resume, or the
	// wake of a sandbox that went local after, finds none (issue 1241).
	return places, vcpus, memMiB + max(0, m.creditKept)
}

// ReserveMem holds mib of the host's sandbox memory for work the daemon does outside any VM (a stored upload, whose
// delta tool holds a whole checkpoint in memory) by the rule every VM start passes: it counts beside memUsed (heldMem)
// and, with a Budget, in the sandboxes' share of it, until the release, so no VM already admitted is left short of its
// own. ErrHostFull when it does not fit now: nothing moves for it, and the caller tries again later.
//
// A create or a wake always wins over such work: one whose memory does not fit while any is held ends every hold
// (preemptOutsideLocked). Each hold's cancel is called (the work stops, and is tried again later), its memory is free
// at once, and the admission goes on. The release is still called once the work has stopped, and then does nothing.
func (m *Manager) ReserveMem(mib int, cancel func()) (func(), error) {
	if mib <= 0 {
		return func() {}, nil
	}
	m.mu.Lock()
	if m.o.MemCapMiB > 0 && m.memUsed+m.heldMem()+m.waitNeed+mib > m.o.MemCapMiB {
		m.mu.Unlock()
		return nil, ErrHostFull
	}
	if _, physLow := m.physMemShortLocked(mib); physLow {
		m.mu.Unlock()
		return nil, ErrHostFull
	}
	budget := m.o.Budget != nil
	if budget {
		if _, memOK, _ := m.o.Budget.TryReserveWithWait(capacity.ClassSandbox, capacity.Resources{MemMiB: mib}, m.waitNeed); !memOK {
			m.mu.Unlock()
			return nil, ErrHostFull
		}
	}
	physID := m.recordPhysPendingLocked(mib)
	h := &outsideHold{mib: mib, cancel: cancel, budget: budget, physID: physID}
	if m.outside == nil {
		m.outside = map[*outsideHold]bool{}
	}
	m.outside[h] = true
	m.memOutside += mib
	m.mu.Unlock()
	return func() {
		m.mu.Lock()
		if !m.outside[h] {
			m.mu.Unlock()
			return
		}
		delete(m.outside, h)
		m.memOutside -= mib
		m.dropPhysPendingLocked(h.physID)
		m.memFreedLocked()
		m.mu.Unlock()
		if budget {
			m.releaseBudget(capacity.Resources{MemMiB: mib})
		}
		m.poke()
	}, nil
}

// ReserveMemMakingRoom is ReserveMem for a stored full upload that makes room as a create does when the host is short:
// it ends idle ready clones (stock the host makes again later, any team's, one at a time) until the hold fits beside
// the sandboxes' memory and physShort (the MiB the host's free memory still lacks for the upload, 0 when enough; nil
// checks none) is 0, or no ready clone is left (ErrHostFull). The refill waits while it works (m.reserving), so the room
// it frees is the upload's; once held, the hold counts as any ReserveMem hold does, and a create or a wake still
// preempts it. A paused sandbox's first full upload outranks a ready clone: without it the sandbox's only copy is this
// host's disk, and its room stays held until it is stored (issue 2059). No sandbox is moved or ended for it.
func (m *Manager) ReserveMemMakingRoom(ctx context.Context, mib int, physShort func() int, cancel func()) (func(), error) {
	making := false
	dropped := 0
	// A create or a wake that preempts a hold taken here has stopped the upload: no clone ends for it after that. A hold
	// that ready clones were ended for counts as a miss then (their room went to the create or the wake), so the next
	// rounds do not end the clones the refill makes again every time. stopAfter(n) is the cancel of a hold taken after n
	// ended; it runs without m.mu (preemptOutsideLocked).
	var preempted atomic.Bool
	stopAfter := func(ended int) func() {
		return func() {
			preempted.Store(true)
			if ended > 0 {
				m.mu.Lock()
				wait := m.uploadRoomMissedLocked(mib)
				m.mu.Unlock()
				log.Printf("sandbox memory: a create or a wake took the hold of a stored full upload of %d MiB that ended %d ready clones; none ends for one that large again for %s",
					mib, ended, wait)
			}
			if cancel != nil {
				cancel()
			}
		}
	}
	defer func() {
		if making {
			m.mu.Lock()
			m.reserving--
			m.mu.Unlock()
			m.poke() // the refill waited for this hold
		}
	}()
	missed := func() (func(), error) {
		if dropped > 0 {
			m.mu.Lock()
			wait := m.uploadRoomMissedLocked(mib)
			m.mu.Unlock()
			log.Printf("sandbox memory: ended %d ready clones for a stored full upload of %d MiB and it still does not fit; none ends for one that large again for %s",
				dropped, mib, wait)
		}
		return nil, ErrHostFull
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if preempted.Load() {
			return nil, ErrHostFull
		}
		release, err := m.ReserveMem(mib, stopAfter(dropped))
		if err != nil && !errors.Is(err, ErrHostFull) {
			return nil, err
		}
		if err == nil {
			if physShort == nil || physShort() <= 0 {
				if dropped > 0 {
					log.Printf("sandbox memory: ended %d ready clones for a stored full upload of %d MiB", dropped, mib)
					// The waits start over only once ending clones got an upload at least as large as the last one that
					// missed its hold: one that fits without ending any, or a smaller one, says nothing of that one. A
					// preemption seen here (stopAfter, which sets preempted before it takes m.mu) is a miss instead.
					m.mu.Lock()
					if mib >= m.uploadRoomMissMiB && !preempted.Load() {
						m.uploadRoomMisses, m.uploadRoomMissMiB = 0, 0
					}
					m.mu.Unlock()
				}
				return release, nil
			}
			release()
		}
		if !making {
			// As a create does, nothing ends for an upload that ending every idle ready clone would still leave short,
			// nor, for one at least as large, within uploadRoomWait of one that ended clones and still missed its hold.
			// The wait does not hold in a Spot interruption's final flush (StopIdling): the stock ends with the host
			// anyway, and an upload that misses leaves its sandbox's only copy on a disk that goes with it.
			m.mu.Lock()
			short := m.uploadShortLocked(mib)
			readyMiB := m.readyMemLocked(start{kind: startWake})
			recentMiss := !m.idleStopped.Load() && m.uploadRoomMisses > 0 && mib >= m.uploadRoomMissMiB &&
				m.clock().Sub(m.uploadRoomMissAt) < uploadRoomWait(m.uploadRoomMisses)
			m.mu.Unlock()
			if physShort != nil {
				short = max(short, physShort())
			}
			if short > readyMiB || recentMiss {
				return nil, ErrHostFull
			}
			making = true
			m.mu.Lock()
			m.reserving++
			m.mu.Unlock()
		}
		if preempted.Load() {
			return nil, ErrHostFull // a create or a wake took the hold of this round meanwhile: the upload has stopped
		}
		if !m.dropReady() {
			return missed()
		}
		dropped++
	}
}

// uploadRoomMissedLocked records a stored full upload of mib that ended ready clones and still did not get its hold, or
// lost it to a create or a wake, and returns the wait it starts: none ends for an upload at least that large until it
// has passed. The caller holds m.mu.
func (m *Manager) uploadRoomMissedLocked(mib int) time.Duration {
	m.uploadRoomMisses++
	m.uploadRoomMissAt = m.clock()
	m.uploadRoomMissMiB = mib
	return uploadRoomWait(m.uploadRoomMisses)
}

// uploadRoomRetry is how long after a stored full upload ended ready clones and still missed its hold none ends for one
// at least as large again (ReserveMemMakingRoom): their nominal memory can exceed what they hold of the host's free
// memory, or a create may take the room they left. It doubles with each such miss in a row, up to uploadRoomRetryMax,
// and starts over once ending clones gets an upload at least as large its hold. A Spot interruption's final flush
// (StopIdling) never waits it out.
const (
	uploadRoomRetry    = 10 * time.Minute
	uploadRoomRetryMax = 4 * time.Hour
)

// uploadRoomWait is the wait after misses misses in a row (uploadRoomRetry).
func uploadRoomWait(misses int) time.Duration {
	wait := uploadRoomRetry
	for i := 1; i < misses && wait < uploadRoomRetryMax; i++ {
		wait *= 2
	}
	return min(wait, uploadRoomRetryMax)
}

// uploadShortLocked is the MiB a ReserveMem hold of mib lacks now: past the sandboxes' memory cap, past the budget's
// memory headroom, or below the physical reserve (physMemShortLocked); 0 when it fits. The caller holds m.mu.
func (m *Manager) uploadShortLocked(mib int) int {
	short := 0
	if m.o.MemCapMiB > 0 {
		short = max(short, m.memUsed+m.heldMem()+m.waitNeed+mib-m.o.MemCapMiB)
	}
	if m.o.Budget != nil && m.o.Budget.Cap().MemMiB > 0 {
		head, _ := m.o.Budget.Headroom(capacity.ClassSandbox)
		short = max(short, mib+m.waitNeed-head.MemMiB)
	}
	if s, low := m.physMemShortLocked(mib); low {
		short = max(short, s)
	}
	return short
}

// MaxReserveMem is the most memory ReserveMem could ever hold on this host, in MiB, on an otherwise idle host: the
// sandboxes' memory cap, and with a shared Budget the share of its memory the other class's floor leaves them. 0 when
// nothing bounds it. A stored upload that needs more never fits, however long it waits.
func (m *Manager) MaxReserveMem() int {
	most := 0
	if m.o.MemCapMiB > 0 {
		most = m.o.MemCapMiB
	}
	if m.o.Budget != nil {
		if capMiB := m.o.Budget.Cap().MemMiB; capMiB > 0 {
			share := max(0, capMiB-m.o.Budget.Floor(capacity.ClassCI).MemMiB)
			if most == 0 || share < most {
				most = share
			}
		}
	}
	return most
}

// outsideHold is one ReserveMem hold.
type outsideHold struct {
	mib    int
	cancel func()
	budget bool
	physID uint64
}

// preemptsOutside says whether a start of kind takes memory from work outside VMs (ReserveMem): a create (including
// claiming a ready clone), a wake and a team template's boot do; the refill, which never makes room, does not.
func preemptsOutside(kind startKind) bool {
	return kind == startCreate || kind == startReady || kind == startWake || kind == startBoot
}

// preemptOutsideLocked ends every ReserveMem hold for an admission that is short of memory: the held memory is free in
// the count at once, and the returned func (run after m.mu is released) gives the budget its share back and calls
// each hold's cancel, which stops its work (a stored upload, ended and left pending for a later round). The caller
// holds m.mu.
func (m *Manager) preemptOutsideLocked() func() {
	var cancels []func()
	budgetMiB := 0
	for h := range m.outside {
		delete(m.outside, h)
		m.memOutside -= h.mib
		m.dropPhysPendingLocked(h.physID)
		if h.budget {
			budgetMiB += h.mib
		}
		if h.cancel != nil {
			cancels = append(cancels, h.cancel)
		}
		log.Printf("sandbox memory: a stored upload's %d MiB go to a create or a wake; the upload stops and is tried again later", h.mib)
	}
	m.memFreedLocked()
	return func() {
		if budgetMiB > 0 {
			m.releaseBudget(capacity.Resources{MemMiB: budgetMiB})
		}
		for _, c := range cancels {
			c()
		}
		m.poke()
	}
}

// reliefAtOnce is how many warm sandboxes the guard moves to local at once to make room: a move writes about a
// gigabyte in 0.5 to 1 s, so a wake that needs the memory of a dozen small warm sandboxes waits on a few rounds, not a
// dozen (issue 575). It matches a planned stop's moves (stopWorkers).
const reliefAtOnce = 4

// relieveOne moves the longest-warm sandbox (warm, or paused through the API; never self, never one a call holds)
// to local; false when none can go. It never waits on a sandbox's lock: one held by a call or a wake is skipped, so
// two wakes that each hold their own sandbox cannot wait on each other.
func (m *Manager) relieveOne(ctx context.Context, self *sandbox) bool {
	return m.relieveFor(ctx, self, 0)
}

// relieveFor moves warm sandboxes to local until what they count covers short MiB, longest warm first, up to
// reliefAtOnce of them at once (at least one); false when none could go. Like relieveOne it never waits on a
// sandbox's lock.
func (m *Manager) relieveFor(ctx context.Context, self *sandbox, short int) bool {
	return m.relieveForVCPU(ctx, self, short, 0)
}

func (m *Manager) relieveForVCPU(ctx context.Context, self *sandbox, shortMem, shortVCPU int) bool {
	m.mu.Lock()
	all := m.snapshotLiveLocked(self)
	m.mu.Unlock()
	type cand struct {
		s     *sandbox
		since time.Time
	}
	now := m.clock()
	var cs []cand
	for _, s := range all {
		if !s.mu.TryLock() {
			continue
		}
		if movable(s, now) {
			cs = append(cs, cand{s, s.idle.warmSince})
		}
		s.mu.Unlock()
	}
	sort.Slice(cs, func(i, j int) bool { return cs[i].since.Before(cs[j].since) })
	batchMax := 1
	if shortMem > 0 || shortVCPU > 0 {
		batchMax = reliefAtOnce
	}
	type pick struct {
		s        *sandbox
		vcpus    int
		mib      int
		disk     int
		write    int
		diskNeed int
	}
	for i := 0; i < len(cs) && ctx.Err() == nil; {
		// Taken under their locks here, in order, so two reliefs never pick the same sandbox; moved in parallel.
		var picked []pick
		coveredMem, coveredVCPU := 0, 0
		now = m.clock()
		for ; i < len(cs); i++ {
			if len(picked) >= batchMax || (len(picked) > 0 && coveredMem >= shortMem && coveredVCPU >= shortVCPU) {
				break
			}
			s := cs[i].s
			if !s.mu.TryLock() {
				continue
			}
			if !movable(s, now) { // checked again under the lock: a call may have woken it since
				s.mu.Unlock()
				continue
			}
			vcpus := max(0, m.vcpuOf(s.template))
			mib := max(0, m.countedOf(s))
			picked = append(picked, pick{
				s:     s,
				vcpus: vcpus,
				mib:   mib,
				disk:  max(0, m.imageDiskOf(s)-s.diskCredit),
				write: max(0, m.moveOf(s.template)),
			})
			coveredVCPU += vcpus
			coveredMem += mib
		}
		if len(picked) == 0 {
			return false
		}
		m.mu.Lock()
		if m.stopping {
			m.mu.Unlock()
			for _, p := range picked {
				p.s.mu.Unlock()
			}
			return false
		}
		var ready []pick
		var held []*sandbox
		for _, p := range picked {
			diskNeed, ok := m.diskTakesMoveLocked(p.s)
			if !ok {
				held = append(held, p.s)
				continue
			}
			p.diskNeed = diskNeed
			m.beginMoveLocked(p.s, p.vcpus, p.mib, p.disk, p.write)
			ready = append(ready, p)
		}
		m.mu.Unlock()
		for _, s := range held {
			s.mu.Unlock()
		}
		if len(ready) == 0 {
			continue
		}
		var wg sync.WaitGroup
		var moved atomic.Int32
		for _, p := range ready {
			wg.Add(1)
			go func() {
				defer func() {
					m.mu.Lock()
					if m.clearMemMoveLocked(p.s) {
						m.wakeFreedLocked()
					}
					m.mu.Unlock()
					m.syncMovable(p.s)
					p.s.mu.Unlock()
					wg.Done()
				}()
				m.toLocalWithDisk(ctx, p.s, p.diskNeed, true)
				if p.s.idle.state == StateLocal {
					moved.Add(1)
					log.Printf("sandbox %s: moved to local to free memory", p.s.id)
				}
			}()
		}
		wg.Wait()
		if moved.Load() > 0 {
			return true
		}
	}
	return false
}

// beginMoveLocked registers s's in-flight move to local in Manager's relief counters and zeroes its cached movableMem
// so concurrent TryLock misses do not double-count it. The caller holds m.mu and s.mu.
func (m *Manager) beginMoveLocked(s *sandbox, vcpus, mib, disk, write int) {
	s.moving = true
	s.movingVCPU = vcpus
	s.movingMiB = mib
	s.movingDiskMiB = disk
	s.movingDiskWrite = write
	s.movableMem.Store(0)
	m.movingCount++
	m.vcpuMoving += vcpus
	m.memMoving += mib
	m.diskRelieving += disk
	m.diskRelievingWrite += write
}

// clearMemMoveLocked releases s's in-flight relief reservation once dropVMLocked uncounts its VM or its move attempt
// finishes; returns true when a reservation was cleared. The caller holds m.mu and s.mu.
func (m *Manager) clearMemMoveLocked(s *sandbox) bool {
	s.movableMem.Store(0)
	if !s.moving {
		return false
	}
	m.movingCount--
	m.vcpuMoving -= s.movingVCPU
	m.memMoving -= s.movingMiB
	m.diskRelieving -= s.movingDiskMiB
	m.diskRelievingWrite -= s.movingDiskWrite
	s.moving = false
	s.movingVCPU = 0
	s.movingMiB = 0
	s.movingDiskMiB = 0
	s.movingDiskWrite = 0
	return true
}

// movableMiB is the memory moving every movable sandbox to local would free, including moves already in flight from
// relieveFor; never waits on a lock.
func (m *Manager) movableMiB(self *sandbox) int {
	mem, _ := m.movable(self)
	return mem
}

// movable says a sandbox may go local to free memory: warm, or paused through the API, with no call in flight and not
// waiting out a failed move's backoff; the caller holds s.mu.
func movable(s *sandbox, now time.Time) bool {
	if s.gone || s.idle.state == StateLocal || s.idle.inflight > 0 || s.idle.wakePending != "" {
		return false // a pending wake's VM is not known to have run or not: only its end settles it
	}
	if now.Before(s.idle.localRetry) {
		return false // waiting out a failed move's backoff (toLocal)
	}
	if _, ok := s.clone.(Localizer); !ok {
		return false // cannot be checkpointed to local: moving it frees nothing
	}
	if c, ok := s.clone.(localCapable); ok && !c.CanGoLocal() {
		return false // warm for good after a failed move: moving it frees nothing
	}
	return s.idle.state == StateWarm || (s.paused && (!s.leasePaused || leaseBack(s, now)))
}

// leaseBack says a sandbox the lease sweep paused has its lease again: the controller renewed it, and the sandbox's
// next call resumes it (leaseCheck). Until then it is kept as an idle sandbox is: moved to local when memory or
// LocalAfter says so, never held in RAM for good. The caller holds s.mu.
func leaseBack(s *sandbox, now time.Time) bool {
	return s.leasePaused && now.Before(s.leaseUntil)
}

// relieve moves warm sandboxes to local, longest warm first, while the host reports memory pressure.
func (m *Manager) relieve(ctx context.Context) {
	for i := 0; i < 1000 && m.o.MemoryLow != nil && m.o.MemoryLow(); i++ {
		if !m.relieveOne(ctx, nil) {
			return
		}
	}
}

// setOOM gives a clone's VM its kill preference.
func setOOM(c Clone, adj int) {
	if o, ok := c.(OOMScorer); ok {
		o.SetOOMScore(adj)
	}
}

// watchVM reports the sandbox's VM dying while it should run: a kill (the kernel's OOM killer, most likely), with
// the sandbox's ID. The sandbox is ended, since nothing of it runs any more.
func (m *Manager) watchVM(s *sandbox) {
	e, ok := s.clone.(Exiter)
	if !ok {
		return
	}
	ch := e.Exited()
	if ch == nil {
		return
	}
	s.idle.ch = ch // the caller holds s.mu
	go func() {
		<-ch
		s.mu.Lock()
		if !s.gone && s.idle.state != StateLocal && s.idle.ch == ch && checkpointDirOf(s) != "" {
			// A sandbox with a checkpoint (it woke from one, or its wake is pending) goes back to it when its VM dies:
			// nothing but its owner deletes a checkpoint.
			reason := e.ExitReason()
			if strings.Contains(reason, "signal: killed") {
				m.killed.add(Kill{ID: s.id, At: time.Now(), Reason: reason})
				m.vmKilled(s.id, s.owner.Team, reason)
			}
			m.rollbackToCheckpoint(s, causeVMEnded, "its VM ended ("+reason+")")
			s.mu.Unlock()
			m.poke()
			return
		}
		expected := s.gone || s.idle.state == StateLocal || s.idle.ch != ch
		team := s.owner.Team
		s.mu.Unlock()
		if expected {
			return
		}
		reason := e.ExitReason()
		// Only a kill counts toward Kills (the fleet planner's number); a guest's own poweroff ends its sandbox too.
		if strings.Contains(reason, "signal: killed") {
			m.killed.add(Kill{ID: s.id, At: time.Now(), Reason: reason})
			m.vmKilled(s.id, team, reason)
			log.Printf("sandbox %s: its VM was killed (%s); the sandbox is gone", s.id, reason)
		} else {
			log.Printf("sandbox %s: its VM ended (%s); the sandbox is gone", s.id, reason)
		}
		m.takeAndEnd(s, endVMOnly) // it never had a checkpoint: nothing is left of it
	}()
}
