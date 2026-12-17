package sbx

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blink-new/blinkvm/host/internal/capacity"
)

// The disk guard: room on the local root is reserved when a VM starts (or resumes from paused), so the disk never
// fills under the sandboxes or job VMs running there and nothing local is lost to a full disk.
//
//  1. A running sandbox's VM owes the local root the most it can take there, fixed when it starts and released when
//     it ends: its disk's apparent size (Options.DiskMiB), the most its guest can write, and its next checkpoint's
//     memory file (at most its size's memory: a reflink of its source plus the pages written since), plus
//     diskSlackMiB for the state file and records. On an unjailed host a checkpointable VM's DiskMiB is its disk twice:
//     a checkpoint pins every block the disk holds, and the guest may then write each one again. On a jailed host
//     each VM's hard quota bounds what its guest writes and holds its checkpoints' room (sharedDisk). A sandbox paused in memory (warm, API-paused, or
//     lease-paused) cannot write to its disk while its vCPUs are stopped, so it owes only its next move to local
//     (moveOf: its memory plus diskSlackMiB); its disk growth is re-admitted through the door before it resumes (issue
//     586). A ready clone, or one being made, owes its disk only: it is dropped, never moved. A local sandbox owes
//     nothing: it cannot grow without a VM, and what it holds already counts in the disk's free space. Each runner
//     pool job VM sharing the same disk is admitted live through the same door for its own disk (or jail quota) and
//     released once its VMM is gone (AdmitJob, issue 585).
//  2. Creates, wakes, resumes of paused sandboxes and job VMs are admitted through the same locked rule (fitsLocked in
//     door.go): the VM starts or resumes only if the free space, less DiskReserveMiB and what every VM already owes,
//     holds what it adds. Moving warm sandboxes to local (or dropping ready clones for wakes and resumes) makes room
//     when it can cover the shortfall; otherwise creates and job VMs get ErrDiskFull, and wakes and resumes get a
//     retryable ErrDiskFull that says why, counted and reported with the sandboxes that cannot wake now.
//  3. A move to local does not wait for the disk: its checkpoint's room was reserved when its VM started. The free
//     space is still read before a move, as a last resort: one that does not hold the checkpoint beside the moves
//     already writing means something outside the count took the room. The move is held, without a backoff, and the
//     fault is reported (DiskReport.Fault) until a move fits again.
//  4. A planned stop moves every sandbox without a checkpoint before any that has one when the disk cannot hold every
//     move at once; one with a checkpoint that then does not fit goes back to it with a rolled_back event (closeAll).
//  5. A free space that cannot be read admits, as before the guard, and is reported (DiskReport.Problem). Problem,
//     Fault and CannotWake each show the host as degraded in the controller's deep health.
//
// Sizing a host's disk so that no wake or resume is refused: DiskReserveMiB, plus the max concurrent running VMs times
// one VM's disk held and writes (beyond its headroom) and memory + 64 MiB, plus paused-in-memory sandboxes times their move footprint (memory +
// 64 MiB), plus the target local sandboxes times their measured footprint (2.2 GB), plus concurrent job VMs
// (docs/sandbox/README.md).

// ErrDiskFull refuses a create, wake, resume or job VM the host's disk cannot hold the worst case of.
var ErrDiskFull = errors.New("disk_full: this host's disk cannot hold another sandbox's disk and checkpoint; try another host")

// errWakeDiskFull is the wake's ErrDiskFull: its sandbox stays local and intact, and wakes once the disk has room.
var errWakeDiskFull = fmt.Errorf("%w (the sandbox stays local and intact: this host's disk has no room for its writes and its next checkpoint while it runs; try again later)", ErrDiskFull)

// errResumeDiskFull is a paused-in-memory sandbox's ErrDiskFull: it stays paused and intact, and resumes once the disk
// has room (issue 586).
var errResumeDiskFull = fmt.Errorf("%w (the sandbox stays paused and intact: this host's disk has no room for its writes while it runs; try again later)", ErrDiskFull)

const (
	// diskSlackMiB is what a checkpoint holds beyond its memory file: the VM's state file, its records and the
	// filesystem's own blocks.
	diskSlackMiB = 64
	// DefaultDiskReserveMiB is the local root's space no VM's worst case takes (Options.DiskReserveMiB zero): room for
	// the daemon's records and what the count does not see.
	DefaultDiskReserveMiB = 10240
)

// DiskFreeOf reports the space an unprivileged writer can use on the filesystem holding path, in bytes.
func DiskFreeOf(path string) func() (int64, error) {
	return func() (int64, error) {
		var st unix.Statfs_t
		if err := unix.Statfs(path, &st); err != nil {
			return 0, err
		}
		return int64(st.Bavail) * int64(st.Bsize), nil //nolint:unconvert // Bsize is uint32 on darwin
	}
}

// DiskStatsOf reports the free space available to an unprivileged writer and the total size of the filesystem holding
// path, in bytes, for watermark-driven NVMe eviction of stored-current paused sandboxes.
func DiskStatsOf(path string) func() (freeBytes, totalBytes int64, err error) {
	return func() (int64, int64, error) {
		var st unix.Statfs_t
		if err := unix.Statfs(path, &st); err != nil {
			return 0, 0, err
		}
		bsize := int64(st.Bsize) //nolint:unconvert // Bsize is uint32 on darwin
		return int64(st.Bavail) * bsize, int64(st.Blocks) * bsize, nil
	}
}

// diskOf is what a sandbox of template t with a VM can still take on the local root: its disk's growth and its next
// checkpoint's memory file.
func (m *Manager) diskOf(t string) int { return m.diskFor(t, 0) }

// diskFor uses a pinned image size when waking or forking a sandbox from an older shaped golden.
func (m *Manager) diskFor(t string, imageDiskMiB int) int {
	if imageDiskMiB == 0 {
		imageDiskMiB = m.diskMiBOf(t)
	}
	return imageDiskMiB + m.moveOf(t)
}

func (m *Manager) imageDiskOf(s *sandbox) int {
	if s.imageDiskMiB > 0 {
		return s.imageDiskMiB
	}
	return m.diskMiBOf(s.template)
}

// moveOf is what a move to local writes for a sandbox of template t: its checkpoint's memory file and slack (its disk
// is a reflink of the running one).
func (m *Manager) moveOf(t string) int {
	return m.sizeOf(t).MemMiB + diskSlackMiB
}

func (m *Manager) diskReserve() int {
	switch r := m.o.DiskReserveMiB; {
	case r < 0:
		return 0
	case r == 0:
		return DefaultDiskReserveMiB
	default:
		return r
	}
}

// diskFreeLocked is the local root's free space in MiB; false when the disk is not checked (no DiskFree) or cannot be
// read: the guard then admits, as before it existed, rather than refuse every create on a read error, and the problem
// is reported (Disk) until a read works again. The caller holds m.mu.
func (m *Manager) diskFreeLocked() (int, bool) {
	if m.o.DiskFree == nil {
		return 0, false
	}
	b, err := m.o.DiskFree()
	if err != nil {
		if m.diskProblem == "" {
			log.Printf("error: sandbox disk: free space unreadable, so VMs are not checked against it: %v", err)
		}
		m.diskProblem = "the sandbox disk's free space cannot be read, so VMs are not checked against it: " + err.Error()
		return 0, false
	}
	m.diskProblem = ""
	return int(b >> 20), true
}

// diskOwedLocked is what the VMs owe the local root: every counted sandbox VM at its worst case, less the disk growth
// of paused-in-memory sandboxes (they cannot write while paused, issue 586), less the memory and slack of the ready
// clones and clones being made ready (they owe their disks only), plus the live runner pool job VMs (issue 585). The
// caller holds m.mu.
func (m *Manager) diskOwedLocked() int {
	owed := m.vmDiskMiB - m.pausedDiskMiB + m.jobDiskMiB
	m.forEachReadyLocked(func(t string, count int) {
		owed -= count * m.moveOf(t)
	})
	m.forEachFillingLocked(func(t string, count int) {
		owed -= count * m.moveOf(t)
	})
	return max(0, owed) + m.diskReserved
}

// pauseDisk releases a paused-in-memory sandbox's disk-growth reservation (issue 586): while its vCPUs are stopped it
// cannot write to its disk, so it owes only its next move to local (moveOf). Its disk growth is admitted again through
// the door before it runs (admitResumeDisk). Idempotent; the caller holds s.mu.
func (m *Manager) pauseDisk(s *sandbox) {
	if s.diskCredit > 0 {
		return
	}
	credit := m.imageDiskOf(s)
	if credit <= 0 {
		return
	}
	m.mu.Lock()
	s.diskCredit = credit
	m.pausedDiskMiB += credit
	m.freedLocked()
	m.mu.Unlock()
	m.releaseBudget(capacity.Resources{DiskMiB: credit})
}

// clearDiskCreditLocked removes a sandbox's paused disk credit when its VM ends or moves to local; the caller holds
// m.mu and s.mu. If the sandbox was listed in cannotWake after a refused warm resume, going local means a later wake
// needs its full diskOf.
func (m *Manager) clearDiskCreditLocked(s *sandbox) {
	if s.diskCredit > 0 {
		m.pausedDiskMiB -= s.diskCredit
		s.diskCredit = 0
	}
	if _, ok := m.cannotWake[s.id]; ok {
		m.cannotWake[s.id] = m.diskFor(s.template, s.imageDiskMiB)
	}
}

// admitResumeDisk re-admits a paused-in-memory sandbox's disk-growth reservation through the door before its VM runs
// again (issue 586); returns the MiB re-taken so the caller can roll back if memory admission then fails. The caller
// holds s.mu.
func (m *Manager) admitResumeDisk(ctx context.Context, s *sandbox) (int, error) {
	need := s.diskCredit
	if need <= 0 {
		return 0, nil
	}
	st := start{kind: startResume, t: s.template, self: s, diskMiB: need}
	if err := m.admitVM(ctx, st, func() {
		m.pausedDiskMiB -= need
		s.diskCredit = 0
	}); err != nil {
		return 0, err
	}
	return need, nil
}

// admitResume admits a paused-in-memory sandbox's resume against both disk (taking back its diskCredit through the
// door, issue 586) and memory (taking back its memory credit, memhold.go). Without wait (a timer resume on the idle
// loop) both checks and commits run under one m.mu hold so nothing moves, waits, or temporarily reserves one resource
// when the other is full. On any error the sandbox stays paused and intact with its credits unchanged. The caller holds
// s.mu.
func (m *Manager) admitResume(ctx context.Context, s *sandbox, wait bool) error {
	if !wait {
		diskNeed := s.diskCredit
		memNeed := s.credit
		st := start{kind: startResume, t: s.template, self: s, diskMiB: diskNeed}
		m.mu.Lock()
		if m.stopping {
			m.mu.Unlock()
			return ErrStopping
		}
		if diskNeed > 0 {
			if _, _, _, diskOK := m.checkAdmitLocked(st); !diskOK {
				notify := m.o.OnDiskPressure
				err := m.diskRefusedLocked(st)
				m.mu.Unlock()
				if notify != nil {
					notify()
				}
				return err
			}
		}
		if memNeed > 0 {
			memRoom, memCapped := m.memRoomLocked(m.waitNeed)
			if memCapped && (m.admitHead != m.admitTail || memNeed > memRoom) {
				m.resumesRefused++
				m.mu.Unlock()
				return ErrHostFull
			}
		}
		if m.o.Budget != nil && (memNeed > 0 || diskNeed > 0) {
			_, bMem, bDisk := m.o.Budget.TryReserveWithWait(capacity.ClassSandbox, capacity.Resources{MemMiB: memNeed, DiskMiB: diskNeed}, m.waitNeed)
			if !bDisk {
				err := m.diskRefusedLocked(st)
				m.mu.Unlock()
				return err
			}
			if !bMem {
				m.resumesRefused++
				m.mu.Unlock()
				return ErrHostFull
			}
		}
		if diskNeed > 0 {
			m.passLocked(st)
			m.pausedDiskMiB -= diskNeed
			s.diskCredit = 0
			delete(m.cannotWake, s.id)
		}
		var relMem int
		if memNeed > 0 {
			m.memUsed += memNeed
			m.creditKept -= memNeed
			s.credit = 0
			m.syncWakeMemLocked()
			relMem = m.releaseImageLocked(s)
		}
		m.mu.Unlock()
		if relMem > 0 {
			m.releaseBudget(capacity.Resources{MemMiB: relMem})
		}
		return nil
	}
	diskTaken, err := m.admitResumeDisk(ctx, s)
	if err != nil {
		return err
	}
	if err := m.admitRun(ctx, s, true); err != nil {
		if diskTaken > 0 {
			m.mu.Lock()
			m.pausedDiskMiB += diskTaken
			s.diskCredit = diskTaken
			// Wake waiters blocked on disk without bumping freedGen, which would bypass timer-resume backoff.
			m.wakeFreedLocked()
			m.mu.Unlock()
			m.releaseBudget(capacity.Resources{DiskMiB: diskTaken})
			m.poke()
		}
		return err
	}
	return nil
}

// AdmitJob admits a runner pool's job VM sharing this host's local disk through the door (door.go, issue 585): it owes
// diskMiB (its own disk or its jail's disk quota) until the returned release function is called once the VM is gone.
// Refused with ErrDiskFull when the disk cannot hold it. Calling release more than once is a no-op.
func (m *Manager) AdmitJob(ctx context.Context, diskMiB int) (release func(), err error) {
	if diskMiB <= 0 {
		return func() {}, nil
	}
	if err := m.admitVM(ctx, start{kind: startJob, diskMiB: diskMiB}, func() {
		m.jobDiskMiB += diskMiB
	}); err != nil {
		return nil, err
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			m.mu.Lock()
			m.jobDiskMiB -= diskMiB
			m.freedLocked()
			m.mu.Unlock()
			m.poke()
		})
	}, nil
}

// CanAdmitJob reports without side effects whether a job VM of diskMiB fits on the disk right now, so pool idle
// refills skip spawning and minting while the disk is full (issue 585).
func (m *Manager) CanAdmitJob(diskMiB int) bool {
	if diskMiB <= 0 {
		return true
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	_, _, ok := m.fitsLocked(start{kind: startJob, diskMiB: diskMiB})
	return ok
}

// diskRoomLocked reports whether a VM of template t fits the disk beside what every VM already owes. The caller holds
// m.mu.
func (m *Manager) diskRoomLocked(t string) bool {
	free, ok := m.diskFreeLocked()
	return !ok || free-m.diskReserve()-m.diskOwedLocked() >= m.diskOf(t)
}

// diskRefusedLocked counts a create, wake, resume or job VM the disk refused, and returns its error. The caller holds
// m.mu.
func (m *Manager) diskRefusedLocked(s start) error {
	free, _ := m.diskFreeLocked()
	_, _, _, need := m.needs(s)
	what := "a create"
	switch s.kind {
	case startWake:
		what = "the wake of " + s.self.id
	case startResume:
		what = "the resume of " + s.self.id
	case startJob:
		what = "a job VM"
	}
	log.Printf("sandbox disk: refused %s of %d MiB (free %d MiB, reserve %d, owed %d)", what, need, free,
		m.diskReserve(), m.diskOwedLocked())
	switch s.kind {
	case startWake, startResume:
		m.wakesRefusedDisk++
		if m.cannotWake == nil {
			m.cannotWake = map[string]int{}
		}
		m.cannotWake[s.self.id] = need
		now := m.clock()
		m.wakeRefusals = append(m.wakeRefusals, now)
		m.pruneRefusalsLocked(now)
		if s.kind == startResume {
			return errResumeDiskFull
		}
		return errWakeDiskFull
	case startJob:
		m.disksRefused++
		return fmt.Errorf("%w (job VM needs %d MiB)", ErrDiskFull, need)
	default:
		m.disksRefused++
		return ErrDiskFull
	}
}

// DiskStatsBytes reports (freeBytes, totalBytes) on the local root filesystem.
func (m *Manager) DiskStatsBytes() (int64, int64, error) {
	m.mu.Lock()
	fn := m.o.DiskStats
	m.mu.Unlock()
	if fn != nil {
		return fn()
	}
	root := m.LocalRoot()
	if root == "" {
		return 0, 0, errors.New("no local root configured")
	}
	return DiskStatsOf(root)()
}

// keptUsageProvider is optionally implemented by a Runtime (VMRuntime on Linux) to report per-team kept-checkpoint
// disk usage and quota limit (KeptPerDomain).
type keptUsageProvider interface {
	KeptUsage(team string) (used, limit int64)
}

// TeamKeptUsage reports how many bytes team currently holds in kept checkpoints and its per-domain kept quota limit.
// Returns (0, 0) on unjailed runtimes without per-domain kept quotas.
func (m *Manager) TeamKeptUsage(team string) (used, limit int64) {
	if p, ok := m.rt.(keptUsageProvider); ok {
		return p.KeptUsage(team)
	}
	return 0, 0
}

// DiskFreeBytes reports the free bytes currently available on the local root filesystem.
func (m *Manager) DiskFreeBytes() (int64, error) {
	m.mu.Lock()
	fn := m.o.DiskFree
	m.mu.Unlock()
	if fn != nil {
		return fn()
	}
	root := m.LocalRoot()
	if root == "" {
		return 0, errors.New("no local root configured")
	}
	return DiskFreeOf(root)()
}

// DiskReserveBytes reports the configured disk reserve in bytes.
func (m *Manager) DiskReserveBytes() int64 {
	return int64(m.diskReserve()) << 20
}

// DiskHeadroomBytes reports (freeBytes, totalBytes, headroomBytes, ok) on the local root filesystem.
// headroomBytes is free bytes strictly above DiskReserveMiB, all current VM/download obligations (diskOwedLocked),
// and paused-in-memory resume credits (pausedDiskMiB), so background staging never enters the admission reserve or
// competes with live work or paused resumes.
func (m *Manager) DiskHeadroomBytes() (freeBytes, totalBytes, headroomBytes int64, ok bool) {
	m.mu.Lock()
	statsFn := m.o.DiskStats
	freeFn := m.o.DiskFree
	reservedMiB := m.diskReserve() + m.diskOwedLocked() + m.pausedDiskMiB
	m.mu.Unlock()

	if statsFn != nil {
		f, tot, err := statsFn()
		if err != nil {
			return 0, 0, 0, false
		}
		freeBytes, totalBytes, ok = f, tot, true
	} else if freeFn != nil {
		f, err := freeFn()
		if err != nil {
			return 0, 0, 0, false
		}
		freeBytes, ok = f, true
	} else if root := m.LocalRoot(); root != "" {
		if f, tot, err := DiskStatsOf(root)(); err == nil {
			freeBytes, totalBytes, ok = f, tot, true
		} else if f, err := DiskFreeOf(root)(); err == nil {
			freeBytes, ok = f, true
		}
	}
	if !ok {
		return 0, 0, 0, false
	}
	reservedBytes := int64(max(0, reservedMiB)) << 20
	headroomBytes = max(int64(0), freeBytes-reservedBytes)
	return freeBytes, totalBytes, headroomBytes, true
}

// ReserveDisk holds room for bytes of an in-flight stored checkpoint download on the local root through the disk guard
// (stored.Manager.ReserveDisk), returning a release function once the download finishes.
func (m *Manager) ReserveDisk(bytes int64) (func(), error) {
	if bytes <= 0 {
		return func() {}, nil
	}
	if bytes > math.MaxInt64-((1<<20)-1) {
		return nil, ErrDiskFull
	}
	mib := (bytes + (1 << 20) - 1) >> 20
	if mib > int64(math.MaxInt) {
		return nil, ErrDiskFull
	}
	need := int(mib)
	m.mu.Lock()
	free, checked := m.diskFreeLocked()
	if checked && (free-m.diskReserve()-m.diskOwedLocked() < need || free-m.diskMoving-m.diskReserved < need) {
		notify := m.o.OnDiskPressure
		m.mu.Unlock()
		if notify != nil {
			notify()
		}
		return nil, ErrDiskFull
	}
	m.diskReserved += need
	m.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			m.mu.Lock()
			m.diskReserved -= need
			m.freedLocked()
			m.mu.Unlock()
			m.poke()
		})
	}, nil
}

// diskTakesMoveLocked is the last-resort check before a move to local: the free space must hold its checkpoint beside
// the moves already writing and any reserved stored-state downloads. When it does, the checkpoint counts in
// m.diskMoving until the caller subtracts need under m.mu; when it does not, something outside the count took the
// room: the move is held, and the fault reported until a move fits again. The caller holds m.mu and s.mu.
func (m *Manager) diskTakesMoveLocked(s *sandbox) (need int, ok bool) {
	free, checked := m.diskFreeLocked()
	if !checked {
		return 0, true
	}
	need = m.moveOf(s.template)
	avail := free - m.diskMoving - m.diskReserved
	if avail < need {
		m.movesHeldForDisk++
		if m.diskFault == "" {
			log.Printf("error: sandbox disk: a move to local needs %d MiB and %d MiB are free beside the moves writing: "+
				"something the disk guard does not count took the room", need, avail)
		}
		m.diskFault = fmt.Sprintf("a move to local of %s needs %d MiB, and only %d MiB are free beside the moves "+
			"writing: something outside the sandboxes' count took the disk", s.id, need, avail)
		return 0, false
	}
	m.diskFault = ""
	m.diskMoving += need
	return need, true
}

// pruneRefusalsLocked drops the wake refusals older than an hour; the caller holds m.mu.
func (m *Manager) pruneRefusalsLocked(now time.Time) {
	i := 0
	for i < len(m.wakeRefusals) && now.Sub(m.wakeRefusals[i]) > time.Hour {
		i++
	}
	m.wakeRefusals = m.wakeRefusals[i:]
}

// cannotWakeLocked is how many sandboxes refused a wake or resume for disk cannot wake now: one whose needed MiB fits
// the room again is dropped, so the count clears when room returns, not only when its owner calls again. The caller
// holds m.mu.
func (m *Manager) cannotWakeLocked(room int, checked bool) int {
	for id, need := range m.cannotWake {
		if !checked || need <= room {
			delete(m.cannotWake, id)
		}
	}
	return len(m.cannotWake)
}

// DiskReport is what a host says about its local disk, in MiB (zero when unchecked).
type DiskReport struct {
	FreeMiB    int `json:"freeMiB"`
	ReserveMiB int `json:"reserveMiB"`
	// OwedMiB is the most the VMs may still take there (rule 1).
	OwedMiB int `json:"owedMiB"`
	// RoomMiB is the largest memory size a create of the smallest template could have now as far as the disk goes: what
	// FreeMiB leaves beyond the reserve and what is owed, less the smallest template's disk and a checkpoint's slack. A
	// host with room for no template reports 0; a larger template's create is judged against its own disk with
	// RoomDiskMiB (issue 1390). Checked reports whether the disk is checked now.
	RoomMiB int `json:"roomMiB"`
	// RoomDiskMiB is the disk a create could have now beyond a checkpoint's slack, before its template's disk: a create
	// of template t fits the disk when it is at least t's disk plus t's memory (diskOf).
	RoomDiskMiB int  `json:"roomDiskMiB"`
	Checked     bool `json:"checked"`
	// Refused counts creates refused for disk, WakesRefused wakes, and CannotWake the sandboxes whose last wake was
	// refused for disk and have not woken since. MovesHeld counts moves held by the last-resort check.
	Refused      int `json:"refused"`
	WakesRefused int `json:"wakesRefused"`
	// CannotWake is how many of them cannot wake now (room has not returned), WakesRefusedHour the wake refusals in
	// the last hour.
	CannotWake       int `json:"cannotWake"`
	WakesRefusedHour int `json:"wakesRefusedHour"`
	MovesHeld        int `json:"movesHeld"`
	// Problem says why the free space is not checked now (it cannot be read); Fault why moves are held now (rule 3).
	// "" when neither.
	Problem string `json:"problem,omitempty"`
	Fault   string `json:"fault,omitempty"`
}

// smallestTemplateDiskMiB is the smallest configured template's disk: Disk's RoomMiB is figured for it, so a host is
// full only when no template's create fits (issue 1390: the largest template's disk cut every create's room).
func (m *Manager) smallestTemplateDiskMiB() int {
	disk, seen := 0, false
	for _, d := range m.o.DiskMiB {
		if !seen || d < disk {
			disk, seen = d, true
		}
	}
	return disk
}

// Disk reports the local root's space and what is owed of it.
func (m *Manager) Disk() DiskReport {
	m.mu.Lock()
	defer m.mu.Unlock()
	free, ok := m.diskFreeLocked()
	m.pruneRefusalsLocked(m.clock())
	owed := m.diskOwedLocked()
	avail := free - m.diskReserve() - owed
	availOK := ok
	if m.o.Budget != nil {
		head, bounded := m.o.Budget.Headroom(capacity.ClassSandbox)
		if bounded {
			if ciDisk := m.o.Budget.Used(capacity.ClassCI).DiskMiB; ciDisk > m.jobDiskMiB {
				owed += ciDisk - m.jobDiskMiB
			}
			if availOK {
				avail = min(avail, head.DiskMiB)
			} else {
				avail, availOK = head.DiskMiB, true
			}
		}
	}
	r := DiskReport{OwedMiB: owed, Refused: m.disksRefused, WakesRefused: m.wakesRefusedDisk,
		CannotWake: m.cannotWakeLocked(avail, availOK), WakesRefusedHour: len(m.wakeRefusals),
		MovesHeld: m.movesHeldForDisk, Problem: m.diskProblem, Fault: m.diskFault}
	disk := m.smallestTemplateDiskMiB()
	if ok {
		r.FreeMiB, r.ReserveMiB = free, m.diskReserve()
	}
	if availOK {
		r.Checked = true
		// On a jailed host a create ends idle ready clones to make disk room (canDropReady), matching Memory().FreeMiB
		// adding back teamReadyMemLocked: a host whose disk room comes from droppable ready clones is not full.
		roomAvail := avail
		if m.isShared() {
			roomAvail += m.readyDiskLocked(start{kind: startCreate})
		}
		r.RoomDiskMiB = max(0, roomAvail-diskSlackMiB)
		r.RoomMiB = max(0, r.RoomDiskMiB-disk)
	}
	return r
}
