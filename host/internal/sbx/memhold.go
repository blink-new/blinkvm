package sbx

import (
	"context"
	"log"
	"time"

	"github.com/blink-new/blinkvm/host/internal/capacity"
)

// A paused sandbox counts for the memory it holds (issue 431). The guard counts what a sandbox can use before the host
// next gets to decide:
//
//   - active: its size's full memory plus the VMM's overhead (memOf), as before;
//   - paused in memory (warm, or paused through the API or by its lease): what its VM holds alone, read after the
//     reclaim and the pause (its anonymous memory, and its file pages when it maps its own checkpoint), plus the
//     overhead, at most its size; a paused VM cannot grow. The golden image its file pages come from otherwise is
//     shared by every clone of it: it is counted once for the host, at its allocated size, while any paused clone
//     maps it;
//   - local: nothing.
//
// A sandbox's credit is what it counts below its full size while it is paused. It is given only after the VM is paused
// and its figure read (the count never runs under the truth), and taken back by admission before the VM runs again:
// in the same locked step that checks the cap. A resume that does not fit makes room as a create does, then waits
// first-come for ResumeWait, then answers ErrHostFull; the sandbox stays paused and intact.

// DefaultResumeWait is how long a resume waits for memory before it answers host_full. A resume whose room the guard
// is still making (a move to local finished within resumeProgress, and moving the rest could make enough) waits on,
// up to resumeWaitLimit in all (issue 575).
const DefaultResumeWait = 10 * time.Second

const (
	resumeProgress  = 3 * time.Second
	resumeWaitLimit = 60 * time.Second
)

// MemHolder is a clone that can say how much memory its paused VM holds, in MiB: own is what it holds alone (written
// pages, the VMM's heap, and the file pages of its own checkpoint); shared names the golden image it maps, whose pages
// every clone of it shares ("" when it maps its own checkpoint). ok is false when the figure cannot be read: the VM is
// then counted at its full size.
type MemHolder interface {
	HeldMiB() (own int, shared string, ok bool)
}

// countPaused gives a sandbox whose VM has just paused the credit for what it does not hold; the caller holds s.mu.
func (m *Manager) countPaused(s *sandbox) {
	if s.credit > 0 {
		return
	}
	h, ok := s.clone.(MemHolder)
	if !ok {
		return
	}
	own, shared, ok := h.HeldMiB()
	if !ok {
		return // unread: counted at its full size, never at less
	}
	full := m.memOf(s.template)
	counted := min(full, own+m.overheadOf(s.template))
	credit := full - counted
	if credit <= 0 {
		return
	}
	size := 0
	if shared != "" {
		size = m.imageMiB(shared) // read before the manager's lock: no file system call runs under it
	}
	m.mu.Lock()
	// A golden image the first paused clone of it maps is counted once for the host: its allocated size, an upper bound
	// of its resident pages, remembered so its last clone uncounts exactly that. When it would count more than the
	// credit frees, the clone stays at its full size.
	image := 0
	if shared != "" {
		if c := m.images[shared]; c == nil {
			if size < 0 || size >= credit {
				m.mu.Unlock()
				return
			}
			image = size
			if m.images == nil {
				m.images = map[string]*imageCount{}
			}
			m.images[shared] = &imageCount{mib: size}
		}
		m.images[shared].refs++
		s.image = shared
	}
	s.credit = credit
	m.creditKept += credit
	m.syncWakeMemLocked()
	freed := credit - image
	m.memUsed -= freed
	if m.o.Budget == nil || freed <= 0 {
		m.memFreedLocked()
		m.mu.Unlock()
	} else {
		m.mu.Unlock()
		m.releaseBudget(capacity.Resources{MemMiB: freed})
		m.mu.Lock()
		m.memFreedLocked()
		m.mu.Unlock()
	}
	m.syncMovable(s)
}

// imageCount is a golden image counted for the host: how many paused clones map it, and what it was counted at.
type imageCount struct {
	refs, mib int
}

// imageMiB is a golden image's allocated size on disk, in MiB (-1 when it cannot be read).
func (m *Manager) imageMiB(path string) int {
	if m.imageSize != nil {
		return m.imageSize(path)
	}
	return allocatedMiB(path)
}

// releaseImageLocked drops a paused clone's hold on the golden image it maps, uncounting the image with its last
// paused clone and returning the MiB to pass to releaseBudget after unlocking m.mu; the caller holds m.mu and s.mu.
func (m *Manager) releaseImageLocked(s *sandbox) int {
	if s.image == "" {
		return 0
	}
	freed := 0
	if c := m.images[s.image]; c != nil {
		c.refs--
		if c.refs <= 0 {
			delete(m.images, s.image)
			m.memUsed -= c.mib // what was counted, whatever the file is now
			freed = c.mib
			if m.o.Budget == nil {
				if c.mib > 0 {
					m.memFreedLocked()
				} else {
					m.freedLocked()
				}
			}
		}
	}
	s.image = ""
	return freed
}

// overheadOf is the VMM's own memory beside the guest's: its page tables and process, as memOf counts it.
func (m *Manager) overheadOf(t string) int { return m.memOf(t) - m.sizeOf(t).MemMiB }

// countedOf is what a sandbox counts toward the cap now; the caller holds s.mu.
func (m *Manager) countedOf(s *sandbox) int { return m.memOf(s.template) - s.credit }

// admitRun takes back a paused sandbox's credit before its VM runs again; the caller holds s.mu. On ErrHostFull the
// sandbox stays paused, counted as it was.
func (m *Manager) admitRun(ctx context.Context, s *sandbox, wait bool) error {
	if s.credit == 0 {
		return nil
	}
	if err := m.admit(ctx, s, s.credit, wait); err != nil {
		return err
	}
	m.mu.Lock()
	s.credit = 0 // admit moved it from creditKept to memUsed in one step
	freedImg := m.releaseImageLocked(s)
	m.mu.Unlock()
	if m.o.Budget != nil && freedImg > 0 {
		m.releaseBudget(capacity.Resources{MemMiB: freedImg})
		m.mu.Lock()
		m.memFreedLocked()
		m.mu.Unlock()
	}
	return nil
}

// admit counts need more MiB for self's resume once it fits: at once when nothing waits ahead, else after making room
// (ready clones go, then the longest-warm sandboxes go local), else first-come within ResumeWait. Creates and the
// refill leave the room of waiting resumes alone (waitNeed, reserving).
//
// Without wait (a timer resume on the idle loop) it admits only what fits at once: nothing moves, nothing waits.
func (m *Manager) admit(ctx context.Context, self *sandbox, need int, wait bool) error {
	m.mu.Lock()
	if m.stopping {
		m.mu.Unlock()
		return ErrStopping
	}
	if !m.memCapped() {
		_ = m.tryAdmitMemLocked(need)
		m.memUsed += need
		m.creditKept -= need // a resume takes its credit back: counted, no longer kept apart (same step)
		m.syncWakeMemLocked()
		m.mu.Unlock()
		return nil
	}
	if m.admitHead == m.admitTail {
		ok := m.tryAdmitMemLocked(need)
		// A resume short of memory first takes what stored uploads hold (ReserveMem): they stop and go up later.
		if !ok && m.memOutside > 0 {
			after := m.preemptOutsideLocked()
			m.mu.Unlock()
			after()
			m.mu.Lock()
			if m.stopping {
				m.mu.Unlock()
				return ErrStopping
			}
			ok = m.admitHead == m.admitTail && m.tryAdmitMemLocked(need)
		}
		if ok {
			m.memUsed += need
			m.creditKept -= need // a resume takes its credit back: counted, no longer kept apart (same step)
			m.syncWakeMemLocked()
			m.mu.Unlock()
			return nil
		}
	}
	if !wait {
		m.resumesRefused++
		m.mu.Unlock()
		return ErrHostFull
	}
	ticket := m.admitTail
	m.admitTail++
	m.waitNeed += need
	m.syncWakeMemLocked()
	m.reserving++ // the refill waits: what is freed goes to this resume
	start := time.Now()
	startSeq := m.memFreedSeq
	m.mu.Unlock()
	limit := m.o.ResumeWait
	if limit <= 0 {
		limit = DefaultResumeWait
	}
	progress := m.resumeProgress
	if progress <= 0 {
		progress = resumeProgress
	}
	maxWait := m.resumeWaitLimit
	if maxWait <= 0 {
		maxWait = resumeWaitLimit
	}
	capAt := start.Add(maxWait)
	deadline := time.NewTimer(limit)
	defer deadline.Stop()
	// over says the wait has run out or the caller went away; the timer's one value is read only here and below.
	timedOut := false
	extend := func() bool {
		m.mu.Lock()
		stopping := m.stopping
		seq, lastFreed := m.memFreedSeq, m.memFreedAt
		m.mu.Unlock()
		if stopping || seq == startSeq || lastFreed.IsZero() {
			return false
		}
		until := lastFreed.Add(progress)
		if capAt.Before(until) {
			until = capAt
		}
		if time.Until(until) <= 0 || !m.roomPossible(self, need) {
			return false
		}
		rem := time.Until(until)
		if rem <= 0 {
			return false
		}
		deadline.Reset(rem)
		return true
	}
	over := func() bool {
		if !timedOut {
			select {
			case <-deadline.C:
				timedOut = !extend()
			default:
			}
		}
		return timedOut || ctx.Err() != nil
	}
	defer m.poke()
	for {
		m.mu.Lock()
		if m.stopping {
			m.leaveQueueLocked(ticket, need)
			m.mu.Unlock()
			return ErrStopping
		}
		if ticket == m.admitHead && m.tryAdmitMemLocked(need) {
			m.memUsed += need
			m.creditKept -= need // a resume takes its credit back: counted, no longer kept apart (same step)
			m.leaveQueueLocked(ticket, need)
			m.resumeWaits++
			took := time.Since(start)
			m.resumeWaitTotal += took
			m.resumeWaitMax = max(m.resumeWaitMax, took)
			m.mu.Unlock()
			log.Printf("sandbox %s: resume admitted after %s (%d MiB)", self.id, took.Round(time.Millisecond), need)
			return nil
		}
		head := ticket == m.admitHead
		ch := m.freedChanLocked()
		m.mu.Unlock()
		// The head makes room as a create would, while its time lasts and only when moving every warm sandbox could make
		// enough; the rest wait for it.
		retryBusy := false
		if head && !over() {
			possible, busy := m.roomPossibleBusy(self, need)
			if possible {
				m.mu.Lock()
				stopping := m.stopping
				memRoom, capped := m.memRoomLocked(0)
				short := 0
				if capped {
					short = need - memRoom
				}
				gen := m.freedGen
				m.mu.Unlock()
				if stopping || short <= 0 || m.dropReady() || m.relieveFor(ctx, self, short) {
					continue
				}
				m.mu.Lock()
				if m.stopping || m.freedGen != gen {
					m.mu.Unlock()
					continue
				}
				ch = m.freedChanLocked()
				m.mu.Unlock()
				retryBusy = busy
			}
		}
		if !over() {
			if retryBusy {
				t := time.NewTimer(busyRetryInterval)
				select {
				case <-ch:
					t.Stop()
					continue
				case <-t.C:
					continue
				case <-deadline.C:
					t.Stop()
					timedOut = !extend()
					if !timedOut {
						continue
					}
				case <-ctx.Done():
					t.Stop()
				}
			} else {
				select {
				case <-ch:
					continue
				case <-deadline.C:
					timedOut = !extend()
					if !timedOut {
						continue
					}
				case <-ctx.Done():
				}
			}
		}
		m.mu.Lock()
		stopping := m.stopping
		m.leaveQueueLocked(ticket, need)
		if !stopping {
			m.resumesRefused++
		}
		m.mu.Unlock()
		if stopping {
			return ErrStopping
		}
		log.Printf("sandbox %s: resume refused after %s: no memory for %d MiB", self.id, time.Since(start).Round(time.Millisecond), need)
		if err := ctx.Err(); err != nil {
			return err
		}
		return ErrHostFull
	}
}

// roomPossible says whether dropping every ready clone and moving every movable sandbox but self to local could make
// need fit beside what is counted (memguard.go's reserve asks the same). The head of the queue asks it for itself
// alone: the resumes behind it get their turn after it.
func (m *Manager) roomPossible(self *sandbox, need int) bool {
	possible, _ := m.roomPossibleBusy(self, need)
	return possible
}

func (m *Manager) roomPossibleBusy(self *sandbox, need int) (possible, busy bool) {
	for {
		m.mu.Lock()
		used, moving := m.memUsed, m.memMoving
		memRoom, capped := m.memRoomLocked(0)
		if !capped {
			m.mu.Unlock()
			return true, false
		}
		readyMiB := m.readyMemLocked(start{kind: startWake})
		all := m.snapshotLiveLocked(self)
		m.mu.Unlock()
		_, movMem, _, _, busyMem, _ := m.scanMovableWithBusy(all)
		if memRoom+readyMiB+moving+movMem+busyMem >= need {
			return true, busyMem > 0
		}
		m.mu.Lock()
		curRoom, _ := m.memRoomLocked(0)
		retry := curRoom > memRoom || m.memUsed < used || m.memMoving > moving
		m.mu.Unlock()
		if !retry {
			return false, false
		}
	}
}

// leaveQueueLocked takes a ticket out of the resume queue, admitted or given up; the caller holds m.mu.
func (m *Manager) leaveQueueLocked(ticket uint64, need int) {
	m.waitNeed -= need
	m.syncWakeMemLocked()
	m.reserving--
	if ticket == m.admitHead {
		m.admitHead++
		for m.admitGone[m.admitHead] {
			delete(m.admitGone, m.admitHead)
			m.admitHead++
		}
	} else {
		if m.admitGone == nil {
			m.admitGone = map[uint64]bool{}
		}
		m.admitGone[ticket] = true
	}
	m.freedLocked() // the next in line may fit now
}

// wakeFreedLocked closes and replaces m.freed so waiters re-check state without counting as freed memory or advancing
// freedGen (used when an in-flight relief move stops without dropping a VM); the caller holds m.mu.
func (m *Manager) wakeFreedLocked() {
	if m.freed != nil {
		close(m.freed)
	}
	m.freed = make(chan struct{})
}

// freedChanLocked returns the channel closed by the next wakeFreedLocked call; the caller holds m.mu.
func (m *Manager) freedChanLocked() <-chan struct{} {
	if m.freed == nil {
		m.freed = make(chan struct{})
	}
	return m.freed
}

// freedLocked wakes the resumes waiting for memory; the caller holds m.mu and has just updated the queue, dropped a VM
// slot, or started stopping.
func (m *Manager) freedLocked() {
	m.wakeFreedLocked()
	m.freedGen++
}

// memFreedLocked records a drop in memUsed and wakes waiting resumes; the caller holds m.mu.
func (m *Manager) memFreedLocked() {
	m.memFreedAt = time.Now()
	m.memFreedSeq++
	m.freedLocked()
}

// freedSince says whether memory or the queue freed since gen (a refused timer resume's): worth trying again.
func (m *Manager) freedSince(gen uint64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.freedGen != gen
}

// freedNow is the current freed generation.
func (m *Manager) freedNow() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.freedGen
}
