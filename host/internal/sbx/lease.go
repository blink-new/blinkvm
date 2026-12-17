package sbx

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"
)

// Leases (architecture section 4.4, contract on issue 44): with a controller, a host runs a sandbox only while it
// holds that sandbox's lease. Each "leases" message renews the leases it names. A sandbox whose lease expired is
// paused and answers ErrLeaseExpired until the lease comes back. It is destroyed only on "stop", or when a
// controller that keeps sending leases has left it out for DropAfter; a controller that goes quiet leaves paused
// sandboxes paused. A standalone host has no leases.
const (
	// ProvisionalLease is the lease a new sandbox gets from its create's return, until the next report is answered.
	ProvisionalLease = 60 * time.Second
	// DropAfter is how long a reachable controller may leave a sandbox out of its leases before the host destroys it.
	DropAfter = 10 * time.Minute
	// reachable is how recent the last leases message must be for the controller to count as reachable.
	reachable = 2 * time.Minute
)

// ErrLeaseExpired answers calls on a sandbox whose lease the controller has not renewed.
var ErrLeaseExpired = errors.New("lease_expired: the controller has not renewed this sandbox's lease")

// EnableLeases turns leases on; call it when the host has a controller.
func (m *Manager) EnableLeases() {
	m.mu.Lock()
	m.leases = true
	m.mu.Unlock()
	m.leasesOn.Store(true)
}

// Leases renews the leases of the sandboxes it names (ID to generation) until `until`.
func (m *Manager) Leases(until time.Time, ids map[string]int) {
	now := m.clock()
	m.mu.Lock()
	if !m.leases {
		m.mu.Unlock()
		return
	}
	m.lastLeases = now
	named := make([]*sandbox, 0, len(ids))
	for id := range ids {
		if s := m.live[id]; s != nil {
			named = append(named, s)
		}
	}
	m.mu.Unlock()
	m.prunePendingEvictionsOnLeases(ids)
	// A lease renews only a copy at the lease's epoch (issue 70, finding 12). A copy below it is stale: another host
	// served the sandbox since. One above it means the controller's record is behind: it is not renewed, and its lease
	// runs out.
	fresh := named[:0]
	for _, s := range named {
		own := epochOf(s.epoch.Load())
		want := int64(max(1, ids[s.id]))
		switch {
		case own == want:
			fresh = append(fresh, s)
		case own < want:
			go m.takeAndEndMoved(s, want, true)
		default:
			log.Printf("error: sandbox %s: a lease at epoch %d for a copy at %d is not renewed", s.id, want, own)
		}
	}
	named = fresh
	// Sandbox locks are taken after the manager's is released: calls hold a sandbox's lock while they check the
	// manager's lease setting.
	renew := func(s *sandbox) {
		// The clock now, not the message's: a sandbox a call held is renewed only once the call lets go.
		now := m.clock()
		back := s.leasePaused && !now.Before(s.leaseUntil) // its lease had run out, and comes back now
		s.leaseUntil = until
		s.lastListed = now
		if s.leasePaused {
			if back && s.leaseBackAt.Before(s.leasePausedAt) {
				// The lease's first return since the sweep paused it: kept as a paused sandbox from now (leaseBack), so
				// LocalAfter and its upload's turn count from now, once per lease pause; a lease that runs out and comes
				// back again never puts them off. The sweep pauses a running sandbox without a warmSince, so it would
				// otherwise go to disk at the next step.
				s.leaseBackAt = now
				s.idle.storeRetry, s.idle.storeBackoff = time.Time{}, 0
				if s.idle.state != StateLocal {
					s.idle.warmSince = now
					s.warmSinceUnix.Store(now.UnixNano())
				}
			}
			m.syncMovable(s)
		}
		s.mu.Unlock()
	}
	for _, s := range named {
		if s.mu.TryLock() {
			renew(s)
			continue
		}
		// Held by a call or a resume waiting for memory: renewed once it lets go, without holding up the rest.
		go func(s *sandbox) {
			s.mu.Lock()
			if s.leaseUntil.Before(until) {
				renew(s)
				return
			}
			s.mu.Unlock()
		}(s)
	}
}

// Stop ends the named sandboxes at once: the controller says another host serves them, or never adopted the create.
// Each copy here is stale (endMoved): it goes, and its stored state is never touched. epochs, when the controller sends
// them, is each sandbox's epoch on the other host: a copy here at that epoch or above is newer than the stop, which is
// late or a duplicate, and is left alone (issue 70, finding 13). Without one, the floor is one above the copy's own.
func (m *Manager) Stop(ids []string, epochs map[string]int) {
	m.mu.Lock()
	on := m.leases
	m.mu.Unlock()
	if !on {
		return
	}
	for _, id := range ids {
		e, hasEpoch := epochs[id]
		raised := false
		for {
			m.mu.Lock()
			s := m.live[id]
			m.forgetEvictedLocked(id)
			m.mu.Unlock()
			if s == nil {
				if !hasEpoch || e <= 0 || raised {
					break
				}
				if err := m.raiseFloor(m.localRoot(), id, int64(e)); err != nil {
					log.Printf("error: sandbox %s: its epoch floor: %v", id, err)
					break
				}
				// Re-check m.live after recording the floor under m.mu so an AdoptLocal that published just before
				// raiseFloor updated m.epochFloors is ended right away.
				raised = true
				continue
			}
			own := epochOf(s.epoch.Load())
			floor := own + 1
			if hasEpoch {
				if own >= int64(e) {
					log.Printf("sandbox %s: a stop at epoch %d ignored: this copy is at %d", id, e, own)
					break
				}
				floor = int64(e)
			}
			if m.takeAndEndMoved(s, floor, true) {
				break
			}
			m.mu.Lock()
			stoppingSame := m.stopping && m.live[id] == s
			m.mu.Unlock()
			if stoppingSame {
				if !raised {
					if err := m.raiseFloor(m.localRoot(), id, floor); err != nil {
						log.Printf("error: sandbox %s: its epoch floor: %v", id, err)
					}
				}
				break
			}
		}
	}
}

// sweep pauses sandboxes whose lease expired and destroys those a reachable controller has left out for DropAfter.
func (m *Manager) sweep(ctx context.Context) {
	now := m.clock()
	m.mu.Lock()
	if !m.leases {
		m.mu.Unlock()
		return
	}
	controllerUp := now.Sub(m.lastLeases) < reachable
	all := make([]*sandbox, 0, len(m.live))
	for _, s := range m.live {
		all = append(all, s)
	}
	m.mu.Unlock()
	for _, s := range all {
		// A sandbox whose lock is held (a call, or a resume waiting for memory) is swept on the next pass.
		if !s.mu.TryLock() {
			continue
		}
		drop := !s.gone && controllerUp && now.Sub(s.lastListed) > DropAfter
		var endCh chan struct{}
		if drop {
			var taken bool
			if endCh, taken = m.takeFor(s, endNoLease, true); taken {
				s.gone = true
			} else {
				drop = false
			}
		} else if !s.gone && now.After(s.leaseUntil) && !s.paused {
			// A warm or local sandbox runs nothing already: it is marked, not paused again. One on local disk already
			// stays as unstored as it was when its lease comes back (leaseBackStores).
			if s.idle.state != StateActive && s.idle.state != "" {
				s.paused, s.leasePaused, s.leasePausedAt = true, true, now
				s.leasePausedLocal = s.idle.state == StateLocal
				m.syncMovable(s)
			} else if err := m.pauseVMWithVolumeFreezeLocked(ctx, s); err == nil {
				s.paused, s.leasePaused, s.leasePausedAt, s.leasePausedLocal = true, true, now, false
				setOOM(s.clone, oomWarm) // paused: the kernel may take it before an active one
				m.countPaused(s)
				m.pauseDisk(s)
				m.syncMovable(s)
			} else if m.sandboxHasVolumesLocked(s) {
				// An expired lease must never leave a volume-backed VM writing to EBS: terminate VMM and preserve claim.
				m.interruptVolumeSandboxLocked(s, "lease_expired_pause_failed: "+err.Error(), err)
			}
		} else if !s.gone && s.leasePaused && now.After(s.leaseUntil) && s.movableMem.Load() > 0 {
			m.syncMovable(s) // its lease ran out again: no longer movable (leaseBack)
		}
		s.mu.Unlock()
		if drop {
			func() {
				defer m.finishEnding(s.id, endCh, true)
				m.end(s, endNoLease) // absence is not a delete: the checkpoint goes to quarantine
			}()
		}
	}
}

// leaseCheck runs with s.mu held before a call that needs the sandbox running: it refuses an expired lease, and
// resumes a sandbox the sweep paused once its lease is back, reporting that it did.
func (m *Manager) leaseCheck(ctx context.Context, s *sandbox) (resumed bool, err error) {
	if s.interrupted {
		return false, ErrInterrupted
	}
	m.mu.Lock()
	on := m.leases
	m.mu.Unlock()
	if !on {
		return false, nil
	}
	if m.clock().After(s.leaseUntil) {
		return false, ErrLeaseExpired
	}
	if s.leasePaused {
		if m.sandboxHasVolumesLocked(s) {
			return false, fmt.Errorf("%w: volume-backed sandbox requires Global single-use resumeAuth", ErrResumeGenerationMismatch)
		}
		// A sandbox the sweep found warm or local stays so; the call that follows wakes it.
		if s.idle.state == StateActive || s.idle.state == "" {
			if err := m.admitResume(ctx, s, true); err != nil {
				return false, err
			}
			vmRan(s) // before its vCPUs may run: a resume whose answer is lost may have run them
			if err := s.clone.Resume(ctx); err != nil {
				if errors.Is(err, ErrRanPausedAgain) {
					m.pauseDisk(s)
				}
				return false, err
			}
			setOOM(s.clone, oomActive)
			m.resumeGuestClock(ctx, s.clone, s.id, 0)
			m.ensurePendingCALocked(ctx, s)
			// Running again, as after Resume: its warm time and paused checkpoint belong to the pause that ended.
			s.pausedCheckpointed = false
			s.warmSinceUnix.Store(0)
		}
		s.paused = false
		s.leasePaused, s.leasePausedLocal = false, false
		m.bumpLifeRev(s)
		m.saveRecord(s)
		m.syncMovable(s)
		m.ranAgain(s)
		return true, nil
	}
	return false, nil
}

func (m *Manager) clock() time.Time {
	if m.now != nil {
		return m.now()
	}
	return time.Now()
}
