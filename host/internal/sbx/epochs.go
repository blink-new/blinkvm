package sbx

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/blink-new/blinkvm/host/internal/capacity"
	"github.com/blink-new/blinkvm/host/internal/quarantine"
)

// Epoch floors (issue 70, the fence): when the controller says a sandbox's copy here is stale (another host owns it,
// or a lease names a higher epoch), the host keeps the lowest epoch it may still serve under .epochs/<id>, flushed
// before the stale copy goes. A restart never serves a copy below it, an adoption below it is refused, and the stale
// copy is deleted only when its own record shows it is below it (deleteMoved). Unlike its owner's delete mark, a floor
// never stops the sandbox from coming back to this host at a newer epoch.

const epochsDir = ".epochs"

// epochOf is a sandbox's epoch: 1 for one created before epochs (its record has none), as the controller counts it.
func epochOf(e int64) int64 { return max(1, e) }

// epochFloor is the lowest epoch of id this host may serve (0, false when none is stored). Only os.ErrNotExist yields
// (0, false); any other read or parse error returns (0, true) so callers fail closed without deleting a copy whose
// floor is unknown.
func epochFloor(root, id string) (int64, bool) {
	b, err := os.ReadFile(filepath.Join(root, epochsDir, id))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, false
		}
		return 0, true
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil || n < 0 {
		return 0, true
	}
	return n, false
}

// raiseEpochFloor records, flushed, that id is served here only at floor or above; a lower floor never replaces a
// higher one. It fails closed on an unreadable floor and always syncs root and .epochs when an existing floor already
// satisfies floor, in case a prior writer crashed before syncing those directories.
func raiseEpochFloor(root, id string, floor int64) error {
	if id == "" || strings.ContainsAny(id, `/\`) || strings.HasPrefix(id, ".") {
		return fmt.Errorf("sandbox id %q cannot take an epoch floor", id)
	}
	cur, unreadable := epochFloor(root, id)
	if unreadable {
		return fmt.Errorf("sandbox %s: epoch floor cannot be read", id)
	}
	dir := filepath.Join(root, epochsDir)
	if floor > 0 && cur >= floor {
		if err := syncDir(root); err != nil {
			return err
		}
		return syncDir(dir)
	}
	if floor <= 0 {
		return nil
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	if err := syncDir(root); err != nil {
		return err
	}
	if err := replaceSynced(filepath.Join(dir, id), []byte(strconv.FormatInt(floor, 10))); err != nil {
		return err
	}
	return syncDir(dir)
}

// errNotMoved refuses a moved delete of a copy whose own record does not show it below the floor.
var errNotMoved = errors.New("not moved: the copy's record is not below the sandbox's epoch floor")

// deleteMoved deletes a stale copy of a sandbox another host now serves: only when its own record (under any of its
// names) names the sandbox at an epoch below floor, which raiseEpochFloor has made durable first. An unreadable floor
// is refused so callers quarantine the copy instead of permanently deleting it.
func deleteMoved(root, dir, id string) error {
	rec, ok := readAnyRecord(dir)
	floor, unreadable := epochFloor(root, id)
	if unreadable || !ok || rec.ID != id || epochOf(rec.Epoch) >= floor {
		noteDelete(dir, movedRefused)
		return fmt.Errorf("%s: %w", dir, errNotMoved)
	}
	noteDelete(dir, movedAway)
	return quarantine.Delete(dir)
}

// raiseFloor serializes durable updates to id's epoch floor without holding m.mu, then records the floor in memory so
// a concurrent AdoptLocal sees it under m.mu before publishing.
func (m *Manager) raiseFloor(root, id string, floor int64) error {
	m.floorMu.Lock()
	defer m.floorMu.Unlock()
	if root != "" {
		if err := raiseEpochFloor(root, id, floor); err != nil {
			return err
		}
	}
	m.mu.Lock()
	if m.epochFloors == nil {
		m.epochFloors = map[string]int64{}
	}
	if floor > m.epochFloors[id] {
		m.epochFloors[id] = floor
	}
	m.mu.Unlock()
	return nil
}

// currentFloor returns the highest epoch floor known for id on disk or in memory, or (0, true) when the on-disk floor
// file cannot be read. Callers must not hold m.mu.
func (m *Manager) currentFloor(root, id string) (int64, bool) {
	var disk int64
	var unreadable bool
	if root != "" {
		disk, unreadable = epochFloor(root, id)
	}
	m.mu.Lock()
	mem := m.epochFloors[id]
	m.mu.Unlock()
	if unreadable {
		return 0, true
	}
	return max(disk, mem), false
}

// takeAndEndMoved acquires s.mu across !s.gone, takeFor and s.gone = true, then ends the sandbox as moved while
// tracked against both endingID and closeAll's ending count.
func (m *Manager) takeAndEndMoved(s *sandbox, floor int64, forget bool) bool {
	s.mu.Lock()
	if s.gone {
		s.mu.Unlock()
		return false
	}
	ch, taken := m.takeFor(s, endMovedReason, true)
	if taken {
		s.gone = true
	}
	s.mu.Unlock()
	if !taken {
		return false
	}
	defer m.finishEnding(s.id, ch, true)
	m.endMoved(s, floor, forget)
	return true
}

// endMoved ends a sandbox whose copy here is stale: floor is the lowest epoch this host may serve it at from now on.
// Its VM ends, its copies here go once the floor is durable, and when forget is true only this host's stored state at
// or below s's epoch goes (Forget); the store's object never does. AdoptLocal passes forget=false when replacing a
// stale local copy because the daemon has already fetched the newer epoch into .stored/<id>. The caller has taken s
// with takeFor and releases finishEnding after endMoved returns.
func (m *Manager) endMoved(s *sandbox, floor int64, forget bool) {
	if store := m.stateStore(); forget && store != nil {
		ref, epoch := m.storedRef(s), epochOf(s.epoch.Load())
		defer func() {
			if err := store.Forget(context.Background(), ref, epoch); err != nil {
				log.Printf("error: sandbox %s: the store: %v", ref.ID, err)
			}
		}()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gone = true
	s.movableMem.Store(0)
	m.unmarkLive(s.id)
	root := m.localRoot()
	floored := root == "" || m.raiseFloor(root, s.id, floor) == nil
	// Remove secret proxy mapping, DNS policy, ephemeral CA, and default env BEFORE destroying the clone and returning its slot.
	s.vmEpoch++
	s.env = nil
	m.removeSecretProxy(s.id)
	if m.sandboxHasVolumesLocked(s) && m.volumes != nil {
		m.teardownVolumeCloneLocked(context.Background(), s, m.cloneHasLiveVMM(s))
	} else {
		_ = s.clone.Destroy()
	}
	m.mu.Lock()
	var rel capacity.Resources
	var memDropped bool
	if s.idle.state != StateLocal {
		rel, memDropped = m.dropVMStartLocked(s)
	} else {
		m.clearMemMoveLocked(s)
	}
	delete(m.cannotWake, s.id)
	m.mu.Unlock()
	m.finishDropVM(s, rel, memDropped)
	m.poke()
	if root == "" {
		return
	}
	allDeleted := floored
	for _, dir := range ordered(dirsNaming(root, s.id)) {
		if floored {
			if err := deleteMoved(root, dir, s.id); err == nil {
				continue
			}
		}
		allDeleted = false
		// Without a durable floor (or a copy that does not show itself stale) it is set aside, never served again.
		if _, err := quarantine.Move(root, filepath.Base(dir), layer, fmt.Sprintf("moved: another host serves sandbox %s at epoch %d", s.id, floor)); err != nil {
			log.Printf("error: sandbox %s: its stale copy could not be set aside: %v", s.id, err)
		}
	}
	if allDeleted {
		if err := removeCloneCheckpoint(s); err != nil {
			log.Printf("error: sandbox %s: removing stale jailed checkpoint: %v", s.id, err)
		}
	}
	log.Printf("sandbox %s: its copy here is stale (another host serves it at epoch %d): ended", s.id, floor)
}

// Lingers says whether a VMM of sandbox id outlived its kill and still runs here (issue 486).
func (m *Manager) Lingers(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lingeringIDs[id] > 0
}

// MovedReleased is Moved that says whether this host now provably holds nothing of the sandbox: its epoch floor past
// epoch is flushed to disk first (raiseEpochFloor syncs it, even when it was already there), so it never serves the
// sandbox at or below epoch again; then, under one lock, no copy of it is live, none is still ending (a concurrent
// stop that has taken it out of m.live but not yet destroyed its VMM: endingID), none is being adopted, and no VMM of
// it still runs (one that outlived its kill counts until it exits: lingeringIDs). Only then may a wake the host gave
// up be answered as never admitted; otherwise the controller fences it.
func (m *Manager) MovedReleased(ctx context.Context, team, id string, epoch int64) bool {
	m.Moved(ctx, team, id, epoch)
	return m.StoppedAt(id, epochOf(epoch)+1)
}

// Released says whether this host provably holds nothing of sandbox id at epoch or below, and the floor it proved:
// the highest of epoch+1 and every floor a stop has set here (StoppedAt at that floor). A wake the host gave up is
// answered as never admitted only with this proof, which the refusal carries (stoppedEpoch), so the controller can
// hold it against its fence's epoch as it does a stopped.
func (m *Manager) Released(id string, epoch int64) (int64, bool) {
	floor := epochOf(epoch) + 1
	cur, unreadable := m.currentFloor(m.localRoot(), id)
	if unreadable {
		return 0, false
	}
	floor = max(floor, cur)
	return floor, m.StoppedAt(id, floor)
}

// StoppedAt says whether this host provably serves sandbox id at no epoch below floor any more, so a stop at floor can
// be acknowledged (stopped) and a wake it gave up answered as never admitted: the floor is flushed to disk first
// (raiseEpochFloor syncs it, even when it was already there); then, under one lock, no copy of it is live, none is
// still ending (a concurrent stop that has taken it out of m.live but not yet destroyed its VMM: endingID), none is
// being adopted, and no VMM of it still runs (one that outlived its kill counts until it exits: lingeringIDs).
func (m *Manager) StoppedAt(id string, floor int64) bool {
	if floor <= 0 {
		return false
	}
	if err := m.raiseFloor(m.localRoot(), id, floor); err != nil {
		log.Printf("error: sandbox %s: its epoch floor could not be flushed: %v", id, err)
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.live[id] == nil && m.endingID[id] == nil && m.adoptingID[id] == nil && m.lingeringIDs[id] == 0
}

// Moved ends this host's copy of a sandbox because the store's head says it no longer counts (issue 70): a newer
// epoch owns the sandbox, or another holder at the same epoch does. epoch is the head's. The copy ends as moved, never
// as its owner's delete, and this host never serves the sandbox again below epoch+1 (raiseEpochFloor). A copy here
// above the head's epoch is left alone: the head has not seen it yet.
func (m *Manager) Moved(_ context.Context, team, id string, epoch int64) {
	floor := epochOf(epoch) + 1
	raised := false
	for {
		m.mu.Lock()
		s := m.live[id]
		m.mu.Unlock()
		switch {
		case s == nil:
			if raised {
				return
			}
			if err := m.raiseFloor(m.localRoot(), id, floor); err != nil {
				log.Printf("error: sandbox %s: its epoch floor: %v", id, err)
				return
			}
			// Re-check m.live after recording the floor under m.mu so an AdoptLocal that published just before
			// raiseFloor updated m.epochFloors is ended right away.
			raised = true
		case s.owner.Team != team:
			log.Printf("error: sandbox %s: the store's moved notice names team %s, and the sandbox is team %s's", id, team,
				s.owner.Team)
			return
		case epochOf(s.epoch.Load()) > epochOf(epoch):
			log.Printf("sandbox %s: a moved notice at epoch %d for a copy at %d is left alone", id, epoch, s.epoch.Load())
			return
		default:
			if m.takeAndEndMoved(s, floor, true) {
				return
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
				return
			}
		}
	}
}
