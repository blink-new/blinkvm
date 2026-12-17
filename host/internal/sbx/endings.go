package sbx

import (
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Endings: a sandbox that ends without its owner's delete leaves a small record of why, so its owner reads the reason
// instead of a bare 404 (issue 495). Those are a sandbox the lease sweep ended (its checkpoint set aside in the
// quarantine), one a planned stop could not move to local while it had no checkpoint, and one whose VM ended while it
// had none. Each record is flushed under the local root (.ended/<id>), so a restart keeps it, and kept for endingsFor.
// An ended sandbox's ID is never taken again (CreateAs).

// endedDir holds the endings under the local root; its dot keeps it out of the checkpoint scan.
const endedDir = ".ended"

// endingsFor is how long an ending is kept and answered.
const endingsFor = 7 * 24 * time.Hour

// Ending says why a sandbox ended without its owner's delete.
type Ending struct {
	ID             string    `json:"id"`
	Team           string    `json:"team"`
	Session        string    `json:"session"`
	CreatedByToken string    `json:"createdByToken,omitempty"`
	At             time.Time `json:"at"`
	// Code is no_lease, host_stopped, vm_ended or set_aside; Message says what happened and what is left.
	Code    string `json:"code"`
	Message string `json:"message"`
}

// EndedError answers a call on a sandbox that ended without its owner's delete: it is ErrNotFound, with the reason.
type EndedError struct{ Ending }

func (e *EndedError) Error() string { return "sandbox_ended: " + e.Code + ": " + e.Message }

func (e *EndedError) Is(target error) bool { return target == ErrNotFound }

// recordEnding keeps why s ended, flushed under the local root when there is one; the caller holds s.mu.
func (m *Manager) recordEnding(s *sandbox, code, message string) {
	m.keepEndingWithToken(s.id, s.owner, s.createdByToken, code, message)
}

// endingFor builds the ending for a non-owner sandbox exit; owner deletes carry no ending.
func (m *Manager) endingFor(s *sandbox, why endReason) (Ending, bool) {
	switch why {
	case endNoLease:
		return Ending{ID: s.id, Team: s.owner.Team, Session: s.owner.Session, CreatedByToken: s.createdByToken, At: m.clock().UTC(),
			Code: "no_lease", Message: "the controller no longer listed this sandbox, so the host ended it and set its " +
				"checkpoint aside in the quarantine; an operator can restore it"}, true
	case endVMOnly:
		return Ending{ID: s.id, Team: s.owner.Team, Session: s.owner.Session, CreatedByToken: s.createdByToken, At: m.clock().UTC(),
			Code: "vm_ended", Message: "its VM ended, and it had no checkpoint to go back to"}, true
	default:
		return Ending{}, false
	}
}

// setEndingLocked records e in memory if no ending is already stored for its ID, returning the kept record; m.mu is held.
func (m *Manager) setEndingLocked(e Ending) Ending {
	if m.endings == nil {
		m.endings = map[string]Ending{}
	}
	if prev, ok := m.endings[e.ID]; ok {
		return prev
	}
	m.endings[e.ID] = e
	return e
}

// keepEnding keeps why a sandbox ended, flushed under the local root when there is one.
func (m *Manager) keepEnding(id string, o Owner, code, message string) {
	m.keepEndingWithToken(id, o, "", code, message)
}

func (m *Manager) keepEndingWithToken(id string, o Owner, createdByToken, code, message string) {
	e := Ending{ID: id, Team: o.Team, Session: o.Session, CreatedByToken: createdByToken, At: m.clock().UTC(), Code: code, Message: message}
	// Publish both spent and ending in memory before any disk flush so callers never see a bare 404 or reuse the ID.
	m.mu.Lock()
	m.spentLocked(id)
	e = m.setEndingLocked(e)
	m.mu.Unlock()
	m.unmarkLive(id)
	root := m.localRoot()
	if root == "" {
		return
	}
	// An ended sandbox's ID is never taken again, after its ending stops being answered too: a quarantined copy may
	// still name it (and the store's keys rest on it). Flushed into the spent file first.
	if err := keepSpentDurable(root, id); err != nil {
		log.Printf("error: sandbox %s: its ID is not kept as taken on disk: %v", id, err)
	}
	b, _ := json.Marshal(e)
	dir := filepath.Join(root, endedDir)
	err := os.MkdirAll(dir, 0o750)
	if err == nil {
		err = syncDir(root) // the folder itself survives a host crash, with the first ending in it
	}
	if err == nil {
		err = writeSynced(filepath.Join(dir, id), b)
	}
	if err == nil {
		err = syncDir(dir)
	}
	if err != nil {
		log.Printf("error: sandbox %s: why it ended is not kept on disk (a restart forgets it): %v", id, err)
	}
}

// endingLive reports whether an ending is still kept and answered (endingsFor), at now.
func endingLive(e Ending, now time.Time) bool { return now.Sub(e.At) <= endingsFor }

// pruneEndingsLocked drops the endings older than endingsFor, in memory and on disk, at most once a minute; the
// caller holds m.mu.
func (m *Manager) pruneEndingsLocked(now time.Time) {
	if now.Sub(m.endingsPruned) < time.Minute {
		return
	}
	m.endingsPruned = now
	root := m.localRoot()
	for id, e := range m.endings {
		if !endingLive(e, now) {
			delete(m.endings, id)
			if root != "" {
				_ = os.Remove(filepath.Join(root, endedDir, id))
			}
		}
	}
}

// loadEndings reads the endings kept under root, dropping those older than endingsFor.
func loadEndings(root string, now time.Time) map[string]Ending {
	out := map[string]Ending{}
	dir := filepath.Join(root, endedDir)
	ents, _ := os.ReadDir(dir)
	for _, ent := range ents {
		if ent.IsDir() || strings.HasPrefix(ent.Name(), ".") {
			continue
		}
		p := filepath.Join(dir, ent.Name())
		b, err := os.ReadFile(p)
		var e Ending
		if err != nil || json.Unmarshal(b, &e) != nil || e.ID != ent.Name() {
			continue // unreadable: kept for an operator, never answered
		}
		if now.Sub(e.At) > endingsFor {
			_ = os.Remove(p)
			continue
		}
		out[e.ID] = e
	}
	return out
}

// endedLocked is the ending an owner's call on a missing sandbox answers with, if any; the caller holds m.mu.
func (m *Manager) endedLocked(o Owner, id string) error {
	e, ok := m.endings[id]
	if !ok || !endingLive(e, m.clock()) {
		return ErrNotFound
	}
	if err := o.allows(e.Team, e.Session, e.CreatedByToken); err != nil {
		return err
	}
	return &EndedError{e}
}

// errEnded reports whether err carries an ending, and which.
func errEnded(err error) (*EndedError, bool) {
	var e *EndedError
	return e, errors.As(err, &e)
}

// spentName keeps the IDs controller-carried creates took, one per line, so a create replayed after a restart is still
// refused (issue 495). Written without a flush per create: a daemon crash keeps them in the page cache; only a host
// crash can lose the last few, and a delete's mark still refuses its ID until no copy remains.
const spentName = ".spent"

// keepSpentLocked appends a taken ID to the spent file; the caller holds m.mu.
func (m *Manager) keepSpentLocked(id string) {
	root := m.localRoot()
	if root == "" {
		return
	}
	if m.spentFile == nil {
		f, err := os.OpenFile(filepath.Join(root, spentName), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
		if err != nil {
			log.Printf("error: sandbox IDs taken are not kept on disk (a replayed create after a restart could take one again): %v", err)
			return
		}
		m.spentFile = f
	}
	_, _ = m.spentFile.WriteString(id + "\n")
}

// loadSpentLocked reads every taken ID kept under root into m.spent and m.spentPerm without truncating older entries,
// rewriting the file deduplicated when duplicate lines double its size past maxSpentIDs; the caller holds m.mu.
func (m *Manager) loadSpentLocked(root string) {
	b, err := os.ReadFile(filepath.Join(root, spentName))
	if err != nil {
		return
	}
	ids := strings.Fields(string(b))
	unique := make([]string, 0, len(ids))
	for _, id := range ids {
		if !m.spentPerm[id] {
			m.spentLocked(id)
			unique = append(unique, id)
		}
	}
	if len(ids) > maxSpentIDs && len(ids) > 2*len(unique) {
		if werr := replaceSynced(filepath.Join(root, spentName), []byte(strings.Join(unique, "\n")+"\n")); werr != nil {
			log.Printf("sandbox IDs taken: compaction: %v", werr)
		}
	}
}

// liveDir holds a marker per sandbox created on this host (.live/<id>, its owner), written at its create: a sandbox
// that never got a checkpoint leaves only this behind when the daemon crashes, and the restart turns it into an
// ending (host_stopped) instead of a bare 404 (issue 495). Written without a flush: a daemon crash keeps it.
const liveDir = ".live"

// liveMarker is stored at .live/<id>. Older markers carry only Owner (CheckpointName empty).
type liveMarker struct {
	Owner
	CreatedByToken string `json:"createdByToken,omitempty"`
	CheckpointName string `json:"checkpointName,omitempty"`
}

// markLive writes s's marker; the caller holds s.mu or s is not yet listed.
func (m *Manager) markLive(s *sandbox) {
	root := m.localRoot()
	if root == "" {
		return
	}
	dir := filepath.Join(root, liveDir)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return
	}
	b, _ := json.Marshal(liveMarker{Owner: s.owner.base(), CreatedByToken: s.createdByToken, CheckpointName: cloneCheckpointName(s)})
	_ = os.WriteFile(filepath.Join(dir, s.id), b, 0o640)
}

// unmarkLive removes s's marker once it ended: its own ending or its owner's delete says the rest.
func (m *Manager) unmarkLive(id string) {
	if root := m.localRoot(); root != "" {
		_ = os.Remove(filepath.Join(root, liveDir, id))
	}
}

// endUnsaved turns, at a restart, each marker whose sandbox left no copy under the root and was not deleted by its
// owner into an ending: it ran with no checkpoint when the daemon stopped. Every marker goes.
func (m *Manager) endUnsaved(root string, copies *copyIndex, deleted map[string]bool) {
	dir := filepath.Join(root, liveDir)
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		id := e.Name()
		p := filepath.Join(dir, id)
		var lm liveMarker
		b, err := os.ReadFile(p)
		floor, unreadable := epochFloor(root, id)
		if err == nil && json.Unmarshal(b, &lm) == nil && lm.Team != "" &&
			!copies.holds(id, lm.CheckpointName) && !idMarkedDeleted(root, id) && !deleted[id] && !unreadable && floor <= 1 {
			m.mu.Lock()
			_, ended := m.endings[id]
			m.mu.Unlock()
			if !ended {
				m.keepEndingWithToken(id, lm.Owner, lm.CreatedByToken, "host_stopped", "the host's daemon stopped while the sandbox ran with no checkpoint, so "+
					"it ended with the daemon")
			}
		}
		_ = os.Remove(p)
	}
}

// keepSpentDurable appends an ID to the spent file and flushes it, before the delete mark that also refuses it goes.
func keepSpentDurable(root, id string) error {
	f, err := os.OpenFile(filepath.Join(root, spentName), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return err
	}
	_, err = f.WriteString(id + "\n")
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = syncDir(root)
	}
	return err
}

// spentLocked records an ID as permanently taken in memory so maxSpentIDs eviction never frees it; m.mu is held.
func (m *Manager) spentLocked(id string) {
	if m.spent == nil {
		m.spent = map[string]bool{}
	}
	if m.spentPerm == nil {
		m.spentPerm = map[string]bool{}
	}
	m.spent[id] = true
	m.spentPerm[id] = true
}
