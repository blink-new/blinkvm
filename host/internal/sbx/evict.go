package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
)

// ErrEvicted answers POST /resume or POST /pause on a host that already evicted the paused sandbox's local NVMe
// checkpoint after its stored copy was confirmed current: the controller restores it from S3 or answers pause
// idempotently.
var ErrEvicted = errors.New("host_evicted: sandbox checkpoint was evicted from local NVMe; restore from stored state")

// Default local NVMe eviction settings for stored-current paused sandboxes:
//   - Below 50% disk used: keep paused boxes hot on local NVMe.
//   - 50%..70% disk used: evict storedCurrent paused boxes older than 48 h (oldest pausedAt first).
//   - 70%..85% disk used: evict storedCurrent paused boxes older than 24 h down to 60% used (LRU).
//   - >= 85% disk used (emergency): evict any StateLocal storedCurrent paused box past PausedRoomFor down to 75% used.
const (
	DefaultEvictHotWindow        = 24 * time.Hour
	DefaultEvictMaxWindow        = 48 * time.Hour
	DefaultEvictMaxWindowPercent = 50
	DefaultEvictHighPercent      = 70
	DefaultEvictLowPercent       = 60
	DefaultEvictEmergencyPercent = 85
	DefaultEvictEmergencyLowPct  = 75
	DefaultEvictMaxPerTick       = 8
	maxEvictedLocalRemembered    = 4096
	evictedDir                   = ".evicted"
)

// EvictPausedOptions configures watermark-driven LRU eviction of stored-current paused sandboxes from local NVMe.
// Zero fields fall back to their defaults; negative HotWindow or MaxWindow disables that age floor (0s, for tests).
type EvictPausedOptions struct {
	HotWindow           time.Duration
	MaxWindow           time.Duration
	MaxWindowPercent    int
	HighPercent         int
	LowPercent          int
	EmergencyPercent    int
	EmergencyLowPercent int
	MaxPerTick          int
}

func resolveEvictOptions(o *EvictPausedOptions) (hotWindow, maxWindow time.Duration, maxWinPct, highPct, lowPct, emergPct, emergLowPct, maxPerTick int) {
	hotWindow = o.HotWindow
	if hotWindow == 0 {
		hotWindow = DefaultEvictHotWindow
	} else if hotWindow < 0 {
		hotWindow = 0
	}
	maxWindow = o.MaxWindow
	if maxWindow == 0 {
		maxWindow = DefaultEvictMaxWindow
	} else if maxWindow < 0 {
		maxWindow = 0
	}
	if maxWindow < hotWindow {
		maxWindow = hotWindow
	}
	maxWinPct = o.MaxWindowPercent
	if maxWinPct <= 0 {
		maxWinPct = DefaultEvictMaxWindowPercent
	}
	highPct = o.HighPercent
	if highPct <= 0 {
		highPct = DefaultEvictHighPercent
	}
	lowPct = o.LowPercent
	if lowPct <= 0 {
		lowPct = DefaultEvictLowPercent
	}
	if lowPct > highPct {
		lowPct = highPct
	}
	emergPct = o.EmergencyPercent
	if emergPct <= 0 {
		emergPct = DefaultEvictEmergencyPercent
	}
	if emergPct < highPct {
		emergPct = highPct
	}
	emergLowPct = o.EmergencyLowPercent
	if emergLowPct <= 0 {
		emergLowPct = DefaultEvictEmergencyLowPct
	}
	if emergLowPct > emergPct {
		emergLowPct = emergPct
	}
	maxPerTick = o.MaxPerTick
	if maxPerTick <= 0 {
		maxPerTick = DefaultEvictMaxPerTick
	}
	return
}

// EvictedStoredMeta is the committed S3 metadata captured before evicting a paused sandbox's local NVMe checkpoint.
// Sending it on the `evicted` control message lets the controller backfill `recordStored` if an earlier `stored`
// frame was lost on a control-link blink.
type EvictedStoredMeta struct {
	Base  string
	Chain []control.StoredDelta
	Bytes int64
	// Bucket is the bucket the chain is in when it is not the host's own (a chain woken from a read bucket).
	Bucket string
}

// EvictedSandbox identifies a paused sandbox whose local NVMe checkpoint was evicted while its S3 copy remains current.
// Persisted under `<localRoot>/.evicted/<id>` until the controller drops `id` from `leases` (or stops/deletes/re-adopts
// it), so a daemon restart before `evicted` lands never orphans or strands the sandbox.
type EvictedSandbox struct {
	Team     string                `json:"team"`
	ID       string                `json:"id"`
	Template string                `json:"template,omitempty"`
	Epoch    int64                 `json:"epoch"`
	Base     string                `json:"base,omitempty"`
	Chain    []control.StoredDelta `json:"chain,omitempty"`
	Bytes    int64                 `json:"bytes,omitempty"`
	Bucket   string                `json:"bucket,omitempty"`
}

func validEvictedID(id string) bool {
	return id != "" && !strings.ContainsAny(id, `/\`) && !strings.HasPrefix(id, ".")
}

func writeEvictedMarker(root string, ev EvictedSandbox) error {
	if root == "" || !validEvictedID(ev.ID) {
		return nil
	}
	dir := filepath.Join(root, evictedDir)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	if err := syncDir(root); err != nil {
		return err
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	if err := replaceSynced(filepath.Join(dir, ev.ID), b); err != nil {
		return err
	}
	return syncDir(dir)
}

func removeEvictedMarker(root, id string) {
	if root == "" || !validEvictedID(id) {
		return
	}
	_ = os.Remove(filepath.Join(root, evictedDir, id))
}

func (m *Manager) loadPendingEvictions(root string, deleted map[string]bool) {
	if root == "" {
		return
	}
	dir := filepath.Join(root, evictedDir)
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range ents {
		if e.IsDir() || !validEvictedID(e.Name()) {
			continue
		}
		path := filepath.Join(dir, e.Name())
		if deleted[e.Name()] || m.live[e.Name()] != nil {
			_ = os.Remove(path)
			continue
		}
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var ev EvictedSandbox
		if err := json.Unmarshal(b, &ev); err != nil || ev.ID != e.Name() || ev.Team == "" || ev.Epoch <= 0 {
			_ = os.Remove(path)
			continue
		}
		// Only replay an eviction marker whose durable epoch floor (> ev.Epoch) was already committed by endMoved:
		// a crash before raiseFloor leaves the live checkpoint intact and discards the incomplete marker.
		diskFloor, unreadable := epochFloor(root, ev.ID)
		if unreadable || diskFloor <= ev.Epoch {
			_ = os.Remove(path)
			continue
		}
		m.noteEvictedLocked(ev.Team, ev.ID)
		if m.pendingEvicted == nil {
			m.pendingEvicted = map[string]EvictedSandbox{}
		}
		m.pendingEvicted[ev.ID] = ev
	}
}

func (m *Manager) noteEvictedLocked(team, id string) {
	if id == "" {
		return
	}
	if m.evictedLocal == nil {
		m.evictedLocal = make(map[string]string)
	}
	if _, exists := m.evictedLocal[id]; !exists {
		m.evictedOrder = append(m.evictedOrder, id)
		for len(m.evictedOrder) > maxEvictedLocalRemembered {
			drop := m.evictedOrder[0]
			m.evictedOrder = m.evictedOrder[1:]
			delete(m.evictedLocal, drop)
		}
	}
	m.evictedLocal[id] = team
}

func (m *Manager) forgetEvictedLocked(id string) {
	if m.evictedLocal != nil {
		delete(m.evictedLocal, id)
	}
	if m.pendingEvicted != nil {
		delete(m.pendingEvicted, id)
	}
	removeEvictedMarker(m.localRoot(), id)
}

func (m *Manager) wasEvictedLocally(team, id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.evictedLocal == nil {
		return false
	}
	got, ok := m.evictedLocal[id]
	return ok && got == team
}

// PendingEvictions returns a sorted snapshot of durable eviction notices not yet dropped from controller leases.
func (m *Manager) PendingEvictions() []EvictedSandbox {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.pendingEvicted) == 0 {
		return nil
	}
	out := make([]EvictedSandbox, 0, len(m.pendingEvicted))
	for _, ev := range m.pendingEvicted {
		out = append(out, ev)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// prunePendingEvictionsOnLeases clears pending durable `.evicted/` markers for sandboxes that the controller's latest
// `leases` frame no longer assigns to this host (proving the controller detached or deleted them).
func (m *Manager) prunePendingEvictionsOnLeases(ids map[string]int) {
	m.mu.Lock()
	if len(m.pendingEvicted) == 0 {
		m.mu.Unlock()
		return
	}
	var done []string
	for id := range m.pendingEvicted {
		if _, listed := ids[id]; !listed {
			done = append(done, id)
			delete(m.pendingEvicted, id)
		}
	}
	root := m.localRoot()
	m.mu.Unlock()
	for _, id := range done {
		removeEvictedMarker(root, id)
	}
}

// diskUsedPercent reads DiskStats and returns the filesystem's used percentage (0..100). Returns ok=false on error or
// non-positive total bytes so eviction fails closed when disk metrics are unavailable.
func (m *Manager) diskUsedPercent() (float64, bool) {
	if m.o.DiskStats == nil {
		return 0, false
	}
	free, total, err := m.o.DiskStats()
	if err != nil || total <= 0 {
		return 0, false
	}
	if free < 0 {
		free = 0
	}
	if free > total {
		free = total
	}
	return float64(total-free) * 100 / float64(total), true
}

// isTeamTemplateAdvertisedReady reports whether template is currently loaded as a non-recoverOnly, non-evicting golden
// on this host (i.e. advertised in ReadyTeamTemplates and eligible for S3 restore on this host).
func (m *Manager) isTeamTemplateAdvertisedReady(name string) bool {
	if m.tt == nil || m.o.TeamTemplates == nil {
		return false
	}
	m.tt.mu.Lock()
	info, ok := m.tt.ready[name]
	m.tt.mu.Unlock()
	return ok && !info.recoverOnly && !info.evicting && info.team != ""
}

// evictPausedEligibleLocked checks every safety invariant required before evicting a paused sandbox's local NVMe copy.
// The caller holds s.mu (and must NOT hold m.mu, since storedRef acquires m.mu briefly).
func (m *Manager) evictPausedEligibleLocked(s *sandbox, now time.Time, minAge time.Duration) bool {
	if s.gone || !s.paused || s.leasePaused || s.interrupted || m.sandboxHasVolumesLocked(s) {
		return false
	}
	if s.idle.state != StateLocal || s.idle.wakePending != "" {
		return false
	}
	if s.pausedAt.IsZero() || s.checkpointN <= 0 || now.Sub(s.pausedAt) < minAge {
		return false
	}
	// Never evict templates that cannot be restored across hosts from S3 (a shaped one can: AdoptLocal takes it on a
	// host serving its base at that shape).
	if isFirstCreateGolden(s.template) {
		return false
	}
	if m.storedRef(s).Base == "" {
		return false
	}
	// Unconfigured team-template checkpoints require an explicit VM shape matching this host's current advertised
	// team-template size and a live non-recoverOnly golden, so eviction never removes the only recoverable copy after
	// a host team-template size change.
	if IsTeamTemplateName(s.template) && !m.isConfiguredTemplate(s.template) {
		if m.o.TeamTemplates == nil {
			return false
		}
		if s.shape.VCPUs <= 0 || s.shape.MemMiB <= 0 {
			return false
		}
		if m.o.TeamTemplates.Size != (Size{}) && s.shape != m.o.TeamTemplates.Size {
			return false
		}
		if !m.isTeamTemplateAdvertisedReady(s.template) {
			return false
		}
	}
	return true
}

// takeForEviction atomically removes s from m.live, marks it in evictedLocal and pendingEvicted under one m.mu hold,
// and intentionally suppresses OnGone callbacks so a host report never races ahead of the `evicted` control frame.
func (m *Manager) takeForEviction(s *sandbox, ev EvictedSandbox) (chan struct{}, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopping || m.live[s.id] != s {
		return nil, false
	}
	delete(m.live, s.id)
	delete(m.localHeld, s)
	m.syncWakeMemLocked()
	ch := make(chan struct{})
	if m.endingID == nil {
		m.endingID = map[string]chan struct{}{}
	}
	m.endingID[s.id] = ch
	if m.evictingTeam == nil {
		m.evictingTeam = map[string]string{}
	}
	m.evictingTeam[s.id] = ev.Team
	m.spentLocked(s.id)
	if e, ok := m.endingFor(s, endMovedReason); ok {
		m.setEndingLocked(e)
	}
	m.ending++
	m.noteEvictedLocked(ev.Team, ev.ID)
	if m.pendingEvicted == nil {
		m.pendingEvicted = map[string]EvictedSandbox{}
	}
	m.pendingEvicted[ev.ID] = ev
	return ch, true
}

// evictPolicyFor updates the multi-tick hysteresis tier from usedPct and returns the active (minAge, targetPct, active).
func (m *Manager) evictPolicyFor(usedPct float64, hotWindow, maxWindow time.Duration, maxWinPct, highPct, lowPct, emergPct, emergLowPct int) (minAge time.Duration, targetPct float64, active bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case usedPct >= float64(emergPct):
		m.evictTier = 2
	case m.evictTier == 2 && usedPct >= float64(emergLowPct):
		// Stay in emergency tier until disk drops below emergLowPct.
	case usedPct >= float64(highPct):
		m.evictTier = 1
	case m.evictTier >= 1 && usedPct >= float64(lowPct):
		m.evictTier = 1
	default:
		m.evictTier = 0
	}
	switch m.evictTier {
	case 2:
		return m.o.PausedRoomFor, float64(emergLowPct), true
	case 1:
		return hotWindow, float64(lowPct), true
	default:
		if usedPct >= float64(maxWinPct) {
			return maxWindow, float64(maxWinPct), true
		}
		return 0, 0, false
	}
}

// EvictPausedLocal evicts the oldest stored-current paused sandboxes from local NVMe once disk usage crosses the
// configured watermarks, leaving S3 state untouched (endMoved with epoch+1 floor and Store.Forget, never Store.Delete).
func (m *Manager) EvictPausedLocal(current func(Info) bool) []EvictedSandbox {
	if current == nil {
		return nil
	}
	return m.EvictPausedLocalWithMeta(func(i Info) (*EvictedStoredMeta, bool) {
		return nil, current(i)
	})
}

// EvictPausedLocalWithMeta is EvictPausedLocal where `current` also returns committed S3 metadata (and optionally
// re-confirms `stored` over the control link) before each eviction.
func (m *Manager) EvictPausedLocalWithMeta(current func(Info) (*EvictedStoredMeta, bool)) []EvictedSandbox {
	if m.o.EvictPaused == nil || current == nil || m.stateStore() == nil || m.o.DiskStats == nil {
		return nil
	}
	usedPct, ok := m.diskUsedPercent()
	if !ok {
		return nil
	}
	hotWindow, maxWindow, maxWinPct, highPct, lowPct, emergPct, emergLowPct, maxPerTick := resolveEvictOptions(m.o.EvictPaused)
	m.mu.Lock()
	emergency := usedPct >= float64(emergPct) || (m.evictTier == 2 && usedPct >= float64(emergLowPct))
	wouldBeActive := emergency ||
		(m.evictTier >= 1 && usedPct >= float64(lowPct)) ||
		usedPct >= float64(highPct) ||
		usedPct >= float64(maxWinPct)
	notify := m.o.OnDiskPressure
	m.mu.Unlock()
	if wouldBeActive && notify != nil {
		if notify() && !emergency {
			// Disposable staging currently holds bytes: drop it asynchronously and wait for the next tick
			// to re-read disk before evicting real paused sandboxes (or latching a higher eviction tier).
			return nil
		}
	}
	minAge, targetPct, active := m.evictPolicyFor(usedPct, hotWindow, maxWindow, maxWinPct, highPct, lowPct, emergPct, emergLowPct)
	if !active {
		return nil
	}

	m.mu.Lock()
	if m.stopping {
		m.mu.Unlock()
		return nil
	}
	all := make([]*sandbox, 0, len(m.live))
	for _, s := range m.live {
		all = append(all, s)
	}
	m.mu.Unlock()

	now := m.clock()
	type cand struct {
		s        *sandbox
		team     string
		template string
		pausedAt time.Time
		epoch    int64
		gen      int64
		ckN      int64
		info     Info
	}
	var cands []cand
	for _, s := range all {
		s.mu.Lock()
		if m.evictPausedEligibleLocked(s, now, minAge) {
			cands = append(cands, cand{
				s:        s,
				team:     s.owner.Team,
				template: s.template,
				pausedAt: s.pausedAt,
				epoch:    s.epoch.Load(),
				gen:      s.gen,
				ckN:      s.checkpointN,
				info:     m.infoOf(s),
			})
		}
		s.mu.Unlock()
	}
	if len(cands) == 0 {
		return nil
	}
	// True LRU: evict the longest-paused sandboxes first, tie-breaking deterministically by ID.
	sort.Slice(cands, func(i, j int) bool {
		if !cands[i].pausedAt.Equal(cands[j].pausedAt) {
			return cands[i].pausedAt.Before(cands[j].pausedAt)
		}
		return cands[i].info.ID < cands[j].info.ID
	})

	var evicted []EvictedSandbox
	for _, c := range cands {
		if len(evicted) >= maxPerTick {
			break
		}
		curPct, ok := m.diskUsedPercent()
		if !ok || curPct < targetPct {
			if ok && curPct < targetPct {
				// Update hysteresis tier immediately when we cross below targetPct mid-tick.
				m.evictPolicyFor(curPct, hotWindow, maxWindow, maxWinPct, highPct, lowPct, emergPct, emergLowPct)
			}
			break
		}
		meta, isCur := current(c.info)
		if !isCur {
			continue
		}
		ev, _, ok := m.evictVerifiedCandidate(c.s, c.team, c.template, c.info.ID, c.epoch, c.gen, c.ckN, minAge, meta)
		if !ok {
			continue
		}
		log.Printf("sandbox %s: evicted local NVMe checkpoint after paused %s (disk %.1f%% >= target %.0f%%; epoch %d retained in store)",
			c.info.ID, now.Sub(c.pausedAt).Round(time.Second), curPct, targetPct, ev.Epoch)
		evicted = append(evicted, ev)
	}
	return evicted
}

// evictVerifiedCandidate executes the durable eviction sequence (re-check under s.mu -> write .evicted/<id> ->
// raiseFloor(ep+1) -> takeForEviction -> endMoved) shared by automatic watermark eviction and explicit by-ID
// operator eviction.
func (m *Manager) evictVerifiedCandidate(
	s *sandbox,
	team, template, id string,
	epoch, gen, ckN int64,
	minAge time.Duration,
	meta *EvictedStoredMeta,
) (EvictedSandbox, string, bool) {
	root := m.localRoot()
	ep := epochOf(epoch)
	ev := EvictedSandbox{
		Team:     team,
		ID:       id,
		Template: template,
		Epoch:    ep,
	}
	if meta != nil {
		ev.Base = meta.Base
		ev.Chain = meta.Chain
		ev.Bytes = meta.Bytes
		ev.Bucket = meta.Bucket
	}
	// Re-verify under s.mu that the sandbox stayed in the exact paused local checkpoint state confirmed in S3,
	// persist the durable .evicted/<id> marker AND the durable epoch floor (ep+1) under s.mu before taking the
	// sandbox off m.live (lock order: s.mu -> floorMu -> m.mu). If either write fails, leave the sandbox intact
	// in m.live without quarantining or evicting it.
	s.mu.Lock()
	stillOK := m.evictPausedEligibleLocked(s, m.clock(), minAge) &&
		s.epoch.Load() == epoch &&
		s.gen == gen &&
		s.checkpointN == ckN
	var endCh chan struct{}
	var taken bool
	var reason string
	if !stillOK {
		reason = "state_changed"
	} else if err := writeEvictedMarker(root, ev); err != nil {
		log.Printf("error: sandbox %s: durable eviction marker failed (skipping eviction): %v", id, err)
		reason = "marker_write_failed"
	} else if root != "" && m.raiseFloor(root, id, ep+1) != nil {
		// Only drop the marker if the floor file on disk is provably still <= ep; if replaceSynced already
		// wrote ep+1 before syncDir failed, keep the marker so restart replays eviction instead of orphaning.
		if diskFloor, unreadable := epochFloor(root, id); !unreadable && diskFloor <= ep {
			removeEvictedMarker(root, id)
		}
		log.Printf("error: sandbox %s: durable epoch floor write failed (skipping eviction)", id)
		reason = "floor_write_failed"
	} else {
		endCh, taken = m.takeForEviction(s, ev)
		if taken {
			s.gone = true
		} else {
			reason = "not_taken"
			if root == "" {
				removeEvictedMarker(root, id)
			} else if diskFloor, unreadable := epochFloor(root, id); !unreadable && diskFloor <= ep {
				removeEvictedMarker(root, id)
			}
			// If root != "" and floor >= ep+1 already committed (e.g. concurrent shutdown made takeForEviction
			// return false), keep .evicted/<id> on disk so restart replays eviction cleanly.
		}
	}
	s.mu.Unlock()
	if !taken {
		return EvictedSandbox{}, reason, false
	}
	func() {
		defer m.finishEnding(id, endCh, true)
		m.endMoved(s, ep+1, true)
	}()
	return ev, "", true
}

// EvictPausedByID explicitly evicts one named paused sandbox's local NVMe checkpoint regardless of disk watermarks or
// pause age, while enforcing every stored-current and durability invariant of EvictPausedLocalWithMeta.
func (m *Manager) EvictPausedByID(team, id string, current func(Info) (*EvictedStoredMeta, bool)) (EvictedSandbox, string, bool) {
	if current == nil || id == "" {
		return EvictedSandbox{}, "bad_request", false
	}
	m.mu.Lock()
	if m.stopping {
		m.mu.Unlock()
		return EvictedSandbox{}, "host_stopping", false
	}
	s := m.live[id]
	m.mu.Unlock()
	if s == nil {
		return EvictedSandbox{}, "not_found", false
	}

	now := m.clock()
	s.mu.Lock()
	if team != "" && s.owner.Team != team {
		s.mu.Unlock()
		return EvictedSandbox{}, "team_mismatch", false
	}
	if s.gone || !s.paused || s.leasePaused || s.interrupted {
		s.mu.Unlock()
		return EvictedSandbox{}, "not_paused", false
	}
	if s.idle.state != StateLocal || s.idle.wakePending != "" {
		s.mu.Unlock()
		return EvictedSandbox{}, "not_local", false
	}
	if !m.evictPausedEligibleLocked(s, now, 0) {
		s.mu.Unlock()
		return EvictedSandbox{}, "ineligible", false
	}
	sbxTeam := s.owner.Team
	tpl := s.template
	ep := s.epoch.Load()
	gen := s.gen
	ckN := s.checkpointN
	info := m.infoOf(s)
	s.mu.Unlock()

	meta, isCur := current(info)
	if !isCur {
		return EvictedSandbox{}, "not_stored_current", false
	}
	ev, reason, ok := m.evictVerifiedCandidate(s, sbxTeam, tpl, info.ID, ep, gen, ckN, 0, meta)
	if !ok {
		return EvictedSandbox{}, reason, false
	}
	log.Printf("sandbox %s: evicted local NVMe checkpoint by operator request (epoch %d retained in store)", info.ID, ev.Epoch)
	return ev, "", true
}

// lockTeamEvict serializes per-team kept-quota eviction across the asynchronous relief loop and MoveIdleToLocal,
// respecting ctx cancellation without holding m.mu while waiting.
func (m *Manager) lockTeamEvict(ctx context.Context, team string) (func(), bool) {
	m.mu.Lock()
	if m.keptEvictSem == nil {
		m.keptEvictSem = map[string]chan struct{}{}
	}
	sem := m.keptEvictSem[team]
	if sem == nil {
		sem = make(chan struct{}, 1)
		m.keptEvictSem[team] = sem
	}
	m.mu.Unlock()
	if ctx == nil {
		sem <- struct{}{}
		return func() { <-sem }, true
	}
	select {
	case sem <- struct{}{}:
		return func() { <-sem }, true
	case <-ctx.Done():
		return nil, false
	}
}

// waitTeamEvictions waits for any in-flight eviction of team (between takeForEviction and finishEnding, i.e. until
// endMoved has removed the local checkpoint and released KeptPerDomain quota), respecting ctx cancellation.
func (m *Manager) waitTeamEvictions(ctx context.Context, team string) {
	if team == "" {
		return
	}
	m.mu.Lock()
	var waits []chan struct{}
	for id, tm := range m.evictingTeam {
		if tm == team {
			if ch := m.endingID[id]; ch != nil {
				waits = append(waits, ch)
			}
		}
	}
	m.mu.Unlock()
	for _, ch := range waits {
		if ctx == nil {
			<-ch
			continue
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return
		}
	}
}

// EvictPausedForTeam evicts up to maxCount oldest stored-current paused local sandboxes owned by team regardless of
// host-wide disk watermarks or pause age (for relieving per-domain KeptPerDomain EDQUOT pressure). Every durability and
// stored-current invariant of EvictPausedLocalWithMeta still holds: no sandbox without a verified committed S3 copy is
// ever touched. After evicting at least one sandbox, clears localRetry on paused sandboxes of team so retries run on
// the next idleStep instead of waiting out their backoff.
func (m *Manager) EvictPausedForTeam(team string, maxCount int, current func(Info) (*EvictedStoredMeta, bool)) []EvictedSandbox {
	return m.EvictPausedForTeamCtx(context.Background(), team, maxCount, current)
}

// EvictPausedForTeamCtx is EvictPausedForTeam with context-aware per-team serialization and waiting for any in-flight
// eviction of team to finish removing its checkpoint before returning.
func (m *Manager) EvictPausedForTeamCtx(ctx context.Context, team string, maxCount int, current func(Info) (*EvictedStoredMeta, bool)) []EvictedSandbox {
	if team == "" || maxCount <= 0 || current == nil || m.stateStore() == nil {
		return nil
	}
	unlock, ok := m.lockTeamEvict(ctx, team)
	if !ok {
		return nil
	}
	defer unlock()
	m.waitTeamEvictions(ctx, team)
	if ctx != nil && ctx.Err() != nil {
		return nil
	}
	m.mu.Lock()
	if m.stopping {
		m.mu.Unlock()
		return nil
	}
	all := make([]*sandbox, 0, len(m.live))
	for _, s := range m.live {
		all = append(all, s)
	}
	m.mu.Unlock()

	now := m.clock()
	type cand struct {
		s        *sandbox
		team     string
		template string
		pausedAt time.Time
		epoch    int64
		gen      int64
		ckN      int64
		info     Info
	}
	var cands []cand
	for _, s := range all {
		s.mu.Lock()
		if s.owner.Team == team && m.evictPausedEligibleLocked(s, now, 0) {
			cands = append(cands, cand{
				s:        s,
				team:     s.owner.Team,
				template: s.template,
				pausedAt: s.pausedAt,
				epoch:    s.epoch.Load(),
				gen:      s.gen,
				ckN:      s.checkpointN,
				info:     m.infoOf(s),
			})
		}
		s.mu.Unlock()
	}
	if len(cands) == 0 {
		return nil
	}
	sort.Slice(cands, func(i, j int) bool {
		if !cands[i].pausedAt.Equal(cands[j].pausedAt) {
			return cands[i].pausedAt.Before(cands[j].pausedAt)
		}
		return cands[i].info.ID < cands[j].info.ID
	})
	var evicted []EvictedSandbox
	for _, c := range cands {
		if len(evicted) >= maxCount {
			break
		}
		meta, isCur := current(c.info)
		if !isCur {
			continue
		}
		ev, _, ok := m.evictVerifiedCandidate(c.s, c.team, c.template, c.info.ID, c.epoch, c.gen, c.ckN, 0, meta)
		if !ok {
			continue
		}
		log.Printf("sandbox %s: evicted local NVMe checkpoint for team %s kept-quota relief (paused %s; epoch %d retained in store)",
			c.info.ID, team, now.Sub(c.pausedAt).Round(time.Second), ev.Epoch)
		evicted = append(evicted, ev)
	}
	if len(evicted) > 0 {
		m.clearLocalRetryForTeam(team)
	}
	return evicted
}

// HasKeptQuotaWaiter reports whether team currently has at least one non-local sandbox waiting on a kept-quota EDQUOT
// retry, so coalesced eviction signals do not evict extra sandboxes once pressure has already cleared.
func (m *Manager) HasKeptQuotaWaiter(team string) bool {
	if team == "" {
		return false
	}
	m.mu.Lock()
	all := make([]*sandbox, 0, len(m.live))
	for _, s := range m.live {
		all = append(all, s)
	}
	m.mu.Unlock()
	for _, s := range all {
		s.mu.Lock()
		waiting := !s.gone && s.owner.Team == team && (s.idle.state == StateWarm || s.paused) && s.idle.state != StateLocal && s.idle.localKeptQuota
		s.mu.Unlock()
		if waiting {
			return true
		}
	}
	return false
}

// clearLocalRetryForTeam resets backoff timers on paused/warm sandboxes of team so the next idleStep retries toLocal
// immediately once kept-checkpoint quota has been freed. Caller holds no locks.
func (m *Manager) clearLocalRetryForTeam(team string) {
	m.mu.Lock()
	all := make([]*sandbox, 0, len(m.live))
	for _, s := range m.live {
		all = append(all, s)
	}
	m.mu.Unlock()
	for _, s := range all {
		s.mu.Lock()
		if !s.gone && s.owner.Team == team && s.idle.state != StateLocal && (!s.idle.localRetry.IsZero() || s.idle.localKeptQuota) {
			s.idle.localRetry = time.Time{}
			s.idle.localBackoff = 0
			s.idle.localKeptQuota = false
			m.syncMovable(s)
		}
		s.mu.Unlock()
	}
}
