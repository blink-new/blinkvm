package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/blink-new/blinkvm/host/internal/capacity"
)

var (
	// ErrBadTeam refuses a create or restore on a jailed host whose team is not a sandbox team name (isSandboxTeam).
	ErrBadTeam = errors.New("bad_team: on a jailed host the team must be 1 to 40 of a-z, 0-9 and -, starting with a letter or digit")
	// ErrTeamNotAllowed refuses a create on a trusted-only jailed host for an account not in AllowedTeams.
	ErrTeamNotAllowed = errors.New("team_not_allowed: this account is not trusted on this host")
)

// TeamRestorer is implemented by runtimes that launch every VM inside its team's trust domain (a jailed host, issue
// 456). When Shared reports true, ready clones are never pooled across teams and every create passes through RestoreFor.
type TeamRestorer interface {
	RestoreFor(ctx context.Context, team, template, id string, fresh bool) (Clone, error)
	Shared() bool
}

// PublicRestorer is implemented by shared runtimes that maintain a shared pre-started public ready pool: unclaimed
// paused clones booted strictly from public templates (built-in templates or f<32hex> first-create goldens) inside
// ephemeral per-slot isolation (closed netns, ephemeral cgroup, DenyAllPorts, no team state) and irreversibly bound to
// a claiming team before Resume.
type PublicRestorer interface {
	RestoreUnclaimed(ctx context.Context, template, id string) (Clone, error)
	BindCloneTeam(c Clone, team, finalID string) error
}

// ReadyPublicTemplate reports how many unclaimed public ready clones of a public template are currently held on a host.
type ReadyPublicTemplate struct {
	Name  string
	Ready int
}

// TeamRecoverer recovers a persisted sandbox checkpoint only if it belongs to team's trust domain.
type TeamRecoverer interface {
	RecoverFor(team, dir string) (Clone, error)
}

// teamBound is implemented by clones isolated inside a specific team's trust domain.
type teamBound interface {
	Team() string
}

// checkpointRemover deletes a jailed clone's domain-owned checkpoint handle after the manager flushes the owner's
// delete mark (never on a lease-sweep quarantine or a planned stop).
type checkpointRemover interface {
	RemoveCheckpoint() error
}

// idSetter updates a pre-warmed clone's sandbox identifier when handed off from the ready pool.
type idSetter interface {
	SetID(id string)
}

// TeamCheckpointCleaner removes deleted or crash-orphaned jailed checkpoints from trust-domain directories under the
// jail root without touching CI runner checkpoints.
type TeamCheckpointCleaner interface {
	RemoveJailedCheckpoints(team, id string) error
	SweepOrphanedJailedCheckpoints(referenced func(team, vm, name, entry string) bool)
}

type teamTemplate struct {
	team     string
	template string
}

// JailedMeta is written to local.json beside sandbox.json in LocalRoot() for a jailed sandbox. The actual sealed
// checkpoint files stay in the trust domain's root-owned directory under the jail root and are matched at recovery time
// exclusively through SharedHost.KeptFor(vm.SandboxDomain(team)).
type JailedMeta struct {
	Jailed   bool   `json:"jailed"`
	Team     string `json:"team"`
	VM       string `json:"vm"`
	Name     string `json:"name"`
	Entry    string `json:"entry,omitempty"`
	Template string `json:"template,omitempty"`
	VCPUs    int    `json:"vcpus"`
	MemMiB   int    `json:"memMiB"`
}

// ReadJailedMeta reads local.json from dir and reports whether it describes a jailed sandbox checkpoint.
func ReadJailedMeta(dir string) (JailedMeta, bool, error) {
	b, err := os.ReadFile(filepath.Join(dir, "local.json"))
	if err != nil {
		return JailedMeta{}, false, err
	}
	var meta JailedMeta
	if err := json.Unmarshal(b, &meta); err != nil {
		return JailedMeta{}, false, err
	}
	return meta, meta.Jailed, nil
}

// collectJailedRefs scans root (including its quarantine folder, skipping skipPath when non-empty) and returns a
// predicate reporting whether a sandbox-domain kept checkpoint is still referenced (conservatively true when an
// unreadable local.json belongs to a directory whose base name matches vmID).
func collectJailedRefs(root, skipPath string) func(team, vmID, name, entry string) bool {
	type refKey struct{ team, vm, val string }
	byEntry := map[refKey]bool{}
	byName := map[refKey]bool{}
	keepAllVM := map[string]bool{}
	skipClean := ""
	if skipPath != "" {
		skipClean = filepath.Clean(skipPath)
	}
	scanDir := func(dir, logicalName string) {
		if skipClean != "" && filepath.Clean(dir) == skipClean {
			return
		}
		meta, jailed, err := ReadJailedMeta(dir)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				if base := copyBase(logicalName); base != "" {
					keepAllVM[base] = true
				}
				if id := CheckpointID(dir); id != "" {
					keepAllVM[id] = true
				}
			}
			return
		}
		if !jailed {
			return
		}
		if meta.Entry != "" {
			byEntry[refKey{meta.Team, meta.VM, meta.Entry}] = true
		}
		if meta.Name != "" {
			byName[refKey{meta.Team, meta.VM, meta.Name}] = true
		}
	}
	ents, _ := os.ReadDir(root)
	for _, e := range ents {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		scanDir(filepath.Join(root, e.Name()), e.Name())
	}
	qdir := filepath.Join(root, ".quarantine")
	qents, _ := os.ReadDir(qdir)
	for _, qe := range qents {
		if !qe.IsDir() {
			continue
		}
		qp := filepath.Join(qdir, qe.Name())
		logical := qe.Name()
		if b, err := os.ReadFile(filepath.Join(qp, "quarantine.json")); err == nil {
			var qm struct {
				Name string `json:"name"`
			}
			if json.Unmarshal(b, &qm) == nil && qm.Name != "" {
				logical = qm.Name
			}
		}
		scanDir(qp, logical)
	}
	return func(team, vmID, name, entry string) bool {
		if keepAllVM[vmID] {
			return true
		}
		if entry != "" && byEntry[refKey{team, vmID, entry}] {
			return true
		}
		return name != "" && byName[refKey{team, vmID, name}]
	}
}

// JailedCheckpointReferenced reports whether any checkpoint directory under root other than skipPath still references
// the given jailed checkpoint (used by odr-hostd quarantine remove before deleting domain-owned checkpoint files).
func JailedCheckpointReferenced(root, skipPath, team, vmID, name, entry string) bool {
	return collectJailedRefs(root, skipPath)(team, vmID, name, entry)
}

// isAccountID reports whether s is a GitHub account id written plainly: ASCII digits only, no sign, no leading zero, > 0.
func isAccountID(s string) bool {
	n, err := strconv.ParseUint(s, 10, 63)
	return err == nil && n > 0 && strconv.FormatUint(n, 10) == s
}

// isSandboxTeam reports whether s names a sandbox team as the controller does (SANDBOX_TEAMS): 1 to 40 of a-z, 0-9 and
// -, starting with a letter or digit. A jailed host keys the team's trust domain by it (vm.SandboxDomain, "sbx:<team>"),
// so a sandbox team never shares a domain with a CI owner's account id, whatever its name. The controller never renames
// a team, and the hosted service's team ids are random and never reused, so the name is as immutable as an account id.
func isSandboxTeam(s string) bool {
	if len(s) == 0 || len(s) > 40 || s[0] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

func (m *Manager) isShared() bool {
	tr, ok := m.rt.(TeamRestorer)
	return ok && tr.Shared()
}

func (m *Manager) teamAllowed(team string) bool {
	if len(m.o.AllowedTeams) == 0 {
		return true
	}
	for _, a := range m.o.AllowedTeams {
		if a == team {
			return true
		}
	}
	return false
}

func (m *Manager) checkTeam(team string) error {
	if !m.isShared() {
		return nil
	}
	if !isSandboxTeam(team) {
		return fmt.Errorf("%w: %q", ErrBadTeam, team)
	}
	if !m.teamAllowed(team) {
		return fmt.Errorf("%w: %q", ErrTeamNotAllowed, team)
	}
	return nil
}

func (m *Manager) checkCloneTeam(c Clone, team string) error {
	if !m.isShared() {
		return nil
	}
	tb, ok := c.(teamBound)
	if !ok || tb.Team() != team {
		got := ""
		if ok {
			got = tb.Team()
		}
		return fmt.Errorf("sandbox clone trust domain mismatch: got %q, want %q", got, team)
	}
	return nil
}

func (m *Manager) forEachReadyLocked(fn func(template string, count int)) {
	for t, list := range m.ready {
		if len(list) > 0 {
			fn(t, len(list))
		}
	}
	for k, list := range m.teamReady {
		if len(list) > 0 {
			fn(k.template, len(list))
		}
	}
}

func (m *Manager) forEachFillingLocked(fn func(template string, count int)) {
	for t, n := range m.filling {
		if n > 0 {
			fn(t, n)
		}
	}
	for k, n := range m.teamFilling {
		if n > 0 {
			fn(k.template, n)
		}
	}
}

func (m *Manager) SupportsPublicReady() bool {
	if !m.isShared() {
		return false
	}
	_, ok := m.rt.(PublicRestorer)
	return ok
}

// isPublicReadyTemplateLocked reports whether template t is eligible for the shared unclaimed public ready pool:
// strictly a known configured built-in template (at base or shaped size) or a prepared public first-create golden
// (f<32hex>), with a data-plane agent and never a team-private template (u<32hex>). The caller holds m.mu.
func (m *Manager) isPublicReadyTemplateLocked(t string) bool {
	if t == "" || IsTeamTemplateName(t) || isShapedTeamTemplate(t) || m.o.NoAgent[t] {
		return false
	}
	if !m.knows(t) || m.templateFor("", t) != nil {
		return false
	}
	if m.known[t] || isFirstCreateGolden(t) {
		return true
	}
	if base, _, ok := ParseShapedTemplate(t); ok && m.known[base] && !IsTeamTemplateName(base) {
		return true
	}
	return false
}

func (m *Manager) canClaimPublicReadyLocked(t string) bool {
	return m.SupportsPublicReady() && m.isPublicReadyTemplateLocked(t)
}

// isPublicStockedLocked reports whether template t has a positive public ready pool allocation on this host (evaluated
// at idle host vCPU capacity so transient live-sandbox overlap does not temporarily flip a public-stocked host back to
// private per-team warming). The caller holds m.mu.
func (m *Manager) isPublicStockedLocked(t string) bool {
	if !m.SupportsPublicReady() || m.closedNew || m.publicTargets[t] <= 0 || !m.isPublicReadyTemplateLocked(t) {
		return false
	}
	idleExtra := 0
	if m.o.Budget != nil && m.o.Budget.Cap().VCPUs > 0 {
		idleExtra = m.o.Budget.Cap().VCPUs
	}
	return m.publicEffectiveTargetLocked(t, idleExtra) > 0
}

// SetPublicReadyTargets atomically replaces the controller-assigned public ready pool targets on this host.
// Passing an empty targets map acts as an immediate live kill switch: excess/idle public clones are drained at once.
// Non-public templates (including u<32hex> team templates) are silently ignored.
func (m *Manager) SetPublicReadyTargets(targets map[string]int, maxPerHost int) (applied, ready map[string]int) {
	applied = map[string]int{}
	ready = map[string]int{}
	if !m.SupportsPublicReady() {
		return applied, ready
	}
	if maxPerHost <= 0 {
		maxPerHost = DefaultMaxPublicReadyPerHost
	}
	if maxPerHost > MaxPublicReadyPerHost {
		maxPerHost = MaxPublicReadyPerHost
	}
	var drop []readyVictim
	m.mu.Lock()
	m.publicMaxPerHost = maxPerHost
	next := make(map[string]int, len(targets))
	for t, n := range targets {
		if n <= 0 || !m.isPublicReadyTemplateLocked(t) {
			continue
		}
		if n > maxPerHost {
			n = maxPerHost
		}
		if sc := m.shapedReadyCap(t); sc > 0 && n > sc {
			n = sc
		}
		next[t] = n
		applied[t] = n
	}
	m.publicTargets = next
	// Drop stale unpinned per-team recent tracking only for templates that actually receive an effective public
	// allocation on this host (not e.g. a small host whose 25% cap yields 0 clones), so duplicate private clones are
	// released immediately without disabling private warming on hosts that cannot stock the public template.
	if len(next) > 0 && len(m.recent) > 0 && !m.closedNew {
		templates := make([]string, 0, len(m.o.Ready))
		for t := range m.o.Ready {
			templates = append(templates, t)
		}
		sort.Strings(templates)
		effective := make(map[string]int, len(next))
		for _, tg := range m.teamReadyTargetsWithExtraLocked(templates, m.clock(), 0) {
			if tg.tier == readyTierPublic && tg.n > 0 {
				effective[tg.key.template] = tg.n
			}
		}
		for k := range m.recent {
			if effective[k.template] > 0 && m.prewarmTargets[k] <= m.o.ReadyRecent {
				delete(m.recent, k)
				delete(m.recentCreates, k)
			}
		}
	}
	for k, list := range m.teamReady {
		if k.team != "" {
			continue
		}
		want := next[k.template]
		if extra := len(list) - want; extra > 0 {
			for _, c := range list[len(list)-extra:] {
				drop = append(drop, m.beginDropLocked(c, k.template))
			}
			if keep := list[:len(list)-extra]; len(keep) > 0 {
				m.teamReady[k] = keep
			} else {
				delete(m.teamReady, k)
			}
		}
	}
	for t := range next {
		ready[t] = len(m.teamReady[teamTemplate{team: "", template: t}])
	}
	for k, list := range m.teamReady {
		if k.team == "" && len(list) > 0 {
			ready[k.template] = len(list)
		}
	}
	m.mu.Unlock()
	if len(drop) > 0 {
		go m.dropTeamReady(drop)
	}
	m.poke()
	return applied, ready
}

// ReadyPublicTemplates lists every public template with at least one unclaimed ready clone currently held on this host,
// sorted deterministically by template name (capped at 64 entries to match the controller's validation bound).
func (m *Manager) ReadyPublicTemplates() []ReadyPublicTemplate {
	if !m.SupportsPublicReady() {
		return nil
	}
	m.mu.Lock()
	var out []ReadyPublicTemplate
	for k, list := range m.teamReady {
		if k.team == "" && len(list) > 0 {
			out = append(out, ReadyPublicTemplate{Name: k.template, Ready: len(list)})
		}
	}
	m.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	if len(out) > MaxPublicReadyPerHost {
		out = out[:MaxPublicReadyPerHost]
	}
	return out
}

func (m *Manager) readyCountForLocked(team, template string) int {
	if m.isShared() {
		n := len(m.teamReady[teamTemplate{team: team, template: template}])
		if team != "" && m.canClaimPublicReadyLocked(template) {
			n += len(m.teamReady[teamTemplate{team: "", template: template}])
		}
		return n
	}
	return len(m.ready[template])
}

func (m *Manager) popReadyForLocked(team, template string) (Clone, bool) {
	if m.isShared() {
		if team == "" {
			return nil, false
		}
		k := teamTemplate{team: team, template: template}
		if list := m.teamReady[k]; len(list) > 0 {
			c := list[len(list)-1]
			if len(list) == 1 {
				delete(m.teamReady, k)
			} else {
				m.teamReady[k] = list[:len(list)-1]
			}
			return c, false
		}
		if m.canClaimPublicReadyLocked(template) {
			pk := teamTemplate{team: "", template: template}
			if list := m.teamReady[pk]; len(list) > 0 {
				c := list[len(list)-1]
				if len(list) == 1 {
					delete(m.teamReady, pk)
				} else {
					m.teamReady[pk] = list[:len(list)-1]
				}
				return c, true
			}
		}
		return nil, false
	}
	list := m.ready[template]
	if len(list) == 0 {
		return nil, false
	}
	c := list[len(list)-1]
	m.ready[template] = list[:len(list)-1]
	return c, false
}

func (m *Manager) vcpuOf(t string) int { return m.sizeOf(t).VCPUs }

func (m *Manager) vmRes(t string) capacity.Resources {
	return capacity.Resources{VCPUs: m.vcpuOf(t), MemMiB: m.memOf(t), DiskMiB: m.diskOf(t)}
}

func (m *Manager) readyRes(t string) capacity.Resources {
	return capacity.Resources{VCPUs: m.vcpuOf(t), MemMiB: m.memOf(t), DiskMiB: m.diskMiBOf(t)}
}

func (m *Manager) memCapped() bool {
	return m.o.MemCapMiB > 0 || (m.o.Budget != nil && m.o.Budget.Cap().MemMiB > 0)
}

func (m *Manager) heldMem() int {
	if m.o.HeldMem == nil || (m.o.Budget != nil && m.o.Budget.Cap().MemMiB > 0) {
		return m.memOutside
	}
	return m.memOutside + max(0, m.o.HeldMem())
}

// releaseBudget returns resources to the shared host budget; callers must NOT hold m.mu so OnFree listeners cannot
// invert lock ordering against Manager.mu.
func (m *Manager) releaseBudget(r capacity.Resources) {
	if m.o.Budget != nil && (r.VCPUs != 0 || r.MemMiB != 0 || r.DiskMiB != 0) {
		m.o.Budget.Release(capacity.ClassSandbox, r)
	}
}

// uncountCloneLocked decrements VM accounting for an unregistered clone after Destroy/AbortWake, keeping its place and
// budget reservation until Gone closes when the VMM lingers. The caller holds m.mu and must pass the returned resources
// to releaseBudget after unlocking m.mu.
func (m *Manager) uncountCloneLocked(c Clone, name, template string, res capacity.Resources) capacity.Resources {
	return m.uncountCloneWithDiskPhysLocked(c, name, template, m.diskOf(template), res, 0)
}

func (m *Manager) uncountClonePhysLocked(c Clone, name, template string, res capacity.Resources, physID uint64) capacity.Resources {
	return m.uncountCloneWithDiskPhysLocked(c, name, template, m.diskOf(template), res, physID)
}

func (m *Manager) uncountVMLocked(c Clone, name, template string, imageDiskMiB int) capacity.Resources {
	return m.uncountVMPhysLocked(c, name, template, imageDiskMiB, 0)
}

func (m *Manager) uncountVMPhysLocked(c Clone, name, template string, imageDiskMiB int, physID uint64) capacity.Resources {
	res := m.vmRes(template)
	res.DiskMiB = m.diskFor(template, imageDiskMiB)
	return m.uncountCloneWithDiskPhysLocked(c, name, template, res.DiskMiB, res, physID)
}

func (m *Manager) uncountCloneWithDiskPhysLocked(c Clone, name, template string, diskMiB int, res capacity.Resources, physID uint64) capacity.Resources {
	m.addVMWithDisk(template, -1, diskMiB)
	lingered := c != nil && m.holdUntilGoneWithVCPULocked(c, name, res.VCPUs, res.MemMiB)
	if lingered {
		res.VCPUs, res.MemMiB = 0, 0
	} else if physID != 0 {
		m.dropPhysPendingLocked(physID)
	}
	return res
}

func (m *Manager) cpuRoomLocked() (room int, capped bool) {
	if m.o.Budget != nil && m.o.Budget.Cap().VCPUs > 0 {
		head, _ := m.o.Budget.Headroom(capacity.ClassSandbox)
		return head.VCPUs, true
	}
	return 1 << 30, false
}

func (m *Manager) memRoomLocked(waiting int) (room int, capped bool) {
	room = 1 << 30
	if m.o.MemCapMiB > 0 {
		room = m.o.MemCapMiB - m.memUsed - m.heldMem() - waiting
		capped = true
	}
	if m.o.Budget != nil && m.o.Budget.Cap().MemMiB > 0 {
		head, _ := m.o.Budget.Headroom(capacity.ClassSandbox)
		bRoom := head.MemMiB - waiting
		if !capped || bRoom < room {
			room = bRoom
		}
		capped = true
	}
	return room, capped
}

func (m *Manager) allRoomsLocked(waiting int, st start) (cpuRoom int, cpuCapped bool, memRoom int, memCapped bool, diskRoom int, diskBounded bool) {
	defer func() {
		// A create or a golden's boot leaves the local sandboxes' room for their wakes (issue 746).
		_, v, mb := m.keptForWakesLocked(st)
		cpuRoom, memRoom = cpuRoom-v, memRoom-mb
	}()
	cpuRoom, memRoom, diskRoom = 1<<30, 1<<40, 1<<40
	if m.o.MemCapMiB > 0 {
		memRoom = m.o.MemCapMiB - m.memUsed - m.heldMem() - waiting
		memCapped = true
	}
	if free, ok := m.diskFreeLocked(); ok {
		diskRoom = free - m.diskReserve() - m.diskOwedLocked()
		diskBounded = true
	}
	if m.o.Budget != nil && st.kind != startJob {
		head, bDisk := m.o.Budget.Headroom(capacity.ClassSandbox)
		bc := m.o.Budget.Cap()
		if bc.VCPUs > 0 {
			// A wake's room counts its vCPUs beyond the cap (WakeCPUOvercommit), so it moves no warm sandbox for vCPUs it
			// may take anyway.
			cpuRoom, cpuCapped = head.VCPUs+m.wakeExtraVCPUsLocked(st.kind), true
		}
		if bc.MemMiB > 0 {
			bMem := head.MemMiB - waiting
			if !memCapped || bMem < memRoom {
				memRoom = bMem
			}
			memCapped = true
		}
		if bDisk {
			if !diskBounded || head.DiskMiB < diskRoom {
				diskRoom = head.DiskMiB
			}
			diskBounded = true
		}
	}
	return cpuRoom, cpuCapped, memRoom, memCapped, diskRoom, diskBounded
}

// tryAdmitMemLocked checks and commits need additional MiB for a resuming paused sandbox; the caller holds m.mu.
func (m *Manager) tryAdmitMemLocked(need int) bool {
	if m.o.MemCapMiB > 0 && m.memUsed+m.heldMem()+need > m.o.MemCapMiB {
		return false
	}
	if m.o.Budget != nil {
		_, memOK, _ := m.o.Budget.TryReserve(capacity.ClassSandbox, capacity.Resources{MemMiB: need})
		return memOK
	}
	return true
}

func (m *Manager) notifyBudgetFreed() {
	m.mu.Lock()
	m.memFreedLocked()
	m.mu.Unlock()
	m.poke()
}

const (
	defaultBusyLockWait = 250 * time.Millisecond
	busyRetryInterval   = 5 * time.Millisecond
)

func (m *Manager) busyLockWait() time.Duration {
	if m.busyLockTimeout > 0 {
		return m.busyLockTimeout
	}
	return defaultBusyLockWait
}

// syncMovable caches whether s is currently unlocked-movable and how much memory moving it to local frees, so concurrent
// admissions that fail TryLock still recognize a transiently locked warm sandbox without blocking on s.mu (issue 395).
// Sandboxes actively moving (s.moving == true) are already counted in Manager.memMoving and store 0 here to prevent
// double-counting. The caller holds s.mu.
func (m *Manager) syncMovable(s *sandbox) {
	if !s.moving && movable(s, m.clock()) {
		s.movableMem.Store(int64(m.countedOf(s)))
		s.movableDisk.Store(int64(max(0, m.imageDiskOf(s)-s.diskCredit)))
		return
	}
	s.movableMem.Store(0)
	s.movableDisk.Store(0)
}

func removeCloneCheckpoint(s *sandbox) error {
	if r, ok := s.clone.(checkpointRemover); ok {
		return r.RemoveCheckpoint()
	}
	return nil
}

func (m *Manager) removeJailedCheckpoints(team, id string) error {
	if c, ok := m.rt.(TeamCheckpointCleaner); ok {
		return c.RemoveJailedCheckpoints(team, id)
	}
	return nil
}

func (m *Manager) sweepOrphanedJailedCheckpoints(root string) {
	if c, ok := m.rt.(TeamCheckpointCleaner); ok {
		sandboxRefs := collectJailedRefs(root, "")
		c.SweepOrphanedJailedCheckpoints(func(team, id, name, entry string) bool {
			return sandboxRefs(team, id, name, entry) || m.referencesNamedCheckpoint(team, id, name, entry)
		})
	}
}

// DefaultReadyRecentFor is how long after a team's last create on a jailed host its recent-team ready clones stay
// (Options.ReadyRecentFor), and DefaultReadyRecentTeams how many teams hold them at once (Options.ReadyRecentTeams).
// DefaultReadyRecentBurst / DefaultReadyRecentBurstFor bound burst-scaled ready clones for active (team, template) pairs.
// DefaultShapedReadyBurst caps burst clones for shaped templates so larger rootfs/RAM shapes keep XFS quota bounded.
// DefaultReadyPrewarmedFor keeps lowest-priority prewarmed team-template clones warm across quiet gaps between sessions.
const (
	DefaultReadyRecentFor      = 10 * time.Minute
	DefaultReadyRecentTeams    = 32
	DefaultReadyRecentBurst    = 6
	DefaultReadyRecentBurstFor = 5 * time.Minute
	DefaultShapedReadyBurst    = 2
	DefaultReadyPrewarmedFor   = 2 * time.Hour
)

func (m *Manager) burstCap() int {
	if m.o.ReadyRecentBurst > m.o.ReadyRecent {
		return m.o.ReadyRecentBurst
	}
	return m.o.ReadyRecent
}

func (m *Manager) burstWindow() time.Duration {
	if m.o.ReadyRecentBurstFor > 0 {
		return m.o.ReadyRecentBurstFor
	}
	return DefaultReadyRecentBurstFor
}

// noteRecent records a team's create of a template on a jailed host, so the refill keeps that team's ready clones of
// it for a while (Options.ReadyRecent, scaling up to Options.ReadyRecentBurst on concurrent bursts). The caller holds no lock.
func (m *Manager) noteRecent(team, template string) {
	m.noteRecentCreate(team, template, false)
}

// noteRecentCreate records a team's create of a template on a jailed host, skipping per-team recent tracking when the
// create came from the shared public ready pool or the template is actively stocked publicly, unless the team holds an
// explicit controller pin (prewarmTargets > ReadyRecent). Otherwise plain-team creates would spawn duplicate private
// clones in readyTierActive that starve or evict the shared public pool. The caller holds no lock.
func (m *Manager) noteRecentCreate(team, template string, fromPublic bool) {
	if !m.isShared() || m.o.ReadyRecent <= 0 {
		return
	}
	now := m.clock()
	k := teamTemplate{team: team, template: template}
	m.mu.Lock()
	if (fromPublic || m.isPublicStockedLocked(template)) && m.prewarmTargets[k] <= m.o.ReadyRecent {
		m.mu.Unlock()
		return
	}
	m.recent[k] = now
	if team != "" && (IsTeamTemplateName(template) || isShapedTeamTemplate(template)) {
		m.prewarmed[k] = now
	}
	if capN := m.burstCap(); capN > m.o.ReadyRecent {
		cutoff := now.Add(-m.burstWindow())
		ts := m.recentCreates[k]
		keep := ts[:0]
		for _, at := range ts {
			if at.After(cutoff) {
				keep = append(keep, at)
			}
		}
		keep = append(keep, now)
		if len(keep) > capN {
			keep = keep[len(keep)-capN:]
		}
		m.recentCreates[k] = keep
	}
	m.mu.Unlock()
	// No poke: a refill woken now could take the last place before this create reserves it. The create pokes when it
	// is done, and the refill's tick comes within 2 s.
}

// MaxPrewarmReadyTarget / MaxShapedPrewarmReadyTarget / MaxShapedLargePrewarmReadyTarget bound per-template
// controller-requested and burst ready-clone targets so large shaped templates cannot monopolize host RAM or XFS quota.
// DefaultShapedReadyMemPct caps all shaped ready clones together at 40% of MemCapMiB so unshaped core templates keep
// the majority of host memory.
const (
	MaxPrewarmReadyTarget            = 16
	MaxShapedPrewarmReadyTarget      = 2
	MaxShapedLargePrewarmReadyTarget = 1
	ShapedLargeMemMiB                = 8192
	DefaultShapedReadyMemPct         = 40

	DefaultMaxPublicReadyPerHost = 16
	MaxPublicReadyPerHost        = 64

	readyTierActive      uint8 = 0 // ReadyTeams + recently active teams
	readyTierPinned      uint8 = 1 // controller-requested prewarm targets (prewarmTargets[k] > ReadyRecent)
	readyTierSpeculative uint8 = 2 // default speculative 1-clone prewarms (lowest refill tier; evicted by public)
	readyTierPublic      uint8 = 3 // shared unclaimed public ready pool (ahead of speculative, below pinned/active)
)

// shapedReadyCap returns the per-template ready-clone cap for a shaped template based on its memory footprint:
// 1 for >=8 GiB shapes, 2 for smaller shaped templates, and 0 (no shaped cap) for unshaped templates.
func (m *Manager) shapedReadyCap(template string) int {
	if !isShapedTemplate(template) {
		return 0
	}
	if m.memOf(template) >= ShapedLargeMemMiB {
		return MaxShapedLargePrewarmReadyTarget
	}
	return MaxShapedPrewarmReadyTarget
}

// shapedReadyMemLimitLocked returns the aggregate RAM budget (MiB) available to all shaped ready clones together
// (40% of MemCapMiB, or Budget.Cap().MemMiB when MemCapMiB is unset). 0 means uncapped. The caller holds m.mu.
func (m *Manager) shapedReadyMemLimitLocked() int {
	memCap := m.o.MemCapMiB
	if memCap <= 0 && m.o.Budget != nil {
		memCap = m.o.Budget.Cap().MemMiB
	}
	if memCap <= 0 {
		return 0
	}
	return memCap * DefaultShapedReadyMemPct / 100
}

// shapedReadyMemUsedLocked returns the RAM (MiB) held by shaped ready clones currently in stock, filling, or dropping.
// The caller holds m.mu.
func (m *Manager) shapedReadyMemUsedLocked() int {
	n := m.shapedMovingMem
	for k, list := range m.teamReady {
		if isShapedTemplate(k.template) {
			n += len(list) * m.memOf(k.template)
		}
	}
	for k, count := range m.teamFilling {
		if count > 0 && isShapedTemplate(k.template) {
			n += count * m.memOf(k.template)
		}
	}
	return n
}

// slotRank defines the single strict priority order shared by refill allocation and ready-clone eviction:
//
//	0: Active level 1          (every active template's first warm clone)
//	1: Pinned level 1          (every controller-pinned template's first warm clone)
//	2: Pinned level 2+         (controller-pinned extra clones 2..pinnedN, whether in readyTierPinned or readyTierActive)
//	3: Public                  (shared unclaimed public ready pool within vcpuBudget; evicts active bursts & speculative)
//	4: Active burst level 2+   (unpinned active template burst clones above max(1, pinnedN))
//	5: Speculative             (1-clone speculative prewarms; evicted first during refill)
func slotRank(tg teamTarget, level int) int {
	switch tg.tier {
	case readyTierActive:
		if level <= 1 {
			return 0
		}
		if level <= tg.pinnedN {
			return 2
		}
		return 4
	case readyTierPinned:
		if level <= 1 {
			return 1
		}
		return 2
	case readyTierPublic:
		return 3
	default:
		return 5
	}
}

// evictableAtRank returns how many of a target's `curLen` ready clones occupy exactly `victimRank` (counted from the
// top of its stack down), so callers evict only clones strictly lower in slotRank than the slot being filled.
func evictableAtRank(tg teamTarget, curLen, victimRank int) int {
	if curLen <= 0 {
		return 0
	}
	switch victimRank {
	case 5:
		if tg.tier == readyTierSpeculative {
			return curLen
		}
	case 4:
		if tg.tier == readyTierActive {
			floor := max(1, tg.pinnedN)
			if curLen > floor {
				return curLen - floor
			}
		}
	case 3:
		if tg.tier == readyTierPublic {
			return curLen
		}
	case 2:
		if tg.tier == readyTierPinned && curLen > 1 {
			return curLen - 1
		}
		if tg.tier == readyTierActive && tg.pinnedN > 1 && curLen > 1 {
			if top := min(curLen, tg.pinnedN); top > 1 {
				return top - 1
			}
		}
	case 1:
		if tg.tier == readyTierPinned {
			return 1
		}
	}
	return 0
}

// notePrewarmed seeds a prewarmed team template into the prewarm tier on a jailed host so its very first create
// after a build or host roll starts from a warm ready clone without ever displacing active teams.
// Checks readyOf(template) under m.mu (preserving m.mu -> m.tt.mu lock order) so an evicted golden is never seeded.
func (m *Manager) notePrewarmed(team, template string) {
	if !m.isShared() || m.o.ReadyRecent <= 0 || team == "" {
		return
	}
	k := teamTemplate{team: team, template: template}
	m.mu.Lock()
	if m.readyOf(template) > 0 && m.templateFor(team, template) == nil {
		m.prewarmed[k] = m.clock()
	}
	m.mu.Unlock()
	m.poke()
}

// SetPrewarmReadyTarget records a controller-requested ready-clone target for (team, template) on a jailed host.
// Targets above ReadyRecent fill in readyTierPinned (between active teams and 1-clone speculative prewarms); targets
// at or below ReadyRecent clear any prior override and stay in readyTierSpeculative. Preserves m.mu -> m.tt.mu order.
func (m *Manager) SetPrewarmReadyTarget(team, template string, target int) {
	m.SetPrewarmReadyTargetWithPriority(team, template, target, 0)
}

// SetPrewarmReadyTargetWithPriority records a controller-requested ready-clone target and optional tie-break priority
// (higher wins among pinned templates with the same target, e.g. 24 h create volume) for (team, template).
func (m *Manager) SetPrewarmReadyTargetWithPriority(team, template string, target, priority int) {
	if !m.isShared() || m.o.ReadyRecent <= 0 || team == "" || target <= 0 || isFirstCreateGolden(template) {
		return
	}
	if m.checkTeam(team) != nil {
		return
	}
	maxTarget := MaxPrewarmReadyTarget
	if sc := m.shapedReadyCap(template); sc > 0 {
		maxTarget = sc
	}
	if target > maxTarget {
		target = maxTarget
	}
	if priority < 0 {
		priority = 0
	}
	k := teamTemplate{team: team, template: template}
	shouldPoke := false
	m.mu.Lock()
	ready, pending := m.hasTeamTemplateOrPending(team, template)
	if ready || pending {
		if target <= m.o.ReadyRecent {
			delete(m.prewarmTargets, k)
			delete(m.prewarmPriorities, k)
		} else {
			m.prewarmTargets[k] = target
			if priority > 0 {
				m.prewarmPriorities[k] = priority
			} else {
				delete(m.prewarmPriorities, k)
			}
		}
		if ready && m.readyOf(template) > 0 && m.templateFor(team, template) == nil {
			// Only refresh prewarmed recency when setting an active pinned target (> ReadyRecent) or seeding an entry
			// for the first time. A repeated readyTarget <= ReadyRecent (such as an idempotent scale-down on an 8 GiB
			// template) must not bump a cold template ahead of an already-warm speculative peer.
			if _, exists := m.prewarmed[k]; !exists || target > m.o.ReadyRecent {
				m.prewarmed[k] = m.clock()
			}
			shouldPoke = true
		}
	}
	m.mu.Unlock()
	if shouldPoke {
		m.poke()
	}
}

// clearPrewarmTargetIfUnready drops a stored prewarm target when the golden is neither ready nor pending.
// Preserves m.mu -> m.tt.mu lock order.
func (m *Manager) clearPrewarmTargetIfUnready(team, template string) {
	k := teamTemplate{team: team, template: template}
	m.mu.Lock()
	ready, pending := m.hasTeamTemplateOrPending(team, template)
	if !ready && !pending {
		delete(m.prewarmTargets, k)
		delete(m.prewarmPriorities, k)
	}
	m.mu.Unlock()
}

func (m *Manager) recentTargetLocked(k teamTemplate, now time.Time) int {
	base := m.o.ReadyRecent
	capN := m.burstCap()
	if sc := m.shapedReadyCap(k.template); sc > 0 {
		if base > sc {
			base = sc
		}
		if capN > sc {
			capN = sc
		}
	}
	// Always prune expired burst timestamps before returning, even when capN <= base (e.g. an 8 GiB shaped
	// template capped at 1 clone), so teamReadyTargetsLocked's sortDemand never counts stale creates.
	ts := m.recentCreates[k]
	var keep []time.Time
	if len(ts) > 0 {
		cutoff := now.Add(-m.burstWindow())
		keep = ts[:0]
		for _, at := range ts {
			if at.After(cutoff) {
				keep = append(keep, at)
			}
		}
		if len(keep) == 0 {
			delete(m.recentCreates, k)
		} else {
			m.recentCreates[k] = keep
		}
	}
	if capN <= base || len(keep) == 0 {
		return base
	}
	// Keep one clone ahead of recent burst depth (up to capN) so even back-to-back creates on a warm host do not
	// outrun a single in-flight refill.
	want := len(keep) + 1
	if want > capN {
		return capN
	}
	if want > base {
		return want
	}
	return base
}

// teamTarget is how many ready clones one team keeps of one template on a jailed host.
type teamTarget struct {
	key     teamTemplate
	n       int
	pinnedN int // explicit controller pin depth (> ReadyRecent, capped by shapedReadyCap and n); stays at rank 2 even in readyTierActive
	tier    uint8
}

// teamReadyTargetsLocked is how many ready clones each team keeps of each template on a jailed host, most wanted
// first: ReadyTeams get Ready per template; then each of the ReadyRecentTeams teams that created most recently within
// ReadyRecentFor, the most recent first, gets ReadyRecent (or burst/pinned target) of each template it created (never
// for a template whose Ready is 0). Entries older than the window are forgotten. The caller holds m.mu.
func (m *Manager) teamReadyTargetsLocked(templates []string, now time.Time) []teamTarget {
	return m.teamReadyTargetsWithExtraLocked(templates, now, 0)
}

func (m *Manager) publicEffectiveTargetLocked(template string, extraReadyVCPUs int) int {
	templates := make([]string, 0, len(m.o.Ready))
	for t := range m.o.Ready {
		templates = append(templates, t)
	}
	sort.Strings(templates)
	wantKey := teamTemplate{team: "", template: template}
	for _, tg := range m.teamReadyTargetsWithExtraLocked(templates, m.clock(), extraReadyVCPUs) {
		if tg.key == wantKey {
			return tg.n
		}
	}
	return 0
}

// cappedPinLocked returns the explicit controller-pinned depth (> ReadyRecent) for k, clamped by shapedReadyCap and
// optionally by limit (> 0). The caller holds m.mu.
func (m *Manager) cappedPinLocked(k teamTemplate, limit int) int {
	pt := m.prewarmTargets[k]
	if pt <= m.o.ReadyRecent {
		return 0
	}
	if sc := m.shapedReadyCap(k.template); sc > 0 && pt > sc {
		pt = sc
	}
	if limit > 0 && pt > limit {
		pt = limit
	}
	return pt
}

func (m *Manager) teamReadyTargetsWithExtraLocked(templates []string, now time.Time, extraReadyVCPUs int) []teamTarget {
	var out []teamTarget
	at := map[teamTemplate]int{} // index in out
	put := func(k teamTemplate, n, pinnedN int, tier uint8) {
		if i, ok := at[k]; ok {
			out[i].n = max(out[i].n, n)
			out[i].pinnedN = max(out[i].pinnedN, pinnedN)
			if tier < out[i].tier {
				out[i].tier = tier
			}
			return
		}
		at[k] = len(out)
		out = append(out, teamTarget{key: k, n: n, pinnedN: pinnedN, tier: tier})
	}
	serves := func(t string) bool { return m.knows(t) && !m.o.NoAgent[t] && m.readyOf(t) > 0 }
	listed := append([]string(nil), m.o.ReadyTeams...)
	sort.Strings(listed)
	for _, team := range listed {
		if m.checkTeam(team) != nil {
			continue
		}
		for _, t := range templates {
			if serves(t) && m.templateFor(team, t) == nil {
				k := teamTemplate{team: team, template: t}
				pinned := m.cappedPinLocked(k, 0)
				want := max(m.readyOf(t), pinned)
				put(k, want, pinned, readyTierActive)
			}
		}
	}
	if m.o.ReadyRecent > 0 {
		window := m.o.ReadyRecentFor
		if window <= 0 {
			window = DefaultReadyRecentFor
		}
		most := m.o.ReadyRecentTeams
		if most <= 0 {
			most = DefaultReadyRecentTeams
		}
		last := map[string]time.Time{}
		for k, when := range m.recent {
			if now.Sub(when) >= window {
				delete(m.recent, k)
				delete(m.recentCreates, k)
				continue
			}
			if when.After(last[k.team]) {
				last[k.team] = when
			}
		}
		teams := make([]string, 0, len(last))
		for team := range last {
			teams = append(teams, team)
		}
		sort.Slice(teams, func(i, j int) bool {
			if !last[teams[i]].Equal(last[teams[j]]) {
				return last[teams[i]].After(last[teams[j]])
			}
			return teams[i] < teams[j]
		})
		if len(teams) > most {
			teams = teams[:most]
		}
		// Every template each kept team created, its own team templates included (they are not in Ready's list).
		byTeam := map[string][]string{}
		for k := range m.recent {
			byTeam[k.team] = append(byTeam[k.team], k.template)
		}
		for _, team := range teams {
			if m.checkTeam(team) != nil {
				continue
			}
			created := byTeam[team]
			// Precompute burst targets once (pruning expired timestamps) and order a team's active templates by burst
			// activity and recency rather than hash order so hot templates get refill priority and are never evicted by
			// colder templates whose hash sorts earlier.
			wantN := make(map[string]int, len(created))
			sortDemand := make(map[string]int, len(created))
			for _, t := range created {
				k := teamTemplate{team: team, template: t}
				n := max(m.recentTargetLocked(k, now), m.prewarmTargets[k])
				if sc := m.shapedReadyCap(t); sc > 0 && n > sc {
					n = sc
				}
				wantN[t] = n
				// Order active templates by uncapped recent burst demand (pruned by recentTargetLocked above) so a larger
				// shaped template capped at 1 clone (e.g. >=8 GiB) is not permanently ranked behind a less active 4 GiB
				// template whose cap is 2.
				demand := m.o.ReadyRecent
				if c := len(m.recentCreates[k]); c > 0 {
					demand = min(m.burstCap(), c+1)
				}
				if pt := m.prewarmTargets[k]; pt > demand {
					demand = pt
				}
				sortDemand[t] = demand
			}
			sort.Slice(created, func(i, j int) bool {
				if sortDemand[created[i]] != sortDemand[created[j]] {
					return sortDemand[created[i]] > sortDemand[created[j]]
				}
				ri := m.recent[teamTemplate{team: team, template: created[i]}]
				rj := m.recent[teamTemplate{team: team, template: created[j]}]
				if !ri.Equal(rj) {
					return ri.After(rj)
				}
				return created[i] < created[j]
			})
			for _, t := range created {
				if serves(t) && m.templateFor(team, t) == nil {
					k := teamTemplate{team: team, template: t}
					put(k, wantN[t], m.cappedPinLocked(k, wantN[t]), readyTierActive)
				}
			}
		}
		// Prewarmed team templates sit below real active teams so prewarms never displace active teams' ready clones or
		// ReadyRecentTeams slots, yet still warm clones whenever spare room exists. Controller-pinned targets
		// (prewarmTargets > ReadyRecent) occupy readyTierPinned above speculative 1-clone prewarms (readyTierSpeculative).
		// They stay warm for ReadyPrewarmedFor (default 2 h) so quiet gaps >10 min do not drop hosts back to cold EBS restores.
		prewarmWindow := m.o.ReadyPrewarmedFor
		if prewarmWindow <= 0 {
			prewarmWindow = DefaultReadyPrewarmedFor
		}
		type prewarmEntry struct {
			key      teamTemplate
			at       time.Time
			target   int
			priority int
			tier     uint8
		}
		var prewarmed []prewarmEntry
		for k, when := range m.prewarmed {
			if now.Sub(when) >= prewarmWindow {
				delete(m.prewarmed, k)
				delete(m.prewarmTargets, k)
				delete(m.prewarmPriorities, k)
				continue
			}
			if m.checkTeam(k.team) == nil && serves(k.template) && m.templateFor(k.team, k.template) == nil {
				target := m.o.ReadyRecent
				tier := readyTierSpeculative
				priority := 0
				if pinned := m.prewarmTargets[k]; pinned > target {
					target = pinned
					tier = readyTierPinned
					priority = m.prewarmPriorities[k]
				}
				if sc := m.shapedReadyCap(k.template); sc > 0 && target > sc {
					target = sc
					if target <= m.o.ReadyRecent {
						tier = readyTierSpeculative
						priority = 0
					}
				}
				prewarmed = append(prewarmed, prewarmEntry{key: k, at: when, target: target, priority: priority, tier: tier})
			}
		}
		sort.Slice(prewarmed, func(i, j int) bool {
			if prewarmed[i].tier != prewarmed[j].tier {
				return prewarmed[i].tier < prewarmed[j].tier
			}
			if prewarmed[i].target != prewarmed[j].target {
				return prewarmed[i].target > prewarmed[j].target
			}
			if prewarmed[i].priority != prewarmed[j].priority {
				return prewarmed[i].priority > prewarmed[j].priority
			}
			if !prewarmed[i].at.Equal(prewarmed[j].at) {
				return prewarmed[i].at.After(prewarmed[j].at)
			}
			if prewarmed[i].key.team != prewarmed[j].key.team {
				return prewarmed[i].key.team < prewarmed[j].key.team
			}
			return prewarmed[i].key.template < prewarmed[j].key.template
		})
		for _, p := range prewarmed {
			pinned := 0
			if p.tier == readyTierPinned {
				pinned = p.target
			}
			// Merge into any existing ReadyTeams/recent entry too so controller pins on listed teams are never dropped.
			put(p.key, p.target, pinned, p.tier)
		}
	}
	// Shared unclaimed public ready pool (readyTierPublic, rank 4 — ahead of readyTierSpeculative, below pinned/active):
	// capped by hostCap (publicMaxPerHost), 25% of free sandbox vCPUs (excluding live/paused boxes, CI, and local-wake
	// holds — adding back all idle ready/filling/dropping clones so speculative prewarms never hide free sandbox room),
	// and non-pinned sandbox room (so public clones never eat into controller-pinned SANDBOX_HOST_TEAM_READY floors).
	if m.SupportsPublicReady() && !m.closedNew && len(m.publicTargets) > 0 {
		names := make([]string, 0, len(m.publicTargets))
		for t, n := range m.publicTargets {
			if n > 0 && m.isPublicReadyTemplateLocked(t) {
				names = append(names, t)
			}
		}
		sort.Slice(names, func(i, j int) bool {
			if m.publicTargets[names[i]] != m.publicTargets[names[j]] {
				return m.publicTargets[names[i]] > m.publicTargets[names[j]]
			}
			return names[i] < names[j]
		})
		hostCap := m.publicMaxPerHost
		if hostCap <= 0 {
			hostCap = DefaultMaxPublicReadyPerHost
		}
		vcpuBudget := 1 << 30
		if m.o.Budget != nil && m.o.Budget.Cap().VCPUs > 0 {
			readyVCPUs := m.readyDroppingVCPUs + max(0, extraReadyVCPUs)
			for k, list := range m.teamReady {
				readyVCPUs += len(list) * m.vcpuOf(k.template)
			}
			for k, cnt := range m.teamFilling {
				if cnt > 0 {
					readyVCPUs += cnt * m.vcpuOf(k.template)
				}
			}
			_, keptV, _ := m.keptForWakesLocked(start{kind: startRefill})
			head, _ := m.o.Budget.Headroom(capacity.ClassSandbox)
			freeSandboxVCPUs := max(0, head.VCPUs+readyVCPUs-keptV)
			if capV := m.o.Budget.Cap().VCPUs; freeSandboxVCPUs > capV {
				freeSandboxVCPUs = capV
			}
			pinnedVCPUs := m.pinnedReadyVCPUsLocked(out)
			nonPinnedRoom := max(0, freeSandboxVCPUs-pinnedVCPUs)
			quarterVCPUs := 0
			if freeSandboxVCPUs > 0 {
				quarterVCPUs = (freeSandboxVCPUs + 3) / 4
			}
			vcpuBudget = min(quarterVCPUs, nonPinnedRoom)
		}
		alloc := make(map[string]int, len(names))
		totalCount, totalVCPUs, maxWant := 0, 0, 0
		for _, t := range names {
			w := m.publicTargets[t]
			if sc := m.shapedReadyCap(t); sc > 0 && w > sc {
				w = sc
			}
			if w > maxWant {
				maxWant = w
			}
		}
		for lvl := 1; lvl <= maxWant && totalCount < hostCap; lvl++ {
			for _, t := range names {
				if totalCount >= hostCap {
					break
				}
				w := m.publicTargets[t]
				if sc := m.shapedReadyCap(t); sc > 0 && w > sc {
					w = sc
				}
				if w < lvl {
					continue
				}
				vc := m.vcpuOf(t)
				if totalVCPUs+vc > vcpuBudget {
					continue
				}
				alloc[t]++
				totalCount++
				totalVCPUs += vc
			}
		}
		for _, t := range names {
			if n := alloc[t]; n > 0 {
				put(teamTemplate{team: "", template: t}, n, 0, readyTierPublic)
			}
		}
		// Whenever effective public allocation is positive on a live refill pass (extraReadyVCPUs == 0), prune any
		// unpinned m.recent entries for those templates and drop their non-ReadyTeams, non-pinned active targets from
		// `out` so stale private warming cannot starve the shared public pool after transient overlap or pin changes.
		if extraReadyVCPUs == 0 && len(alloc) > 0 {
			listedSet := make(map[string]bool, len(m.o.ReadyTeams))
			for _, team := range m.o.ReadyTeams {
				listedSet[team] = true
			}
			for k := range m.recent {
				if alloc[k.template] > 0 && m.prewarmTargets[k] <= m.o.ReadyRecent {
					delete(m.recent, k)
					delete(m.recentCreates, k)
				}
			}
			kept := out[:0]
			for _, tg := range out {
				if tg.tier == readyTierActive && tg.pinnedN == 0 && alloc[tg.key.template] > 0 && !listedSet[tg.key.team] {
					continue
				}
				kept = append(kept, tg)
			}
			out = kept
		}
	}
	return out
}

// pinnedReadyVCPUsLocked returns the vCPUs reserved for true controller-pinned targets (prewarmTargets > ReadyRecent,
// whether currently in readyTierPinned or temporarily promoted to readyTierActive by recent creates), allocated
// breadth-first by level (matching fillTierRange) and bounded by the shaped ready RAM cap so unreachable shaped pins
// never falsely starve non-pinned public room. The caller holds m.mu.
func (m *Manager) pinnedReadyVCPUsLocked(targets []teamTarget) int {
	type pinEntry struct {
		vcpus  int
		mem    int
		shaped bool
		pinned int
	}
	var entries []pinEntry
	maxPinned := 0
	for _, tg := range targets {
		if tg.pinnedN <= 0 {
			continue
		}
		entries = append(entries, pinEntry{
			vcpus:  m.vcpuOf(tg.key.template),
			mem:    m.memOf(tg.key.template),
			shaped: isShapedTemplate(tg.key.template),
			pinned: tg.pinnedN,
		})
		if tg.pinnedN > maxPinned {
			maxPinned = tg.pinnedN
		}
	}
	shapedLimit := m.shapedReadyMemLimitLocked()
	shapedMem := 0
	total := 0
	for lvl := 1; lvl <= maxPinned; lvl++ {
		for _, e := range entries {
			if e.pinned < lvl {
				continue
			}
			if e.shaped && shapedLimit > 0 {
				if shapedMem+e.mem > shapedLimit {
					continue
				}
				shapedMem += e.mem
			}
			total += e.vcpus
		}
	}
	return total
}

// refillShortfallLocked returns the minimum (places, vCPUs, memory MiB, disk MiB, shapedMemMiB) that must be freed by
// dropping ready clones for a refill of template t to pass refillAdmitLocked. Every dimension is >= 0; all zero means
// nothing is short. Note that diskOwedLocked already excludes moveOf(t) for ready clones, so dropping a ready clone
// releases exactly readyRes(k).DiskMiB against both diskFreeLocked and Budget.DiskMiB. The caller holds m.mu.
func (m *Manager) refillShortfallLocked(t string) (places, vcpus, memMiB, diskMiB, shapedMemMiB int) {
	s := start{kind: startRefill, t: t}
	place, vcpu, mem, disk := m.needs(s)
	heldPlaces, heldVCPU, heldMem := m.keptForWakesLocked(s)
	if isShapedTemplate(t) {
		if lim := m.shapedReadyMemLimitLocked(); lim > 0 {
			if short := m.shapedReadyMemUsedLocked() + mem - lim; short > 0 {
				shapedMemMiB = short
			}
		}
	}
	if place && m.count+heldPlaces >= m.o.Max {
		places = m.count + heldPlaces + 1 - m.o.Max
	}
	if m.o.MemCapMiB > 0 && mem > 0 {
		if short := m.memUsed + m.heldMem() + m.waitNeed + heldMem + mem - m.o.MemCapMiB; short > memMiB {
			memMiB = short
		}
	}
	if free, ok := m.diskFreeLocked(); ok {
		if short := disk - (free - m.diskReserve() - m.diskOwedLocked()); short > diskMiB {
			diskMiB = short
		}
	}
	if m.o.Budget != nil && !m.unchecked(s) {
		head, diskBounded := m.o.Budget.Headroom(capacity.ClassSandbox)
		if m.o.Budget.Cap().VCPUs > 0 {
			if short := vcpu + heldVCPU - head.VCPUs; short > vcpus {
				vcpus = short
			}
		}
		if m.o.Budget.Cap().MemMiB > 0 {
			if short := mem + heldMem + m.waitNeed - head.MemMiB; short > memMiB {
				memMiB = short
			}
		}
		if diskBounded {
			if short := disk - head.DiskMiB; short > diskMiB {
				diskMiB = short
			}
		}
	}
	return places, vcpus, memMiB, diskMiB, shapedMemMiB
}

// takeEvictableReadyLocked takes ready clone(s) to make room for targets[i] at fill level `level` (1-based) when
// refillAdmitLocked fails. Allocator and evictor obey the same strict slotRank order (preventing allocate-evict
// livelock):
//  1. Strictly lower slotRank clones first (rank 5 -> wantRank+1: speculative -> public -> pinned excess -> active
//     excess -> pinned level-1). In particular, public (rank 4) evicts speculative prewarms (rank 5) without ever
//     evicting pinned or active clones; a pinned template at 0 clones (rank 1) may evict excess clones (len > 1, rank 2)
//     of an active template, while active burst clones (rank 2) can never evict a pinned template's sole clone (rank 1).
//     When shortShapedMem > 0, only shaped victims satisfy the shaped RAM cap, so a shaped refill never evicts an
//     unshaped clone to fix a shaped-budget shortfall. Prefers a single victim covering every short dimension; falls
//     back to the smallest multi-victim batch that covers all dimensions, or evicts nothing if none can cover them.
//  2. Same-tier excess clones: a single clone at least as large as `need` from any target holding strictly more than
//     `level` ready clones (len > level); strict `>` guarantees zero oscillation.
//  3. Same-tier level-1 starvation: when no target holds excess clones, a higher-priority target with 0 clones
//     (level == 1) may take the sole clone of a strictly lower-priority target (j > i) at least as large as `need`.
//
// The caller holds m.mu and destroys the returned victims unlocked.
func (m *Manager) takeEvictableReadyLocked(targets []teamTarget, i, level int) []readyVictim {
	tg := targets[i]
	need := m.readyRes(tg.key.template)
	needMem := m.memOf(tg.key.template)
	wantRank := slotRank(tg, level)
	sameRankExcess := func(tj teamTarget, curLen int) int {
		if curLen <= level || slotRank(tj, curLen) != wantRank {
			return 0
		}
		return min(curLen-level, evictableAtRank(tj, curLen, wantRank))
	}
	popOne := func(k teamTemplate) (readyVictim, bool) {
		list := m.teamReady[k]
		if len(list) == 0 {
			return readyVictim{}, false
		}
		c := list[len(list)-1]
		if len(list) == 1 {
			delete(m.teamReady, k)
		} else {
			m.teamReady[k] = list[:len(list)-1]
		}
		return m.beginDropLocked(c, k.template), true
	}
	shortPlaces, shortVCPUs, shortMem, shortDisk, shortShapedMem := m.refillShortfallLocked(tg.key.template)
	hasShortfall := shortPlaces > 0 || shortVCPUs > 0 || shortMem > 0 || shortDisk > 0 || shortShapedMem > 0
	popSized := func(k teamTemplate) (readyVictim, bool) {
		if !hasShortfall || len(m.teamReady[k]) == 0 {
			return readyVictim{}, false
		}
		r := m.readyRes(k.template)
		shapedFreed := 0
		if isShapedTemplate(k.template) {
			shapedFreed = r.MemMiB
		}
		if 1 < shortPlaces || r.VCPUs < shortVCPUs || r.MemMiB < shortMem || r.DiskMiB < shortDisk ||
			shapedFreed < shortShapedMem {
			return readyVictim{}, false
		}
		if r.VCPUs < need.VCPUs || m.memOf(k.template) < needMem || r.DiskMiB < need.DiskMiB {
			return readyVictim{}, false
		}
		return popOne(k)
	}
	// tryMultiVictim builds an atomic dry-run eviction plan across allowed victim classes in strict priority order
	// (lower slotRank -> optional same-tier excess -> optional same-tier level-1 j > i) and pops the batch only if
	// every short dimension is satisfied. Running this per stage keeps lower-ranked multi-victim batches ahead of
	// same-tier evictions while still permitting mixed-tier batches when no single stage covers the shortfall.
	tryMultiVictim := func(includeSameTierExcess, includeSameTierLevel1 bool) []readyVictim {
		if !hasShortfall {
			return nil
		}
		var plan []teamTemplate
		taken := make(map[teamTemplate]int)
		freedPlaces, freedVCPUs, freedMem, freedDisk, freedShapedMem := 0, 0, 0, 0, 0
		covered := false
		addBatch := func(k teamTemplate, avail int) {
			if avail <= 0 || covered {
				return
			}
			r := m.readyRes(k.template)
			shaped := isShapedTemplate(k.template)
			for n := 0; n < avail; n++ {
				helpsGeneral := freedPlaces < shortPlaces ||
					(freedVCPUs < shortVCPUs && r.VCPUs > 0) ||
					(freedMem < shortMem && r.MemMiB > 0) ||
					(freedDisk < shortDisk && r.DiskMiB > 0)
				helpsShaped := freedShapedMem < shortShapedMem && shaped && r.MemMiB > 0
				if !helpsGeneral && !helpsShaped {
					break
				}
				plan = append(plan, k)
				taken[k]++
				freedPlaces++
				freedVCPUs += r.VCPUs
				freedMem += r.MemMiB
				freedDisk += r.DiskMiB
				if shaped {
					freedShapedMem += r.MemMiB
				}
				if freedPlaces >= shortPlaces && freedVCPUs >= shortVCPUs && freedMem >= shortMem &&
					freedDisk >= shortDisk && freedShapedMem >= shortShapedMem {
					covered = true
					break
				}
			}
		}
		// a. Strictly lower slotRank (rank 5 -> wantRank+1).
		for victimRank := 5; victimRank > wantRank && !covered; victimRank-- {
			for j := len(targets) - 1; j >= 0 && !covered; j-- {
				if j == i {
					continue
				}
				k := targets[j].key
				curLen := len(m.teamReady[k]) - taken[k]
				addBatch(k, evictableAtRank(targets[j], curLen, victimRank))
			}
		}
		// b. Same-rank excess clones (curLen > level and top clone occupies wantRank).
		if includeSameTierExcess {
			for j := len(targets) - 1; j >= 0 && !covered; j-- {
				if j == i {
					continue
				}
				k := targets[j].key
				curLen := len(m.teamReady[k]) - taken[k]
				addBatch(k, sameRankExcess(targets[j], curLen))
			}
		}
		// c. Same-tier level-1 strictly lower priority (j > i).
		if includeSameTierLevel1 && level == 1 {
			for j := len(targets) - 1; j > i && !covered; j-- {
				if targets[j].tier != tg.tier {
					continue
				}
				k := targets[j].key
				curLen := len(m.teamReady[k]) - taken[k]
				addBatch(k, curLen)
			}
		}
		if !covered || len(plan) == 0 {
			return nil
		}
		victims := make([]readyVictim, 0, len(plan))
		for _, k := range plan {
			if v, ok := popOne(k); ok {
				victims = append(victims, v)
			}
		}
		if len(victims) == 0 {
			return nil
		}
		return victims
	}
	// Stage 1: strictly lower slotRank (5 -> wantRank+1), single victim first then multi-victim batch, before any
	// same-tier eviction so active templates always displace lower-ranked pinned/speculative/public clones first.
	if hasShortfall {
		for victimRank := 5; victimRank > wantRank; victimRank-- {
			for j := len(targets) - 1; j >= 0; j-- {
				if j == i {
					continue
				}
				k := targets[j].key
				if evictableAtRank(targets[j], len(m.teamReady[k]), victimRank) <= 0 {
					continue
				}
				r := m.readyRes(k.template)
				shapedFreed := 0
				if isShapedTemplate(k.template) {
					shapedFreed = r.MemMiB
				}
				if 1 < shortPlaces || r.VCPUs < shortVCPUs || r.MemMiB < shortMem || r.DiskMiB < shortDisk ||
					shapedFreed < shortShapedMem {
					continue
				}
				if v, ok := popOne(k); ok {
					return []readyVictim{v}
				}
			}
		}
		if victims := tryMultiVictim(false, false); len(victims) > 0 {
			return victims
		}
	}
	// Stage 2: same-rank excess clones (len > level at wantRank), single victim then mixed (lower-ranked + same-rank excess).
	for j := len(targets) - 1; j >= 0; j-- {
		if j == i {
			continue
		}
		if sameRankExcess(targets[j], len(m.teamReady[targets[j].key])) <= 0 {
			continue
		}
		if v, ok := popSized(targets[j].key); ok {
			return []readyVictim{v}
		}
	}
	if victims := tryMultiVictim(true, false); len(victims) > 0 {
		return victims
	}
	// Stage 3: same-tier level-1 strictly lower priority (j > i), single victim then unified mixed-tier batch.
	if level == 1 {
		for j := len(targets) - 1; j > i; j-- {
			if targets[j].tier != tg.tier {
				continue
			}
			if v, ok := popSized(targets[j].key); ok {
				return []readyVictim{v}
			}
		}
		if victims := tryMultiVictim(true, true); len(victims) > 0 {
			return victims
		}
	}
	return nil
}

// beginDropLocked counts a ready clone taken out to be destroyed as room on its way, as a move to local is
// (memMoving, vcpuMoving): a create meanwhile waits for it instead of being refused. The caller holds m.mu.
func (m *Manager) beginDropLocked(c Clone, template string) readyVictim {
	m.forgetReadyClockSyncedLocked(c)
	v := m.readyVictimLocked(c, template)
	v.droppingVCPUs = v.res.VCPUs
	m.movingCount++
	m.vcpuMoving += v.res.VCPUs
	m.readyDroppingVCPUs += v.droppingVCPUs
	m.memMoving += v.res.MemMiB
	if isShapedTemplate(v.template) {
		m.shapedMovingMem += v.res.MemMiB
	}
	m.diskRelieving += v.res.DiskMiB
	return v
}

// endDropLocked takes a destroyed ready clone out of the room on its way and wakes whoever waits for it. The caller
// holds m.mu.
func (m *Manager) endDropLocked(v readyVictim) {
	m.movingCount--
	m.vcpuMoving -= v.res.VCPUs
	m.memMoving -= v.res.MemMiB
	if isShapedTemplate(v.template) {
		m.shapedMovingMem -= v.res.MemMiB
	}
	m.diskRelieving -= v.res.DiskMiB
	m.memFreedLocked()
}

// readyVictimLocked is a ready clone of template to be destroyed, with the room it holds read now, while template is
// known: uncountDropLocked gives back exactly that, whatever is forgotten meanwhile. The caller holds m.mu.
func (m *Manager) readyVictimLocked(c Clone, template string) readyVictim {
	return readyVictim{clone: c, template: template, res: m.readyRes(template), vmDiskMiB: m.diskOf(template)}
}

// uncountDropLocked uncounts a destroyed ready clone at what its drop began with, as uncountCloneLocked does, and
// returns the budget to release. Clears droppingVCPUs before Budget.Release so OnFree callbacks never double-count
// released vCPUs against readyDroppingVCPUs. The caller holds m.mu.
func (m *Manager) uncountDropLocked(v readyVictim) capacity.Resources {
	m.readyDroppingVCPUs -= v.droppingVCPUs
	m.addVMSized(-1, v.res.MemMiB, v.vmDiskMiB)
	rel := v.res
	if v.clone != nil && m.holdUntilGoneWithVCPULocked(v.clone, "ready clone of "+v.template, rel.VCPUs, rel.MemMiB) {
		rel.VCPUs, rel.MemMiB = 0, 0
	}
	return rel
}

// readyVictim is a ready clone taken out of stock to be destroyed, with the room it holds, read when its drop began
// (beginDropLocked) while its template was known: the drop never looks its size up again, so a golden evicted or
// forgotten meanwhile changes nothing it gives back (issue 1005).
type readyVictim struct {
	clone         Clone
	template      string
	res           capacity.Resources // readyRes: vCPUs, memory (memOf) and the clone's disk
	vmDiskMiB     int                // diskOf: what it counts in vmDiskMiB
	droppingVCPUs int                // vCPUs added to readyDroppingVCPUs by beginDropLocked (0 when not from beginDropLocked)
}

// takeUnwantedTeamReadyLocked takes out of the per-team stock every ready clone beyond its team's target (want): a
// team that went quiet, or left ReadyTeams, gives its clones back. The caller holds m.mu and destroys them unlocked.
func (m *Manager) takeUnwantedTeamReadyLocked(want map[teamTemplate]int) []readyVictim {
	var out []readyVictim
	for k, list := range m.teamReady {
		extra := len(list) - want[k]
		if extra <= 0 {
			continue
		}
		for _, c := range list[len(list)-extra:] {
			out = append(out, m.beginDropLocked(c, k.template))
		}
		if keep := list[:len(list)-extra]; len(keep) > 0 {
			m.teamReady[k] = keep
		} else {
			delete(m.teamReady, k)
		}
	}
	return out
}

// dropTeamReady destroys ready clones taken out of the per-team stock and gives back their places and budget, as
// dropReady does for one. The caller holds no lock.
func (m *Manager) dropTeamReady(victims []readyVictim) {
	for _, v := range victims {
		_ = v.clone.Destroy()
		m.mu.Lock()
		rel := m.uncountDropLocked(v)
		m.mu.Unlock()
		m.releaseBudget(rel)
		m.mu.Lock()
		m.endDropLocked(v)
		m.mu.Unlock()
	}
	if len(victims) > 0 {
		m.notifyReadyChanged()
	}
	m.poke()
}

// teamReadyMemLocked is the memory every per-team ready clone holds on a jailed host. The caller holds m.mu.
func (m *Manager) teamReadyMemLocked() int {
	n := 0
	for k, list := range m.teamReady {
		n += len(list) * m.memOf(k.template)
	}
	return n
}

// ErrHostDraining refuses a new sandbox (a create or a fork) on a host that is draining: it serves the sandboxes it
// holds until they end, then powers off.
var ErrHostDraining = errors.New("host_draining: this host takes no new sandbox; try another host")

// CloseNew stops the host taking new sandboxes (creates and forks); the ones it holds keep running, pausing and waking
// until they end. For a drain: the host powers off only once Busy is 0.
func (m *Manager) CloseNew() {
	m.mu.Lock()
	m.closedNew = true
	m.mu.Unlock()
}

// Busy is the sandboxes the host holds (running, warm, paused or local) plus every new sandbox admitted and not yet
// either published or given up (AdmitNew): a create, a fork, a recovery from the store.
func (m *Manager) Busy() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.live) + m.admitting + m.reserving
}

// AdmitNew lets one new sandbox in (a create, a fork, a recovery from the store) unless the host is draining, and counts
// it in Busy from this moment until done is called: after the sandbox is published, or after it failed. The check and
// the count are one step, so a drain that sees Busy at 0 never races an admitted one.
func (m *Manager) AdmitNew() (done func(), ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closedNew {
		return nil, false
	}
	m.admitting++
	return func() {
		m.mu.Lock()
		m.admitting--
		m.mu.Unlock()
	}, true
}
