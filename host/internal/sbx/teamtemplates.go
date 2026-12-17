package sbx

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/blink-new/blinkvm/host/internal/capacity"
	"github.com/blink-new/blinkvm/host/internal/protocol"
	"github.com/blink-new/blinkvm/host/internal/quarantine"
	"github.com/blink-new/blinkvm/host/internal/vm"
	"github.com/klauspost/compress/zstd"
)

// A team's own template (POST /v1/templates) reaches a host the first time a create names it: the controller sends,
// with a carried create, where the template's root filesystem is (a presigned URL), its sha256 and size. The host
// fetches it, checks it, installs its guest agents, boots its golden in the team's own trust domain, and serves it to
// that team only, from then on as fast as any template it was configured with.

// TemplateSource says where a team template's root filesystem is: a zstd-compressed ext4, as POST /v1/templates builds
// it (sandbox/agent/internal/host/template-rootfs.sh).
type TemplateSource struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
	// Size is the compressed file's length in bytes.
	Size int64 `json:"size"`
	// Bytes is the ext4's own length, as the build made it: the host reserves its disk for it before the download,
	// and refuses a file that decompresses to any other length.
	Bytes int64 `json:"bytes"`
}

// MaxTemplateSourceBytes caps a team template's compressed root filesystem, and MaxTemplateRootfsBytes what it
// decompresses to.
const (
	MaxTemplateSourceBytes = 8 << 30
	MaxTemplateRootfsBytes = 64 << 30
)

var (
	// ErrTemplatePreparing answers a create while its golden is being prepared: retry shortly.
	ErrTemplatePreparing = errors.New("template_preparing: this host is preparing the template; retry in a few seconds")
	// ErrTemplateCapacity answers a create whose golden this host has no room to prepare: try another host.
	ErrTemplateCapacity = errors.New("template_capacity: this host has no room to prepare the template; try another host")
	teamTemplateName    = regexp.MustCompile(`^u[0-9a-f]{32}$`)
	sha256Hex           = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// IsTeamTemplateName says whether name is how the controller names a team template on hosts: "u" and 32 lowercase hex
// digits (TeamTemplateName), from the team and the template's content, so one name never means two teams' templates.
func IsTeamTemplateName(name string) bool { return teamTemplateName.MatchString(name) }

// ErrTeamTemplateNotImported refuses a stored checkpoint of a first-create golden on a host that fetched it:
// first-create goldens are transient bootstrap snapshots and are not recovered across hosts.
var ErrTeamTemplateNotImported = errors.New("team_template_not_recovered: a stored checkpoint of a first-create template is not recovered on another host")

// storedImportRefused says whether a checkpoint fetched from the store for template is refused before import:
// a first-create golden is refused unless this host also serves a configured template of that name (configured).
// Unshaped team templates (u<32hex>) are allowed and validated against the host's team template shape in ImportStored.
func storedImportRefused(template string, configured bool) error {
	if isFirstCreateGolden(template) && !configured {
		return ErrTeamTemplateNotImported
	}
	return nil
}

// teamTemplateInfo describes a prepared golden; lastUsed is its last create. An empty team identifies a shared
// configured base. A recoverOnly golden remains available for its existing local sandboxes.
type teamTemplateInfo struct {
	team        string
	size        Size
	diskMiB     int
	lastUsed    time.Time
	recoverOnly bool
	stale       bool // the configured base changed, so a new create can replace this golden
	// evicting: being evicted (evictTeamTemplate). Kept here for its size until its ready clones are dropped (their
	// places, memory and disk are given back at it), served to no one, counted against no limit and reported nowhere.
	evicting bool
	// startHeldBack: a first-create golden whose template's start command its boot held back (firstcreate.go), so a
	// create from it must run that command itself; reported as such (ReadyTeamTemplate.StartHook).
	startHeldBack bool
	// unused: a background prepare made it and no create has used it yet, so a create that needs its place may evict it
	// at once, without goldenEvictIdle (issue 1282).
	unused bool
	// cacheKey: filename inside .rootfs-cache associated with this golden's pre-boot rootfs (removed on eviction once
	// no other golden on the host references it).
	cacheKey string
}

// TeamTemplateMaker is implemented by runtimes that boot a team template's golden (VMRuntime): in the team's own
// trust domain on a jailed host, with its network closed. It returns the golden's disk size in MiB. Restores of name
// are then served to team only. The golden is kept on disk with its team, so LoadTeamTemplates serves it again after
// a restart; a host keeps at most TeamTemplatesConfig.MaxTemplates, for its life.
type TeamTemplateMaker interface {
	BootsTeamTemplates() bool
	MakeTeamTemplate(ctx context.Context, team, name, rootfs string, size Size) (diskMiB int, err error)
	LoadTeamTemplates() []LoadedTeamTemplate
}

// LoadedTeamTemplate is a team template's golden found on disk at start.
type LoadedTeamTemplate struct {
	Team, Name  string
	Size        Size
	DiskMiB     int
	BaseVersion string
}

// TakesTeamTemplates says the host prepares team templates on carried creates (hello's teamTemplates): a jailed host
// whose runtime boots them, with the setting on.
func (m *Manager) TakesTeamTemplates() bool {
	tm, ok := m.rt.(TeamTemplateMaker)
	return ok && m.o.TeamTemplates != nil && tm.BootsTeamTemplates()
}

// TeamTemplateName is how hosts name team's template whose root filesystem has sha256 rootfsSHA256: "u" and the first
// 32 hex digits of sha256(team "\n" rootfsSHA256), as the controller names it (src/sandbox/api.ts
// teamTemplateHostName). A host computes it again, so a team can never prepare, or hold, another team's name.
func TeamTemplateName(team, rootfsSHA256 string) string {
	d := sha256.Sum256([]byte(team + "\n" + rootfsSHA256))
	return "u" + hex.EncodeToString(d[:])[:32]
}

// TeamTemplatesConfig says how a host takes team templates (sandboxApi.teamTemplates).
type TeamTemplatesConfig struct {
	// Dir holds each prepared template's root filesystem while its golden boots (deleted after).
	Dir string
	// Size is the host size every team template's sandboxes get (the smallest, as the default template's), and
	// SizeName its name, which the controller checks against the team's allowed sizes.
	Size     Size
	SizeName string
	// Agents maps a path in the template to the host file installed there before the first boot: the guest agents,
	// which ship with the host's release, not with the template.
	Agents map[string]string
	// Wait is how long a create waits for a template being prepared before it answers ErrTemplatePreparing.
	Wait time.Duration
	// Client fetches the root filesystem (default: a client with a 30-minute timeout that follows no redirect).
	Client *http.Client
	// MaxTemplatesPerTeam is how many of them one team may hold (default DefaultMaxTeamTemplatesPerTeam), so one team
	// never takes every place.
	MaxTemplatesPerTeam int
	// AllowDirect lets a create that did not come through the controller say where a team template is: only for a
	// standalone host its owner tests with, since such a token then makes the host fetch a URL of its choosing.
	AllowDirect bool
	// MaxTemplates is how many team templates the host keeps, prepared or being prepared (default
	// DefaultMaxTeamTemplates): past it, it prepares none (ErrTemplateCapacity) and a create goes to another host or to
	// machines. A host is replaced at its maximum lifetime, and its templates with it.
	MaxTemplates int
	// RootfsTargetBytes, when > 0, expands each template's sparse ext4 rootfs offline to at least this size after
	// installing guest agents and before booting its golden (0 disables expansion).
	RootfsTargetBytes int64
}

// DefaultMaxTeamTemplates is how many team templates a host keeps by default.
const DefaultMaxTeamTemplates = 16

// teamTemplatesState holds prepared and in-flight team and shaped goldens.
type teamTemplatesState struct {
	mu       sync.Mutex
	ready    map[string]teamTemplateInfo
	inflight map[string]*ttAttempt
	// owner is each preparation's team. slot lets prepSlots team templates' preparations run on the host at once, and
	// shapedSlot shapedPrepSlots shaped goldens'; a prepare (prewarm) takes one of them only with its kind's
	// prepareSlot or shapedPrepareSlot, leaving two slots of each kind strictly reserved for live creates.
	owner map[string]string
	// failed remembers each recent failure for a minute (at most maxTeamTemplateFailures), so a create asked again in
	// that time gets its error rather than a new download.
	failed                         map[string]ttFailure
	slot, shapedSlot               chan struct{}
	prepareSlot, shapedPrepareSlot chan struct{}
	// prewarm holds the templates a prepare (PrewarmTeamTemplate / PrewarmShapedTemplate) waits to start, with their
	// teams: one per template. notify is closed and replaced under mu whenever a preparation finishes so queued
	// prepares wake immediately instead of waiting prewarmEvery.
	prewarm map[string]string
	// noFirstCreate holds the first-create goldens this host makes none of (errNoFirstCreate), so they are not fetched
	// again.
	noFirstCreate map[string]bool
	notify        chan struct{}
}

// prepSlots / shapedPrepSlots are the total concurrent preparations of each kind (unshaped team templates and shaped
// goldens). prepareSlots / shapedPrepareSlots cap background prepares so two slots of each kind always stay reserved
// strictly for live creates; each golden's boot is also admitted against host RAM and disk via reserveBoot.
const (
	prepSlots          = 5
	prepareSlots       = 3
	shapedPrepSlots    = 4
	shapedPrepareSlots = 2
	// teamPrewarmSlots is how many background prepares of one kind a single team may run concurrently when no live
	// create of that team is preparing (still bounded by prepareSlots / shapedPrepareSlots).
	teamPrewarmSlots = 3
)

// teamPrepSlots is how many of a team's creates may each be preparing a golden of one kind on a host at once: two at a
// shape of their own (a sized template's first create there waits on its golden's boot), one at the host's size.
func teamPrepSlots(shaped bool) int {
	if shaped {
		return 2
	}
	return 1
}

// ttAttempt is one preparation: err is its result, set before done closes, so each waiter reads its own attempt's.
type ttAttempt struct {
	done chan struct{}
	err  error
	// background says a prepare started it (PrewarmTeamTemplate), not a create: a refusal for room or a draining host
	// is then not kept for a create to be answered with, since a create may find the room the prepare did not. A
	// create that joins it makes it a create's (promote closes): it then takes no prepare slot. Under tt.mu.
	background bool
	promote    chan struct{}
	// prepared: a prepare started it, whatever joined it since: its golden seeds the team's ready clone
	// (notePrewarmed). started: it took its prepare slot, so a create that joins it no longer promotes it (it frees
	// nothing then). Under tt.mu.
	prepared, started bool
	// slotHeld: the create that started it took its kind's slot under tt.mu (ensureTemplate), which
	// prepareOneTemplate releases when it ends.
	slotHeld bool
	// joined: a create waits for it, before or after it started (a join after its start leaves background set): its
	// golden is a create's, never unused, and its boot is not held to the largest create's room. Under tt.mu.
	joined bool
}

type ttFailure struct {
	err error
	at  time.Time
}

const maxTeamTemplateFailures = 64

// templatePrepareTimeout bounds a golden's preparation, its wait for the slot, download, boot, warm and working-set
// commands included: a hung step ends with it, and a drain waits no longer (tests shorten it).
var templatePrepareTimeout = 30 * time.Minute

// teamTemplateFailureTTL is how long a failure is answered again before a new attempt (tests shorten it).
var teamTemplateFailureTTL = time.Minute

func newTeamTemplatesState() *teamTemplatesState {
	return &teamTemplatesState{ready: map[string]teamTemplateInfo{}, inflight: map[string]*ttAttempt{},
		owner: map[string]string{}, failed: map[string]ttFailure{}, slot: make(chan struct{}, prepSlots),
		shapedSlot: make(chan struct{}, shapedPrepSlots), prepareSlot: make(chan struct{}, prepareSlots),
		shapedPrepareSlot: make(chan struct{}, shapedPrepareSlots), prewarm: map[string]string{},
		noFirstCreate: map[string]bool{}, notify: make(chan struct{})}
}

// TeamTemplateEvicter deletes a team template's golden from the host (VMRuntime): it is served no more and its files
// go. The manager evicts only one no sandbox here uses (evictableLocked).
type TeamTemplateEvicter interface {
	DeleteTeamTemplate(name string) error
}

// goldenEvictIdle is how long a team template's golden must have gone without a create before it may be evicted: a
// create that found it ready (its lastUsed) and restores from it now is never cut short (tests shorten it).
var goldenEvictIdle = 10 * time.Minute

// supersededEvictGrace is the brief grace period before evicting a superseded build of the same template name whose
// golden was used by a create, so an in-flight create between EnsureTeamTemplate and RestoreFor is never cut short
// (tests shorten it). Unused prewarmed goldens need no grace period.
var supersededEvictGrace = 15 * time.Second

// unusedPrewarmEvictGrace is the minimum age of a freshly prewarmed unused golden before step (2) oldest_idle
// eviction may pick it, preventing a concurrent back-to-back publish with a slightly stale Current list from evicting
// a sibling publish's brand-new golden.
var unusedPrewarmEvictGrace = 2 * time.Minute

// maxPrewarmCurrentNames bounds Current on /v1/team-templates/prepare; larger lists fail closed instead of truncating.
const maxPrewarmCurrentNames = 512

// PrewarmOptions controls eviction policy for a published or pinned team template prewarm.
type PrewarmOptions struct {
	// EvictOwn allows a published or SANDBOX_HOST_TEAM_READY-pinned prewarm at a host or team cap to free room by
	// evicting that same team's goldens in order: (1) Superseded builds of the same template name, then (2) the team's
	// oldest idle goldens that are not in Current. Never evicts another team's golden, a current build, or any golden
	// referenced by a live/paused sandbox, active refill, or stored/local checkpoint base.
	EvictOwn bool
	// Superseded names prior builds' goldens of the same template name for this team, preferred first for eviction.
	Superseded []string
	// Current names the team's currently serving template goldens (matching each template record's rootfs.sha256).
	// These are never evicted by step (2) idle eviction or even if also listed in Superseded.
	Current []string
}

type evictPick struct {
	name   string
	team   string
	reason string
}

// markBaseTemplate extracts any team template name (unshaped u<32hex> or shaped u<32hex>~<v>c<MiB>m) referenced by a
// checkpoint/stored base string (bare template name, "z1.<template>", or "z1.<template>.<mem>.<disk>") and marks it.
func markBaseTemplate(used map[string]bool, base string) {
	if base == "" {
		return
	}
	cand := strings.TrimPrefix(base, "z1.")
	if i := strings.IndexByte(cand, '.'); i >= 0 {
		cand = cand[:i]
	}
	if IsTeamTemplateName(cand) || isShapedTeamTemplate(cand) {
		used[cand] = true
	}
}

// templatesProtectedFromEviction returns every team template (unshaped or shaped) referenced by a live/warm/paused/local
// sandbox on this host, an active ready-clone refill, a local/unstored/shaped/non-empty-base kept checkpoint, or an
// on-disk/quarantined local checkpoint record. Callers must NOT hold m.tt.mu or m.mu.
func (m *Manager) templatesProtectedFromEviction() map[string]bool {
	used := map[string]bool{}
	liveIDs := map[string]bool{}
	m.mu.Lock()
	for id, s := range m.live {
		liveIDs[id] = true
		if IsTeamTemplateName(s.template) || isShapedTeamTemplate(s.template) {
			used[s.template] = true
		}
		markBaseTemplate(used, s.checkpointBase)
	}
	for k, n := range m.teamFilling {
		if n > 0 {
			used[k.template] = true
		}
	}
	m.mu.Unlock()

	m.keptMu.Lock()
	for _, e := range m.kept {
		if e.src == nil || e.broken {
			continue
		}
		meta := e.src.Metadata
		if !meta.Stored || isShapedTemplate(meta.Template) || !strings.HasPrefix(meta.Base, "z1.") {
			if IsTeamTemplateName(meta.Template) || isShapedTeamTemplate(meta.Template) {
				used[meta.Template] = true
			}
			markBaseTemplate(used, meta.Base)
		}
	}
	m.keptMu.Unlock()

	if root := m.localRoot(); root != "" {
		if ents, err := os.ReadDir(root); err == nil {
			for _, e := range ents {
				if !e.IsDir() || strings.HasPrefix(e.Name(), ".") || liveIDs[e.Name()] {
					continue
				}
				if rec, ok := anyRecordOf(filepath.Join(root, e.Name())); ok {
					if IsTeamTemplateName(rec.Template) || isShapedTeamTemplate(rec.Template) {
						used[rec.Template] = true
					}
					markBaseTemplate(used, rec.CheckpointBase)
				}
			}
		}
		if items, err := quarantine.List(root); err == nil {
			for _, item := range items {
				if item.ID == "" {
					continue
				}
				if rec, ok := anyRecordOf(filepath.Join(item.Root, quarantine.Folder, item.ID)); ok {
					if IsTeamTemplateName(rec.Template) || isShapedTeamTemplate(rec.Template) {
						used[rec.Template] = true
					}
					markBaseTemplate(used, rec.CheckpointBase)
				}
			}
		}
	}
	return used
}

// pickPrewarmVictimsLocked selects up to need distinct same-team, same-kind goldens to evict for a published or pinned
// prewarm: (1) superseded builds of the same template name, then (2) the team's oldest idle goldens that are not
// current builds. Never picks another team's golden, a current build, a configured or first-create golden, or any
// golden in used or inflight. The caller holds tt.mu.
func (m *Manager) pickPrewarmVictimsLocked(shaped bool, team, want string, opts PrewarmOptions, used map[string]bool, need int) []evictPick {
	if need <= 0 || team == "" {
		return nil
	}
	if _, ok := m.rt.(TeamTemplateEvicter); !ok {
		return nil
	}
	currentSet := make(map[string]bool, len(opts.Current))
	for _, n := range opts.Current {
		currentSet[n] = true
	}
	supSet := make(map[string]bool, len(opts.Superseded))
	for _, n := range opts.Superseded {
		if !currentSet[n] {
			supSet[n] = true
		}
	}
	inSet := func(set map[string]bool, name, base string) bool {
		return set[name] || (base != "" && set[base])
	}
	now := time.Now()
	type cand struct {
		name     string
		lastUsed time.Time
		reason   string
		prio     int // 0 = superseded, 1 = oldest_idle
	}
	var cands []cand
	for name, info := range m.tt.ready {
		if name == want || info.team != team || info.evicting || info.recoverOnly {
			continue
		}
		var base string
		if shaped {
			var ok bool
			base, _, ok = ParseShapedTemplate(name)
			if !ok || !IsTeamTemplateName(base) {
				continue
			}
		} else {
			if !IsTeamTemplateName(name) {
				continue
			}
		}
		if inSet(currentSet, name, base) || used[name] {
			continue
		}
		if _, preparing := m.tt.inflight[name]; preparing {
			continue
		}
		if inSet(supSet, name, base) {
			if !info.unused && now.Sub(info.lastUsed) < supersededEvictGrace {
				continue
			}
			cands = append(cands, cand{name: name, lastUsed: info.lastUsed, reason: "superseded", prio: 0})
			continue
		}
		if info.unused {
			if now.Sub(info.lastUsed) < unusedPrewarmEvictGrace {
				continue
			}
		} else if now.Sub(info.lastUsed) < goldenEvictIdle {
			continue
		}
		cands = append(cands, cand{name: name, lastUsed: info.lastUsed, reason: "oldest_idle", prio: 1})
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].prio != cands[j].prio {
			return cands[i].prio < cands[j].prio
		}
		if !cands[i].lastUsed.Equal(cands[j].lastUsed) {
			return cands[i].lastUsed.Before(cands[j].lastUsed)
		}
		return cands[i].name < cands[j].name
	})
	if len(cands) > need {
		cands = cands[:need]
	}
	out := make([]evictPick, len(cands))
	for i, c := range cands {
		out[i] = evictPick{name: c.name, team: team, reason: c.reason}
	}
	return out
}

// prewarmEvictPlanLocked plans same-team eviction for a published or pinned prewarm (opts.EvictOwn) when the host is
// at a prewarm soft cap or hard cap. Returns the victims to evict and "" when the prewarm may proceed, or (nil,
// "no_evictable_own") when room cannot be freed without evicting another team's or a current/in-use golden.
// The caller holds tt.mu.
func (m *Manager) prewarmEvictPlanLocked(shaped bool, team, name string, opts PrewarmOptions, inUse, protected map[string]bool) ([]evictPick, string) {
	if info, ok := m.tt.ready[name]; ok && !info.recoverOnly {
		return nil, ""
	}
	if _, ok := m.tt.inflight[name]; ok {
		return nil, ""
	}
	softReason := m.prewarmRoomReasonLocked(team, name)
	if softReason == "" && !m.templateLimitReachedLocked(shaped, team, name, inUse) {
		return nil, ""
	}
	total, _ := m.templateCountsLocked(shaped, team, inUse)
	perTeam := m.teamOwnedCountLocked(shaped, team, inUse)
	pending, pendingTeam := m.prewarmPendingCountsLocked(shaped, team, name)
	var maxTotal, maxPerTeam int
	if shaped {
		maxTotal, maxPerTeam = m.o.Shapes.maxGoldens(), m.o.Shapes.maxGoldensPerTeam()
	} else {
		maxTotal, maxPerTeam = m.maxTeamTemplates(), m.maxTeamTemplatesPerTeam()
	}
	hardNeed := max(0, max(total+1-maxTotal, perTeam+1-maxPerTeam))
	if hardNeed > 0 {
		victims := m.pickPrewarmVictimsLocked(shaped, team, name, opts, protected, hardNeed)
		if len(victims) < hardNeed {
			return nil, "no_evictable_own"
		}
		return victims, ""
	}
	// Below hard caps, at a prewarm soft cap: prefer evicting one same-team non-current/superseded golden so the
	// team's footprint stays flat. If none is evictable, still allow into free room below the host's last slot and
	// team hard cap without touching any current or other-team golden.
	if victims := m.pickPrewarmVictimsLocked(shaped, team, name, opts, protected, 1); len(victims) == 1 {
		return victims, ""
	}
	if total+pending < maxTotal-1 && perTeam+pendingTeam < maxPerTeam {
		return nil, ""
	}
	return nil, "no_evictable_own"
}

// teamTemplatesInUse names the team templates (at the host's size) a sandbox here was made from, whatever its state
// (running, warm, paused or local, each of which may come back from its golden), and those the refill is making a
// ready clone of now.
func (m *Manager) teamTemplatesInUse() map[string]bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	used := map[string]bool{}
	for _, s := range m.live {
		// Not a first-create golden: each sandbox from one runs on its own reflinked copy of its memory and disk (the
		// jail's private image), so the host evicts it as any idle golden of its owner's.
		if IsTeamTemplateName(s.template) {
			used[s.template] = true
		}
	}
	for k, n := range m.teamFilling {
		if n > 0 {
			used[k.template] = true
		}
	}
	return used
}

// evictableLocked picks the team template (at the host's size) to evict so that team's template want fits under the
// limits: the least recently used prepared one that no sandbox here uses or refills (used), nothing prepares or
// evicts, and no create has used for goldenEvictIdle; the team's own when the team is at its own limit, any team's
// when the host is at its. "" when there is none. A team rebuilding its templates then replaces its old versions rather than being
// refused for the host's life (issue 746's caps). The caller holds tt.mu.
func (m *Manager) evictableLocked(team, want string, used map[string]bool) string {
	if _, ok := m.rt.(TeamTemplateEvicter); !ok {
		return ""
	}
	own := !isFirstCreateGolden(want) && m.teamOwnedCountLocked(false, team, nil) >= m.maxTeamTemplatesPerTeam()
	victim, oldest := "", time.Time{}
	for name, info := range m.tt.ready {
		// A first-create golden does not count toward MaxTemplatesPerTeam, so only host-wide eviction (!own) may
		// evict one; per-team eviction (own) must evict one of the team's own goldens so the team cap holds.
		evictable := IsTeamTemplateName(name) || (!own && IsFirstCreateTemplateName(name))
		if name == want || !evictable || used[name] || info.evicting || (own && info.team != team) {
			continue
		}
		if _, preparing := m.tt.inflight[name]; preparing {
			continue
		}
		if !info.unused && time.Since(info.lastUsed) < goldenEvictIdle {
			continue
		}
		if victim == "" || info.lastUsed.Before(oldest) {
			victim, oldest = name, info.lastUsed
		}
	}
	return victim
}

// evictTeamTemplate takes an evicted golden's ready clones out of its team's stock and destroys them (at the golden's
// size, still known), waiting out a refill that started on it before it was marked, then deletes the golden
// (TeamTemplateEvicter) and forgets it; a create of it meanwhile hears it is being prepared, and prepares it again
// after.
func (m *Manager) evictTeamTemplate(team, name string) {
	m.evictTeamTemplateWithReason(team, name, "unused, to make room for another")
}

func (m *Manager) evictTeamTemplateWithReason(team, name, reason string) {
	k := teamTemplate{team: team, template: name}
	pub := teamTemplate{team: "", template: name}
	m.mu.Lock()
	// A fill of it that began before it was marked ends before its golden is forgotten: it uncounts (or stocks) its
	// clone at the golden's size, and the drop below takes what it stocked. No new fill starts (readyOf is 0).
	for m.teamFilling[k] > 0 || (isFirstCreateGolden(name) && m.teamFilling[pub] > 0) {
		m.mu.Unlock()
		time.Sleep(100 * time.Millisecond)
		m.mu.Lock()
	}
	var victims []readyVictim
	for _, c := range m.teamReady[k] {
		victims = append(victims, m.beginDropLocked(c, name))
	}
	delete(m.teamReady, k)
	if isFirstCreateGolden(name) {
		for _, c := range m.teamReady[pub] {
			victims = append(victims, m.beginDropLocked(c, name))
		}
		delete(m.teamReady, pub)
	}
	delete(m.recent, k)
	delete(m.recentCreates, k)
	delete(m.prewarmed, k)
	delete(m.prewarmTargets, k)
	delete(m.prewarmPriorities, k)
	m.mu.Unlock()
	m.dropTeamReady(victims)
	if err := m.rt.(TeamTemplateEvicter).DeleteTeamTemplate(name); err != nil {
		log.Printf("sandbox: evicting template %s (team %q): %v", name, team, err)
	}
	m.mu.Lock()
	delete(m.teamWSGen, k)
	m.mu.Unlock()
	m.tt.mu.Lock()
	info, ok := m.tt.ready[name]
	var dropCacheKey string
	if ok && info.evicting {
		delete(m.tt.ready, name)
		if info.cacheKey != "" {
			stillReferenced := false
			for _, other := range m.tt.ready {
				if !other.evicting && other.cacheKey == info.cacheKey {
					stillReferenced = true
					break
				}
			}
			if !stillReferenced {
				dropCacheKey = info.cacheKey
			}
		}
	}
	m.tt.mu.Unlock()
	if dropCacheKey != "" && m.o.TeamTemplates != nil && m.o.TeamTemplates.Dir != "" {
		cacheDir := filepath.Join(m.o.TeamTemplates.Dir, rootfsCacheDirName)
		_ = os.Remove(filepath.Join(cacheDir, dropCacheKey))
		trimRootfsCache(cacheDir, min(m.maxTeamTemplates(), rootfsCacheMaxCap))
	}
	// The sandboxes made from a first-create golden run on their own copies of it and outlive it: their size stays known.
	if ok && info.evicting && isFirstCreateGolden(name) {
		m.keepFirstCreateSize(name, info.size)
	}
	log.Printf("sandbox: template %s (team %q) evicted: %s", name, team, reason)
	if team != "" && (IsTeamTemplateName(name) || isShapedTeamTemplate(name) || isFirstCreateGolden(name)) {
		m.notifyReadyChanged()
	}
	// Its kept checkpoints the store holds are caches, which go with it; one whose local copy is the only one stays,
	// and restores without the golden.
	if n := m.dropStoredKeptOf(name); n > 0 {
		log.Printf("sandbox: dropped %d cached kept checkpoints of evicted template %s", n, name)
	}
}

func (m *Manager) teamTemplate(t string) (teamTemplateInfo, bool) {
	if m.tt == nil {
		return teamTemplateInfo{}, false
	}
	m.tt.mu.Lock()
	defer m.tt.mu.Unlock()
	info, ok := m.tt.ready[t]
	return info, ok
}

// sizeOf is the size of a configured or prepared template.
func (m *Manager) sizeOf(t string) Size {
	if s, ok := m.o.Sizes[t]; ok {
		return s
	}
	if info, ok := m.teamTemplate(t); ok {
		return info.size
	}
	if s := m.keptSize(t); s != (Size{}) {
		return s
	}
	if IsTeamTemplateName(t) && m.TakesTeamTemplates() {
		return m.TeamTemplateSize()
	}
	return Size{}
}

// canAdoptTeamTemplateWithoutGolden reports whether an unshaped team-template checkpoint whose golden is not prepared
// on this host (for example, evicted while a wake was downloading) still matches this host's team-template shape and
// can be adopted from its self-contained empty-base checkpoint.
func (m *Manager) canAdoptTeamTemplateWithoutGolden(rec localRecord) bool {
	if !IsTeamTemplateName(rec.Template) || !m.TakesTeamTemplates() {
		return false
	}
	want := m.TeamTemplateSize()
	got := recordShape(rec)
	return want != (Size{}) && got == want
}

// diskMiBOf is the size in MiB of a configured or prepared template's golden disk.
func (m *Manager) diskMiBOf(t string) int {
	if d, ok := m.o.DiskMiB[t]; ok {
		return d
	}
	if info, ok := m.teamTemplate(t); ok {
		return info.diskMiB
	}
	return 0
}

// knows reports whether a configured or prepared template is available for local recovery.
func (m *Manager) knows(t string) bool {
	if m.known[t] {
		return true
	}
	_, ok := m.teamTemplate(t)
	return ok
}

// readyOf uses the configured count, with one recent-team clone by default for any prepared golden (unshaped or shaped, issue #837).
// hasTeamTemplateOrPending reports whether team's golden name is ready (and not evicting/recover-only) or has an
// inflight/queued preparation owned by team. Safe to call while holding m.mu (preserves m.mu -> m.tt.mu order).
func (m *Manager) hasTeamTemplateOrPending(team, name string) (ready, pending bool) {
	m.tt.mu.Lock()
	defer m.tt.mu.Unlock()
	if info, ok := m.tt.ready[name]; ok && !info.evicting && !info.recoverOnly && info.team == team {
		ready = true
	}
	if _, in := m.tt.inflight[name]; in && m.tt.owner[name] == team {
		pending = true
	} else if m.tt.prewarm[name] == team {
		pending = true
	}
	return ready, pending
}

func (m *Manager) readyOf(t string) int {
	info, prepared := m.teamTemplate(t)
	if prepared && (info.recoverOnly || info.evicting) {
		return 0
	}
	if n, ok := m.o.Ready[t]; ok {
		return n
	}
	if base, _, ok := ParseShapedTemplate(t); ok {
		if n, explicit := m.o.Ready[base]; explicit && n == 0 {
			return 0
		}
	}
	if prepared {
		return 1
	}
	return 0
}

// templateFor checks that team may create from template t: any configured template, its own team template, or a
// first-create golden (firstcreate.go), which the server starts a create from only when the controller names it.
func (m *Manager) templateFor(team, t string) error {
	if m.known[t] {
		return nil
	}
	if info, ok := m.teamTemplate(t); ok && (info.team == "" || info.team == team || isFirstCreateGolden(t)) &&
		!info.recoverOnly && !info.evicting {
		return nil
	}
	return ErrUnknownTemplate
}

// EnsureTeamTemplate makes team template name ready on this host for team, from src: at once when it is, else it
// starts (or joins) its preparation and waits up to TeamTemplatesConfig.Wait, then answers ErrTemplatePreparing. A
// name prepared for another team is unknown to this one. A preparation that failed is tried again on the next call.
func (m *Manager) EnsureTeamTemplate(ctx context.Context, team, name string, src TemplateSource) error {
	return m.ensureTeamTemplate(ctx, team, name, src, false)
}

// EnsureTeamTemplateReady checks that unshaped team template name is already prepared on this host for team and updates
// its LRU lastUsed timestamp without requiring a presigned TemplateSource URL. Returns ErrUnknownTemplate before
// CreateWithOptions spends the sandbox ID if the golden is absent, still preparing, or being evicted so the controller
// can immediately retry with a presigned TemplateSource.
func (m *Manager) EnsureTeamTemplateReady(team, name string) error {
	if m.tt == nil || m.o.TeamTemplates == nil {
		return fmt.Errorf("%w: this host takes no team templates", ErrUnknownTemplate)
	}
	if err := m.checkTeam(team); err != nil {
		return err
	}
	if !IsTeamTemplateName(name) || m.known[name] {
		return fmt.Errorf("%w: %q is not a team template's name", ErrUnknownTemplate, name)
	}
	m.tt.mu.Lock()
	defer m.tt.mu.Unlock()
	info, ok := m.tt.ready[name]
	if !ok || info.recoverOnly || info.evicting || info.team != team {
		return ErrUnknownTemplate
	}
	info.lastUsed = time.Now()
	info.unused = false
	m.tt.ready[name] = info
	return nil
}

// errPrewarmNoRoom is a prepare's answer when starting it would take more than prepares may (prewarmRoomLocked).
var errPrewarmNoRoom = errors.New("prewarm_no_room")

// ensureTeamTemplate is EnsureTeamTemplate; for a prepare (prewarm), the room prepares may take is checked under the
// same lock that registers the preparation, so no create can take that room between the check and the start.
func (m *Manager) ensureTeamTemplate(ctx context.Context, team, name string, src TemplateSource, prewarm bool) error {
	return m.ensureTeamTemplateOpts(ctx, team, name, src, prewarm, PrewarmOptions{})
}

func (m *Manager) ensureTeamTemplateOpts(ctx context.Context, team, name string, src TemplateSource, prewarm bool, opts PrewarmOptions) error {
	if m.tt == nil || m.o.TeamTemplates == nil {
		return fmt.Errorf("%w: this host takes no team templates", ErrUnknownTemplate)
	}
	if !IsTeamTemplateName(name) || m.known[name] {
		return fmt.Errorf("%w: %q is not a team template's name", ErrUnknownTemplate, name)
	}
	if err := checkTemplateSource(src); err != nil {
		return err
	}
	// The name is the team's and the content's: a team asking for a name it does not compute gets nothing, so it can
	// neither take nor hold up another team's template.
	if name != TeamTemplateName(team, src.SHA256) {
		return fmt.Errorf("%w: %q is not this team's template", ErrUnknownTemplate, name)
	}
	if !m.TakesTeamTemplates() {
		return fmt.Errorf("%w: this host boots no team templates", ErrUnknownTemplate)
	}
	// A team this host may not serve fetches nothing.
	if err := m.checkTeam(team); err != nil {
		return err
	}
	cfg := m.o.TeamTemplates
	return m.ensureTemplateOpts(ctx, team, name, cfg.Wait, prewarm, opts, func(ctx context.Context) (teamTemplateInfo, error) {
		return m.buildTeamTemplate(ctx, team, name, src, cfg.Size, m.rt.(TeamTemplateMaker).MakeTeamTemplate)
	})
}

// ensureTemplate shares the admission queue and failure cache across team and shaped goldens.
// build is nil when a caller can use a prepared golden but has no source to make it.
func (m *Manager) ensureTemplate(ctx context.Context, team, name string, wait time.Duration, prewarm bool, build func(context.Context) (teamTemplateInfo, error)) error {
	return m.ensureTemplateOpts(ctx, team, name, wait, prewarm, PrewarmOptions{}, build)
}

func (m *Manager) ensureTemplateOpts(ctx context.Context, team, name string, wait time.Duration, prewarm bool, opts PrewarmOptions, build func(context.Context) (teamTemplateInfo, error)) error {
	shaped := strings.Contains(name, "~")
	evictOwn := prewarm && opts.EvictOwn && !isFirstCreateGolden(name)
	// Read before tt.mu, never under it. AdmitNew checks it again when the boot starts.
	closing := m.closing()
	var inUse, teamInUse, protected map[string]bool
	if evictOwn {
		protected = m.templatesProtectedFromEviction()
		inUse = protected
		teamInUse = protected
	} else if shaped {
		inUse = m.shapedTemplatesInUse()
	} else {
		teamInUse = m.teamTemplatesInUse()
	}
	m.tt.mu.Lock()
	info, ready := m.tt.ready[name]
	// A golden being evicted is gone in a moment: its create asks again, then prepares it afresh.
	if ready && info.evicting {
		m.tt.mu.Unlock()
		return ErrTemplatePreparing
	}
	if ready {
		switch {
		case info.team != team:
			m.tt.mu.Unlock()
			return ErrUnknownTemplate
		case !info.recoverOnly:
			info.lastUsed = time.Now()
			if !prewarm {
				info.unused = false
			}
			m.tt.ready[name] = info
			m.tt.mu.Unlock()
			return nil
		case !info.stale:
			m.tt.mu.Unlock()
			return ErrTemplateCapacity
		}
	}
	a, running := m.tt.inflight[name]
	startedNew := false
	if running {
		if m.tt.owner[name] != team {
			m.tt.mu.Unlock()
			return ErrUnknownTemplate
		}
		if !prewarm {
			a.joined = true
		}
		// A create of a template its team's prepare is preparing waits for it as a create: a prepare still queued for
		// its prepare slot skips it (prepareOneTemplate), so the create never waits behind another team's prepare.
		if !prewarm && a.background && !a.started {
			a.background = false
			close(a.promote)
		}
	} else {
		if build == nil {
			m.tt.mu.Unlock()
			return fmt.Errorf("%w: %q requires a template source", ErrUnknownTemplate, name)
		}
		if f, ok := m.tt.failed[name]; ok && time.Since(f.at) < teamTemplateFailureTTL {
			m.tt.mu.Unlock()
			return f.err
		}
		if closing {
			m.tt.mu.Unlock()
			return ErrHostDraining
		}
		// A team's preparations of each kind (configured bases are shared across teams): a create starts beside the
		// team's prepare and beside up to teamPrepSlots-1 of its other creates' (two at a shape of their own, where a
		// sized template's first create waits on it, one at the host's size), when a slot of its kind is free now;
		// else it is answered at once, as before, and the controller tries another host rather than wait here. A
		// prepare (prewarm) starts only alone, and boots on at most one slot (prepareOneTemplate), so it never holds a
		// create back. Checked before any eviction, so a create refused here evicts nothing.
		var held bool // this create took its kind's slot here, under tt.mu (released below if it is refused after)
		if team != "" {
			creates, bg := 0, 0
			for n, owner := range m.tt.owner {
				if owner != team || strings.Contains(n, "~") != shaped {
					continue
				}
				if at := m.tt.inflight[n]; at != nil && !at.background {
					creates++
				} else {
					bg++
				}
			}
			// A team's background prepare never starts beside a live create of that team, and caps at teamPrewarmSlots
			// concurrent prepares per kind so a single team catches up fast after a roll without starving creates.
			if (prewarm && (creates > 0 || bg >= teamPrewarmSlots)) || (!prewarm && creates >= teamPrepSlots(shaped)) {
				m.tt.mu.Unlock()
				return ErrTemplatePreparing
			}
		}
		// A create takes a slot of its kind now, under tt.mu, so what it sees free is its own; with none free it is
		// answered at once when its team already prepares one of that kind (it would only wait), else it waits for
		// one, as before.
		if !prewarm {
			slot := m.tt.slot
			if shaped {
				slot = m.tt.shapedSlot
			}
			select {
			case slot <- struct{}{}:
				held = true
			default:
				if m.teamPreparingLocked(team, shaped) {
					m.tt.mu.Unlock()
					return ErrTemplatePreparing
				}
			}
		}
		release := func() {
			if held {
				if shaped {
					<-m.tt.shapedSlot
				} else {
					<-m.tt.slot
				}
			}
		}
		// A new golden, or a rebuild of a stale one that no longer counts, adds a counted golden: check the limits. A
		// team template at the host's size past them takes the place of the least recently used one nothing uses.
		var evicts []evictPick
		if evictOwn {
			victims, roomReason := m.prewarmEvictPlanLocked(shaped, team, name, opts, inUse, protected)
			if roomReason != "" {
				release()
				m.tt.mu.Unlock()
				return fmt.Errorf("%w: %s", errPrewarmNoRoom, roomReason)
			}
			evicts = victims
		} else {
			if (!ready || !m.countsLocked(name, info, inUse)) && m.templateLimitReachedLocked(shaped, team, name, inUse) {
				// A create may evict; an ordinary prepare (prewarm without EvictOwn) never does.
				if !shaped && !prewarm {
					if evict := m.evictableLocked(team, name, teamInUse); evict != "" {
						evicts = []evictPick{{name: evict, team: m.tt.ready[evict].team, reason: "unused, to make room for another"}}
					}
				}
				if len(evicts) == 0 {
					release()
					m.tt.mu.Unlock()
					return ErrTemplateCapacity
				}
			}
			if prewarm {
				if reason := m.prewarmRoomReasonLocked(team, name); reason != "" {
					m.tt.mu.Unlock()
					return fmt.Errorf("%w: %s", errPrewarmNoRoom, reason)
				}
			}
		}
		for _, pick := range evicts {
			v := m.tt.ready[pick.name]
			v.evicting = true
			m.tt.ready[pick.name] = v
		}
		for _, pick := range evicts {
			go m.evictTeamTemplateWithReason(pick.team, pick.name, pick.reason)
		}
		a = &ttAttempt{done: make(chan struct{}), background: prewarm, prepared: prewarm, promote: make(chan struct{}),
			slotHeld: held}
		m.tt.inflight[name] = a
		m.tt.owner[name] = team
		delete(m.tt.failed, name)
		startedNew = true
		go m.prepareTemplate(team, name, a, build)
	}
	m.tt.mu.Unlock()
	if startedNew && team != "" && (IsTeamTemplateName(name) || isShapedTeamTemplate(name) || isFirstCreateGolden(name)) {
		m.notifyReadyChanged()
	}
	if wait <= 0 {
		wait = 20 * time.Second
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-a.done:
		return a.err
	case <-timer.C:
		return ErrTemplatePreparing
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Prewarm states: the template is ready here, or being prepared (or waiting for the team's other preparation), or
// skipped: the room prepares may take is used, and the template is prepared on its first create, as before.
const (
	PrewarmReady     = "ready"
	PrewarmPreparing = "preparing"
	PrewarmSkipped   = "skipped"
)

// prewarmFor is how long a prepare keeps asking while another of the team's templates is being prepared first (well
// within the hour its source link lasts), and prewarmEvery how often.
var (
	prewarmFor   = 10 * time.Minute
	prewarmEvery = 5 * time.Second
)

// prewarmRoomLocked says whether a prepare of team's template name may start or wait here: prepares take at most half
// of a team's places (MaxTemplatesPerTeam, rounded down, so none when a team has one), so builds nobody created from
// yet never fill what creates need, and never the host's last place; a template already here or being prepared always
// may. A golden at a shape of its own (u…~<v>c<MiB>m) is never evicted to make room, so its prepares take less: a
// quarter of a team's shaped places and no more once half the host's are taken (issue 1005). Each template counts once:
// ready, being prepared, or waiting to start (name itself not yet). The caller holds tt.mu.
func (m *Manager) prewarmRoomLocked(team, name string) bool {
	return m.prewarmRoomReasonLocked(team, name) == ""
}

// prewarmPendingCountsLocked counts queued background prepares of the same kind (shaped vs unshaped) not yet ready
// or inflight, excluding name itself. The caller holds tt.mu.
func (m *Manager) prewarmPendingCountsLocked(shaped bool, team, name string) (pending, pendingTeam int) {
	for n, t := range m.tt.prewarm {
		if n == name || strings.Contains(n, "~") != shaped {
			continue
		}
		if _, started := m.tt.inflight[n]; started {
			continue
		}
		if _, done := m.tt.ready[n]; done {
			continue
		}
		pending++
		if t == team && !isFirstCreateGolden(n) {
			pendingTeam++
		}
	}
	return pending, pendingTeam
}

// prewarmRoomReasonLocked returns "" when prewarmRoomLocked allows (team, name), or the rule name that refused it.
// The caller holds tt.mu.
func (m *Manager) prewarmRoomReasonLocked(team, name string) string {
	if _, ok := m.tt.ready[name]; ok {
		return ""
	}
	if _, ok := m.tt.inflight[name]; ok {
		return ""
	}
	// Each kind by its own limits: a golden at a shape of its own (u…~<v>c<MiB>m) by the shapes' (PrewarmShapedTemplate).
	shaped := strings.Contains(name, "~")
	pending, pendingTeam := m.prewarmPendingCountsLocked(shaped, team, name)
	total, _ := m.templateCountsLocked(shaped, team, nil)
	perTeam := m.teamOwnedCountLocked(shaped, team, nil)
	if shaped {
		if total+pending >= m.o.Shapes.maxGoldens()/2 {
			return "shaped_host_template_cap"
		}
		if !isFirstCreateGolden(name) && perTeam+pendingTeam >= m.o.Shapes.maxGoldensPerTeam()/4 {
			return "shaped_team_template_cap"
		}
		return ""
	}
	if total+pending >= m.maxTeamTemplates()-1 {
		return "host_template_cap"
	}
	if !isFirstCreateGolden(name) && perTeam+pendingTeam >= m.maxTeamTemplatesPerTeam()/2 {
		return "team_template_cap"
	}
	return ""
}

// PrepareTeamTemplateAsCreate prepares one of team's templates on this host at the host's size as the template's first
// create here would: the controller asks it of the one host with the most room when every host skipped the build's
// prepare for room (prewarmRoomLocked), so a template built while the team holds half its places still has a golden
// before its build says it is ready. Unlike a prepare it is not held to half of the team's places, and like a create it
// may give the team's own least recently used unused golden's place to it at the team's limit, but only one that has
// gone prepareAsCreateEvictIdle without a create (teamRoomForPrepareAsCreateLocked); and, as a prepare, it
// never takes the host's last place (so it never evicts another team's golden), and it is skipped when nothing can
// make room. A golden at a shape of its own is never evicted, so the controller asks none of those (server.go). It
// answers at once, as a prepare does: ready, preparing (also while another of the team's preparations runs here; the
// controller asks again) or skipped.
func (m *Manager) PrepareTeamTemplateAsCreate(team, name string, src TemplateSource) (string, error) {
	if m.tt == nil || m.o.TeamTemplates == nil {
		return "", fmt.Errorf("%w: this host takes no team templates", ErrUnknownTemplate)
	}
	// Read before tt.mu, never under it (as ensureTemplate reads it).
	inUse := m.teamTemplatesInUse()
	m.tt.mu.Lock()
	hostRoom := m.hostRoomForPrepareLocked(name)
	teamRoom := hostRoom && m.teamRoomForPrepareAsCreateLocked(team, name, inUse)
	m.tt.mu.Unlock()
	if !hostRoom {
		log.Printf("team template %s: prepare as create for team %s skipped: host_template_cap", name, team)
		return PrewarmSkipped, nil
	}
	if !teamRoom {
		log.Printf("team template %s: prepare as create for team %s skipped: team_template_cap", name, team)
		return PrewarmSkipped, nil
	}
	if reason := m.prepareTakesRoomReason(name); reason != "" {
		log.Printf("team template %s: prepare as create for team %s skipped: %s", name, team, reason)
		return PrewarmSkipped, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	err := m.ensureTeamTemplate(ctx, team, name, src, false)
	cancel()
	switch {
	case err == nil:
		return PrewarmReady, nil
	case errors.Is(err, ErrTemplateCapacity):
		log.Printf("team template %s: prepare as create for team %s skipped: %v", name, team, err)
		return PrewarmSkipped, nil
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, ErrTemplatePreparing):
		return PrewarmPreparing, nil
	}
	return "", err
}

// prepareAsCreateEvictIdle is how long a team's golden must have gone without a create before a prepare as a create
// (a build nobody may create from yet) may take its place at the team's limit: far past goldenEvictIdle, so a template
// the team creates from every 15 to 30 minutes is never evicted for one that may never be used.
var prepareAsCreateEvictIdle = 60 * time.Minute

// teamRoomForPrepareAsCreateLocked says whether a prepare as a create of team's template name may start here as far as
// the team's own limit goes: always below it (or for a template here or being prepared); at it, only when the golden a
// create would evict for it (evictableLocked: the team's least recently used one no sandbox here uses) has gone
// prepareAsCreateEvictIdle without a create. The caller holds tt.mu; inUse is teamTemplatesInUse, read before it.
func (m *Manager) teamRoomForPrepareAsCreateLocked(team, name string, inUse map[string]bool) bool {
	if _, ok := m.tt.ready[name]; ok {
		return true
	}
	if _, ok := m.tt.inflight[name]; ok {
		return true
	}
	if isFirstCreateGolden(name) || m.teamOwnedCountLocked(false, team, nil) < m.maxTeamTemplatesPerTeam() {
		return true
	}
	victim := m.evictableLocked(team, name, inUse)
	return victim != "" && time.Since(m.tt.ready[victim].lastUsed) >= prepareAsCreateEvictIdle
}

// hostRoomForPrepareLocked is the host's half of prewarmRoomLocked for a golden at the host's size, without the team's:
// a template here or being prepared always may; any other only while the host's unshaped goldens, with the prepares
// waiting to start, leave its last place free. The caller holds tt.mu.
func (m *Manager) hostRoomForPrepareLocked(name string) bool {
	if _, ok := m.tt.ready[name]; ok {
		return true
	}
	if _, ok := m.tt.inflight[name]; ok {
		return true
	}
	pending := 0
	for n := range m.tt.prewarm {
		if n == name || strings.Contains(n, "~") {
			continue
		}
		if _, started := m.tt.inflight[n]; started {
			continue
		}
		if _, done := m.tt.ready[n]; done {
			continue
		}
		pending++
	}
	total, _ := m.templateCountsLocked(false, "", nil)
	return total+pending < m.maxTeamTemplates()-1
}

// PrewarmTeamTemplate prepares one of team's own templates on this host before any create names it (the controller
// sends it when the template's build is done), exactly as a create's first boot would: fetched, checked, fitted with
// the agents and booted to its golden in the team's trust domain. It answers at once; the preparation goes on in the
// background. A template waiting behind another of the team's preparations (one per team at a time) is asked again
// every 5 s for up to prewarmFor. Errors are a create's: no team templates here, a bad source, a name not the team's,
// a team this host does not serve, or no room.
func (m *Manager) PrewarmTeamTemplate(team, name string, src TemplateSource) (string, error) {
	return m.PrewarmTeamTemplateWithOptions(team, name, src, PrewarmOptions{})
}

// PrewarmTeamTemplateWithOptions is PrewarmTeamTemplate with optional same-team eviction policy for newly published or
// pinned builds (PrewarmOptions).
func (m *Manager) PrewarmTeamTemplateWithOptions(team, name string, src TemplateSource, opts PrewarmOptions) (string, error) {
	if m.tt == nil || m.o.TeamTemplates == nil {
		return "", fmt.Errorf("%w: this host takes no team templates", ErrUnknownTemplate)
	}
	var protected map[string]bool
	if opts.EvictOwn {
		protected = m.templatesProtectedFromEviction()
	}
	m.tt.mu.Lock()
	var roomReason string
	if opts.EvictOwn {
		_, roomReason = m.prewarmEvictPlanLocked(false, team, name, opts, protected, protected)
	} else {
		roomReason = m.prewarmRoomReasonLocked(team, name)
	}
	notifyCh := m.tt.notify
	m.tt.mu.Unlock()
	if roomReason != "" {
		log.Printf("team template %s: prepare for team %s skipped: %s", name, team, roomReason)
		return PrewarmSkipped, nil
	}
	if reason := m.prepareTakesRoomReason(name); reason != "" {
		log.Printf("team template %s: prepare for team %s skipped: %s", name, team, reason)
		return PrewarmSkipped, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	err := m.ensureTeamTemplateOpts(ctx, team, name, src, true, opts)
	cancel()
	switch {
	case err == nil:
		return PrewarmReady, nil
	case errors.Is(err, errPrewarmNoRoom), errors.Is(err, ErrTemplateCapacity):
		log.Printf("team template %s: prepare for team %s skipped: %v", name, team, err)
		return PrewarmSkipped, nil
	case errors.Is(err, context.DeadlineExceeded):
		return PrewarmPreparing, nil // started (or running): it finishes in the background
	case !errors.Is(err, ErrTemplatePreparing):
		return "", err
	}
	// Another of the team's templates is being prepared: queue and retry as soon as a preparation finishes.
	return m.queuePrewarmOpts(team, name, notifyCh, opts, func() error {
		if reason := m.prepareTakesRoomReason(name); reason != "" {
			return fmt.Errorf("%w: %s", errPrewarmNoRoom, reason)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		return m.ensureTeamTemplateOpts(ctx, team, name, src, true, opts)
	})
}

// queuePrewarm registers a background prewarm waiter for (team, name) when ErrTemplatePreparing was returned, waking
// immediately whenever any preparation finishes on the host (with prewarmEvery as a fallback poll). notifyCh must be
// captured under m.tt.mu before the initial ensure call so a completion between ensure and queue entry is never missed.
func (m *Manager) queuePrewarm(team, name string, notifyCh chan struct{}, try func() error) (string, error) {
	return m.queuePrewarmOpts(team, name, notifyCh, PrewarmOptions{}, try)
}

func (m *Manager) queuePrewarmOpts(team, name string, notifyCh chan struct{}, opts PrewarmOptions, try func() error) (string, error) {
	shaped := strings.Contains(name, "~")
	evictOwn := opts.EvictOwn && !isFirstCreateGolden(name)
	var protected map[string]bool
	if evictOwn {
		protected = m.templatesProtectedFromEviction()
	}
	m.tt.mu.Lock()
	_, queued := m.tt.prewarm[name]
	_, running := m.tt.inflight[name]
	if queued || running { // already waiting, or its own preparation runs (the wait just ran out)
		m.tt.mu.Unlock()
		return PrewarmPreparing, nil
	}
	var roomReason string
	if evictOwn {
		_, roomReason = m.prewarmEvictPlanLocked(shaped, team, name, opts, protected, protected)
	} else {
		roomReason = m.prewarmRoomReasonLocked(team, name)
	}
	if roomReason != "" {
		m.tt.mu.Unlock()
		log.Printf("team template %s: prepare for team %s skipped: %s", name, team, roomReason)
		return PrewarmSkipped, nil
	}
	if notifyCh == nil {
		notifyCh = m.tt.notify
	}
	m.tt.prewarm[name] = team
	m.tt.mu.Unlock()
	go func() {
		defer func() {
			m.tt.mu.Lock()
			delete(m.tt.prewarm, name)
			m.tt.mu.Unlock()
			if team != "" && !isFirstCreateGolden(name) {
				m.clearPrewarmTargetIfUnready(team, name)
			}
		}()
		ch := notifyCh
		until := time.Now().Add(prewarmFor)
		for time.Now().Before(until) {
			timer := time.NewTimer(prewarmEvery)
			select {
			case <-ch:
				timer.Stop()
			case <-timer.C:
			}
			// Capture the next notify channel before try() so a completion right after try() returns
			// ErrTemplatePreparing still closes ch and wakes the next iteration immediately.
			m.tt.mu.Lock()
			ch = m.tt.notify
			m.tt.mu.Unlock()
			err := try()
			if err == nil || errors.Is(err, context.DeadlineExceeded) {
				return // ready, or its own preparation runs now
			}
			if errors.Is(err, errPrewarmNoRoom) || errors.Is(err, ErrTemplateCapacity) || errors.Is(err, errNoFirstCreate) {
				if !errors.Is(err, errNoFirstCreate) {
					log.Printf("team template %s: prepare for team %s skipped: %v", name, team, err)
				}
				return
			}
			if !errors.Is(err, ErrTemplatePreparing) {
				log.Printf("team template %s: prepare for team %s: %v", name, team, err)
				return
			}
		}
	}()
	return PrewarmPreparing, nil
}

func checkTemplateSource(src TemplateSource) error {
	switch {
	case !strings.HasPrefix(src.URL, "https://"):
		return errors.New("bad_template_source: the url must be https")
	case !sha256Hex.MatchString(src.SHA256):
		return errors.New("bad_template_source: sha256 must be 64 lowercase hex digits")
	case src.Size <= 0 || src.Size > MaxTemplateSourceBytes:
		return fmt.Errorf("bad_template_source: size must be 1 to %d bytes", int64(MaxTemplateSourceBytes))
	case src.Bytes <= 0 || src.Bytes > MaxTemplateRootfsBytes:
		return fmt.Errorf("bad_template_source: bytes must be 1 to %d", int64(MaxTemplateRootfsBytes))
	}
	return nil
}

// keepFailure says whether a failed preparation is answered again for a while (teamTemplateFailureTTL): not a
// prepare's refusal for room or a draining host, so a create that comes once room is free prepares at once.
func keepFailure(a *ttAttempt, err error) bool {
	return !(a.background && (errors.Is(err, ErrHostDraining) || errors.Is(err, ErrTemplateCapacity)))
}

// prepareTemplate records a golden or its failure and wakes callers waiting for it.
func (m *Manager) prepareTemplate(team, name string, a *ttAttempt, build func(context.Context) (teamTemplateInfo, error)) {
	t0 := time.Now()
	info, err := m.prepareOneTemplate(name, a, build)
	m.tt.mu.Lock()
	switch {
	case err == nil:
		// No create waited for it. A team template's creates clear the mark (templateFor, ensureTemplate); a first-create
		// golden's never pass there, so it keeps goldenEvictIdle from its build, as before (review of #1365).
		info.unused = a.background && !a.joined && (IsTeamTemplateName(name) || isShapedTeamTemplate(name))
		m.tt.ready[name] = info
	case errors.Is(err, ErrHostDraining) || errors.Is(err, ErrTemplateCapacity):
		a.err = err
	case errors.Is(err, errNoFirstCreate):
		// Not a failure: the template gets no first-create golden here, and is not fetched for one again.
		a.err = errNoFirstCreate
		m.tt.noFirstCreate[name] = true
	default:
		a.err = fmt.Errorf("template_failed: %v", err)
	}
	if a.err != nil && !errors.Is(a.err, errNoFirstCreate) && keepFailure(a, err) {
		if len(m.tt.failed) >= maxTeamTemplateFailures {
			for k := range m.tt.failed {
				delete(m.tt.failed, k)
				break
			}
		}
		m.tt.failed[name] = ttFailure{err: a.err, at: time.Now()}
	}
	delete(m.tt.inflight, name)
	delete(m.tt.owner, name)
	if m.tt.notify != nil {
		close(m.tt.notify)
		m.tt.notify = make(chan struct{})
	}
	m.tt.mu.Unlock()
	close(a.done)
	if team != "" && (IsTeamTemplateName(name) || isShapedTeamTemplate(name) || isFirstCreateGolden(name)) {
		m.notifyReadyChanged()
	}
	if err != nil {
		if team != "" && !isFirstCreateGolden(name) {
			m.clearPrewarmTargetIfUnready(team, name)
		}
		log.Printf("sandbox: template %s (team %q) failed after %s: %v", name, team, time.Since(t0).Round(time.Millisecond), err)
		return
	}
	// A first-create golden keeps no ready clone: it serves a team's first create only.
	if team != "" && !isFirstCreateGolden(name) {
		m.notePrewarmed(team, name)
	}
	log.Printf("sandbox: template %s (team %q) ready in %s (%d MiB disk)", name, team, time.Since(t0).Round(time.Millisecond), info.diskMiB)
	m.poke()
}

// prepareOneTemplate counts the running preparation as a new sandbox arriving, so a drain waits for it. Team
// templates take one of their slots and shaped goldens one of theirs, so a long shaped download never holds a team
// template's first create back; each still admits its boot through reserveBoot. A prepare (background) first takes
// its kind's one prepare slot, so prepares use at most one of the kind's slots and a create always has another.
func (m *Manager) prepareOneTemplate(name string, a *ttAttempt, build func(context.Context) (teamTemplateInfo, error)) (teamTemplateInfo, error) {
	shaped := strings.Contains(name, "~")
	ctx, cancel := context.WithTimeout(context.Background(), templatePrepareTimeout)
	defer cancel()
	slot, prepare := m.tt.slot, m.tt.prepareSlot
	if shaped {
		slot, prepare = m.tt.shapedSlot, m.tt.shapedPrepareSlot
	}
	m.tt.mu.Lock()
	background, held := a.background, a.slotHeld
	m.tt.mu.Unlock()
	if held {
		defer func() { <-slot }()
	} else {
		if background {
			select {
			case prepare <- struct{}{}:
				m.tt.mu.Lock()
				if a.background {
					a.started = true
					m.tt.mu.Unlock()
					defer func() { <-prepare }()
				} else {
					// A create promoted it while it took the prepare slot: it is a create's now, and gives the slot back.
					m.tt.mu.Unlock()
					<-prepare
				}
			case <-a.promote: // a create joined it: it waits for a slot as a create
			case <-ctx.Done():
				return teamTemplateInfo{}, errors.New("waited too long for another template's preparation")
			}
		}
		select {
		case slot <- struct{}{}:
			defer func() { <-slot }()
		case <-ctx.Done():
			return teamTemplateInfo{}, errors.New("waited too long for another template's preparation")
		}
	}
	admitted, ok := m.AdmitNew()
	if !ok {
		return teamTemplateInfo{}, ErrHostDraining
	}
	defer admitted()
	// Checked again now its slots are taken, just before it builds: what it saw when asked may be gone (another prepare
	// booted meanwhile). A refusal for room is not kept as the template's failure (keepFailure).
	m.tt.mu.Lock()
	speculative := a.background && !a.joined
	m.tt.mu.Unlock()
	if speculative {
		if reason := m.prepareRoomReason(name); reason != "" {
			return teamTemplateInfo{}, fmt.Errorf("%w: %w (%s)", ErrTemplateCapacity, errPrewarmNoRoom, reason)
		}
	}
	return build(ctx)
}

// teamPreparingLocked says whether team has a preparation of the kind (shaped or not) under way. The caller holds
// tt.mu.
func (m *Manager) teamPreparingLocked(team string, shaped bool) bool {
	for n, owner := range m.tt.owner {
		if team != "" && owner == team && strings.Contains(n, "~") == shaped {
			return true
		}
	}
	return false
}

// DefaultMaxTeamTemplatesPerTeam is how many of a host's team templates one team may hold, prepared or being prepared.
const DefaultMaxTeamTemplatesPerTeam = 4

func (m *Manager) maxTeamTemplatesPerTeam() int {
	if n := m.o.TeamTemplates.MaxTemplatesPerTeam; n > 0 {
		return n
	}
	return DefaultMaxTeamTemplatesPerTeam
}

func (m *Manager) templateLimitReachedLocked(shaped bool, team, name string, inUse map[string]bool) bool {
	total, _ := m.templateCountsLocked(shaped, team, inUse)
	perTeam := m.teamOwnedCountLocked(shaped, team, inUse)
	if shaped {
		if isFirstCreateGolden(name) {
			return total >= m.o.Shapes.maxGoldens()
		}
		return total >= m.o.Shapes.maxGoldens() || (team != "" && perTeam >= m.o.Shapes.maxGoldensPerTeam())
	}
	if isFirstCreateGolden(name) {
		return total >= m.maxTeamTemplates()
	}
	return total >= m.maxTeamTemplates() || perTeam >= m.maxTeamTemplatesPerTeam()
}

// teamOwnedCountLocked counts a team's own goldens (excluding shared public first-create goldens, which serve every
// team and do not count against any team's per-team template cap). Caller holds tt.mu.
func (m *Manager) teamOwnedCountLocked(shaped bool, team string, inUse map[string]bool) int {
	if team == "" {
		return 0
	}
	perTeam := 0
	count := func(name, owner string) {
		if owner == team && strings.Contains(name, "~") == shaped && !isFirstCreateGolden(name) {
			perTeam++
		}
	}
	for name, info := range m.tt.ready {
		if info.evicting {
			continue
		}
		if _, replacing := m.tt.owner[name]; shaped && !replacing && !m.countsLocked(name, info, inUse) {
			continue
		}
		count(name, info.team)
	}
	for name, owner := range m.tt.owner {
		if _, replacing := m.tt.ready[name]; !replacing {
			count(name, owner)
		}
	}
	return perTeam
}

// templateCountsLocked counts prepared and in-flight goldens in one group. A recovery-only shaped golden counts only
// while a sandbox here uses it (inUse) or a preparation is replacing it (countsLocked): it serves no new sandbox, so
// its place is free at once. Its files stay; the host never deletes a shaped golden on its own.
func (m *Manager) templateCountsLocked(shaped bool, team string, inUse map[string]bool) (total, perTeam int) {
	count := func(name, owner string) {
		if strings.Contains(name, "~") == shaped {
			total++
			if owner == team {
				perTeam++
			}
		}
	}
	for name, info := range m.tt.ready {
		if info.evicting {
			continue
		}
		if _, replacing := m.tt.owner[name]; shaped && !replacing && !m.countsLocked(name, info, inUse) {
			continue
		}
		count(name, info.team)
	}
	for name, owner := range m.tt.owner {
		if _, replacing := m.tt.ready[name]; !replacing {
			count(name, owner)
		}
	}
	return total, perTeam
}

// countsLocked says whether the prepared golden name counts toward the golden limits apart from a preparation
// replacing it: every golden but a recovery-only shaped one no sandbox here uses. The caller holds tt.mu.
func (m *Manager) countsLocked(name string, info teamTemplateInfo, inUse map[string]bool) bool {
	return !info.recoverOnly || !isShapedTemplate(name) || inUse[name]
}

func (m *Manager) maxTeamTemplates() int {
	if n := m.o.TeamTemplates.MaxTemplates; n > 0 {
		return n
	}
	return DefaultMaxTeamTemplates
}

func bootRootMiB(srcBytes, targetBytes int64) int {
	n := max(srcBytes, targetBytes)
	return int(n>>20) + 1
}

func (m *Manager) buildTeamTemplate(ctx context.Context, team, name string, src TemplateSource, size Size, makeGolden func(context.Context, string, string, string, Size) (int, error)) (teamTemplateInfo, error) {
	cfg := m.o.TeamTemplates
	// At peak: the downloaded ext4, the jail's copy, the golden's rewritten copy and two memory files.
	rootMiB := bootRootMiB(src.Bytes, cfg.RootfsTargetBytes)
	release, err := m.reserveBoot(ctx, name, size, 3*rootMiB+2*size.MemMiB+diskSlackMiB)
	if err != nil {
		return teamTemplateInfo{}, fmt.Errorf("%w: %v", ErrTemplateCapacity, err)
	}
	defer release()
	dir := filepath.Join(cfg.Dir, name)
	if err := os.RemoveAll(dir); err != nil {
		return teamTemplateInfo{}, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return teamTemplateInfo{}, err
	}
	defer os.RemoveAll(dir)
	rootfs := filepath.Join(dir, "rootfs.ext4")
	if err := m.obtainTemplateRootfs(ctx, src, rootfs); err != nil {
		return teamTemplateInfo{}, err
	}
	if err := installAgentsFn(ctx, rootfs, cfg.Agents); err != nil {
		return teamTemplateInfo{}, fmt.Errorf("install the guest agents: %w", err)
	}
	if cfg.RootfsTargetBytes > 0 {
		if _, err := expandRootfsFn(ctx, rootfs, cfg.RootfsTargetBytes); err != nil {
			return teamTemplateInfo{}, fmt.Errorf("expand the root filesystem: %w", err)
		}
	}
	disk, err := makeGolden(ctx, team, name, rootfs, size)
	if err != nil {
		return teamTemplateInfo{}, err
	}
	return teamTemplateInfo{team: team, size: size, diskMiB: disk, lastUsed: time.Now(), cacheKey: rootfsCacheKey(src)}, nil
}

// closing says whether the host takes no new sandbox (CloseNew).
func (m *Manager) closing() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.closedNew
}

// reserveBoot admits a VM of size and diskMiB through the host's admission (memory cap, disk, shared budget), as a
// create is admitted, and returns what gives it all back.
func (m *Manager) reserveBoot(ctx context.Context, name string, size Size, diskMiB int) (func(), error) {
	var physID uint64
	s := start{kind: startBoot, t: name, vcpu: size.VCPUs, mem: size.MemMiB + size.MemMiB/100 + 16, diskMiB: diskMiB, physID: &physID}
	if err := m.admitVM(ctx, s, func() {
		m.count++
		m.memUsed += s.mem
		m.vmDiskMiB += s.diskMiB
	}); err != nil {
		return nil, err
	}
	return func() {
		m.mu.Lock()
		m.count--
		m.memUsed -= s.mem
		m.vmDiskMiB -= s.diskMiB
		if physID != 0 {
			m.dropPhysPendingLocked(physID)
			physID = 0
		}
		m.memFreedLocked()
		m.freedLocked()
		m.mu.Unlock()
		m.releaseBudget(capacity.Resources{VCPUs: s.vcpu, MemMiB: s.mem, DiskMiB: s.diskMiB})
	}, nil
}

// reloadTeamTemplates serves again the team templates whose goldens are on disk from before a restart, so the
// sandboxes made from them recover (call before Recover reads the local checkpoints).
func (m *Manager) reloadTeamTemplates() {
	tm, ok := m.rt.(TeamTemplateMaker)
	if !ok || !tm.BootsTeamTemplates() {
		return
	}
	// With team templates turned off, the ones on disk still serve the recovery of the sandboxes made from them.
	off := m.o.TeamTemplates == nil
	// Downloads a stopped daemon left behind are no template: they go.
	if !off && m.o.TeamTemplates.Dir != "" {
		dir := m.o.TeamTemplates.Dir
		if entries, err := os.ReadDir(dir); err == nil {
			for _, e := range entries {
				_ = os.RemoveAll(filepath.Join(dir, e.Name()))
			}
		}
	}
	loaded := tm.LoadTeamTemplates()
	var seed []teamTemplate
	m.tt.mu.Lock()
	for _, l := range loaded {
		if m.known[l.Name] || !(IsTeamTemplateName(l.Name) || IsFirstCreateTemplateName(l.Name)) {
			continue
		}
		// The controller counts a team template at the size the host says it gives them now: one kept at another serves
		// only the recovery of the sandboxes made from it.
		recoverOnly := off || l.Size != m.o.TeamTemplates.Size
		if recoverOnly {
			log.Printf("sandbox: team template %s on disk (%d vCPUs %d MiB) is not one this host gives now; its sandboxes recover, no new one starts",
				l.Name, l.Size.VCPUs, l.Size.MemMiB)
		}
		m.tt.ready[l.Name] = teamTemplateInfo{team: l.Team, size: l.Size, diskMiB: l.DiskMiB, lastUsed: time.Now(),
			recoverOnly: recoverOnly, startHeldBack: m.firstCreateStartHeldBack(l.Team, l.Name)}
		if !recoverOnly && l.Team != "" && !isFirstCreateGolden(l.Name) {
			seed = append(seed, teamTemplate{team: l.Team, template: l.Name})
		}
	}
	m.tt.mu.Unlock()
	// Seed prewarmed ready clones after releasing m.tt.mu so notePrewarmed keeps m.mu -> m.tt.mu lock order.
	for _, k := range seed {
		m.notePrewarmed(k.team, k.template)
	}
	if len(loaded) > 0 {
		log.Printf("sandbox: %d team templates served again from disk", len(loaded))
	}
}

// fetchTemplateRootfs downloads src, checks its exact length and sha256 while it streams, and decompresses it into dst
// (sparse: runs of zeros are skipped, not written), refusing more than maxBytes. It follows no redirect.
func fetchTemplateRootfs(ctx context.Context, client *http.Client, src TemplateSource, dst string, maxBytes int64) error {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Minute}
	}
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client = &c
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src.URL, nil)
	if err != nil {
		return err
	}
	res, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("fetch the template: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("fetch the template: %s", res.Status)
	}
	h := sha256.New()
	counted := &countingReader{r: io.LimitReader(res.Body, src.Size+1)}
	body := io.TeeReader(counted, h)
	zr, err := zstd.NewReader(body, zstd.WithDecoderMaxMemory(1<<30))
	if err != nil {
		return err
	}
	defer zr.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	n, werr := copySparse(out, io.LimitReader(zr, maxBytes+1))
	if werr == nil {
		werr = out.Truncate(n)
	}
	if cerr := out.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return fmt.Errorf("decompress the template: %w", werr)
	}
	if n != maxBytes {
		return fmt.Errorf("the template's root filesystem is %d bytes, not the %d it was said to be", n, maxBytes)
	}
	// Read what is left, so the hash and the length cover the whole download.
	if _, err := io.Copy(io.Discard, body); err != nil {
		return err
	}
	if counted.n != src.Size {
		return fmt.Errorf("the template is %d bytes, not the %d it was said to be", counted.n, src.Size)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != src.SHA256 {
		return fmt.Errorf("the template's sha256 is %s, not %s", got, src.SHA256)
	}
	return nil
}

const (
	rootfsCacheDirName = ".rootfs-cache"
	rootfsCacheMaxAge  = 15 * time.Minute
	rootfsCacheMaxCap  = 6
)

// obtainTemplateRootfs places the verified, decompressed pre-boot rootfs for src at dst. On reflink-capable file
// systems (XFS), it caches verified raw images by content hash + compressed size + uncompressed bytes under
// <cfg.Dir>/.rootfs-cache so follow-up goldens of the same template (e.g. a team's own golden after a first-create
// golden) reflink in milliseconds with zero extra disk blocks instead of downloading and decompressing from S3 again.
func rootfsCacheKey(src TemplateSource) string {
	if checkTemplateSource(src) != nil {
		return ""
	}
	return fmt.Sprintf("%s-%d-%d.ext4", src.SHA256, src.Size, src.Bytes)
}

func (m *Manager) obtainTemplateRootfs(ctx context.Context, src TemplateSource, dst string) error {
	cfg := m.o.TeamTemplates
	if key := rootfsCacheKey(src); cfg.Dir != "" && key != "" {
		cacheDir := filepath.Join(cfg.Dir, rootfsCacheDirName)
		cachePath := filepath.Join(cacheDir, key)
		if tryReflinkFromCache(cachePath, dst, src.Bytes) {
			now := time.Now()
			_ = os.Chtimes(cachePath, now, now)
			return nil
		}
		if err := fetchTemplateRootfs(ctx, cfg.Client, src, dst, src.Bytes); err != nil {
			return err
		}
		storeReflinkInCache(cacheDir, cachePath, dst, min(m.maxTeamTemplates(), rootfsCacheMaxCap))
		return nil
	}
	return fetchTemplateRootfs(ctx, cfg.Client, src, dst, src.Bytes)
}

func tryReflinkFromCache(cachePath, dst string, wantBytes int64) bool {
	in, err := os.Open(cachePath)
	if err != nil {
		return false
	}
	defer in.Close()
	st, err := in.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() != wantBytes {
		return false
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|os.O_EXCL, 0o600)
	if err != nil {
		return false
	}
	if err := reflinkFile(out, in); err != nil {
		out.Close()
		os.Remove(dst)
		return false
	}
	if err := out.Close(); err != nil {
		os.Remove(dst)
		return false
	}
	return true
}

func storeReflinkInCache(cacheDir, cachePath, srcPath string, maxEntries int) {
	if maxEntries <= 0 {
		return
	}
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return
	}
	in, err := os.Open(srcPath)
	if err != nil {
		return
	}
	defer in.Close()
	var nonce [8]byte
	_, _ = rand.Read(nonce[:])
	tmpPath := cachePath + ".tmp." + hex.EncodeToString(nonce[:])
	out, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|os.O_EXCL, 0o400)
	if err != nil {
		return
	}
	if err := reflinkFile(out, in); err != nil {
		out.Close()
		os.Remove(tmpPath)
		return
	}
	if err := out.Close(); err != nil {
		os.Remove(tmpPath)
		return
	}
	if err := os.Rename(tmpPath, cachePath); err != nil {
		os.Remove(tmpPath)
		return
	}
	trimRootfsCache(cacheDir, maxEntries)
}

func trimRootfsCache(cacheDir string, maxEntries int) {
	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		return
	}
	type item struct {
		path string
		mod  time.Time
	}
	cutoff := time.Now().Add(-rootfsCacheMaxAge)
	var kept []item
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".ext4") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		p := filepath.Join(cacheDir, name)
		if info.ModTime().Before(cutoff) {
			_ = os.Remove(p)
			continue
		}
		kept = append(kept, item{path: p, mod: info.ModTime()})
	}
	if len(kept) <= maxEntries {
		return
	}
	sort.Slice(kept, func(i, j int) bool { return kept[i].mod.Before(kept[j].mod) })
	for i := 0; i < len(kept)-maxEntries; i++ {
		_ = os.Remove(kept[i].path)
	}
}

// copySparse copies r into f in 1 MiB chunks, keeping zero runs of at least minSparseHole (16 MiB, matching vm.MinHole)
// as sparse holes while writing smaller zero gaps inline so the image lands in few contiguous extents and needs no
// multi-GiB post-boot rewrite.
const (
	copySparseChunk = 1 << 20
	minSparseHole   = 16 << 20
)

var sparseZeroChunk = make([]byte, copySparseChunk)

func copySparse(f *os.File, r io.Reader) (int64, error) {
	buf := make([]byte, copySparseChunk)
	var n, zeroRun int64
	for {
		k, err := io.ReadFull(r, buf)
		if k > 0 {
			if allZero(buf[:k]) {
				zeroRun += int64(k)
			} else {
				if zeroRun > 0 {
					if zeroRun >= minSparseHole {
						if _, serr := f.Seek(zeroRun, io.SeekCurrent); serr != nil {
							return n, serr
						}
					} else {
						for rem := zeroRun; rem > 0; {
							w := min(rem, int64(len(sparseZeroChunk)))
							if _, werr := f.Write(sparseZeroChunk[:w]); werr != nil {
								return n, werr
							}
							rem -= w
						}
					}
					zeroRun = 0
				}
				if _, werr := f.Write(buf[:k]); werr != nil {
					return n, werr
				}
			}
			n += int64(k)
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			// Trailing zeros stay a hole via caller's out.Truncate(n) with zero extra extents.
			return n, nil
		}
		if err != nil {
			return n, err
		}
	}
}

func allZero(b []byte) bool {
	i := 0
	for ; i+8 <= len(b); i += 8 {
		if binary.LittleEndian.Uint64(b[i:i+8]) != 0 {
			return false
		}
	}
	for ; i < len(b); i++ {
		if b[i] != 0 {
			return false
		}
	}
	return true
}

// installAgentsFn installs the guest agents (installAgents; tests replace it).
var installAgentsFn = installAgents

// expandRootfsFn expands a template's sparse ext4 rootfs before golden boot (vm.ExpandRootfs; tests replace it).
var expandRootfsFn = vm.ExpandRootfs

// installAgents writes each host file into the template's ext4 at its path, with debugfs: the host never mounts a
// team's file system (its kernel would parse an image the team made). debugfs runs as nobody with no new privileges,
// on a file it may write and nothing else, and reads the agents from descriptors it inherits. Each agent is checked
// back by its size.
func installAgents(ctx context.Context, rootfs string, agents map[string]string) error {
	if len(agents) == 0 {
		return errors.New("no guest agents to install")
	}
	paths := make([]string, 0, len(agents))
	for inside := range agents {
		if !strings.HasPrefix(inside, "/") || strings.ContainsAny(inside, " \t\n\"'\\") || strings.Contains(inside, "..") {
			return fmt.Errorf("bad agent path %q", inside)
		}
		paths = append(paths, inside)
	}
	sort.Strings(paths)
	if os.Getuid() == 0 {
		if err := os.Chown(rootfs, 65534, 65534); err != nil {
			return err
		}
		defer os.Chown(rootfs, 0, 0)
	}
	// The image too reaches debugfs as a descriptor (fd 3): its folder is root's alone.
	img, err := os.OpenFile(rootfs, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer img.Close()
	files := []*os.File{img}
	defer func() {
		for _, f := range files {
			f.Close()
		}
	}()
	sizes := map[string]int64{}
	var script strings.Builder
	made := map[string]bool{}
	for i, inside := range paths {
		f, err := os.Open(agents[inside])
		if err != nil {
			return err
		}
		files = append(files, f)
		st, err := f.Stat()
		if err != nil {
			return err
		}
		sizes[inside] = st.Size()
		for _, d := range parents(filepath.Dir(inside)) {
			if !made[d] {
				made[d] = true
				fmt.Fprintf(&script, "mkdir %s\n", d)
			}
		}
		fmt.Fprintf(&script, "rm %s\n", inside)
		fmt.Fprintf(&script, "write /proc/self/fd/%d %s\n", 4+i, inside)
		fmt.Fprintf(&script, "sif %s mode 0100755\nsif %s uid 0\nsif %s gid 0\n", inside, inside, inside)
	}
	for _, inside := range paths {
		fmt.Fprintf(&script, "stat %s\n", inside)
	}
	cmd := exec.CommandContext(ctx, "debugfs", "-w", "-f", "-", "/proc/self/fd/3")
	if os.Getuid() == 0 {
		cmd = exec.CommandContext(ctx, "setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "--no-new-privs",
			"--", "debugfs", "-w", "-f", "-", "/proc/self/fd/3")
	}
	cmd.Stdin = strings.NewReader(script.String())
	cmd.ExtraFiles = files
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("debugfs: %v: %s", err, lastLine(string(out)))
	}
	// debugfs goes on past a failed command: each agent must show its own size in the stat at the end.
	text := string(out)
	for _, inside := range paths {
		if !strings.Contains(text, fmt.Sprintf("Size: %d", sizes[inside])) {
			return fmt.Errorf("%s did not land in the template (debugfs: %s)", inside, lastLine(text))
		}
	}
	return nil
}

// parents lists dir and its parents, outermost first ("/usr/local/bin" → /usr, /usr/local, /usr/local/bin).
func parents(dir string) []string {
	var out []string
	for d := filepath.Clean(dir); d != "/" && d != "."; d = filepath.Dir(d) {
		out = append([]string{d}, out...)
	}
	return out
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return lines[len(lines)-1]
}

// countingReader counts the bytes read through it.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	k, err := c.r.Read(p)
	c.n += int64(k)
	return k, err
}

// teamTemplatesAllowDirect says whether a create that did not come through the controller may carry a template source.
func (m *Manager) teamTemplatesAllowDirect() bool {
	return m.o.TeamTemplates != nil && m.o.TeamTemplates.AllowDirect
}

// MaxReportedTeamTemplates bounds the ready team templates a host reports in its state.
const MaxReportedTeamTemplates = 64

// ReadyTeamTemplate is a team template ready here for new sandboxes, its team, and its current ready-clone count.
type ReadyTeamTemplate struct {
	Name  string
	Team  string
	Ready int
	// StartHook says a first-create golden's template has a start command its boot held back: only a create that runs
	// it (the E2B front door's) starts from it.
	StartHook bool
}

// ReadyTeamTemplates lists the team templates ready here for new sandboxes (never one kept only for recovery), and a
// team template's goldens at a shape (u…~4c4096m), most recently used first, at most MaxReportedTeamTemplates: the
// controller tries hosts with ready clones first, then golden-ready hosts, so creates start from a ready clone.
func (m *Manager) ReadyTeamTemplates() []ReadyTeamTemplate {
	if m.tt == nil || m.o.TeamTemplates == nil {
		return nil
	}
	type entry struct {
		ReadyTeamTemplate
		at time.Time
	}
	m.tt.mu.Lock()
	out := make([]entry, 0, len(m.tt.ready))
	for name, info := range m.tt.ready {
		// The map holds shaped goldens too (shapes.go): a team template's are reported under their shaped name; a
		// configured base's (no team) are not, nor is one being evicted.
		if !info.recoverOnly && !info.evicting && info.team != "" &&
			(IsTeamTemplateName(name) || isShapedTeamTemplate(name) || isFirstCreateGolden(name)) {
			out = append(out, entry{ReadyTeamTemplate{Name: name, Team: info.team, StartHook: info.startHeldBack}, info.lastUsed})
		}
	}
	m.tt.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		if !out[i].at.Equal(out[j].at) {
			return out[i].at.After(out[j].at)
		}
		return out[i].Name < out[j].Name
	})
	if len(out) > MaxReportedTeamTemplates {
		out = out[:MaxReportedTeamTemplates]
	}
	r := make([]ReadyTeamTemplate, len(out))
	// Acquire m.mu strictly after releasing m.tt.mu to preserve the manager lock order (m.mu -> m.tt.mu).
	m.mu.Lock()
	for i, e := range out {
		e.ReadyTeamTemplate.Ready = len(m.teamReady[teamTemplate{team: e.Team, template: e.Name}])
		r[i] = e.ReadyTeamTemplate
	}
	m.mu.Unlock()
	return r
}

// PreparingTeamTemplates lists the team templates (and shaped team templates) whose golden preparation is currently in
// flight on this host, sorted deterministically by name (at most MaxReportedTeamTemplates). The controller ranks these
// hosts ahead of cold hosts so concurrent creates coalesce onto the host already preparing the golden instead of
// starting duplicate cold prepares elsewhere.
func (m *Manager) PreparingTeamTemplates() []ReadyTeamTemplate {
	if m.tt == nil || m.o.TeamTemplates == nil {
		return nil
	}
	m.tt.mu.Lock()
	out := make([]ReadyTeamTemplate, 0, len(m.tt.inflight))
	for name := range m.tt.inflight {
		team := m.tt.owner[name]
		if team != "" && (IsTeamTemplateName(name) || isShapedTeamTemplate(name) || isFirstCreateGolden(name)) {
			out = append(out, ReadyTeamTemplate{Name: name, Team: team})
		}
	}
	m.tt.mu.Unlock()
	if len(out) == 0 {
		return nil
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Team < out[j].Team
	})
	if len(out) > MaxReportedTeamTemplates {
		out = out[:MaxReportedTeamTemplates]
	}
	return out
}

// TeamTemplateSize is the size the host gives every team template's sandboxes.
func (m *Manager) TeamTemplateSize() Size {
	if m.o.TeamTemplates == nil {
		return Size{}
	}
	return m.o.TeamTemplates.Size
}

// TeamTemplateSizeName is the name of the size the host gives every team template's sandboxes.
func (m *Manager) TeamTemplateSizeName() string {
	if m.o.TeamTemplates == nil {
		return ""
	}
	return m.o.TeamTemplates.SizeName
}

// isConfiguredTemplate says whether t is one of the host's configured templates (never a team's).
func (m *Manager) isConfiguredTemplate(t string) bool { return m.known[t] }

// E2bMetaProvider is optionally implemented by runtimes that capture immutable E2B template metadata during golden boot.
type E2bMetaProvider interface {
	E2bMetaOf(team, template string) *protocol.E2bMeta
}

// E2bMetaOf returns the immutable E2B metadata captured for template's golden when available, else nil.
func (m *Manager) E2bMetaOf(team, template string) *protocol.E2bMeta {
	p, ok := m.rt.(E2bMetaProvider)
	if !ok {
		return nil
	}
	return p.E2bMetaOf(team, template)
}

// SizeOf is the size a configured or prepared template's sandboxes run at here.
func (m *Manager) SizeOf(t string) Size { return m.sizeOf(t) }
