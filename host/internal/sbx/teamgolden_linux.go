//go:build linux

package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/blink-new/blinkvm/host/internal/guestmux"
	"github.com/blink-new/blinkvm/host/internal/protocol"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

// teamGolden is a dynamic golden. An empty team allows all domains to restore it.
type teamGolden struct {
	team string
	g    *vm.Golden
}

// isSharedTeamGolden reports whether template is a single-team custom golden strictly owned by team (never a
// configured platform golden, never a cross-team first-create golden, and never another team's golden).
func (r *VMRuntime) isSharedTeamGolden(team, template string) bool {
	if team == "" || template == "" || r.Goldens[template] != nil || isFirstCreateGolden(template) {
		return false
	}
	r.tgMu.RLock()
	defer r.tgMu.RUnlock()
	t, ok := r.teamGoldens[template]
	return ok && t.team != "" && t.team == team
}

// sharedGoldenAllowed reports whether team explicitly opted into same-team jail.Link golden page-cache sharing and
// template is a single-team custom golden owned by team. Default is strictly OFF (false) for all teams.
func (r *VMRuntime) sharedGoldenAllowed(team, template string) bool {
	return len(r.SharedGoldenTeams) > 0 && r.SharedGoldenTeams[team] && r.isSharedTeamGolden(team, template)
}

// goldenFor returns a configured golden, a golden owned by the requested team, or a first-create golden (any team's
// first create may start from one, each in its own trust domain from its own copy of the files: it holds no state one
// team must not share, firstcreate.go).
func (r *VMRuntime) goldenFor(team, template string) *vm.Golden {
	if g := r.Goldens[template]; g != nil {
		return g
	}
	r.tgMu.RLock()
	defer r.tgMu.RUnlock()
	if t, ok := r.teamGoldens[template]; ok && (t.team == "" || t.team == team || isFirstCreateGolden(template)) {
		return t.g
	}
	return nil
}

// E2bMetaOf returns the immutable E2B template metadata captured when template's golden booted (nil if unavailable).
func (r *VMRuntime) E2bMetaOf(team, template string) *protocol.E2bMeta {
	g := r.goldenFor(team, template)
	if g == nil || g.E2bMeta == nil {
		return nil
	}
	cp := *g.E2bMeta
	return &cp
}

// checkpointableFor says whether template's clones load with dirty-page tracking: a configured template's setting,
// and the host's policy for team templates or shapes whose configured base was removed.
func (r *VMRuntime) checkpointableFor(template string) bool {
	if v, ok := r.Checkpointable[template]; ok {
		return v
	}
	r.tgMu.RLock()
	defer r.tgMu.RUnlock()
	t, ok := r.teamGoldens[template]
	// A sandbox made from a first-create golden or an adopted team-template checkpoint whose golden is gone (evicted)
	// keeps the host's policy for team templates.
	if !ok && (isFirstCreateGolden(template) || IsTeamTemplateName(template)) {
		return r.TeamCheckpointable
	}
	// A shaped sandbox adopted from the store, or whose shaped golden is gone, keeps its base's policy: a configured
	// base's setting, else the host's for team templates (issue 2059). Without it, a moved shaped box could never
	// checkpoint again, so it could never pause to disk, be stored or move.
	if !ok {
		if base, _, shaped := ParseShapedTemplate(template); shaped {
			if checkpointable, configured := r.Checkpointable[base]; configured {
				return checkpointable
			}
			return r.TeamCheckpointable
		}
	}
	if ok && t.team == "" {
		base, _, _ := ParseShapedTemplate(template)
		if checkpointable, configured := r.Checkpointable[base]; configured {
			return checkpointable
		}
	}
	return ok && r.TeamCheckpointable
}

// teamGoldenMeta is the record kept beside a team template's golden (teamGoldenMetaName), so a restarted daemon serves
// it again to the same team: written last, so a golden without it is a boot that never finished.
type teamGoldenMeta struct {
	Team        string            `json:"team"`
	VCPUs       int               `json:"vcpus"`
	MemMiB      int               `json:"memMiB"`
	BaseVersion string            `json:"baseVersion,omitempty"`
	E2bMeta     *protocol.E2bMeta `json:"e2bMeta,omitempty"`
}

const teamGoldenMetaName = "team-template.json"

func (r *VMRuntime) teamGoldensDir() string { return filepath.Join(r.WorkRoot, "team-goldens") }

// BootsTeamTemplates says the runtime boots team templates: on a jailed host with a kernel, where each one boots in
// its team's own trust domain with its network closed (TeamTemplateMaker). A host of one trust domain boots none: its
// golden would start on an open network before the create's egress policy applies.
func (r *VMRuntime) BootsTeamTemplates() bool { return r.Isolation != nil && r.Kernel != "" }

// MakeTeamTemplate boots a team template's golden from rootfs in the team's own trust domain, with no network, then
// keeps it on disk with its team and serves it to that team (TeamTemplateMaker).
func (r *VMRuntime) MakeTeamTemplate(ctx context.Context, team, name, rootfs string, size Size) (int, error) {
	if !IsTeamTemplateName(name) && !IsFirstCreateTemplateName(name) {
		return 0, ErrUnknownTemplate
	}
	return r.makeTeamGolden(ctx, team, name, rootfs, filepath.Join(r.teamGoldensDir(), name), size)
}

func (r *VMRuntime) makeTeamGolden(ctx context.Context, team, name, rootfs, dir string, size Size) (int, error) {
	if !r.BootsTeamTemplates() {
		return 0, errors.New("this runtime boots no team templates")
	}
	if err := r.Isolation.checkTeam(team); err != nil {
		return 0, err
	}
	o := vm.GoldenOptions{
		Kernel: r.Kernel, BaseRootfs: rootfs, Dir: dir,
		VCPUs: size.VCPUs, MemMiB: size.MemMiB, Timeout: 3 * time.Minute, Init: "/sbin/odr-init",
		FreePageReporting: r.FreePageReporting, AgentPort: guestmux.Port, VolumeSlots: r.VolumeSlots,
		SharedGolden: team != "" && !isFirstCreateGolden(name) && len(r.SharedGoldenTeams) > 0 && r.SharedGoldenTeams[team],
	}
	g, t, err := r.Isolation.Host.MakeTeamGolden(ctx, vm.SandboxDomain(team), o)
	if err != nil {
		_ = os.RemoveAll(o.Dir)
		return 0, err
	}
	disk, err := r.persistTemplateGolden(team, name, g, t)
	if err != nil {
		return 0, err
	}
	if team != "" && !isFirstCreateGolden(name) && g.ProbePort > 0 {
		// Record first-request working-set.list asynchronously off the golden-creation path so even the first
		// ready clone of a warm-port/warm-URL template pre-populates EPT via KVM_PRE_FAULT_MEMORY.
		go func(tm, nm string, gd *vm.Golden) {
			if r.goldenFor(tm, nm) != gd {
				return
			}
			pctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if err := r.Isolation.Host.ProbeTeamGoldenWorkingSet(pctx, vm.SandboxDomain(tm), gd, r.WorkRoot); err != nil {
				log.Printf("sandbox: golden %s working-set probe skipped: %v", nm, err)
				return
			}
			if r.goldenFor(tm, nm) == gd {
				if gen := gd.WorkingSetGen(); gen > 0 {
					r.notifyWorkingSetReady(tm, nm, gen)
				}
			}
		}(team, name, g)
	}
	return disk, nil
}

func (r *VMRuntime) persistTemplateGolden(team, name string, g *vm.Golden, t map[string]time.Duration) (int, error) {
	disk, err := r.sealTemplateGolden(g, team, name, "")
	if err != nil {
		_ = os.RemoveAll(g.Dir)
		return 0, err
	}
	r.registerTemplateGolden(team, name, g)
	log.Printf("sandbox: template %s golden %s", name, timings(t))
	return disk, nil
}

// sealTemplateGolden writes the golden's record and reports its disk as admission counts it (diskChargeMiB).
func (r *VMRuntime) sealTemplateGolden(g *vm.Golden, team, name, baseVersion string) (int, error) {
	if err := syncDirFiles(g.Dir); err != nil {
		return 0, err
	}
	disk, err := r.diskChargeMiB(g.RootfsPath(), r.goldenCheckpointable(team, name))
	if err != nil {
		return 0, err
	}
	meta := teamGoldenMeta{Team: team, VCPUs: g.VCPUs, MemMiB: g.MemMiB, BaseVersion: baseVersion, E2bMeta: g.E2bMeta}
	if err := writeTeamGoldenMeta(g.Dir, meta); err != nil {
		return 0, err
	}
	return disk, nil
}

// DeleteTeamTemplate stops serving a team template's golden (at the host's size or at a shape of its own) and deletes
// it from disk (TeamTemplateEvicter): an unused one the manager evicts to make room for another. Configured bases (even
// shaped ones like default~4c4096m) are never deleted. A clone already made from it keeps what it mapped.
func (r *VMRuntime) DeleteTeamTemplate(name string) error {
	var dir string
	switch {
	case IsTeamTemplateName(name) || IsFirstCreateTemplateName(name):
		dir = filepath.Join(r.teamGoldensDir(), name)
	case isShapedTeamTemplate(name):
		dir = filepath.Join(r.shapedGoldensDir(), name)
	default:
		return ErrUnknownTemplate
	}
	r.tgMu.Lock()
	if prev, ok := r.teamGoldens[name]; ok && prev.g != nil {
		prev.g.Retire()
	}
	delete(r.teamGoldens, name)
	r.tgMu.Unlock()
	return os.RemoveAll(dir)
}

func (r *VMRuntime) registerTemplateGolden(team, name string, g *vm.Golden) {
	g.InitWake()
	r.tgMu.Lock()
	defer r.tgMu.Unlock()
	if r.teamGoldens == nil {
		r.teamGoldens = map[string]teamGolden{}
	}
	r.teamGoldens[name] = teamGolden{team: team, g: g}
}

func writeTeamGoldenMeta(dir string, meta teamGoldenMeta) error {
	b, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, teamGoldenMetaName+".tmp")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, filepath.Join(dir, teamGoldenMetaName))
	}
	if err == nil {
		err = syncPath(dir)
	}
	if err == nil {
		err = syncPath(filepath.Dir(dir))
	}
	if err == nil { // the work root's entry for the goldens directory, made with the first golden
		err = syncPath(filepath.Dir(filepath.Dir(dir)))
	}
	return err
}

// syncDirFiles flushes every regular file in dir, and dir itself, to disk.
func syncDirFiles(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.Type().IsRegular() {
			if err := syncPath(filepath.Join(dir, e.Name())); err != nil {
				return err
			}
		}
	}
	return syncPath(dir)
}

func syncPath(p string) error {
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// LoadTeamTemplates serves again the team goldens kept on disk (TeamTemplateMaker), and removes each directory there
// that is not a finished golden of a team this host may serve.
func (r *VMRuntime) LoadTeamTemplates() []LoadedTeamTemplate {
	if !r.BootsTeamTemplates() {
		return nil
	}
	return r.loadTemplateGoldens(r.teamGoldensDir(), false)
}

func (r *VMRuntime) loadTemplateGoldens(root string, shaped bool) []LoadedTeamTemplate {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var out []LoadedTeamTemplate
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		dir := filepath.Join(root, e.Name())
		l, err := r.loadTemplateGolden(dir, e.Name(), shaped)
		if err != nil {
			// A complete shaped golden is never deleted for a refusal (its team not allowed now, no jail, metadata that
			// does not match): a checkpoint may still need it, and it loads again once the refusal is lifted. Only
			// what was never a golden goes: a name no shape has (a boot's scratch) or a boot that never wrote the
			// metadata it writes last, which only a clean not-exist proves; any other lookup error keeps it.
			if shaped && isShapedTemplate(e.Name()) && !metaMissing(filepath.Join(dir, teamGoldenMetaName)) {
				log.Printf("sandbox: shaped template %s on disk is not served (%v); kept for the checkpoints that may need it", e.Name(), err)
				continue
			}
			log.Printf("sandbox: template %s on disk is not served (%v); removing it", e.Name(), err)
			_ = os.RemoveAll(dir)
			continue
		}
		out = append(out, l)
	}
	return out
}

// goldenMetaLstat looks up a golden's metadata (tests make it fail).
var goldenMetaLstat = os.Lstat

// metaMissing says a golden's metadata is known to be absent: its lookup said it does not exist, not some other error.
func metaMissing(path string) bool {
	_, err := goldenMetaLstat(path)
	return errors.Is(err, fs.ErrNotExist)
}

func (r *VMRuntime) loadTemplateGolden(dir, name string, shaped bool) (LoadedTeamTemplate, error) {
	if !shaped && !IsTeamTemplateName(name) && !IsFirstCreateTemplateName(name) {
		return LoadedTeamTemplate{}, ErrUnknownTemplate
	}
	b, err := os.ReadFile(filepath.Join(dir, teamGoldenMetaName))
	if err != nil {
		return LoadedTeamTemplate{}, err
	}
	var meta teamGoldenMeta
	if err := json.Unmarshal(b, &meta); err != nil {
		return LoadedTeamTemplate{}, err
	}
	size := Size{VCPUs: meta.VCPUs, MemMiB: meta.MemMiB}
	if shaped {
		base, want, ok := ParseShapedTemplate(name)
		if !ok || want != size || (meta.Team != "" && !IsTeamTemplateName(base) && !IsFirstCreateTemplateName(base)) {
			return LoadedTeamTemplate{}, fmt.Errorf("invalid shaped golden name or metadata for %q", name)
		}
	} else if size.VCPUs <= 0 || size.MemMiB <= 0 || meta.Team == "" {
		return LoadedTeamTemplate{}, fmt.Errorf("invalid team or size for %q", name)
	}
	if meta.Team != "" {
		if r.Isolation == nil {
			return LoadedTeamTemplate{}, errors.New("no jail for the team golden")
		}
		if err := r.Isolation.checkTeam(meta.Team); err != nil {
			return LoadedTeamTemplate{}, err
		}
	}
	g := &vm.Golden{Dir: dir, VCPUs: meta.VCPUs, MemMiB: meta.MemMiB, E2bMeta: meta.E2bMeta}
	if _, _, err := g.Footprint(); err != nil { // its disk, memory and state are all there
		return LoadedTeamTemplate{}, err
	}
	disk, err := r.diskChargeMiB(g.RootfsPath(), r.goldenCheckpointable(meta.Team, name))
	if err != nil {
		return LoadedTeamTemplate{}, err
	}
	r.registerTemplateGolden(meta.Team, name, g)
	if meta.Team != "" && !isFirstCreateGolden(name) && r.Isolation != nil && r.Isolation.Host != nil {
		if r.sharedGoldenAllowed(meta.Team, name) {
			if err := r.Isolation.Host.PrepareTeamGoldenFiles(vm.SandboxDomain(meta.Team), dir, g); err != nil {
				log.Printf("sandbox: prepare shared team golden %s on load (falling back to private copy): %v", name, err)
			} else {
				// Serialized host-wide via warmGoldenSem and rate-capped at 64 MiB/s inside WarmGoldenMem.
				go func(gd *vm.Golden) {
					wctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
					defer cancel()
					_, _ = vm.WarmGoldenMem(wctx, gd, vm.DefaultGoldenWarmMaxBytes)
				}(g)
			}
		} else if err := r.Isolation.Host.EnsureGoldenZeroRuns(dir); err != nil {
			log.Printf("sandbox: ensure zero-runs for team golden %s on load: %v", name, err)
		}
	}
	return LoadedTeamTemplate{Team: meta.Team, Name: name, Size: size, DiskMiB: disk, BaseVersion: meta.BaseVersion}, nil
}

func timings(t map[string]time.Duration) string {
	keys := make([]string, 0, len(t))
	for k := range t {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+t[k].Round(100*time.Microsecond).String())
	}
	return strings.Join(parts, " ")
}
