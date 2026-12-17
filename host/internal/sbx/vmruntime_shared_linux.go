//go:build linux

package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

// DiskQuota shares a jailed host's data-disk quota budget between runner VMs and sandboxes (pool.DiskBudget satisfies it).
type DiskQuota interface {
	Take(quota int64) bool
	Give(quota int64)
	Admit(need int64) error
	Left() int64
}

const defaultJailedDiskHeadroom = 2 << 30

// SharedIsolation routes every sandbox launch, checkpoint, wake and recovery through vm.SharedHost inside the calling
// team's dedicated sandbox trust domain (vm.SandboxDomain(team), distinct from CI GitHub account ids; issue 456).
type SharedIsolation struct {
	Host         *vm.SharedHost
	Disk         DiskQuota
	DiskHeadroom int64
	AllowedTeams []string
}

func (s *SharedIsolation) headroom() int64 {
	if s.DiskHeadroom > 0 {
		return s.DiskHeadroom
	}
	return defaultJailedDiskHeadroom
}

func (s *SharedIsolation) checkTeam(team string) error {
	if !isSandboxTeam(team) {
		return fmt.Errorf("%w: %q", ErrBadTeam, team)
	}
	if len(s.AllowedTeams) == 0 {
		return nil
	}
	for _, a := range s.AllowedTeams {
		if a == team {
			return nil
		}
	}
	return fmt.Errorf("%w: %q", ErrTeamNotAllowed, team)
}

// Shared reports whether this runtime jails every sandbox inside its team's trust domain.
func (r *VMRuntime) Shared() bool { return r.Isolation != nil }

// RestoreFor restores a paused clone bound to team's sandbox trust domain on a jailed host, or falls back to unjailed
// restore when Isolation is nil. User-facing creates (both fresh=true and ready-pool misses with fresh=false) keep
// DeferCreateBurst=false so the VM receives its 2 s SnapshotIO burst immediately on Activate.
func (r *VMRuntime) RestoreFor(ctx context.Context, team, template, id string, fresh bool) (Clone, error) {
	if r.Isolation == nil {
		return r.restore(ctx, template, id, !fresh || r.FreshPrepopulate)
	}
	return r.restoreShared(ctx, team, template, id, fresh, false)
}

// RestoreReadyFor restores a paused ready-pool refill clone bound to team's sandbox trust domain, deferring its
// SnapshotIO create-burst window until WarmReadyMem arms it after the refill Pause so the user's claim Resume (never
// the refill Activate) receives the burst.
func (r *VMRuntime) RestoreReadyFor(ctx context.Context, team, template, id string) (Clone, error) {
	if r.Isolation == nil {
		return r.restore(ctx, template, id, true)
	}
	return r.restoreShared(ctx, team, template, id, false, true)
}

// RestoreUnclaimed restores a paused, unclaimed clone of a public template (built-in or f<32hex> first-create golden)
// in ephemeral per-slot isolation (closed netns odrs<slot>, ephemeral cgroup d<950000+slot>, DenyAllPorts, no team
// state). Refuses team-private templates (u<32hex>) and fails closed when Isolation is nil.
func (r *VMRuntime) RestoreUnclaimed(ctx context.Context, template, id string) (Clone, error) {
	if r.Isolation == nil || r.Isolation.Host == nil {
		return nil, errors.New("public ready pool requires shared isolation")
	}
	if template == "" || IsTeamTemplateName(template) || isShapedTeamTemplate(template) {
		return nil, fmt.Errorf("refusing unclaimed restore of non-public template %q", template)
	}
	g := r.goldenFor("", template)
	if g == nil {
		return nil, ErrUnknownTemplate
	}
	checkpointable := r.checkpointableFor(template)
	gone := func(err error) error {
		if isFirstCreateGolden(template) && r.goldenFor("", template) == nil {
			return fmt.Errorf("%w: %v", ErrUnknownTemplate, err)
		}
		return err
	}
	disk, err := r.takeSharedDisk(g, g.MemMiB, checkpointable, id)
	if err != nil {
		return nil, gone(err)
	}
	in, err := r.Isolation.Host.LaunchUnclaimed(ctx, vm.LaunchOptions{
		ID: id, Golden: g, WorkRoot: r.WorkRoot, Paused: true,
		MemMiB: g.MemMiB, VCPUs: g.VCPUs, DiskQuota: disk.quota(), Checkpointable: checkpointable,
		DeferCreateBurst: true,
		// Tie disk.give to VMM exit (<-Gone) if LaunchUnclaimed fails after starting a lingering VMM.
		OnRelease: func() {
			r.disks.remove(disk)
			disk.give()
		},
	})
	if err != nil {
		return nil, gone(err)
	}
	give := r.trackSharedDisk(disk, in)
	return &vmClone{
		in: in, release: func(*netslot.Slot) { give() }, rt: r, id: id, team: "", template: template,
		disk: disk, checkpointable: checkpointable, preferAgent: r.preferAgentFor(template), unclaimed: true,
	}, nil
}

// BindCloneTeam irreversibly binds an unclaimed public ready clone to team and finalID before Resume.
// Fails closed if already claimed, already bound, destroyed, or if team is disallowed.
func (r *VMRuntime) BindCloneTeam(c Clone, team, finalID string) error {
	if r.Isolation == nil || r.Isolation.Host == nil {
		return errors.New("public ready pool requires shared isolation")
	}
	if err := r.Isolation.checkTeam(team); err != nil {
		return err
	}
	if finalID == "" {
		return errors.New("bind clone team requires non-empty sandbox ID")
	}
	vc, ok := c.(*vmClone)
	if !ok {
		return errors.New("bind clone team requires a vmClone")
	}
	vc.mmu.Lock()
	if !vc.unclaimed || vc.team != "" {
		vc.mmu.Unlock()
		return fmt.Errorf("clone %s is already bound or not unclaimed", vc.id)
	}
	in := vc.in
	vc.unclaimed = false // one-way latch: even on BindTeam failure this clone can never be bound again
	vc.mmu.Unlock()
	if in == nil {
		return vm.ErrDestroyed
	}
	if err := r.Isolation.Host.BindTeam(in, vm.SandboxDomain(team), finalID); err != nil {
		return err
	}
	vc.mmu.Lock()
	vc.team = team
	vc.id = finalID
	vc.mmu.Unlock()
	return nil
}

func (r *VMRuntime) restoreShared(ctx context.Context, team, template, id string, fresh, deferCreateBurst bool) (Clone, error) {
	if err := r.Isolation.checkTeam(team); err != nil {
		return nil, err
	}
	g := r.goldenFor(team, template)
	if g == nil {
		return nil, ErrUnknownTemplate
	}
	isTeamGolden := r.isSharedTeamGolden(team, template)
	linkGolden := r.sharedGoldenAllowed(team, template)
	domain := vm.SandboxDomain(team)
	if isTeamGolden && r.Isolation.Host != nil {
		if gid, derr := r.Isolation.Host.Domain(domain); derr == nil {
			g.SetDomainGID(gid)
		}
	}
	if fresh && linkGolden {
		// Opt-in single-tenant shared golden: stream any cold pages into clean host page cache (serialized
		// host-wide, rate-capped at 64 MiB/s, and guarded by the 2 GiB MemAvailable floor).
		go func(gd *vm.Golden) {
			wctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			_, _ = vm.WarmGoldenMem(wctx, gd, vm.DefaultGoldenWarmMaxBytes)
		}(g)
	}
	checkpointable := r.checkpointableFor(template)
	// A first-create golden evicted while its restore places its files is gone, not a failed restore: the create
	// falls back to the team's own golden (firstcreate.go).
	gone := func(err error) error {
		if isFirstCreateGolden(template) && r.goldenFor(team, template) == nil {
			return fmt.Errorf("%w: %v", ErrUnknownTemplate, err)
		}
		return err
	}
	disk, err := r.takeSharedDisk(g, g.MemMiB, checkpointable, id)
	if err != nil {
		return nil, gone(err)
	}
	in, err := r.Isolation.Host.Launch(ctx, vm.LaunchOptions{
		ID: id, Team: domain, Golden: g, WorkRoot: r.WorkRoot, Paused: true,
		MemMiB: g.MemMiB, VCPUs: g.VCPUs, DiskQuota: disk.quota(), Checkpointable: checkpointable,
		LinkGolden: linkGolden, CreateBurst: isTeamGolden && !linkGolden, DeferCreateBurst: deferCreateBurst,
		NoPrepopulate: fresh && !r.FreshPrepopulate,
	})
	if err != nil {
		disk.give()
		return nil, gone(err)
	}
	give := r.trackSharedDisk(disk, in)
	return &vmClone{
		in: in, release: func(*netslot.Slot) { give() }, rt: r, id: id, team: team, template: template,
		disk: disk, checkpointable: checkpointable, preferAgent: r.preferAgentFor(template),
	}, nil
}

// ShapeQuotaMiB bounds a shaped create by the jail's disk quota (Manager.shapeRoomLocked), in the same form as
// shapeDiskMiB: a prepared shape of root disk B MiB (its apparent size, baseDiskMiB) and guest memory M MiB fits the
// quota left when B+M is at most this. takeSharedDisk asks for need(A) of sharedDisk, at most 2*B + 3*M + state +
// headroom for a checkpointable VM (two checkpoint memory copies and one active checkpoint disk copy, k=1) or B+M+state+headroom.
// ShapeQuotaMiB conservatively keeps k=3 on M and B so shaped admission never over-admits; the state file is counted
// at a checkpoint's slack (64 MiB). Admission never frees quota to make room, so nothing is added back. ok is false on a host without a jail quota.
func (r *VMRuntime) ShapeQuotaMiB() (int, bool) {
	if r.Isolation == nil || r.Isolation.Disk == nil {
		return 0, false
	}
	k := int64(1)
	if r.TeamCheckpointable {
		k = 3
	}
	for _, on := range r.Checkpointable {
		if on {
			k = 3
		}
	}
	room := r.Isolation.Disk.Left()>>20 - r.Isolation.headroom()>>20 - diskSlackMiB
	return int(max(0, room) / k), true
}

// noDiskBudget is a jailed host without a disk budget: quotas cap each VM, nothing is shared out.
type noDiskBudget struct{}

func (noDiskBudget) Take(int64) bool { return true }
func (noDiskBudget) Give(int64)      {}

// takeSharedDisk charges a jailed VM restored from src (a golden or a checkpoint) to the host's disk budget: need(A) of
// sharedDisk. The VM's own files count at their apparent sizes (its disk at the most its guest can write), so the
// guest can never write into its checkpoints' room; that room, two copies of its memory and of its disk as it holds
// A now (its allocated blocks; a template's disk is mostly holes), grows with A. The charge is the VM's jail quota;
// trackSharedDisk attaches it to the VM.
func (r *VMRuntime) takeSharedDisk(src *vm.Golden, memMiB int, checkpointable bool, id string) (*sharedDisk, error) {
	most, _, err := src.Footprint()
	if err != nil {
		return nil, err
	}
	a, err := allocatedBytes(src.RootfsPath())
	if err != nil {
		return nil, err
	}
	headroom := r.Isolation.headroom()
	d := &sharedDisk{k: 0, fixed: most + headroom, headroom: headroom, id: id, budget: noDiskBudget{}}
	if checkpointable {
		// Room for two checkpoint memory copies (the pinned in-jail runningLocal memSource plus the new checkpoint)
		// and one active checkpoint disk copy (k=1): runningLocal's rootfs.ext4 is unlinked right after KeepLocal
		// publishes it outside the jail (DropDisk), so the jail never holds two checkpoint disk copies at once.
		d.k = 1
		d.fixed += 2 * int64(memMiB) << 20
	}
	quota := d.need(a)
	if r.Isolation.Disk != nil {
		d.budget = r.Isolation.Disk
		if !r.Isolation.Disk.Take(quota) {
			return nil, fmt.Errorf("%w (%d GiB of quota left, %d GiB needed)", ErrDiskFull, r.Isolation.Disk.Left()>>30, quota>>30)
		}
	}
	d.taken = quota
	return d, nil
}

// trackSharedDisk measures the launched VM's disk from now on (GrowDisks) and returns what gives its charge back.
func (r *VMRuntime) trackSharedDisk(d *sharedDisk, in *vm.Instance) func() {
	d.attach(func() (int64, error) { return allocatedBytes(in.DiskPath()) }, func(q int64) error {
		if err := in.RaiseDiskQuota(q); err != nil {
			if errors.Is(err, vm.ErrDestroyed) {
				return errDiskVMGone
			}
			if errors.Is(err, vm.ErrBusy) {
				return errDiskVMBusy
			}
			return err
		}
		return nil
	})
	r.disks.add(d)
	return func() {
		r.disks.remove(d)
		d.give()
	}
}

// RecoverFor binds a recovered local sandbox record strictly to an adopted kept checkpoint owned by team's sandbox
// trust domain, honoring AllowedTeams and r.Checkpointable.
func (r *VMRuntime) RecoverFor(team, dir string) (Clone, error) {
	if r.Isolation == nil {
		return r.Recover(dir)
	}
	if err := r.Isolation.checkTeam(team); err != nil {
		return nil, err
	}
	meta, jailed, err := ReadJailedMeta(dir)
	if err != nil {
		return nil, err
	}
	if !jailed {
		return nil, errors.New("refusing to load an unjailed checkpoint on a jailed host")
	}
	if meta.Team != team {
		return nil, fmt.Errorf("checkpoint metadata belongs to team %q, not %q", meta.Team, team)
	}
	rec, hasRec := anyRecordOf(dir)
	tmpl := meta.Template
	if tmpl == "" && hasRec {
		tmpl = rec.Template
	}
	domain := vm.SandboxDomain(team)
	var best *vm.KeptCheckpoint
	for _, k := range r.Isolation.Host.KeptFor(domain) {
		if k.Team != domain || k.VM != meta.VM || k.Name != meta.Name {
			continue
		}
		if meta.Entry != "" && k.Key != meta.Entry {
			continue
		}
		if best == nil || k.Gen > best.Gen {
			cp := k
			best = &cp
		}
	}
	if best == nil {
		return nil, fmt.Errorf("no kept checkpoint %s/%s adopted for team %s", meta.VM, meta.Name, team)
	}
	loc := best.Local
	return &vmClone{
		rt: r, id: filepath.Base(dir), team: team, template: tmpl, checkpointable: r.checkpointableFor(tmpl),
		local: &loc, metaDir: dir, hadAgent: hasRec && rec.HadAgent,
		preferAgent:     tmpl != "" && r.preferAgentFor(tmpl),
		expectedVolumes: append([]vm.CheckpointVolumeMeta(nil), rec.Volumes...),
	}, nil
}

// ImportStored makes a checkpoint fetched from the store (dir, under the local root, holding its files and its record)
// a jailed one: its files become a kept checkpoint of sandbox id in team's trust domain (SharedHost.ImportKept), readable
// by that domain only, and dir keeps its record files and a local.json naming the kept checkpoint, as toLocalShared
// leaves a sandbox moved to local. RecoverFor then serves it. A dir that has a jailed local.json is done already. The
// shape it keeps is the template's as the team sees it (goldenFor: a configured template, or the team's own). undo
// removes the kept checkpoint again, for an adoption that fails before the sandbox is served; on an error nothing is
// kept.
func (r *VMRuntime) ImportStored(team, id, dir string) (undo func() error, err error) {
	if r.Isolation == nil || r.Isolation.Host == nil {
		return nil, nil
	}
	if err := r.Isolation.checkTeam(team); err != nil {
		return nil, err
	}
	if _, jailed, err := ReadJailedMeta(dir); err == nil && jailed {
		return nil, nil
	}
	rec, ok := anyRecordOf(dir)
	if !ok {
		return nil, errors.New("the fetched checkpoint has no record")
	}
	if rec.ID != id || rec.Team != team {
		return nil, fmt.Errorf("the fetched checkpoint's record names %s of %s", rec.ID, rec.Team)
	}
	if err := storedImportRefused(rec.Template, r.Goldens[rec.Template] != nil); err != nil {
		return nil, err
	}
	isTeamTpl := IsTeamTemplateName(rec.Template) && r.Goldens[rec.Template] == nil
	var shape Size
	if g := r.goldenFor(team, rec.Template); g != nil {
		shape = Size{VCPUs: g.VCPUs, MemMiB: g.MemMiB}
		if isTeamTpl && recordShape(rec) != shape {
			return nil, fmt.Errorf("checkpoint_shape_mismatch: team template %q checkpoint shape %+v does not match host golden %+v",
				rec.Template, recordShape(rec), shape)
		}
	} else if isTeamTpl && r.TeamTemplateSize != (Size{}) && recordShape(rec) == r.TeamTemplateSize {
		shape = r.TeamTemplateSize
	} else if _, size, ok := ParseShapedTemplate(rec.Template); ok && (recordShape(rec) == size || recordShape(rec) == (Size{})) {
		// A shaped template's checkpoint runs at the shape its name gives, without the shaped golden: AdoptLocal has
		// checked that this host serves its base at that shape (shapedAdoptable, issue 2059).
		shape = size
	} else {
		return nil, fmt.Errorf("template %q is not served to team %s on this host", rec.Template, team)
	}
	// The kept checkpoint takes this golden's shape: one taken with other memory is refused, never stamped with it.
	if err := checkpointShapeFits(dir, rec, shape); err != nil {
		return nil, err
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var files []string
	for _, e := range ents {
		if e.Type().IsRegular() && !jailedMetaFile(e.Name()) {
			files = append(files, e.Name())
		}
	}
	name := fmt.Sprintf("s-%d", time.Now().UnixNano())
	// MoveImportKept renames the freshly pulled files in place on the same filesystem so the hot Linux page cache
	// written by fastPull survives into d<gid>/<entry>/mem and WakePaused's hard-linked image/base.mem.
	k, err := r.Isolation.Host.MoveImportKept(vm.SandboxDomain(team), id, name, dir, files, shape.VCPUs, shape.MemMiB)
	if err != nil {
		return nil, err
	}
	undo = k.Local.Remove
	fail := func(err error) (func() error, error) {
		_ = os.Remove(filepath.Join(dir, "local.json"))
		if uerr := undo(); uerr != nil {
			return nil, errors.Join(err, fmt.Errorf("its kept checkpoint could not be removed: %w", uerr))
		}
		return nil, err
	}
	lb, _ := json.Marshal(JailedMeta{
		Jailed: true, Team: team, VM: id, Name: name, Entry: k.Key, Template: rec.Template,
		VCPUs: shape.VCPUs, MemMiB: shape.MemMiB,
	})
	if err := writeSynced(filepath.Join(dir, "local.json"), lb); err != nil {
		return fail(err)
	}
	// The files are the domain's now: the copies under the local root, which any team's daemon path could read, go.
	for _, f := range files {
		if err := os.Remove(filepath.Join(dir, f)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fail(err)
		}
	}
	if err := syncDir(dir); err != nil {
		return fail(err)
	}
	return undo, nil
}

// StoreSource is, for a jailed clone, the kept folder holding the files of its checkpoint of record (the newest it
// wrote while running, or the one it holds) and that checkpoint's record folder under the local root.
func (c *vmClone) StoreSource() (kept, meta string) {
	if c.team == "" {
		return "", ""
	}
	if c.ofRecord != "" && c.ofRecordLocal != nil {
		return c.ofRecordLocal.Path(), c.ofRecord
	}
	if c.local != nil && c.metaDir != "" {
		return c.local.Path(), c.metaDir
	}
	return "", ""
}

// RemoveJailedCheckpoints deletes every adopted kept checkpoint belonging to sandbox id inside team's sandbox trust
// domain (or across all sandbox-prefixed domains when team is empty). CI runner domains are never touched.
func (r *VMRuntime) RemoveJailedCheckpoints(team, id string) error {
	if r.Isolation == nil || r.Isolation.Host == nil || id == "" {
		return nil
	}
	var list []vm.KeptCheckpoint
	if team != "" {
		list = r.Isolation.Host.KeptFor(vm.SandboxDomain(team))
	} else {
		list = r.Isolation.Host.Kept()
	}
	var err error
	removed := false
	for _, k := range list {
		if !strings.HasPrefix(k.Team, vm.SandboxDomainPrefix) || k.VM != id {
			continue
		}
		if rerr := k.Local.Remove(); rerr != nil {
			err = errors.Join(err, rerr)
		} else {
			removed = true
		}
	}
	if removed {
		r.Isolation.Host.PruneKept()
	}
	return err
}

// SweepOrphanedJailedCheckpoints removes adopted sandbox-domain kept checkpoints that no surviving directory (live,
// in-progress move, or quarantined) under the sandbox local root still references. CI runner domains are skipped.
func (r *VMRuntime) SweepOrphanedJailedCheckpoints(referenced func(team, vmID, name, entry string) bool) {
	if r.Isolation == nil || r.Isolation.Host == nil {
		return
	}
	removed := false
	for _, k := range r.Isolation.Host.Kept() {
		team, ok := strings.CutPrefix(k.Team, vm.SandboxDomainPrefix)
		if !ok {
			continue
		}
		if referenced(team, k.VM, k.Name, k.Key) {
			continue
		}
		if err := k.Local.Remove(); err != nil {
			log.Printf("error: removing orphaned jailed checkpoint %s/%s (%s) for team %s: %v", k.VM, k.Name, k.Key, team, err)
		} else {
			removed = true
		}
	}
	if removed {
		r.Isolation.Host.PruneKept()
	}
}

// Team returns the sandbox team account id this clone is jailed under ("" when unjailed).
func (c *vmClone) Team() string { return c.team }

// SetID updates the clone's ID and SharedHost slot-owner VM label when a pre-warmed ready clone is assigned to a sandbox.
func (c *vmClone) SetID(id string) {
	if id == "" {
		return
	}
	c.id = id
	if in := c.instance(); in != nil {
		in.SetID(id)
		if c.team != "" && c.rt != nil && c.rt.Isolation != nil && c.rt.Isolation.Host != nil && in.Slot != nil {
			c.rt.Isolation.Host.SetOwnerVM(in.Slot.Index, id)
		}
	}
}

func (c *vmClone) localDir() string {
	if c.metaDir != "" {
		return c.metaDir
	}
	if c.local != nil {
		return c.local.Dir
	}
	return ""
}

type staleDomainLocal struct {
	local   *vm.Local
	metaDir string
	byDir   string
	synced  bool
}

func (c *vmClone) pruneHostKept() {
	if c.rt != nil && c.rt.Isolation != nil && c.rt.Isolation.Host != nil {
		c.rt.Isolation.Host.PruneKept()
	}
}

func (c *vmClone) retireDomainLocal(l *vm.Local) {
	if l == nil {
		return
	}
	if err := l.Remove(); err != nil {
		c.staleLocals = append(c.staleLocals, staleDomainLocal{local: l, synced: true})
		return
	}
	c.pruneHostKept()
}

func (c *vmClone) retainDomainLocal(l *vm.Local, metaDir, byDir string, synced bool) {
	if l == nil {
		return
	}
	c.staleLocals = append(c.staleLocals, staleDomainLocal{local: l, metaDir: metaDir, byDir: byDir, synced: synced})
}

func (c *vmClone) drainStaleLocals(force bool) error {
	if len(c.staleLocals) == 0 {
		return nil
	}
	var err error
	var keep []staleDomainLocal
	removed := false
	for _, st := range c.staleLocals {
		if !force {
			if !st.synced {
				if syncDir(c.rt.LocalRoot()) != nil {
					keep = append(keep, st)
					continue
				}
				st.synced = true
			}
			if st.metaDir != "" {
				if _, serr := os.Lstat(st.metaDir); !errors.Is(serr, os.ErrNotExist) {
					if st.byDir == "" || deleteSuperseded(st.metaDir, st.byDir) != nil {
						keep = append(keep, st)
						continue
					}
				}
				st.metaDir, st.byDir = "", ""
			}
		}
		if rerr := st.local.Remove(); rerr != nil {
			err = errors.Join(err, rerr)
			keep = append(keep, st)
		} else {
			removed = true
		}
	}
	c.staleLocals = keep
	if removed {
		c.pruneHostKept()
	}
	return err
}

// RemoveCheckpoint deletes the domain-owned jailed checkpoint handles after the manager flushes the owner's delete mark.
// Any handle whose removal fails is retained so the caller keeps the delete mark and retries cleanly.
func (c *vmClone) RemoveCheckpoint() error {
	c.forkClean = false
	var err error
	removed := false
	if c.local != nil && c.team != "" {
		if rerr := c.local.Remove(); rerr != nil {
			err = errors.Join(err, rerr)
		} else {
			c.local = nil
			removed = true
		}
	}
	if c.ofRecordLocal != nil {
		if rerr := c.ofRecordLocal.Remove(); rerr != nil {
			err = errors.Join(err, rerr)
		} else {
			c.ofRecordLocal = nil
			removed = true
		}
	}
	if c.runningLocal != nil {
		if rerr := c.runningLocal.Remove(); rerr != nil {
			err = errors.Join(err, rerr)
		} else {
			c.runningLocal = nil
			removed = true
		}
	}
	err = errors.Join(err, c.drainStaleLocals(true))
	if removed {
		c.pruneHostKept()
	}
	return err
}

// jailedRunningCheckpointName formats a jail.ServableName-valid checkpoint name (ASCII letters, digits, '_' and '-').
func jailedRunningCheckpointName(ts int64) string {
	return fmt.Sprintf("run-%d", ts)
}

func (c *vmClone) checkpointShared(ctx context.Context, record []byte, keepRunning bool) error {
	c.forkClean = false
	if c.pendingLocal != nil {
		_ = c.pendingLocal.DropDisk()
		c.pendingLocal = nil
		c.pendingLocalName = ""
	}
	in := c.instance()
	if !c.checkpointable || in == nil {
		return vm.ErrNotCheckpointable
	}
	if err := os.MkdirAll(c.rt.LocalRoot(), 0o750); err != nil {
		return err
	}
	ts := time.Now().UnixNano()
	dir := filepath.Join(c.rt.LocalRoot(), fmt.Sprintf("%s.run-%d", c.id, ts))
	name := jailedRunningCheckpointName(ts)
	if keepRunning {
		defer func() {
			c.mmu.Lock()
			if c.mc != nil {
				c.mc.Reset()
			}
			c.mmu.Unlock()
		}()
	}
	// Raise the jail's checkpoint room synchronously before taking a checkpoint so a guest that just filled its disk
	// to 100% of D never hits ErrCheckpointNoRoom waiting on the background diskGrowLoop tick.
	if c.disk != nil {
		c.disk.grow()
	}
	// Pause across Checkpoint + KeepLocal so the checkpoint is durably cloned into the domain's kept directory outside
	// the jail (surviving a crash wipe of the jail) before the metadata record references it or supersedes prevRecord.
	l, err := in.Checkpoint(ctx, name, false)
	if !keepRunning {
		c.resetOnResume = true
	}
	if err != nil {
		if keepRunning {
			_ = in.Resume(ctx)
			_ = in.Reconnect(ctx)
		}
		return err
	}
	inJail := l
	in.SkipKeep(&inJail)
	prevInJail := c.runningLocal
	c.runningLocal = &inJail
	kept, keepErr := in.KeepLocal(&inJail)
	// inJail stays inside the jail only as in.memSource (mem + lists) for future diff snapshots; its rootfs.ext4 is
	// now durably published in kept (or this failed running checkpoint is discarded without setting pendingLocal), so
	// unlinking inJail/rootfs.ext4 keeps peak in-jail disk at 2x (live + one active checkpoint, k=1).
	_ = inJail.DropDisk()
	var resumeErr error
	if keepRunning {
		resumeErr = in.Resume(ctx)
	}
	if prevInJail != nil {
		_ = prevInJail.Remove()
	}
	if keepErr != nil || kept.Path() == "" {
		if keepErr == nil {
			keepErr = errors.New("jailed running checkpoint was not kept outside the jail")
		}
		c.retireDomainLocal(&kept)
		if keepRunning {
			if resumeErr != nil {
				return errors.Join(keepErr, resumeErr)
			}
			if err := in.Reconnect(ctx); err != nil {
				return errors.Join(keepErr, err)
			}
		}
		return fmt.Errorf("the checkpoint is not kept (the VM stays intact): %w", keepErr)
	}
	dirCreated := false
	recErr := func() error {
		if err := os.Mkdir(dir, 0o750); err != nil {
			return err
		}
		dirCreated = true
		lb, _ := json.Marshal(JailedMeta{
			Jailed: true, Team: c.team, VM: c.id, Name: name, Entry: kept.Entry(), Template: c.template,
			VCPUs: kept.VCPUs, MemMiB: kept.MemMiB,
		})
		if err := writeSynced(filepath.Join(dir, "local.json"), lb); err != nil {
			return err
		}
		if err := writeWakeUnsynced(dir, c); err != nil {
			return err
		}
		recFile := retiredName
		if !keepRunning {
			// Paused checkpoint (never run past): write under recordName so adoption/restart never emit a false
			// rolled_back event; Resume() renames recordName -> retiredName before vCPUs run.
			recFile = recordName
		}
		if err := writeSynced(filepath.Join(dir, recFile), record); err != nil {
			return err
		}
		return syncDir(dir)
	}()
	prev, prevRecord, prevRecordLocal := c.running, c.ofRecord, c.ofRecordLocal
	c.running = dir
	if recErr != nil {
		if dirCreated {
			_ = markScratch(dir)
		}
		c.retireDomainLocal(&kept)
		if prev != "" && prev != prevRecord {
			_ = deleteScratch(prev)
		}
		_ = c.drainStaleLocals(false)
	} else {
		c.ofRecord, c.ofRecordLocal = dir, &kept
		if prev != "" && prev != prevRecord {
			_ = deleteScratch(prev)
		}
		_ = c.drainStaleLocals(false)
		if prevRecordLocal != nil {
			if prevRecord != "" && deleteSuperseded(prevRecord, dir) == nil {
				c.retireDomainLocal(prevRecordLocal)
			} else {
				c.retainDomainLocal(prevRecordLocal, prevRecord, dir, true)
			}
		}
	}
	if keepRunning {
		if resumeErr != nil {
			return resumeErr
		}
		if err := in.Reconnect(ctx); err != nil {
			return err
		}
	}
	if recErr != nil {
		return fmt.Errorf("the checkpoint is not kept (the VM stays intact): %w", recErr)
	}
	if !keepRunning && c.ofRecordLocal != nil && c.ofRecordLocal.Path() != "" {
		c.forkClean = true
	}
	return nil
}

// forkShared launches a paused child VM inside the same team's sandbox trust domain from the parent's kept domain
// checkpoint. SharedHost.Launch reflinks rootfs.ext4 privately and hard-links read-only image files into the child's
// jail, so deleting the parent's kept checkpoint leaves the child and its future checkpoints intact.
func (c *vmClone) forkShared(ctx context.Context, childID string, pausedInMemory, local bool, record []byte) (Clone, bool, error) {
	if err := c.rt.Isolation.checkTeam(c.team); err != nil {
		return nil, false, err
	}
	src, checkpointed, err := c.checkpointForCopy(ctx, pausedInMemory, local, record)
	if err != nil {
		return nil, checkpointed, err
	}
	c.mmu.Lock()
	parentHadAgent := c.hadAgent
	c.mmu.Unlock()
	child, err := c.rt.launchCheckpointCopy(ctx, childID, c.team, c.template, &src, c.checkpointable, false, parentHadAgent)
	return child, checkpointed, err
}

// launchCheckpointCopy launches a paused VM of team from a checkpoint of its trust domain. copyImage reflinks the
// checkpoint's memory and VM state into the VM's own project (a restore from a kept checkpoint, which may be deleted
// while the VM lives); without it a kept checkpoint's image is hard-linked (a fork child of its parent's). hadAgent says
// its guest's agent answered before (a fork child's parent's did).
func (r *VMRuntime) launchCheckpointCopy(ctx context.Context, childID, team, template string, srcLocal *vm.Local, checkpointable, copyImage, hadAgent bool) (Clone, error) {
	if err := r.Isolation.checkTeam(team); err != nil {
		return nil, err
	}
	domain := vm.SandboxDomain(team)
	gid, err := r.Isolation.Host.Domain(domain)
	if err != nil {
		return nil, err
	}
	if srcLocal.Team != gid {
		return nil, fmt.Errorf("team %s cannot fork a checkpoint of another trust domain", team)
	}
	src := &vm.Golden{Dir: srcLocal.Path(), VCPUs: srcLocal.VCPUs, MemMiB: srcLocal.MemMiB}
	disk, err := r.takeSharedDisk(src, srcLocal.MemMiB, checkpointable, childID)
	if err != nil {
		return nil, err
	}
	in, err := r.Isolation.Host.Launch(ctx, vm.LaunchOptions{
		ID: childID, Team: domain, WorkRoot: r.WorkRoot, Paused: true,
		MemMiB: srcLocal.MemMiB, VCPUs: srcLocal.VCPUs, DiskQuota: disk.quota(),
		Checkpointable: checkpointable, From: srcLocal, CopyImage: copyImage,
	})
	if err != nil {
		disk.give()
		return nil, err
	}
	give := r.trackSharedDisk(disk, in)
	return &vmClone{
		in: in, release: func(*netslot.Slot) { give() }, rt: r, id: childID, team: team, template: template,
		disk: disk, checkpointable: checkpointable, hadAgent: hadAgent,
	}, nil
}

func (r *VMRuntime) importNamedCheckpoint(team, id string, src vm.Local) (vm.Local, error) {
	if err := r.Isolation.checkTeam(team); err != nil {
		return vm.Local{}, err
	}
	domain := vm.SandboxDomain(team)
	gid, err := r.Isolation.Host.Domain(domain)
	if err != nil {
		return vm.Local{}, err
	}
	if src.Team != gid {
		return vm.Local{}, ErrForbidden
	}
	return r.importKeptDir(domain, id, src.Path(), src.VCPUs, src.MemMiB)
}

// importFetchedCheckpoint takes a kept checkpoint this host fetched from the store (dir, its own files) into team's
// trust domain.
func (r *VMRuntime) importFetchedCheckpoint(team, id, dir string, vcpus, memMiB int) (vm.Local, error) {
	if r.Isolation == nil {
		return vm.Local{}, ErrForkUnsupported
	}
	if err := r.Isolation.checkTeam(team); err != nil {
		return vm.Local{}, err
	}
	return r.importKeptDir(vm.SandboxDomain(team), id, dir, vcpus, memMiB)
}

// bookKeptDisk books a kept copy's bytes in the host's shared disk budget (none on a host without one).
func (r *VMRuntime) bookKeptDisk(n int64) (int64, bool) {
	if r.Isolation == nil || r.Isolation.Disk == nil {
		return 0, true
	}
	return n, r.Isolation.Disk.Take(n)
}

func (r *VMRuntime) giveKeptDisk(n int64) {
	if r.Isolation != nil && r.Isolation.Disk != nil {
		r.Isolation.Disk.Give(n)
	}
}

// importKeptDir imports the checkpoint in path into domain as kept checkpoint id.
func (r *VMRuntime) importKeptDir(domain, id, path string, vcpus, memMiB int) (vm.Local, error) {
	// ImportKept takes a root-owned directory with single-link files. A running child may share the source's
	// read-only checkpoint inodes, so stage an independent set under a host-only directory.
	stages := filepath.Join(r.LocalRoot(), keptStageDir)
	if err := os.MkdirAll(stages, 0o700); err != nil {
		return vm.Local{}, err
	}
	stageRoot, err := os.MkdirTemp(stages, "import-")
	if err != nil {
		return vm.Local{}, err
	}
	defer os.RemoveAll(stageRoot)
	stage := filepath.Join(stageRoot, "core")
	if err := cloneCheckpointForFork(path, stage); err != nil {
		return vm.Local{}, err
	}
	var files []string
	for _, name := range checkpointCoreFiles {
		_, err := os.Stat(filepath.Join(stage, name))
		if errors.Is(err, os.ErrNotExist) && !requiredCheckpointFile(name) {
			continue
		}
		if err != nil {
			return vm.Local{}, err
		}
		files = append(files, name)
	}
	k, err := r.Isolation.Host.ImportKept(domain, id, namedCheckpointName, stage, files, vcpus, memMiB)
	return k.Local, err
}

func (r *VMRuntime) findNamedCheckpoint(team, id string) (vm.Local, bool) {
	if r.Isolation == nil {
		return vm.Local{}, false
	}
	var best vm.KeptCheckpoint
	for _, k := range r.Isolation.Host.KeptFor(vm.SandboxDomain(team)) {
		if k.VM == id && k.Name == namedCheckpointName && k.Gen > best.Gen {
			best = k
		}
	}
	return best.Local, best.Key != ""
}

func (c *vmClone) promoteRunningShared() error {
	c.forkClean = false
	if c.ofRecord == "" || c.ofRecordLocal == nil {
		return nil
	}
	base := filepath.Join(c.rt.LocalRoot(), c.id)
	prevMeta := c.metaDir
	if prevMeta == "" {
		prevMeta = base
	}
	dst := base
	prevLocal := c.local
	supersededOld := false
	if prevMeta == c.ofRecord {
		supersededOld = true
	} else {
		_, lstatErr := os.Lstat(prevMeta)
		if lstatErr == nil {
			if err := deleteSuperseded(prevMeta, c.ofRecord); err != nil {
				if _, serr := os.Lstat(prevMeta); serr == nil {
					if prevMeta == base {
						dst = c.ofRecord
					}
				} else if errors.Is(serr, os.ErrNotExist) {
					supersededOld = true
				}
			} else {
				supersededOld = true
			}
		} else if errors.Is(lstatErr, os.ErrNotExist) {
			supersededOld = true
		} else if prevMeta == base {
			dst = c.ofRecord
		}
	}
	if dst == base && prevMeta != base {
		_, lstatErr := os.Lstat(base)
		if lstatErr == nil {
			if err := deleteSuperseded(base, c.ofRecord); err != nil {
				if _, serr := os.Lstat(base); serr == nil {
					dst = c.ofRecord
				}
			}
		} else if !errors.Is(lstatErr, os.ErrNotExist) {
			dst = c.ofRecord
		}
	}
	if dst == base {
		if err := os.Rename(c.ofRecord, base); err != nil {
			dst = c.ofRecord
		} else if prevMeta == base {
			supersededOld = true
		}
	}
	promotedSynced := syncDir(c.rt.LocalRoot()) == nil
	if prevLocal != nil {
		if supersededOld && promotedSynced {
			c.retireDomainLocal(prevLocal)
		} else {
			metaDir := prevMeta
			if supersededOld {
				metaDir = ""
			}
			c.retainDomainLocal(prevLocal, metaDir, dst, promotedSynced)
		}
	}
	if c.running == c.ofRecord {
		c.running = ""
	}
	c.local, c.ofRecordLocal = c.ofRecordLocal, nil
	c.metaDir, c.ofRecord = dst, ""
	return nil
}

func (c *vmClone) promoteCleanPausedShared(record []byte) error {
	in := c.instance()
	if in == nil || c.ofRecord == "" || c.ofRecordLocal == nil {
		return vm.ErrNotCheckpointable
	}
	// Update the already-kept paused checkpoint's record on disk before ending the VMM; an error leaves the paused VM
	// intact and warm without consuming a second kept-checkpoint copy in d<gid>.
	if err := replaceSynced(filepath.Join(c.ofRecord, recordName), record); err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(c.ofRecord, retiredName))
	_ = os.Remove(filepath.Join(c.ofRecord, wakeName))
	if err := syncDir(c.ofRecord); err != nil {
		return err
	}
	c.pendingLocal = nil
	c.pendingLocalName = ""
	if c.runningLocal != nil {
		in.SkipKeep(c.runningLocal)
		_ = c.runningLocal.Remove()
		c.runningLocal = nil
	}
	for _, kl := range c.keptLocals {
		in.SkipKeep(kl)
		_ = kl.Remove()
	}
	c.keptLocals = nil
	if taken := c.takeInstance(); taken != nil {
		_ = c.endVMM(taken)
	}
	if c.running != "" && c.running != c.ofRecord {
		_ = deleteScratch(c.running)
		c.running = ""
	}
	if err := c.promoteRunningShared(); err != nil {
		return err
	}
	_ = c.drainStaleLocals(false)
	return nil
}

func (c *vmClone) toLocalShared(ctx context.Context, record []byte) error {
	if c.forkClean && c.ofRecord != "" && c.ofRecordLocal != nil {
		return c.promoteCleanPausedShared(record)
	}
	c.forkClean = false
	in := c.instance()
	if !c.checkpointable || in == nil {
		return vm.ErrNotCheckpointable
	}
	if err := os.MkdirAll(c.rt.LocalRoot(), 0o750); err != nil {
		return err
	}
	dir := filepath.Join(c.rt.LocalRoot(), c.id)
	tmp, old := dir+".new", dir+".old"
	if err := deleteScratch(tmp); err != nil {
		return err
	}
	var loc *vm.Local
	var name string
	if c.pendingLocal != nil {
		loc = c.pendingLocal
		name = c.pendingLocalName
	} else {
		if c.disk != nil {
			c.disk.grow()
		}
		name = fmt.Sprintf("c-%d", time.Now().UnixNano())
		l, err := in.Checkpoint(ctx, name, false)
		if err != nil {
			return err
		}
		// Keep at most one pinned in-jail checkpoint as in.memSource (matching checkpointShared and takeSharedDisk's
		// 2-checkpoint jail quota), removing any prior runningLocal superseded by this checkpoint.
		inJail := l
		in.SkipKeep(&inJail)
		prevInJail := c.runningLocal
		c.runningLocal = &inJail
		if prevInJail != nil {
			_ = prevInJail.Remove()
		}
		loc = &inJail
	}
	keepInJailScratch := func(dirCreated bool, cause error) error {
		if c.pendingLocal != nil {
			_ = c.pendingLocal.DropDisk()
		}
		if loc != nil {
			_ = loc.DropDisk()
		}
		c.pendingLocal = nil
		c.pendingLocalName = ""
		if !dirCreated {
			c.checkpointable = false
			c.resetOnResume = true
			return fmt.Errorf("after the checkpoint (the sandbox stays warm from now on): %w", cause)
		}
		return c.keepAfterCheckpoint(tmp, cause)
	}
	// Durably persist the checkpoint outside the jail into d<gid> BEFORE writing <id>.new/sandbox.json or terminating
	// the live VMM, so any failure returns with the paused VM still alive and warm (preserving Localizer.ToLocal).
	kept, err := in.KeepLocal(loc)
	if err != nil || kept.Path() == "" {
		if err == nil {
			err = errors.New("jailed checkpoint was not kept outside the jail")
		}
		c.retireDomainLocal(&kept)
		// Domain kept-checkpoint quota (EDQUOT) is transient: keep the already-sealed in-jail checkpoint for retry
		// once space opens via eviction or deletes, and never permanently poison c.checkpointable = false.
		if errors.Is(err, unix.EDQUOT) {
			c.pendingLocal = loc
			c.pendingLocalName = name
			c.resetOnResume = true
			return fmt.Errorf("%w: after the checkpoint (the sandbox stays warm and will retry): %w", ErrKeptQuotaExceeded, err)
		}
		return keepInJailScratch(false, err)
	}
	failWarm := func(dirCreated bool, cause error) error {
		c.retireDomainLocal(&kept)
		return keepInJailScratch(dirCreated, cause)
	}
	lb, _ := json.Marshal(JailedMeta{
		Jailed: true, Team: c.team, VM: c.id, Name: name, Entry: kept.Entry(), Template: c.template,
		VCPUs: kept.VCPUs, MemMiB: kept.MemMiB,
	})
	if err := os.Mkdir(tmp, 0o750); err != nil {
		return failWarm(false, err)
	}
	if err := writeSynced(filepath.Join(tmp, "local.json"), lb); err != nil {
		return failWarm(true, err)
	}
	if err := writeSynced(filepath.Join(tmp, recordName), record); err != nil {
		return failWarm(true, err)
	}
	if err := syncDir(tmp); err != nil {
		return failWarm(true, err)
	}
	if exists(old) {
		if err := deleteSuperseded(old, tmp); err != nil {
			return failWarm(true, err)
		}
	}
	_, statErr := os.Stat(dir)
	had := statErr == nil
	if had {
		if err := os.Rename(dir, old); err != nil {
			return failWarm(true, err)
		}
	}
	if err := os.Rename(tmp, dir); err != nil {
		if had {
			_ = os.Rename(old, dir)
		}
		return failWarm(true, err)
	}
	// Commit point reached: both the kept checkpoint in d<gid> and its metadata record under LocalRoot() are durable.
	flushed := syncDir(c.rt.LocalRoot()) == nil
	prevLocal, prevOfRecordLocal := c.local, c.ofRecordLocal
	c.pendingLocal = nil
	c.pendingLocalName = ""
	if c.runningLocal != nil {
		in.SkipKeep(c.runningLocal)
		_ = c.runningLocal.Remove()
		c.runningLocal = nil
	}
	for _, kl := range c.keptLocals {
		in.SkipKeep(kl)
		_ = kl.Remove()
	}
	c.keptLocals = nil
	if taken := c.takeInstance(); taken != nil {
		_ = c.endVMM(taken)
	}
	if flushed {
		_ = c.drainStaleLocals(false)
	}
	if prevLocal != nil {
		if flushed && (!had || deleteSuperseded(old, dir) == nil) {
			c.retireDomainLocal(prevLocal)
		} else {
			metaDir := ""
			if had {
				metaDir = old
			}
			c.retainDomainLocal(prevLocal, metaDir, dir, flushed)
		}
	}
	if c.running != "" && c.running != c.ofRecord {
		_ = deleteScratch(c.running)
	}
	if prevOfRecordLocal != nil {
		if flushed && (c.ofRecord == "" || deleteSuperseded(c.ofRecord, dir) == nil) {
			c.retireDomainLocal(prevOfRecordLocal)
		} else {
			c.retainDomainLocal(prevOfRecordLocal, c.ofRecord, dir, flushed)
		}
	}
	c.running, c.ofRecord = "", ""
	c.ofRecordLocal = nil
	c.local, c.metaDir = &kept, dir
	return nil
}

func (c *vmClone) fromLocalShared(ctx context.Context) error {
	if c.local == nil {
		return nil
	}
	if err := c.rt.Isolation.checkTeam(c.team); err != nil {
		return err
	}
	ckptPath := c.local.Path()
	if ckptPath == "" {
		return errors.New("jailed checkpoint is no longer available")
	}
	domain := vm.SandboxDomain(c.team)
	gid, err := c.rt.Isolation.Host.Domain(domain)
	if err != nil {
		return err
	}
	if c.local.Team != gid {
		return fmt.Errorf("team %s cannot wake a checkpoint of another trust domain", c.team)
	}
	src := &vm.Golden{Dir: ckptPath, VCPUs: c.local.VCPUs, MemMiB: c.local.MemMiB}
	disk, err := c.rt.takeSharedDisk(src, c.local.MemMiB, c.checkpointable, c.id)
	if err != nil {
		return err
	}
	var wakeWin time.Duration
	keepWake := c.extendedWakeBoost.Load() || isPixelComputerTemplate(c.template)
	if keepWake {
		wakeWin = pixelComputerWakeWindow
	}
	c.mmu.Lock()
	expVols := append([]vm.CheckpointVolumeMeta(nil), c.expectedVolumes...)
	c.mmu.Unlock()
	vols, verr := resolveCheckpointVolumeBindings(ctx, ckptPath, expVols)
	if verr != nil {
		disk.give()
		return verr
	}
	// Restore paused so activate() flushes wake.json and renames sandbox.json -> sandbox.json.waking before resume.
	in, err := c.rt.Isolation.Host.Launch(ctx, vm.LaunchOptions{
		ID: c.id, Team: domain, WorkRoot: c.rt.WorkRoot, Paused: true,
		MemMiB: c.local.MemMiB, VCPUs: c.local.VCPUs, DiskQuota: disk.quota(),
		Checkpointable: c.checkpointable, From: c.local,
		WakeWindow: wakeWin, KeepWakeWindowUntilTimer: keepWake,
		Volumes: vols,
	})
	if err != nil {
		c.recordFailedWake(err)
		disk.give()
		return err
	}
	give := c.rt.trackSharedDisk(disk, in)
	c.disk = disk
	c.release = func(*netslot.Slot) { give() }
	c.setInstance(in)
	return nil
}

// KeptUsage reports how many bytes team currently holds in kept checkpoints and its per-domain kept quota limit.
func (r *VMRuntime) KeptUsage(team string) (used, limit int64) {
	if r.Isolation == nil || r.Isolation.Host == nil {
		return 0, 0
	}
	return r.Isolation.Host.KeptUsage(vm.SandboxDomain(team))
}
