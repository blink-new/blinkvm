//go:build linux

package vm

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blink-new/blinkvm/host/internal/jail"
	"github.com/blink-new/blinkvm/host/internal/quarantine"
)

// A shared host's trust domains stay the same across daemon restarts: the map from a team (an account id) to its group
// id is written to the host's state directory before the team's first VM launches, and read back at start. A kept
// checkpoint (a local sandbox's) therefore keeps its owner, and its quota project, through a deploy or a crash.

// domainsFile is the map's file in SharedConfig.StateDir.
const domainsFile = "domains.json"

type domainsState struct {
	Teams map[string]int `json:"teams"` // team name to group id
	// Next is the lowest group id never handed out on this host: a new team gets it or higher, so no id ever comes to
	// mean a second account, even after its team leaves the map.
	Next int `json:"next"`
}

// loadDomains reads the map a previous daemon wrote (none: an empty map).
func (h *SharedHost) loadDomains() error {
	b, err := os.ReadFile(filepath.Join(h.cfg.StateDir, domainsFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var st domainsState
	if err := json.Unmarshal(b, &st); err != nil {
		return fmt.Errorf("%s: %w", domainsFile, err)
	}
	if st.Next > h.next0 {
		h.next0 = st.Next
	}
	for name, gid := range st.Teams {
		if name == "" || gid < h.cfg.FirstTeam {
			return fmt.Errorf("%s: team %q has group id %d, below the first domain %d", domainsFile, name, gid, h.cfg.FirstTeam)
		}
		if other, ok := h.names[gid]; ok {
			return fmt.Errorf("%s: teams %q and %q share group id %d", domainsFile, other, name, gid)
		}
		h.teams[name], h.names[gid] = gid, name
	}
	return nil
}

// saveDomainsLocked writes the map whole, on disk before it returns. h.mu is held.
func (h *SharedHost) saveDomainsLocked() error {
	if err := os.MkdirAll(h.cfg.StateDir, 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(domainsState{Teams: h.teams, Next: h.next0})
	if err != nil {
		return err
	}
	p := filepath.Join(h.cfg.StateDir, domainsFile)
	tmp := p + ".tmp"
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
		err = os.Rename(tmp, p)
	}
	if err == nil {
		if d, derr := os.Open(h.cfg.StateDir); derr == nil {
			err = d.Sync()
			d.Close()
		}
	}
	return err
}

// Domain returns a team's trust domain (its group id), assigning one the first time and writing it to the state
// directory before it returns. A domain that could not be written is not assigned.
func (h *SharedHost) Domain(name string) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if gid, ok := h.teams[name]; ok {
		return gid, nil
	}
	gid := max(h.cfg.FirstTeam, h.next0)
	for g := range h.names {
		if g >= gid {
			gid = g + 1
		}
	}
	if gid >= h.cfg.FirstTeam+maxDomains {
		return 0, fmt.Errorf("no trust domain id left for team %s: this host has handed out %d", name, maxDomains)
	}
	prev := h.next0
	h.teams[name], h.names[gid], h.next0 = gid, name, gid+1
	if err := h.saveDomainsLocked(); err != nil {
		delete(h.teams, name)
		delete(h.names, gid)
		h.next0 = prev
		return 0, fmt.Errorf("record trust domain of team %s: %w", name, err)
	}
	return gid, nil
}

// startDomains is what every start does with its trust domains and kept checkpoints, in this order: the owner map;
// the ids the host's files still carry, so a lost map never hands an id out again (idsInUse); then the kept
// checkpoints (adoptKept). The seeded test (kept_invariant_test.go) restarts through it too. usable says the map was
// read.
func (h *SharedHost) startDomains() (usable bool, err error) {
	usable, err = h.openDomains()
	if err != nil {
		return false, fmt.Errorf("trust domains: %w", err)
	}
	h.idsInUse()
	if err := h.adoptKept(usable); err != nil {
		return usable, fmt.Errorf("kept checkpoints: %w", err)
	}
	return usable, nil
}

// idsInUse raises the lowest id a new team may get above every trust domain id the host still shows, wherever the map
// does not, read only from the names and fields that hold one: kept checkpoints' folders (d<gid>), delete marks
// (d<gid>~<entry>), the quarantine (an item's former name, d<gid> or d<gid>/..., and the gid field of the records it
// holds), a map set aside as unreadable (its teams), and the domains' cgroups (d<gid>). With the map lost, a new
// account then never gets an id that another account's files still carry.
func (h *SharedHost) idsInUse() {
	lo, hi := h.cfg.FirstTeam, h.cfg.FirstTeam+maxDomains
	note := func(gid int) {
		if gid >= lo && gid < hi && gid >= h.next0 {
			h.next0 = gid + 1
		}
	}
	domainName := func(name string) {
		if g, err := strconv.Atoi(strings.TrimPrefix(name, "d")); err == nil && name == "d"+strconv.Itoa(g) {
			note(g)
		}
	}
	jails := h.cfg.Jails
	local := jail.LocalRoot(jails)
	es, _ := os.ReadDir(local)
	for _, e := range es {
		domainName(e.Name())
	}
	for _, m := range jail.Marks(local) {
		note(m.GID)
	}
	qdir := filepath.Join(local, quarantine.Folder)
	items, _ := os.ReadDir(qdir)
	for _, it := range items {
		var meta struct {
			Name string `json:"name"`
		}
		if b, err := os.ReadFile(filepath.Join(qdir, it.Name(), quarantine.Meta)); err == nil && json.Unmarshal(b, &meta) == nil {
			first, _, _ := strings.Cut(meta.Name, "/")
			domainName(first)
		}
		_ = filepath.WalkDir(filepath.Join(qdir, it.Name()), func(p string, d os.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() || !strings.HasSuffix(p, jail.RecordSuffix) || filepath.Base(p) == quarantine.Meta {
				return nil
			}
			if b, err := os.ReadFile(p); err == nil {
				if r, err := jail.ParseKeptRecord(b); err == nil {
					note(r.GID)
				}
			}
			return nil
		})
	}
	if aside, _ := filepath.Glob(filepath.Join(h.cfg.StateDir, domainsFile+".unreadable-*")); len(aside) > 0 {
		for _, p := range aside {
			var st domainsState
			if b, err := os.ReadFile(p); err == nil && json.Unmarshal(b, &st) == nil {
				for _, g := range st.Teams {
					note(g)
				}
			}
		}
	}
	cgs, _ := os.ReadDir(filepath.Dir(jail.DomainCgroup(jails, 0)))
	for _, e := range cgs {
		domainName(e.Name())
	}
}

// maxDomains is how many trust domains a host can hold: each needs a quota project of its own (jail.DomainProject).
const maxDomains = 100000

// lockDown gives everything under dir to root:root with no access for group or others, without following links.
func lockDown(dir string) error {
	return filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := unix.Fchownat(unix.AT_FDCWD, p, 0, 0, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		return os.Chmod(p, info.Mode().Perm()&0o700|0o400)
	})
}

// openDomains loads the map at start and says whether the kept checkpoints can be adopted by it. A missing map is a
// first start (or a lost file); an unreadable one is set aside, so the host starts a fresh map and an operator can still
// read the old one. Either way, kept checkpoints already on disk cannot be matched to owners: they are quarantined.
func (h *SharedHost) openDomains() (usable bool, err error) {
	p := filepath.Join(h.cfg.StateDir, domainsFile)
	if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err := h.loadDomains(); err != nil {
		h.teams, h.names = map[string]int{}, map[int]string{}
		aside := fmt.Sprintf("%s.unreadable-%d", p, time.Now().Unix())
		if rerr := os.Rename(p, aside); rerr != nil {
			return false, fmt.Errorf("%v, and it could not be set aside: %w", err, rerr)
		}
		_ = syncDir(h.cfg.StateDir)
		log.Printf("level=error event=trust_domains_unreadable path=%s aside=%s err=%q: kept checkpoints are quarantined", p, aside, err)
		return false, nil
	}
	return true, nil
}

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// KeptCheckpoint is a local checkpoint held in a trust domain's kept directory, either adopted at start or published
// mid-process via Instance.KeepLocal.
type KeptCheckpoint struct {
	Team  string // the team it belongs to, from the host's map of trust domains
	VM    string // the VM it was taken of
	Name  string // its name as given to Checkpoint
	Key   string // its entry, unique to its keep
	Gen   int64  // its keep's generation: a newer keep of the same VM and name is served in its place
	Local Local
}

func compactKeptLocked(kept []KeptCheckpoint) []KeptCheckpoint {
	live := kept[:0]
	for _, k := range kept {
		if k.Local.held == nil || k.Local.held.Path() == "" {
			continue
		}
		live = append(live, k)
	}
	clear(kept[len(live):])
	return live
}

// registerKept tracks a live kept checkpoint published mid-process until its handle is removed or closed.
func (h *SharedHost) registerKept(k KeptCheckpoint) {
	if h == nil || k.Local.held == nil || k.Local.held.Path() == "" {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	live := compactKeptLocked(h.kept)
	for _, cur := range live {
		if cur.Local.held == k.Local.held || (k.Key != "" && cur.Key == k.Key && cur.Team == k.Team) {
			h.kept = live
			return
		}
	}
	h.kept = append(live, k)
}

// ImportKept keeps the named files of src (a checkpoint of root's own on the host's disk, fetched from the store) as a
// kept checkpoint of team's VM vmID under name: in the team's trust domain, on its quota project and under its limit,
// readable by that domain only (jail.ImportKept). It is listed as a checkpoint a jailed VM kept is (KeptFor), so a
// wake finds it by VM and name.
func (h *SharedHost) ImportKept(team, vmID, name, src string, files []string, vcpus, memMiB int) (KeptCheckpoint, error) {
	return h.importKept(team, vmID, name, src, files, vcpus, memMiB, false)
}

// MoveImportKept is ImportKept for a daemon-owned staging directory (e.g. freshly pulled from S3) whose files can be
// moved in place into the team's trust domain via Renameat2 to preserve the hot Linux page cache inode.
func (h *SharedHost) MoveImportKept(team, vmID, name, src string, files []string, vcpus, memMiB int) (KeptCheckpoint, error) {
	return h.importKept(team, vmID, name, src, files, vcpus, memMiB, true)
}

func (h *SharedHost) importKept(team, vmID, name, src string, files []string, vcpus, memMiB int, move bool) (KeptCheckpoint, error) {
	if h == nil {
		return KeptCheckpoint{}, errors.New("import: no shared host")
	}
	gid, err := h.Domain(team)
	if err != nil {
		return KeptCheckpoint{}, err
	}
	proj := jail.DomainProject(gid, h.cfg.FirstTeam)
	if err := jail.DomainQuota(h.cfg.Jails, proj, h.cfg.KeptPerDomain); err != nil {
		return KeptCheckpoint{}, fmt.Errorf("import checkpoint of %s: %w", vmID, err)
	}
	rec := jail.KeptRecord{Team: team, VM: vmID, Name: name, VCPUs: vcpus, MemMiB: memMiB}
	var ck *jail.Checkpoint
	if move {
		ck, err = jail.MoveImportKept(src, files, jail.LocalDir(h.cfg.Jails, gid), gid, proj, h.cfg.KeptPerDomain, rec)
	} else {
		ck, err = jail.ImportKept(src, files, jail.LocalDir(h.cfg.Jails, gid), gid, proj, h.cfg.KeptPerDomain, rec)
	}
	if err != nil {
		return KeptCheckpoint{}, err
	}
	entry := ck.Entry()
	k := KeptCheckpoint{
		Team: team, VM: vmID, Name: name, Key: entry, Gen: jail.EntryGen(entry),
		Local: Local{Dir: filepath.Join(jail.LocalDir(h.cfg.Jails, gid), entry), VCPUs: vcpus, MemMiB: memMiB, Team: gid, held: ck},
	}
	h.registerKept(k)
	return k, nil
}

// PruneKept drops kept checkpoint entries whose underlying directory handle has been removed or closed.
func (h *SharedHost) PruneKept() {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.kept = compactKeptLocked(h.kept)
	h.mu.Unlock()
}

// Kept lists the live kept checkpoints on this host (adopted at start or kept mid-process). Each wakes only for its
// team (Launch with From); KeptFor lists one team's.
func (h *SharedHost) Kept() []KeptCheckpoint { return h.KeptFor("") }

// KeptFor lists team's live kept checkpoints (every team's for ""). Removed ones are dropped.
func (h *SharedHost) KeptFor(team string) []KeptCheckpoint {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.kept = compactKeptLocked(h.kept)
	var out []KeptCheckpoint
	for _, k := range h.kept {
		if team == "" || k.Team == team {
			out = append(out, k)
		}
	}
	return out
}

// restartOps are the calls a restart makes that need root, kept apart from its decisions (jail.PlanKept) so the seeded
// test (kept_invariant_test.go) runs them unprivileged.
type restartOps interface {
	endLeftovers() []jail.Leftover
	cleanJail(id string) (jail.Leftover, bool)
	finishKeep(rec jail.KeptRecord, dir, entry string, gid int) error
	adopt(dir, entry string, gid int, allBlocks bool) (*jail.Checkpoint, error)
	lockDown(path string) error
}

type rootOps struct{ cfg jail.Config }

func (o rootOps) endLeftovers() []jail.Leftover {
	n, left := jail.EndLeftovers(o.cfg)
	if n > 0 {
		log.Printf("shared host: ended what a previous daemon left in %d jails, %d not clean", n, len(left))
	}
	return left
}

func (o rootOps) cleanJail(id string) (jail.Leftover, bool) { return jail.CleanJail(o.cfg, id) }

func (o rootOps) finishKeep(rec jail.KeptRecord, dir, entry string, gid int) error {
	return jail.FinishKeep(o.cfg, rec, dir, entry, gid)
}

func (o rootOps) adopt(dir, entry string, gid int, allBlocks bool) (*jail.Checkpoint, error) {
	return jail.AdoptCheckpoint(dir, entry, gid, allBlocks)
}

func (o rootOps) lockDown(path string) error { return lockDown(path) }

// scanKept reads what jail.PlanKept decides on: every name under the local root, the records in each domain's folder,
// the delete marks, and the newest keep of each checkpoint the quarantine holds.
func (h *SharedHost) scanKept(root string, mapUsable bool, left []jail.Leftover) jail.KeptScan {
	s := jail.KeptScan{MapUsable: mapUsable, Known: map[int]bool{}, Marked: map[string]bool{},
		Quarantined: jail.QuarantinedGens(root), Pinned: map[string]bool{}}
	links := map[jail.FileID]bool{}
	for _, l := range left {
		s.PinAll = s.PinAll || !l.LinksKnown
		for id := range l.Links {
			links[id] = true
		}
	}
	s.Teams = map[int]string{}
	for gid, team := range h.names {
		s.Known[gid] = true
		s.Teams[gid] = team
	}
	for _, m := range jail.Marks(root) {
		s.Marked["d"+strconv.Itoa(m.GID)+"~"+m.Entry] = true
	}
	top, _ := os.ReadDir(root)
	for _, d := range top {
		name := d.Name()
		if name == quarantine.Folder || name == jail.DeletedMarks || name == daemonLock || strings.HasSuffix(name, quarantine.Tombstone) {
			continue
		}
		t := jail.KeptTop{Name: name, IsDir: d.IsDir()}
		if d.IsDir() && strings.HasPrefix(name, "d") {
			dir := filepath.Join(root, name)
			quarantine.Sweep(dir)
			ents, err := os.ReadDir(dir)
			if err != nil {
				log.Printf("level=error event=kept_checkpoints_unreadable path=%s err=%q: left for the next start", dir, err)
				continue
			}
			for _, e := range ents {
				ei := jail.KeptEntryInfo{Name: e.Name(), IsDir: e.IsDir(), Regular: e.Type().IsRegular()}
				if ei.Regular && strings.HasSuffix(e.Name(), jail.RecordSuffix) {
					b, err := os.ReadFile(filepath.Join(dir, e.Name()))
					if err == nil {
						var r jail.KeptRecord
						if r, err = jail.ParseKeptRecord(b); err == nil {
							ei.Rec = &r
						}
					}
					ei.RecErr = err
				}
				t.Entries = append(t.Entries, ei)
				if ei.IsDir && len(links) > 0 && linksInto(filepath.Join(dir, e.Name()), links) {
					s.Pinned[name+"/"+e.Name()] = true
				}
			}
		}
		s.Top = append(s.Top, t)
	}
	return s
}

// linksInto reports whether a file under dir is one of links (or dir cannot be read through, which counts as one).
func linksInto(dir string, links map[jail.FileID]bool) bool {
	found := false
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		var st unix.Stat_t
		if d.Type().IsRegular() && unix.Lstat(p, &st) == nil && links[jail.FileID{Dev: uint64(st.Dev), Ino: st.Ino}] {
			found = true
			return filepath.SkipAll
		}
		return nil
	})
	return found || err != nil
}

// daemonLock is the file quarantine.Lock holds under a root.
const daemonLock = ".daemon.lock"

// adoptKept runs at start, before any VM launches. In this order:
//  1. the deletes a crash cut short are finished (quarantine.Sweep), and so are the keeps it cut short between the
//     record and the move, while their checkpoints are still in their jails (jail.FinishKeep);
//  2. what the previous daemon left running is ended and every jail wiped (jail.EndLeftovers), so no link a wake made
//     to a kept checkpoint's files is left; a jail it cannot clean fences its slot until a retry cleans it, and every
//     keep that jail still links a file of is set aside;
//  3. jail.PlanKept decides the rest from a fresh read: a marked delete is finished (jail.DeleteKept), the newest valid
//     keep of each VM's checkpoint name is adopted for its owner, and anything else is quarantined, root's alone,
//     never deleted;
//  4. each delete mark goes if no copy it covers could remain (jail.DropMarkIfUnused).
func (h *SharedHost) adoptKept(mapUsable bool) error {
	ops := h.ops
	if ops == nil {
		ops = rootOps{h.cfg.Jails}
	}
	root := jail.LocalRoot(h.cfg.Jails)
	if _, err := os.Stat(root); err == nil {
		quarantine.Sweep(root)
		for _, a := range jail.PlanKept(h.scanKept(root, mapUsable, nil)) {
			if a.Op != "finish-keep" {
				continue
			}
			if err := ops.finishKeep(a.Rec, filepath.Join(root, "d"+strconv.Itoa(a.GID)), a.Entry, a.GID); err != nil {
				log.Printf("level=error event=kept_checkpoint_move_unfinished entry=%s from=%s err=%q", a.Entry, a.Rec.From, err)
				continue
			}
			log.Printf("level=warn event=kept_checkpoint_move_finished entry=%s from=%s", a.Entry, a.Rec.From)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// A jail that cannot be cleaned fences its slot, not the host (fenceLeftovers); the keeps it may still reach are
	// set aside below.
	left := ops.endLeftovers()
	h.fenceLeftovers(ops, left)
	if _, err := os.Stat(root); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	set := func(reason, name string, with ...string) {
		it, err := quarantine.Move(root, name, "vm", reason, with...)
		if err != nil {
			// Left where it is, so the next start sees it again; never deleted.
			log.Printf("level=error event=checkpoint_quarantine_failed path=%s reason=%q err=%q", filepath.Join(root, name), reason, err)
			return
		}
		// Its files carry a trust domain's group: set aside, they are root's alone, so the id on them opens nothing,
		// whoever it comes to mean. An operator's restore puts them back for the next start, which seals them again.
		if err := ops.lockDown(filepath.Join(root, quarantine.Folder, it.ID)); err != nil {
			log.Printf("level=error event=checkpoint_quarantine_lockdown_failed item=%s err=%q", it.ID, err)
		}
	}
	scan := h.scanKept(root, mapUsable, left)
	jail.SeenKeptGen(scan.MaxGen())
	for _, a := range jail.PlanKept(scan) {
		dir := filepath.Join(root, "d"+strconv.Itoa(a.GID))
		switch a.Op {
		case "quarantine":
			set(a.Reason, a.Path, a.With...)
		case "finish-keep":
			set("a record without its checkpoint", filepath.Join("d"+strconv.Itoa(a.GID), a.Entry+jail.RecordSuffix))
		case "finish-delete":
			if err := jail.DeleteKept(root, a.GID, a.Entry); err != nil {
				log.Printf("level=error event=kept_checkpoint_delete_unfinished entry=%s gid=%d err=%q", a.Entry, a.GID, err)
				continue
			}
			log.Printf("level=warn event=kept_checkpoint_delete_finished entry=%s gid=%d", a.Entry, a.GID)
		case "adopt":
			ck, err := ops.adopt(dir, a.Entry, a.GID, a.Rec.AllBlocks)
			if err != nil {
				set("adopting it failed: "+err.Error(), filepath.Join("d"+strconv.Itoa(a.GID), a.Entry),
					filepath.Join("d"+strconv.Itoa(a.GID), a.Entry+jail.RecordSuffix))
				continue
			}
			if ck != nil {
				ck.Name = a.Rec.Name
			}
			h.kept = append(h.kept, KeptCheckpoint{Team: h.names[a.GID], VM: a.Rec.VM, Name: a.Rec.Name, Key: a.Entry,
				Gen: a.Rec.Gen, Local: Local{Dir: filepath.Join(dir, a.Entry), VCPUs: a.Rec.VCPUs, MemMiB: a.Rec.MemMiB,
					Team: a.GID, held: ck}})
		}
	}
	for _, m := range jail.Marks(root) {
		jail.DropMarkIfUnused(root, m.GID, m.Entry)
	}
	return nil
}

// fenceInterval is how often a fenced slot's jail is cleaned again.
var fenceInterval = 30 * time.Second

// fencedSlots counts the slots fenced on this host, for the state report (vm.FencedSlots).
var fencedSlots atomic.Int64

// FencedSlots is how many slots this host holds back because a restart could not clean their jails: the deep health
// lists the host while it is above zero.
func FencedSlots() int { return int(fencedSlots.Load()) }

// fenceLeftovers holds back the slot of each jail a restart could not clean (slot never hands it out) and retries the
// clean every fenceInterval, giving the slot back once it succeeds. The host serves on its other slots meanwhile.
func (h *SharedHost) fenceLeftovers(ops restartOps, left []jail.Leftover) {
	if len(left) == 0 {
		return
	}
	h.mu.Lock()
	if h.fenced == nil {
		h.fenced = map[int]string{}
	}
	for _, l := range left {
		log.Printf("level=error event=jail_not_clean jail=%s err=%q: its slot is fenced until a clean succeeds", l.ID, l.Err)
		if n, err := strconv.Atoi(strings.TrimPrefix(l.ID, "vm")); err == nil && "vm"+strconv.Itoa(n) == l.ID {
			h.fenced[n] = l.ID
		}
	}
	if len(h.fenced) > 0 && h.fencedSince.IsZero() {
		h.fencedSince = time.Now()
	}
	fencedSlots.Store(int64(len(h.fenced)))
	h.mu.Unlock()
	go func() {
		t := time.NewTicker(fenceInterval)
		defer t.Stop()
		for {
			select {
			case <-h.stop:
				return
			case <-t.C:
			}
			if h.retryFenced(ops) == 0 {
				return
			}
		}
	}()
}

// FencedVMs is how many slots this host fences because a restart could not clean their jails: each may still hold a
// VMM of the daemon before (jail IDs are vm<slot>, so every jail left unclean fences its slot), so a pool that caps its
// CI VMs (pool.Manager.HeldVMs) counts each as one until a clean succeeds. since is when they were fenced (zero while
// none is), for the state report's oldest held VM (control.CIHeld).
func (h *SharedHost) FencedVMs() (n int, since time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.fenced) == 0 {
		return 0, time.Time{}
	}
	return len(h.fenced), h.fencedSince
}

// FencedMemMiB is the memory the cgroups of fenced slots still hold: a VMM of a previous daemon that outlived its kill
// may hold its guest's memory until its slot is clean, so the host counts it as taken (the pool's admission,
// pool.Manager.HeldMem) and never admits more than it holds.
func (h *SharedHost) FencedMemMiB() int {
	h.mu.Lock()
	ids := make([]string, 0, len(h.fenced))
	for _, id := range h.fenced {
		ids = append(ids, id)
	}
	h.mu.Unlock()
	var bytes int64
	for _, id := range ids {
		bytes += jail.SlotMemBytes(h.cfg.Jails, id)
	}
	return int((bytes + 1<<20 - 1) >> 20)
}

// retryFenced cleans each fenced slot's jail once more and gives back the slots now clean. It returns how many stay
// fenced.
func (h *SharedHost) retryFenced(ops restartOps) int {
	h.mu.Lock()
	ids := map[int]string{}
	for n, id := range h.fenced {
		ids[n] = id
	}
	h.mu.Unlock()
	for n, id := range ids {
		if _, ok := ops.cleanJail(id); !ok {
			continue
		}
		log.Printf("level=warn event=jail_clean_after_fence jail=%s: its slot is served again", id)
		h.mu.Lock()
		delete(h.fenced, n)
		if n < h.next {
			h.free = append(h.free, n)
		}
		h.mu.Unlock()
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.fenced) == 0 {
		h.fencedSince = time.Time{}
	}
	fencedSlots.Store(int64(len(h.fenced)))
	return len(h.fenced)
}

// KeptUsage reports how many bytes domain currently holds in kept checkpoints and its per-domain kept quota limit.
func (h *SharedHost) KeptUsage(domain string) (used, limit int64) {
	limit = h.cfg.KeptPerDomain
	h.mu.Lock()
	gid, ok := h.teams[domain]
	h.mu.Unlock()
	if !ok {
		return 0, limit
	}
	return jail.KeptBytes(gid), limit
}
