//go:build linux

package vm

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/blink-new/blinkvm/host/internal/jail"
	"github.com/blink-new/blinkvm/host/internal/quarantine"
)

// plainOps are a restart's root-only calls done as the test's own user: what PlanKept decided is carried out on
// plain files, with the checks that need no root (a folder of plain files with one name each; the very folder a keep
// recorded). Its jails are plain folders under jailsDir; a clean that the failure hook fails leaves one behind.
type plainOps struct {
	root    string
	adopted []string
	left    int // jails the last restart could not clean
}

// jailsDir is where the test's VMs' jails are (a crash leaves a wake's links to kept files there).
func (o *plainOps) jailsDir() string { return filepath.Join(o.root, "jails") }

func (o *plainOps) endLeftovers() []jail.Leftover {
	ents, _ := os.ReadDir(o.jailsDir())
	var left []jail.Leftover
	for _, e := range ents {
		if l, ok := o.cleanJail(e.Name()); !ok {
			left = append(left, l)
		}
	}
	o.left = len(left)
	return left
}

func (o *plainOps) cleanJail(id string) (jail.Leftover, bool) {
	dir := filepath.Join(o.jailsDir(), id)
	var err error
	if f := jail.KeptFailHook.Load(); f != nil {
		err = (*f)("leftover-wipe", dir)
	}
	if err == nil {
		err = os.RemoveAll(dir)
	}
	if err == nil {
		return jail.Leftover{ID: id}, true
	}
	l := jail.Leftover{ID: id, Err: err, Links: map[jail.FileID]bool{}, LinksKnown: true}
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		var st unix.Stat_t
		if err == nil && d.Type().IsRegular() && unix.Lstat(p, &st) == nil && st.Nlink > 1 {
			l.Links[jail.FileID{Dev: uint64(st.Dev), Ino: st.Ino}] = true
		}
		return nil
	})
	return l, false
}

func (o *plainOps) finishKeep(rec jail.KeptRecord, dir, entry string, gid int) error {
	var st unix.Stat_t
	if err := unix.Lstat(rec.From, &st); err != nil {
		return err
	}
	if rec.Ino == 0 || st.Ino != rec.Ino {
		return errors.New("not the folder the keep recorded")
	}
	return unix.Renameat2(unix.AT_FDCWD, rec.From, unix.AT_FDCWD, filepath.Join(dir, entry), unix.RENAME_NOREPLACE)
}

func (o *plainOps) adopt(dir, entry string, gid int, _ bool) (*jail.Checkpoint, error) {
	p := filepath.Join(dir, entry)
	ents, err := os.ReadDir(p)
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		var st unix.Stat_t
		if err := unix.Lstat(filepath.Join(p, e.Name()), &st); err != nil {
			return nil, err
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 {
			return nil, fmt.Errorf("%s is not a plain file with one name", e.Name())
		}
	}
	o.adopted = append(o.adopted, entry)
	return nil, nil
}

func (o *plainOps) lockDown(string) error { return nil }

// The rule for kept checkpoints (issue 418, as the sandbox layer's invariant test checks it), over seeded random
// histories of keeps and owners' deletes through the real Keep and Remove, wakes a crash leaves running, torn and
// foreign records, a lost owner map and its repair, restarts, and an operator's restores and removes, with any step of a
// keep, a delete, a jail's clean or a quarantine move failing. After every restart:
//   - nothing whose keep was acknowledged is lost: it is served, in place, or in the quarantine whole;
//   - after a clean restart (nothing failed, the map read, every jail cleaned) it is served unless a newer copy of its
//     checkpoint exists: set aside, it counts as lost;
//   - nothing whose delete was acknowledged (or marked), or that an operator removed, is served again;
//   - nothing is served to an owner it is not of, or without its own data;
//   - no keep is served while a newer copy of the same VM's checkpoint exists, its record readable or not.
//
// After an operator's remove, no delete mark of a keep it held stays without a copy. The run reports how often each
// of these was exercised and fails when one never was.
//
// ODR_KEPT_SEEDS sets how many seeds run (300 by default), and ODR_KEPT_SEED runs one again.
func TestKeptCheckpointsSurviveEveryHistory(t *testing.T) {
	n, first := 300, int64(1)
	if v := os.Getenv("ODR_KEPT_SEEDS"); v != "" {
		n, _ = strconv.Atoi(v)
	}
	if v := os.Getenv("ODR_KEPT_SEED"); v != "" {
		first, _ = strconv.ParseInt(v, 10, 64)
		n = 1
	}
	if testing.Short() && n > 30 {
		n = 30
	}
	out := log.Writer()
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(out) })
	var st keptStats
	for i := 0; i < n; i++ {
		seed := first + int64(i)
		if !t.Run(fmt.Sprintf("seed=%d", seed), func(t *testing.T) { keptHistory(t, seed, 50, &st) }) {
			t.Logf("run it again with ODR_KEPT_SEED=%d", seed)
			return
		}
	}
	report := fmt.Sprintf("%d seeds: %d restarts (%d clean), %d checkpoints served; %d keeps acknowledged, %d failed "+
		"(%d after the move); %d torn and %d foreign records; %d maps lost, %d repaired; %d jails fenced; %d operator "+
		"removes that held a marked keep", n, st.restarts, st.clean, st.served, st.kept, st.keepFailed, st.halfKeeps,
		st.torn, st.foreign, st.lostMaps, st.repairs, st.fenced, st.markedRemoves)
	t.Log(report)
	// CI reads the report from this file (ci.yml), since go test shows no log of a passing test. The run's ID is read
	// too: go test keys its cache by the environment a test reads, so a CI run never reuses an earlier run's result
	// (which would write no report).
	_ = os.Getenv("GITHUB_RUN_ID") + os.Getenv("GITHUB_RUN_ATTEMPT")
	if p := os.Getenv("ODR_KEPT_REPORT"); p != "" {
		if err := os.WriteFile(p, []byte(report+"\n"), 0o644); err != nil {
			t.Error(err)
		}
	}
	counts := map[string]int{"restarts": st.restarts, "clean restarts": st.clean, "checkpoints served": st.served,
		"keeps acknowledged": st.kept}
	if n >= 100 {
		for k, v := range map[string]int{"failed keeps": st.keepFailed, "keeps failed after the move": st.halfKeeps,
			"torn records": st.torn, "foreign records": st.foreign, "lost maps": st.lostMaps, "repairs": st.repairs,
			"fenced jails": st.fenced, "removes of a marked keep": st.markedRemoves} {
			counts[k] = v
		}
	}
	for k, v := range counts {
		if v == 0 {
			t.Errorf("the run exercised no %s: it checks nothing about them", k)
		}
	}
}

// keptStats counts what the histories exercised.
type keptStats struct {
	restarts, clean, served, kept, keepFailed, halfKeeps, torn, foreign, lostMaps, repairs, fenced, markedRemoves int
}

// keptFact is what the history made of one keep.
type keptFact struct {
	gid      int
	team     string // the team that kept it: it is served to that team or to none
	vm, name string
	gen      int64
	token    string
	acked    bool // Keep returned nil
	deleted  bool // the owner's delete returned nil, or its mark was written, or a failed keep was undone
	operator bool // an operator removed a quarantined item holding it
	damaged  bool // its record was torn or made to name another domain
}

func keptHistory(t *testing.T, seed int64, steps int, st *keptStats) {
	rng := rand.New(rand.NewSource(seed))
	state, root := t.TempDir(), t.TempDir()
	ops := &plainOps{root: root}
	// A host as a start makes it: the map read once, by openDomains (a second read refuses the map).
	newHost := func() *SharedHost {
		return &SharedHost{cfg: SharedConfig{StateDir: state, FirstTeam: 810000, Jails: jail.Config{Root: root}},
			teams: map[string]int{}, names: map[int]string{}, ops: ops, stop: make(chan struct{})}
	}
	h := newHost()
	if _, err := h.startDomains(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	teams := []string{"t1", "t2"}
	local := jail.LocalRoot(h.cfg.Jails)
	facts := map[string]*keptFact{} // by entry
	handles := map[string]*jail.Checkpoint{}
	var savedMap []byte
	var history []string
	note := func(f string, a ...any) { history = append(history, fmt.Sprintf(f, a...)) }
	fail := func(f string, a ...any) {
		t.Helper()
		t.Fatalf("%s\nhistory:\n  %s", fmt.Sprintf(f, a...), strings.Join(history, "\n  "))
	}
	// A failure hook that fails one random step of the next operation with probability p; armed says it was set.
	arm := func(p float64) (disarm func(), armed bool) {
		if rng.Float64() >= p {
			return func() {}, false
		}
		target := rng.Intn(4)
		count := 0
		kf := func(op, path string) error {
			count++
			if count-1 == target {
				return fmt.Errorf("injected: %s %s", op, filepath.Base(path))
			}
			return nil
		}
		qf := func(op, path string) error { return kf(op, path) }
		jail.KeptFailHook.Store(&kf)
		quarantine.FailHook.Store(&qf)
		return func() {
			jail.KeptFailHook.Store(nil)
			quarantine.FailHook.Store(nil)
		}, true
	}
	dirOf := func(f *keptFact) string { return jail.LocalDir(h.cfg.Jails, f.gid) }
	inPlace := func(e string, f *keptFact) bool {
		b, err := os.ReadFile(filepath.Join(dirOf(f), e, "mem"))
		return err == nil && string(b) == f.token
	}
	names := func(dir string) map[string]bool {
		out := map[string]bool{}
		ents, _ := os.ReadDir(dir)
		for _, e := range ents {
			out[e.Name()] = true
		}
		return out
	}
	slot := 0
	keep := func() {
		team := teams[rng.Intn(2)]
		gid, err := h.Domain(team)
		if err != nil {
			t.Fatal(err)
		}
		vmID, name := "v"+strconv.Itoa(rng.Intn(2)), "c"+strconv.Itoa(rng.Intn(2))
		slot++
		ckpt := filepath.Join(ops.jailsDir(), "vm"+strconv.Itoa(slot), "ckpt")
		from := filepath.Join(ckpt, name)
		if err := os.MkdirAll(from, 0o700); err != nil {
			t.Fatal(err)
		}
		token := fmt.Sprintf("seed %d keep %d", seed, slot)
		if err := os.WriteFile(filepath.Join(from, "mem"), []byte(token), 0o600); err != nil {
			t.Fatal(err)
		}
		dir := jail.LocalDir(h.cfg.Jails, gid)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if rng.Intn(6) == 0 {
			// A crash between the record and the move: the record is on disk, the folder still in its jail.
			var fst unix.Stat_t
			_ = unix.Lstat(from, &fst)
			gen := jail.NextKeptGen()
			entry := jail.NewKeptEntry(gid, vmID, name, gen)
			b, _ := json.Marshal(jail.KeptRecord{GID: gid, Team: team, VM: vmID, Name: name, VCPUs: 1, MemMiB: 128, Key: entry,
				Gen: gen, From: from, Ino: fst.Ino})
			if err := os.WriteFile(filepath.Join(dir, entry+jail.RecordSuffix), b, 0o600); err != nil {
				t.Fatal(err)
			}
			facts[entry] = &keptFact{gid: gid, team: team, vm: vmID, name: name, gen: gen, token: token}
			note("keep %s (%d %s/%s) crashed after its record", entry, gid, vmID, name)
			return
		}
		before := names(dir)
		ck, err := jail.CheckpointAt(ckpt, name, gid)
		if err != nil {
			t.Fatal(err)
		}
		disarm, _ := arm(0.2)
		err = ck.Keep(dir, 0, 0, jail.KeptRecord{GID: gid, Team: team, VM: vmID, Name: name, VCPUs: 1, MemMiB: 128, From: from})
		entry := ck.Entry()
		var rerr error
		if err != nil {
			rerr = ck.Remove() // what keepCheckpoints does with a keep that failed
		}
		disarm()
		if err == nil {
			handles[entry] = ck
			st.kept++
		} else {
			ck.Close()
			st.keepFailed++
		}
		// Every name the keep left in the domain's folder is its own, whatever step failed.
		for n := range names(dir) {
			if e := strings.TrimSuffix(n, jail.RecordSuffix); !before[n] && facts[e] == nil {
				facts[e] = &keptFact{gid: gid, team: team, vm: vmID, name: name, gen: jail.EntryGen(e), token: token}
			}
		}
		// A keep that failed after its move and was undone whole leaves no name behind; it is still this keep's.
		if entry != "" && facts[entry] == nil {
			facts[entry] = &keptFact{gid: gid, team: team, vm: vmID, name: name, gen: jail.EntryGen(entry), token: token}
		}
		if f := facts[entry]; entry != "" && f != nil {
			f.acked = err == nil
			if err != nil {
				st.halfKeeps++
				f.deleted = rerr == nil || jail.MarkedDeleted(local, gid, entry)
				// Finished or undone, never half: undone leaves no name; a failed undo leaves the keep whole, or marked.
				_, derr := os.Lstat(filepath.Join(dir, entry))
				_, recErr := os.Lstat(filepath.Join(dir, entry+jail.RecordSuffix))
				switch {
				case rerr == nil && (derr == nil || recErr == nil):
					fail("keep %s failed after its move (%v) and was undone, but left its folder (%v) or record (%v)", entry, err, derr, recErr)
				case rerr != nil && !f.deleted && (!inPlace(entry, f) || recErr != nil):
					fail("keep %s failed after its move (%v), its undo failed (%v), and it is not whole", entry, err, rerr)
				}
			}
		}
		note("keep %q (%d %s/%s): %v, undone: %v", entry, gid, vmID, name, err, rerr)
	}
	live := func(ok func(e string, f *keptFact) bool) []string {
		var out []string
		for e, f := range facts {
			if ok(e, f) {
				out = append(out, e)
			}
		}
		sort.Strings(out)
		return out
	}
	del := func() {
		l := live(func(e string, f *keptFact) bool { return f.acked && !f.deleted && !f.operator && inPlace(e, f) })
		if len(l) == 0 {
			return
		}
		e := l[rng.Intn(len(l))]
		f := facts[e]
		disarm, _ := arm(0.3)
		var err error
		if ck := handles[e]; ck != nil && rng.Intn(2) == 0 {
			err = ck.Remove() // the owner's delete in the daemon that kept it
		} else {
			err = jail.DeleteKept(local, f.gid, e)
		}
		disarm()
		f.deleted = err == nil || jail.MarkedDeleted(local, f.gid, e)
		note("delete %s: %v (deleted %v)", e, err, f.deleted)
	}
	wake := func() {
		l := live(func(e string, f *keptFact) bool { return inPlace(e, f) })
		if len(l) == 0 {
			return
		}
		e := l[rng.Intn(len(l))]
		slot++
		img := filepath.Join(ops.jailsDir(), "vm"+strconv.Itoa(slot), "image")
		_ = os.MkdirAll(img, 0o700)
		_ = os.Link(filepath.Join(dirOf(facts[e]), e, "mem"), filepath.Join(img, "mem"))
		note("wake %s, left running", e)
	}
	damage := func() {
		l := live(func(e string, f *keptFact) bool {
			_, err := os.Stat(filepath.Join(dirOf(f), e+jail.RecordSuffix))
			return err == nil && inPlace(e, f)
		})
		if len(l) == 0 {
			return
		}
		e := l[rng.Intn(len(l))]
		f := facts[e]
		p := filepath.Join(dirOf(f), e+jail.RecordSuffix)
		b, _ := os.ReadFile(p)
		if rng.Intn(2) == 0 {
			b = b[:len(b)/2]
			st.torn++
			note("tear the record of %s", e)
		} else {
			r, _ := jail.ParseKeptRecord(b)
			r.GID += 1000
			b, _ = json.Marshal(r)
			st.foreign++
			note("make the record of %s name domain %d", e, r.GID)
		}
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		f.damaged = true
	}
	copies := func() map[string]bool { return copiesInQuarantine(local) }
	// newerCopy is a copy of e's checkpoint newer than it, in place or in the quarantine, that its owner did not delete
	// (a deleted copy still on disk is marked, and outranks nothing).
	newerCopy := func(e string, quarantined map[string]bool) string {
		f := facts[e]
		for o, g := range facts {
			if o == e || g.deleted || g.gid != f.gid || g.vm != f.vm || g.name != f.name || g.gen <= f.gen {
				continue
			}
			if quarantined[o] || (inPlace(o, g) && !jail.MarkedDeleted(local, g.gid, o)) {
				return o
			}
		}
		return ""
	}
	restart := func() {
		for _, ck := range handles {
			ck.Close()
		}
		handles = map[string]*jail.Checkpoint{}
		h.Close()
		// What a clean restart must serve: each acknowledged keep in place with its own record.
		due := live(func(e string, f *keptFact) bool {
			_, err := os.Stat(filepath.Join(dirOf(f), e+jail.RecordSuffix))
			return f.acked && !f.deleted && !f.operator && !f.damaged && err == nil && inPlace(e, f)
		})
		disarm, armed := arm(0.3)
		h = newHost()
		ops.adopted, ops.left = nil, 0
		usable, err := h.startDomains() // as NewSharedHost starts: the map, the ids in use, then the kept checkpoints
		disarm()
		clean := !armed && usable && ops.left == 0 && err == nil
		st.restarts++
		st.served += len(ops.adopted)
		st.fenced += ops.left
		if clean {
			st.clean++
		}
		note("restart (clean %v, map %v, %d jails fenced): adopted %v (%v)", clean, usable, ops.left, ops.adopted, err)
		served := check(t, h, facts, local, ops.adopted, fail)
		quarantined := copies()
		for o := range served {
			if e := newerCopy(o, quarantined); e != "" {
				fail("served %s (gen %d) while a newer copy %s (gen %d) of its checkpoint exists", o, facts[o].gen, e, facts[e].gen)
			}
		}
		if !clean {
			return
		}
		for _, e := range due {
			f := facts[e]
			// A domain the map no longer gives to the keep's team is not served to anyone (the record names the team).
			if served[e] || h.names[f.gid] != f.team || newerCopy(e, quarantined) != "" {
				continue
			}
			fail("lost %s (%d %s/%s gen %d) at a clean restart: in place before it, not served after it (quarantined %v)",
				e, f.gid, f.vm, f.name, f.gen, quarantined[e])
		}
	}
	restore := func() {
		items, _ := quarantine.List(local)
		if len(items) == 0 {
			return
		}
		it := items[rng.Intn(len(items))]
		err := quarantine.Restore(it, "test", "", nil)
		note("restore %s: %v", it.ID, err)
	}
	remove := func() {
		items, _ := quarantine.List(local)
		if len(items) == 0 {
			return
		}
		it := items[rng.Intn(len(items))]
		held := jail.KeepsIn(it)
		marked := false
		for _, k := range held {
			marked = marked || jail.MarkedDeleted(local, k.GID, k.Entry)
		}
		err := jail.RemoveQuarantinedKept(it, "test")
		note("remove %s (%v, marked %v): %v", it.ID, held, marked, err)
		if err != nil {
			return
		}
		if marked {
			st.markedRemoves++
		}
		// Whatever else still names a held keep keeps its mark: an item left in the quarantine, or a name in its folder.
		elsewhere := map[jail.HeldKeep]bool{}
		rest, _ := quarantine.List(local)
		for _, r := range rest {
			if r.Name == "" {
				return // an item a failed move left without its metadata may hold any keep: marks stay
			}
			for _, k := range jail.KeepsIn(r) {
				elsewhere[k] = true
			}
		}
		for _, k := range held {
			if f := facts[k.Entry]; f != nil {
				f.operator = true
			}
			_, derr := os.Lstat(filepath.Join(jail.LocalDir(h.cfg.Jails, k.GID), k.Entry))
			_, rerr := os.Lstat(filepath.Join(jail.LocalDir(h.cfg.Jails, k.GID), k.Entry+jail.RecordSuffix))
			if jail.MarkedDeleted(local, k.GID, k.Entry) && derr != nil && rerr != nil && !elsewhere[k] {
				fail("the operator's remove of %s left the delete mark of %s, with nothing left naming it", it.ID, k.Entry)
			}
		}
	}
	loseMap := func() {
		p := filepath.Join(state, domainsFile)
		b, err := os.ReadFile(p)
		if err != nil {
			return
		}
		savedMap = b
		if rng.Intn(2) == 0 {
			err = os.Remove(p)
		} else {
			err = os.WriteFile(p, []byte("{torn"), 0o600)
		}
		if err != nil {
			t.Fatal(err)
		}
		st.lostMaps++
		note("lose the owner map")
		restart()
	}
	repair := func() {
		if savedMap == nil {
			return
		}
		// The operator puts the map back and every set-aside item where it was, then restarts the daemon.
		if err := os.WriteFile(filepath.Join(state, domainsFile), savedMap, 0o600); err != nil {
			t.Fatal(err)
		}
		savedMap = nil
		items, _ := quarantine.List(local)
		for _, it := range items {
			note("repair: restore %s: %v", it.ID, quarantine.Restore(it, "test", "", nil))
		}
		st.repairs++
		restart()
	}
	for i := 0; i < steps; i++ {
		switch r := rng.Intn(22); {
		case r < 7:
			keep()
		case r < 10:
			del()
		case r < 12:
			wake()
		case r < 16:
			restart()
		case r < 17:
			restore()
		case r < 19:
			remove()
		case r < 20:
			damage()
		case r < 21:
			loseMap()
		default:
			repair()
		}
	}
	restart()
}

// check asserts the rule after a restart and returns what it served.
func check(t *testing.T, h *SharedHost, facts map[string]*keptFact, local string, adopted []string, fail func(string, ...any)) map[string]bool {
	t.Helper()
	served := map[string]bool{}
	for _, e := range adopted {
		served[e] = true
		f := facts[e]
		if f == nil {
			fail("served %s, which no keep made", e)
			return served
		}
		if f.deleted || f.operator {
			fail("served %s, which its owner deleted (%v) or an operator removed (%v)", e, f.deleted, f.operator)
		}
		// Served from its owner's folder only, and to the team that kept it.
		b, err := os.ReadFile(filepath.Join(jail.LocalDir(h.cfg.Jails, f.gid), e, "mem"))
		if err != nil || string(b) != f.token {
			fail("served %s from domain %d without its own data (%q, %v)", e, f.gid, b, err)
		}
		if h.names[f.gid] != f.team {
			fail("served %s, team %s's keep, in domain %d, which the host gives team %q", e, f.team, f.gid, h.names[f.gid])
		}
	}
	quarantined := copiesInQuarantine(local)
	for e, f := range facts {
		if !f.acked || f.deleted || f.operator {
			continue
		}
		// A restart whose quarantine move failed leaves the keep where it was, for the next one: not lost.
		b, err := os.ReadFile(filepath.Join(jail.LocalDir(h.cfg.Jails, f.gid), e, "mem"))
		inPlace := err == nil && string(b) == f.token
		if !served[e] && !quarantined[e] && !inPlace {
			fail("lost %s (%d %s/%s gen %d): not served, not in place, not in the quarantine", e, f.gid, f.vm, f.name, f.gen)
		}
	}
	for _, k := range h.kept {
		if f := facts[k.Key]; f != nil && k.Team != f.team {
			fail("the host lists %s, team %s's keep, as team %q's", k.Key, f.team, k.Team)
		}
	}
	// At most one keep of each VM's checkpoint name is served.
	seen := map[string]string{}
	for e := range served {
		f := facts[e]
		k := fmt.Sprintf("%d/%s/%s", f.gid, f.vm, f.name)
		if other, ok := seen[k]; ok {
			fail("served %s and %s, both of %s", e, other, k)
		}
		seen[k] = e
	}
	return served
}

// copiesInQuarantine are the keeps the quarantine holds a copy of, by name, record or not: an item that is a keep's
// folder holding its data, or a keep's folder inside an item that is a domain's folder.
func copiesInQuarantine(local string) map[string]bool {
	out := map[string]bool{}
	items, _ := quarantine.List(local)
	for _, it := range items {
		if it.File {
			continue
		}
		if e := filepath.Base(it.Name); jail.IsKeptEntry(e) {
			if _, err := os.Stat(filepath.Join(it.Path(), "mem")); err == nil {
				out[e] = true
			}
		}
		ents, _ := os.ReadDir(it.Path())
		for _, e := range ents {
			if e.IsDir() && jail.IsKeptEntry(e.Name()) {
				if _, err := os.Stat(filepath.Join(it.Path(), e.Name(), "mem")); err == nil {
					out[e.Name()] = true
				}
			}
		}
	}
	return out
}
