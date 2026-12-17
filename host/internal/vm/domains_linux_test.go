//go:build linux

package vm

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/jail"
	"github.com/blink-new/blinkvm/host/internal/quarantine"
)

func testHost(t *testing.T, state, root string) *SharedHost {
	t.Helper()
	h := &SharedHost{cfg: SharedConfig{StateDir: state, FirstTeam: 810000, Jails: jail.Config{Root: root}},
		teams: map[string]int{}, names: map[int]string{}, ops: &plainOps{root: root}}
	if err := h.loadDomains(); err != nil {
		t.Fatal(err)
	}
	return h
}

func TestTrustDomainsSurviveARestart(t *testing.T) {
	state, root := t.TempDir(), t.TempDir()
	h := testHost(t, state, root)
	a, _ := h.Domain("1001")
	b, _ := h.Domain("2002")
	if a != 810000 || b != 810001 {
		t.Fatalf("first domains: %d %d", a, b)
	}
	// A restarted daemon meets the teams in another order: each keeps its own domain, and a new one gets a new number.
	h2 := testHost(t, state, root)
	c, _ := h2.Domain("3003")
	b2, _ := h2.Domain("2002")
	a2, _ := h2.Domain("1001")
	if a2 != a || b2 != b || c != 810002 {
		t.Fatalf("after a restart: a %d b %d c %d", a2, b2, c)
	}
	if fi, err := os.Stat(filepath.Join(state, domainsFile)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the map's file: %v %v", fi, err)
	}
}

func TestADomainThatCannotBeRecordedIsNotAssigned(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state")
	if err := os.WriteFile(state, nil, 0o600); err != nil { // a file where the directory should be
		t.Fatal(err)
	}
	h := &SharedHost{cfg: SharedConfig{StateDir: state, FirstTeam: 810000}, teams: map[string]int{}, names: map[int]string{}}
	if gid, err := h.Domain("1001"); err == nil || gid != 0 {
		t.Fatalf("assigned %d without recording it", gid)
	}
	if len(h.teams) != 0 {
		t.Fatal("kept an unrecorded domain")
	}
}

func TestAMapThatGivesTwoTeamsOneDomainIsRefused(t *testing.T) {
	state := t.TempDir()
	if err := os.WriteFile(filepath.Join(state, domainsFile), []byte(`{"teams":{"a":810000,"b":810000}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	h := &SharedHost{cfg: SharedConfig{StateDir: state, FirstTeam: 810000}, teams: map[string]int{}, names: map[int]string{}}
	if err := h.loadDomains(); err == nil {
		t.Fatal("loaded a map with two teams in one domain")
	}
}

func plant(t *testing.T, paths ...string) {
	t.Helper()
	for _, p := range paths {
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "mem"), []byte("the only copy"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func quarantined(t *testing.T, root string) []string {
	t.Helper()
	items, _ := filepath.Glob(filepath.Join(jail.LocalRoot(jail.Config{Root: root}), ".quarantine", "*"))
	return items
}

// A start never deletes a checkpoint it cannot account for: it sets it aside.
func TestKeptCheckpointsWithoutARecordedOwnerAreQuarantined(t *testing.T) {
	state, root := t.TempDir(), t.TempDir()
	h := testHost(t, state, root)
	gid, _ := h.Domain("1001")
	local := jail.LocalRoot(jail.Config{Root: root})
	known := jail.LocalDir(jail.Config{Root: root}, gid)
	plant(t,
		filepath.Join(known, "vm1-c"),            // no record
		filepath.Join(known, "vm2-c"),            // a record for another domain
		filepath.Join(local, "d899999", "vm3-c"), // a domain the map does not know
		filepath.Join(local, "not-a-domain"),     // not a domain's directory
		filepath.Join(known, "vm4-c"),            // its owner's delete a crash cut short: finished, not quarantined
		filepath.Join(known, "vm6-c.x"),          // a name no served checkpoint can have
	)
	rec := func(vm, name string) []byte {
		return []byte(`{"gid":` + strconv.Itoa(gid) + `,"team":"1001","vm":"` + vm + `","name":"` + name + `","vcpus":2,"memMiB":4096}`)
	}
	for entry, b := range map[string][]byte{"vm4-c": rec("vm4", "c"), "vm6-c.x": rec("vm6", "c.x")} {
		if err := os.WriteFile(filepath.Join(known, entry+".json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(known, "vm2-c.json"), []byte(`{"gid":899999,"vm":"vm2","name":"c","vcpus":2,"memMiB":4096}`), 0o600); err != nil {
		t.Fatal(err)
	}
	mark(t, local, gid, "vm4-c")
	h2 := testHost(t, state, root)
	if err := h2.adoptKept(true); err != nil {
		t.Fatal(err)
	}
	if len(h2.Kept()) != 0 {
		t.Fatalf("adopted %v", h2.Kept())
	}
	if left, _ := os.ReadDir(known); len(left) != 0 {
		t.Fatalf("left in the known domain: %v", left)
	}
	// vm1-c, vm2-c with its record, d899999, not-a-domain and vm6-c.x with its record: five items, every byte kept.
	if items := quarantined(t, root); len(items) != 5 {
		t.Fatalf("quarantined %v", items)
	}
	if jail.MarkedDeleted(local, gid, "vm4-c") {
		t.Fatal("the mark of a finished delete stayed, with no copy left")
	}
}

func mark(t *testing.T, local string, gid int, entry string) {
	t.Helper()
	dir := filepath.Join(local, jail.DeletedMarks)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "d"+strconv.Itoa(gid)+"~"+entry), nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

// An owner's delete is never undone: a copy whose record cannot be read keeps the delete's mark while it is
// quarantined, so a restore of it is deleted at the next start, never adopted; the mark goes once no copy remains.
func TestACopyThatCannotBeReadKeepsItsMark(t *testing.T) {
	state, root := t.TempDir(), t.TempDir()
	h := testHost(t, state, root)
	gid, _ := h.Domain("1001")
	local := jail.LocalRoot(jail.Config{Root: root})
	known := jail.LocalDir(jail.Config{Root: root}, gid)
	plant(t, filepath.Join(known, "vm7-c"))
	if err := os.WriteFile(filepath.Join(known, "vm7-c.json"), []byte("{torn"), 0o600); err != nil {
		t.Fatal(err)
	}
	mark(t, local, gid, "vm7-c")
	h2 := testHost(t, state, root)
	if err := h2.adoptKept(true); err != nil {
		t.Fatal(err)
	}
	items, err := quarantine.List(local)
	if err != nil || len(items) != 1 {
		t.Fatalf("quarantined %v, %v", items, err)
	}
	if !jail.MarkedDeleted(local, gid, "vm7-c") {
		t.Fatal("a copy that cannot be read lost its delete's mark")
	}
	// The operator mends the record and restores the item: the next start finishes the owner's delete.
	it := items[0]
	if err := os.WriteFile(filepath.Join(it.Path(), "quarantine.with", "d"+strconv.Itoa(gid)+"~vm7-c.json"),
		[]byte(`{"gid":`+strconv.Itoa(gid)+`,"team":"1001","vm":"vm7","name":"c","vcpus":2,"memMiB":4096}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := quarantine.Restore(it, "test", "", nil); err != nil {
		t.Fatal(err)
	}
	h3 := testHost(t, state, root)
	if err := h3.adoptKept(true); err != nil {
		t.Fatal(err)
	}
	if len(h3.Kept()) != 0 {
		t.Fatalf("a checkpoint its owner deleted was adopted: %v", h3.Kept())
	}
	if left, _ := os.ReadDir(known); len(left) != 0 {
		t.Fatalf("left in the domain: %v", left)
	}
	if jail.MarkedDeleted(local, gid, "vm7-c") {
		t.Fatal("the mark stayed with no copy left")
	}
}

func TestWithoutAnOwnerMapEveryKeptCheckpointIsQuarantined(t *testing.T) {
	state, root := t.TempDir(), t.TempDir()
	h := testHost(t, state, root)
	gid, _ := h.Domain("1001")
	plant(t, filepath.Join(jail.LocalDir(jail.Config{Root: root}, gid), "vm1-c"))
	// The map is lost: neither the domain nor anything kept in it can be matched to an owner.
	if err := os.Remove(filepath.Join(state, domainsFile)); err != nil {
		t.Fatal(err)
	}
	h2 := &SharedHost{cfg: h.cfg, teams: map[string]int{}, names: map[int]string{}, ops: h.ops}
	usable, err := h2.openDomains()
	if err != nil || usable {
		t.Fatalf("a missing map: usable %v, %v", usable, err)
	}
	if err := h2.adoptKept(usable); err != nil {
		t.Fatal(err)
	}
	if items := quarantined(t, root); len(items) != 1 {
		t.Fatalf("quarantined %v", items)
	}
	// An unreadable map is set aside, not deleted, and the host starts a fresh one.
	if err := os.WriteFile(filepath.Join(state, domainsFile), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	h3 := &SharedHost{cfg: h.cfg, teams: map[string]int{}, names: map[int]string{}, ops: h.ops}
	if usable, err := h3.openDomains(); err != nil || usable {
		t.Fatalf("an unreadable map: usable %v, %v", usable, err)
	}
	if aside, _ := filepath.Glob(filepath.Join(state, domainsFile+".unreadable-*")); len(aside) != 1 {
		t.Fatalf("the unreadable map was not set aside: %v", aside)
	}
}

// A lost map's next ids start above every id the host's files carry, read from the names and fields that hold one:
// a delete mark's domain counts, and a byte count or a VM id that happens to look like an id does not.
func TestIDsInUseReadOnlyIDs(t *testing.T) {
	state, root := t.TempDir(), t.TempDir()
	h := testHost(t, state, root)
	local := jail.LocalRoot(jail.Config{Root: root})
	if err := os.MkdirAll(filepath.Join(local, jail.DeletedMarks), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(local, jail.DeletedMarks, "d812345~"+jail.NewKeptEntry(812345, "vm1", "c", 1)), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	item := filepath.Join(local, quarantine.Folder, "vm-850000-1")
	if err := os.MkdirAll(item, 0o700); err != nil {
		t.Fatal(err)
	}
	meta := `{"layer":"vm","name":"d811000/k0000000000000001","bytes":850000,"id":"vm-850000-1"}`
	if err := os.WriteFile(filepath.Join(item, quarantine.Meta), []byte(meta), 0o600); err != nil {
		t.Fatal(err)
	}
	h.idsInUse()
	if h.next0 != 812346 {
		t.Fatalf("next id %d, want 812346 (above the mark's domain, ignoring the byte count)", h.next0)
	}
}

// A keep a crash cut short between its record and its move is finished at the next start, while its folder is still
// in its jail (the jails are wiped after that), and the checkpoint is then served.
func TestAnInterruptedKeepIsFinished(t *testing.T) {
	state, root := t.TempDir(), t.TempDir()
	h := testHost(t, state, root)
	gid, _ := h.Domain("1001")
	ops := h.ops.(*plainOps)
	from := filepath.Join(ops.jailsDir(), "vm1", "ckpt", "c")
	if err := os.MkdirAll(from, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(from, "mem"), []byte("ours"), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(from)
	entry := jail.NewKeptEntry(gid, "vm1", "c", 1)
	rec := jail.KeptRecord{GID: gid, Team: "1001", VM: "vm1", Name: "c", VCPUs: 1, MemMiB: 128, Key: entry, Gen: 1, From: from,
		Ino: fi.Sys().(*syscall.Stat_t).Ino}
	dir := jail.LocalDir(jail.Config{Root: root}, gid)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(rec)
	if err := os.WriteFile(filepath.Join(dir, entry+jail.RecordSuffix), b, 0o600); err != nil {
		t.Fatal(err)
	}
	h2 := testHost(t, state, root)
	h2.ops = ops
	if err := h2.adoptKept(true); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, entry, "mem")); err != nil || string(got) != "ours" {
		t.Fatalf("the interrupted keep was not finished: %q %v", got, err)
	}
	if len(ops.adopted) != 1 || ops.adopted[0] != entry {
		t.Fatalf("adopted %v, want %s", ops.adopted, entry)
	}
}

// A restart's keeps come after every generation on disk, even one a clock that later stepped back gave: the next
// generation is above the highest an entry's name carries.
func TestARestartSeesTheGenerationsOnDisk(t *testing.T) {
	state, root := t.TempDir(), t.TempDir()
	h := testHost(t, state, root)
	gid, _ := h.Domain("1001")
	ahead := time.Now().Add(24 * time.Hour).UnixNano()
	plant(t, filepath.Join(jail.LocalDir(jail.Config{Root: root}, gid), jail.NewKeptEntry(gid, "vm1", "c", ahead)))
	h2 := testHost(t, state, root)
	if err := h2.adoptKept(true); err != nil {
		t.Fatal(err)
	}
	if g := jail.NextKeptGen(); g <= ahead {
		t.Fatalf("the next generation %d is not above %d, on disk", g, ahead)
	}
}

// A slot whose jail a restart could not clean is never handed out while it is fenced, and is handed out again once a
// later clean succeeds.
func TestAFencedSlotIsHandedOutOnlyOnceClean(t *testing.T) {
	h := testHost(t, t.TempDir(), t.TempDir())
	h.next, h.stop = 1, make(chan struct{})
	defer close(h.stop)
	ops := h.ops.(*plainOps)
	h.fenceLeftovers(ops, []jail.Leftover{{ID: "vm1", Err: errors.New("busy")}, {ID: "vm3", Err: errors.New("busy")}})
	if FencedSlots() != 2 {
		t.Fatalf("%d slots fenced, want 2", FencedSlots())
	}
	var got []int
	for i := 0; i < 3; i++ {
		got = append(got, h.slot())
	}
	for _, s := range got {
		if s == 1 || s == 3 {
			t.Fatalf("a fenced slot was handed out: %v", got)
		}
	}
	if n := h.retryFenced(ops); n != 0 || FencedSlots() != 0 {
		t.Fatalf("%d slots still fenced after a clean that succeeds", n)
	}
	back := map[int]bool{h.slot(): true, h.slot(): true}
	if !back[1] || !back[3] {
		t.Fatalf("the cleaned slots were not handed out again: %v", back)
	}
}

// Every slot a restart could not clean counts as one VMM the host still holds (FencedVMs, pool.Manager.HeldVMs) until a
// later clean succeeds, so a host capped at one CI VM admits none while one may survive from the daemon before. It
// also says since when, for the state report's oldest held VM (control.CIHeld).
func TestAFencedSlotCountsAsAHeldVMMUntilClean(t *testing.T) {
	h := testHost(t, t.TempDir(), t.TempDir())
	h.next, h.stop = 1, make(chan struct{})
	defer close(h.stop)
	if n, since := h.FencedVMs(); n != 0 || !since.IsZero() {
		t.Fatalf("%d VMMs held since %v with no slot fenced", n, since)
	}
	ops := h.ops.(*plainOps)
	before := time.Now()
	h.fenceLeftovers(ops, []jail.Leftover{{ID: "vm2", Err: errors.New("busy")}})
	if n, since := h.FencedVMs(); n != 1 || since.Before(before) || since.After(time.Now()) {
		t.Fatalf("%d VMMs held since %v with one slot fenced at %v, want 1 since then", n, since, before)
	}
	if n := h.retryFenced(ops); n != 0 {
		t.Fatalf("%d slots still fenced after a clean that succeeds", n)
	}
	if n, since := h.FencedVMs(); n != 0 || !since.IsZero() {
		t.Fatalf("%d VMMs still held since %v after a clean that succeeds", n, since)
	}
}

// A fenced slot's memory (its cgroups' memory.current) counts as taken until the slot is clean.
func TestAFencedSlotsMemoryIsCountedUntilClean(t *testing.T) {
	cgfs := t.TempDir()
	h := testHost(t, t.TempDir(), t.TempDir())
	h.cfg.Jails.CgroupFS, h.cfg.Jails.Cgroup = cgfs, "odr"
	cg := filepath.Join(cgfs, "odr", "d810000", "vm3")
	if err := os.MkdirAll(cg, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cg, "memory.current"), []byte("1073741824\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := h.FencedMemMiB(); got != 0 {
		t.Fatalf("%d MiB counted with no slot fenced", got)
	}
	h.fenced = map[int]string{3: "vm3"}
	if got := h.FencedMemMiB(); got != 1024 {
		t.Fatalf("a fenced slot holding 1 GiB counts %d MiB", got)
	}
	delete(h.fenced, 3)
	if got := h.FencedMemMiB(); got != 0 {
		t.Fatalf("%d MiB still counted once the slot is clean", got)
	}
}

// A shared host launches a VM only for a team named by its GitHub account id, whoever calls it: a login, a name with
// a leading zero or none is refused before anything is made.
func TestALaunchNeedsAnAccountID(t *testing.T) {
	h := testHost(t, t.TempDir(), t.TempDir())
	for _, team := range []string{"", "octocat", "0123", "-5", "12a"} {
		if _, err := h.Launch(context.Background(), LaunchOptions{ID: "v", Team: team}); err == nil ||
			!strings.Contains(err.Error(), "GitHub account id") {
			t.Errorf("team %q: %v", team, err)
		}
	}
	if !IsAccountID("583231") || IsAccountID("0") {
		t.Error("the account id rule")
	}
}

func TestSharedHostRegisterKeptRetainsOnFailedRemoveAndPrunes(t *testing.T) {
	state, root := t.TempDir(), t.TempDir()
	h := testHost(t, state, root)
	domain := SandboxDomain("100001")
	gid, err := h.Domain(domain)
	if err != nil {
		t.Fatal(err)
	}
	stageRoot := filepath.Join(t.TempDir(), "ckpt")
	if err := os.MkdirAll(filepath.Join(stageRoot, "run-1"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stageRoot, "run-1", "mem"), []byte("m"), 0o600); err != nil {
		t.Fatal(err)
	}
	ck, err := jail.CheckpointAt(stageRoot, "run-1", gid)
	if err != nil {
		t.Fatal(err)
	}
	domDir := jail.LocalDir(h.cfg.Jails, gid)
	rec := jail.KeptRecord{GID: gid, Team: domain, VM: "h1-00000000000000ee", Name: "run-1", VCPUs: 1, MemMiB: 256, From: filepath.Join(stageRoot, "run-1")}
	if err := ck.Keep(domDir, 0, 0, rec); err != nil {
		t.Fatal(err)
	}
	entry := ck.Entry()
	keptPath := filepath.Join(domDir, entry)
	loc := Local{Dir: keptPath, VCPUs: 1, MemMiB: 256, Team: gid, held: ck}
	kc := KeptCheckpoint{Team: domain, VM: rec.VM, Name: rec.Name, Key: entry, Gen: jail.EntryGen(entry), Local: loc}
	h.registerKept(kc)
	h.registerKept(kc) // duplicate registration is ignored
	got := h.KeptFor(domain)
	if len(got) != 1 || got[0].Key != entry || got[0].VM != rec.VM {
		t.Fatalf("KeptFor(%q) = %+v, want single entry %s", domain, got, entry)
	}
	if other := h.KeptFor(SandboxDomain("100002")); len(other) != 0 {
		t.Fatalf("KeptFor other domain = %+v, want empty", other)
	}

	fail := func(op, p string) error {
		if op == "rename" && p == keptPath {
			return errors.New("busy")
		}
		return nil
	}
	quarantine.FailHook.Store(&fail)
	t.Cleanup(func() { quarantine.FailHook.Store(nil) })
	if err := got[0].Local.Remove(); err == nil {
		t.Fatal("expected Remove to fail under FailHook")
	}
	h.PruneKept()
	if still := h.KeptFor(domain); len(still) != 1 || still[0].Local.Path() == "" {
		t.Fatalf("failed Remove dropped live handle from SharedHost: %+v", still)
	}

	quarantine.FailHook.Store(nil)
	if err := loc.Remove(); err != nil {
		t.Fatalf("retry Remove: %v", err)
	}
	if loc.Path() != "" {
		t.Fatalf("expected checkpoint handle FDs closed after Remove, path=%q", loc.Path())
	}
	h.PruneKept()
	if after := h.KeptFor(domain); len(after) != 0 {
		t.Fatalf("KeptFor after Remove = %+v, want empty", after)
	}
	h.mu.Lock()
	remaining := len(h.kept)
	h.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("internal h.kept retained %d closed entries", remaining)
	}
}
