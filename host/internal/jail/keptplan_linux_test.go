package jail

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blink-new/blinkvm/host/internal/quarantine"
)

func rec(gid int, vm, name, key string, gen int64) *KeptRecord {
	return &KeptRecord{GID: gid, Team: "team-" + strconv.Itoa(gid), VM: vm, Name: name, VCPUs: 1, MemMiB: 128, Key: key, Gen: gen}
}

// ops renders a plan as "op path-or-entry" lines, in order.
func ops(plan []KeptAction) string {
	var out []string
	for _, a := range plan {
		switch a.Op {
		case "quarantine":
			out = append(out, "quarantine "+a.Path+" "+strings.Join(a.With, ","))
		default:
			out = append(out, a.Op+" "+a.Entry)
		}
	}
	return strings.Join(out, "\n")
}

var (
	k1  = NewKeptEntry(7, "v", "c", 10)
	k2  = NewKeptEntry(7, "v", "c", 20)
	k3  = NewKeptEntry(7, "w", "c", 5)
	k4  = NewKeptEntry(7, "w", "d", 6)
	k5  = NewKeptEntry(7, "x", "c", 40)
	k6  = NewKeptEntry(8, "v", "c", 30)
	k7  = NewKeptEntry(7, "y", "c", 50) // served, but for k8
	k8  = NewKeptEntry(7, "y", "c", 60) // newer, its record torn
	k9  = NewKeptEntry(7, "z", "c", 70) // served: k10 is older
	k10 = NewKeptEntry(7, "z", "c", 65) // a folder whose record is gone
	k11 = NewKeptEntry(7, "u", "c", 80) // served: k12 is a record alone, no copy
	k12 = NewKeptEntry(7, "u", "c", 90)
	k13 = NewKeptEntry(7, "t", "c", 50) // served: k14 is newer but its owner deleted it
	k14 = NewKeptEntry(7, "t", "c", 60) // marked deleted, its record torn
	k15 = NewKeptEntry(7, "s", "c", 70) // kept by another team than the one the map gives domain 7
	k16 = NewKeptEntry(7, "r", "c", 70) // a record that names no team
)

// What a restart does with each kind of name: the newest valid keep of each VM's checkpoint name is adopted; a
// marked one is finished, never adopted; a record without its folder is finished; a copy whose record is torn or gone
// is set aside and still keeps every older keep of its checkpoint from being served; everything else is quarantined,
// each stray thing alone.
func TestPlanKept(t *testing.T) {
	s := KeptScan{MapUsable: true, Known: map[int]bool{7: true},
		Marked: map[string]bool{markName(7, k3): true, markName(7, k14): true}, Quarantined: map[string]int64{},
		Teams: map[int]string{7: "team-7"}}
	other := rec(7, "s", "c", k15, 70)
	other.Team = "team-8"
	noTeam := rec(7, "r", "c", k16, 70)
	noTeam.Team = ""
	s.Top = []KeptTop{
		{Name: "d7", IsDir: true, Entries: []KeptEntryInfo{
			{Name: k1, IsDir: true}, {Name: k1 + ".json", Regular: true, Rec: rec(7, "v", "c", k1, 10)},
			{Name: k2, IsDir: true}, {Name: k2 + ".json", Regular: true, Rec: rec(7, "v", "c", k2, 20)},
			{Name: k3, IsDir: true}, {Name: k3 + ".json", Regular: true, Rec: rec(7, "w", "c", k3, 5)},
			{Name: k4 + ".json", Regular: true, Rec: rec(7, "w", "d", k4, 6)},
			{Name: "stray.json", Regular: true, RecErr: errors.New("torn")},
			{Name: "orphan", IsDir: true},
			{Name: k5, IsDir: true}, {Name: k5 + ".json", Regular: true, RecErr: errors.New("torn")},
			{Name: "v-a~b", IsDir: true}, {Name: "v-a~b.json", Regular: true, Rec: rec(7, "v", "a~b", "", 1)},
			{Name: k6, IsDir: true}, {Name: k6 + ".json", Regular: true, Rec: rec(8, "v", "c", k6, 30)},
			{Name: k7, IsDir: true}, {Name: k7 + ".json", Regular: true, Rec: rec(7, "y", "c", k7, 50)},
			{Name: k8, IsDir: true}, {Name: k8 + ".json", Regular: true, RecErr: errors.New("torn")},
			{Name: k9, IsDir: true}, {Name: k9 + ".json", Regular: true, Rec: rec(7, "z", "c", k9, 70)},
			{Name: k10, IsDir: true},
			{Name: k11, IsDir: true}, {Name: k11 + ".json", Regular: true, Rec: rec(7, "u", "c", k11, 80)},
			{Name: k12 + ".json", Regular: true, RecErr: errors.New("torn")},
			{Name: k13, IsDir: true}, {Name: k13 + ".json", Regular: true, Rec: rec(7, "t", "c", k13, 50)},
			{Name: k14, IsDir: true}, {Name: k14 + ".json", Regular: true, RecErr: errors.New("torn")},
			{Name: k15, IsDir: true}, {Name: k15 + ".json", Regular: true, Rec: other},
			{Name: k16, IsDir: true}, {Name: k16 + ".json", Regular: true, Rec: noTeam},
		}},
		{Name: "d9", IsDir: true},
		{Name: "loose", IsDir: false},
	}
	got := ops(PlanKept(s))
	for _, want := range []string{
		"adopt " + k2,
		"adopt " + k9,
		"adopt " + k11,
		"adopt " + k13, // the newer k14 is a deleted copy: it outranks nothing
		"quarantine d7/" + k14 + " d7/" + k14 + ".json",
		"quarantine d7/" + k15 + " d7/" + k15 + ".json", // another team's keep: never served to this one
		"quarantine d7/" + k16 + " d7/" + k16 + ".json", // no team: nothing tells whose it is
		"quarantine d7/" + k1 + " d7/" + k1 + ".json",   // an older keep of v/c
		"finish-delete " + k3,
		"finish-keep " + k4,
		"quarantine d7/stray.json ",                   // alone, nothing beside it
		"quarantine d7/orphan ",                       // no record
		"quarantine d7/" + k5 + " d7/" + k5 + ".json", // unreadable record, with its data
		"quarantine d7/v-a~b d7/v-a~b.json",           // a name no served checkpoint has
		"quarantine d7/" + k6 + " d7/" + k6 + ".json", // another domain's record
		"quarantine d7/" + k7 + " d7/" + k7 + ".json", // older than k8, whose record is torn
		"quarantine d7/" + k8 + " d7/" + k8 + ".json",
		"quarantine d7/" + k10 + " ",
		"quarantine d7/" + k12 + ".json ",
		"quarantine d9 ",    // a domain the map does not know
		"quarantine loose ", // not a domain's folder
	} {
		if !strings.Contains(got+"\n", want+"\n") {
			t.Errorf("plan lacks %q:\n%s", want, got)
		}
	}
	if strings.Count(got, "adopt ") != 4 {
		t.Errorf("adopts other than the newest servable keeps:\n%s", got)
	}
	if s.MaxGen() != 90 {
		t.Errorf("the scan's highest generation is %d, want 90", s.MaxGen())
	}
	// A keep a jail the restart could not clean still links is set aside, and so is every keep when such a jail
	// cannot be read through.
	s.Pinned = map[string]bool{"d7/" + k9: true}
	if got := ops(PlanKept(s)); strings.Contains(got, "adopt "+k9) || !strings.Contains(got, "adopt "+k2) {
		t.Errorf("served a keep an unclean jail links:\n%s", got)
	}
	s.Pinned, s.PinAll = nil, true
	if got := ops(PlanKept(s)); strings.Contains(got, "adopt ") {
		t.Errorf("served a keep while an unclean jail could not be read:\n%s", got)
	}
	s.PinAll = false
	// A newer keep of v/c in the quarantine: neither is served.
	s.Quarantined[EntryLineage(k1)] = 25
	if got := ops(PlanKept(s)); strings.Contains(got, "adopt "+k2) {
		t.Errorf("served %s while the quarantine holds a newer keep:\n%s", k2, got)
	}
	// No usable map: everything is set aside, nothing served.
	s.MapUsable = false
	if got := ops(PlanKept(s)); strings.Contains(got, "adopt") || !strings.Contains(got, "quarantine d7 ") {
		t.Errorf("without a map:\n%s", got)
	}
}

// The quarantine counts copies, not records: a keep's folder set aside counts by its name, readable record or not,
// alone or inside a domain's folder; a record set aside alone, or a copy its owner deleted, counts for nothing.
func TestQuarantinedGensCountCopiesOnly(t *testing.T) {
	root := t.TempDir()
	a, b, c := NewKeptEntry(7, "v", "c", 50), NewKeptEntry(7, "w", "c", 60), NewKeptEntry(8, "x", "c", 70)
	d := NewKeptEntry(7, "y", "c", 80)
	if err := markDeleted(root, 7, d); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"d7/" + a, "d8/" + c, "d7/" + d} {
		if err := os.MkdirAll(filepath.Join(root, p), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{"d7/" + a + ".json", "d7/" + b + ".json"} {
		if err := os.WriteFile(filepath.Join(root, p), []byte("{torn"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, m := range [][]string{{"d7/" + a, "d7/" + a + ".json"}, {"d7/" + b + ".json"}, {"d8"}, {"d7/" + d}} {
		if _, err := quarantine.Move(root, m[0], "kept", "test", m[1:]...); err != nil {
			t.Fatal(err)
		}
	}
	got := QuarantinedGens(root)
	want := map[string]int64{EntryLineage(a): 50, EntryLineage(c): 70}
	if len(got) != len(want) || got[EntryLineage(a)] != 50 || got[EntryLineage(c)] != 70 {
		t.Errorf("quarantined generations %v, want %v (a record alone, or a deleted copy, is no copy)", got, want)
	}
}

// A generation read from disk is a floor: no later keep on this host is given one at or below it.
func TestTheGenerationOnlyGrows(t *testing.T) {
	floor := time.Now().Add(time.Hour).UnixNano()
	SeenKeptGen(floor)
	SeenKeptGen(1)
	if g := NextKeptGen(); g <= floor {
		t.Errorf("generation %d after one of %d on disk", g, floor)
	}
	e := NewKeptEntry(7, "v", "c", floor)
	if EntryGen(e) != floor || EntryLineage(e) != EntryLineage(NewKeptEntry(7, "v", "c", 1)) {
		t.Errorf("entry %s carries generation %d and lineage %s", e, EntryGen(e), EntryLineage(e))
	}
	r := KeptRecord{GID: 7, Team: "t", VM: "v", Name: "c", VCPUs: 1, MemMiB: 1, Key: e, Gen: floor + 1}
	if r.Valid(7, e) == "" {
		t.Error("a record whose generation is not its key's is valid")
	}
}

func TestTheNameRuleIsOne(t *testing.T) {
	for _, bad := range []string{"", "a~b", "a.json", ".hidden", "a/b", "k.deleting", strings.Repeat("a", 129)} {
		if ServableName(bad) {
			t.Errorf("%q is servable", bad)
		}
	}
	for _, good := range []string{"a", "sb-1-0", "A_b-9"} {
		if !ServableName(good) {
			t.Errorf("%q is not servable", good)
		}
	}
	e := NewKeptEntry(7, "vm1", "c", 1)
	if !IsKeptEntry(e) || IsKeptEntry("k"+strings.Repeat("g", 32)) || IsKeptEntry("v-c") || NewKeptEntry(7, "vm1", "c", 1) == e ||
		EntryLineage(e) != EntryLineage(NewKeptEntry(7, "vm1", "c", 2)) || EntryLineage(e) == EntryLineage(NewKeptEntry(7, "vm1", "d", 1)) {
		t.Errorf("kept entries: %q", e)
	}
	if g1, g2 := NextKeptGen(), NextKeptGen(); g2 <= g1 {
		t.Errorf("generations %d then %d", g1, g2)
	}
}

// A keep never replaces: a second move to an entry that holds a record or a folder is refused, and what is there
// stays as it was.
func TestMoveKeptNeverReplaces(t *testing.T) {
	from, to := t.TempDir(), t.TempDir()
	open := func(p string) int {
		fd, err := unix.Open(p, unix.O_RDONLY|unix.O_DIRECTORY, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { unix.Close(fd) })
		return fd
	}
	ffd, tfd := open(from), open(to)
	folder := func(token string) {
		if err := os.MkdirAll(filepath.Join(from, "c"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(from, "c", "mem"), []byte(token), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	entry := NewKeptEntry(7, "v", "c", 1)
	folder("one")
	if moved, err := MoveKept(ffd, "c", tfd, entry, []byte(`{"n":1}`)); !moved || err != nil {
		t.Fatalf("first keep: moved %v, %v", moved, err)
	}
	folder("two")
	if moved, err := MoveKept(ffd, "c", tfd, entry, []byte(`{"n":2}`)); moved || !errors.Is(err, unix.EEXIST) {
		t.Fatalf("a second keep to %s: moved %v, %v; want refused", entry, moved, err)
	}
	// A record alone at the entry refuses it too.
	lone := NewKeptEntry(7, "v", "c", 2)
	if err := os.WriteFile(filepath.Join(to, lone+RecordSuffix), []byte(`{"n":3}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if moved, err := MoveKept(ffd, "c", tfd, lone, []byte(`{"n":4}`)); moved || !errors.Is(err, unix.EEXIST) {
		t.Fatalf("a keep over a lone record: moved %v, %v; want refused", moved, err)
	}
	for p, want := range map[string]string{
		filepath.Join(to, entry+RecordSuffix): `{"n":1}`, filepath.Join(to, entry, "mem"): "one",
		filepath.Join(to, lone+RecordSuffix): `{"n":3}`, filepath.Join(from, "c", "mem"): "two",
	} {
		if b, err := os.ReadFile(p); err != nil || string(b) != want {
			t.Errorf("%s holds %q (%v), want %q", p, b, err, want)
		}
	}
}

// The operator's remove of a quarantined keep drops its delete mark once nothing else may hold a copy, whether the
// item is the keep's folder or its whole domain's folder, and whether its record can be read or not.
func TestTheOperatorsRemoveDropsTheMark(t *testing.T) {
	for _, tc := range []struct {
		name, item string
		torn       bool
	}{{"keep", "d7/", false}, {"torn keep", "d7/", true}, {"domain folder", "d7", false}} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			e := NewKeptEntry(7, "v", "c", 1)
			dir := filepath.Join(root, "d7", e)
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			rec := []byte(`{"gid":7,"vm":"v","name":"c","vcpus":1,"memMiB":1,"key":"` + e + `","gen":1}`)
			if tc.torn {
				rec = rec[:10]
			}
			if err := os.WriteFile(dir+RecordSuffix, rec, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := markDeleted(root, 7, e); err != nil {
				t.Fatal(err)
			}
			name, with := tc.item, []string{}
			if name == "d7/" {
				name, with = "d7/"+e, []string{"d7/" + e + RecordSuffix}
			}
			it, err := quarantine.Move(root, name, "vm", "test", with...)
			if err != nil {
				t.Fatal(err)
			}
			if err := RemoveQuarantinedKept(it, "test"); err != nil {
				t.Fatal(err)
			}
			if MarkedDeleted(root, 7, e) {
				t.Errorf("the mark of %s stayed after the operator removed the only copy", e)
			}
		})
	}
}
