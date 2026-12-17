package quarantine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mkdir(t *testing.T, root, name string, files map[string]string) {
	t.Helper()
	d := filepath.Join(root, name)
	if err := os.MkdirAll(d, 0o750); err != nil {
		t.Fatal(err)
	}
	for f, v := range files {
		if err := os.WriteFile(filepath.Join(d, f), []byte(v), 0o640); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAMovedDirectoryKeepsItsDataAndIsListedWithItsReason(t *testing.T) {
	root := t.TempDir()
	mkdir(t, root, "sb-1", map[string]string{"mem": strings.Repeat("m", 10_000), "sandbox.json": ""})
	it, err := Move(root, "sb-1", "sbx", "its record cannot be read")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "sb-1")); !os.IsNotExist(err) {
		t.Fatalf("still in place: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(it.Path(), "mem")); err != nil || len(b) != 10_000 {
		t.Fatalf("data: %d bytes, %v", len(b), err)
	}
	items, err := List(root)
	if err != nil || len(items) != 1 {
		t.Fatalf("list: %+v %v", items, err)
	}
	got := items[0]
	if got.Name != "sb-1" || got.Layer != "sbx" || got.Reason != "its record cannot be read" || got.Bytes < 10_000 ||
		got.From != filepath.Join(root, "sb-1") || got.ID != it.ID {
		t.Fatalf("item %+v", got)
	}
	if n, b := Totals(root, t.TempDir()); n != 1 || b != got.Bytes {
		t.Fatalf("totals %d %d", n, b)
	}
}

func TestAStrayFileIsMovedIntoAnItemOfItsOwn(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "stray"), []byte("x"), 0o640); err != nil {
		t.Fatal(err)
	}
	it, err := Move(root, "stray", "vm", "a stray file")
	if err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(it.Path()); err != nil || string(b) != "x" {
		t.Fatalf("%q %v", b, err)
	}
	if err := Restore(it, "test", "", nil); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(root, "stray")); err != nil || string(b) != "x" {
		t.Fatalf("restored: %q %v", b, err)
	}
}

func TestRestoreWaitsForTheDaemonAndNeverOverwrites(t *testing.T) {
	root := t.TempDir()
	mkdir(t, root, "sb-1", map[string]string{"mem": "m"})
	it, err := Move(root, "sb-1", "sbx", "no record")
	if err != nil {
		t.Fatal(err)
	}
	release, err := Lock(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := Restore(it, "test", "", nil); err == nil || !strings.Contains(err.Error(), "stop it first") {
		t.Fatalf("a restore while a daemon serves the root: %v", err)
	}
	release()
	mkdir(t, root, "sb-1", map[string]string{"other": "o"})
	if err := Restore(it, "test", "", nil); err == nil {
		t.Fatal("a restore overwrote a directory of the same name")
	}
	if err := os.RemoveAll(filepath.Join(root, "sb-1")); err != nil {
		t.Fatal(err)
	}
	found, err := Find(it.ID, t.TempDir(), root)
	if err != nil {
		t.Fatal(err)
	}
	if err := Restore(found, "test", "", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "sb-1", "mem")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "sb-1", Meta)); !os.IsNotExist(err) {
		t.Fatalf("quarantine.json came back with the data: %v", err)
	}
	if items, _ := List(root); len(items) != 0 {
		t.Fatalf("still listed: %+v", items)
	}
	if b, _ := os.ReadFile(filepath.Join(root, Folder, opLog)); !strings.Contains(string(b), "restore item="+it.ID) {
		t.Fatalf("operator log: %q", b)
	}
}

func TestRemoveDeletesAnItemAndNotesIt(t *testing.T) {
	root := t.TempDir()
	mkdir(t, root, "sb-1", map[string]string{"mem": "m"})
	it, err := Move(root, "sb-1", "sbx", "no record")
	if err != nil {
		t.Fatal(err)
	}
	if err := Remove(it, "test"); err != nil {
		t.Fatal(err)
	}
	if items, _ := List(root); len(items) != 0 {
		t.Fatalf("still listed: %+v", items)
	}
	if b, _ := os.ReadFile(filepath.Join(root, Folder, opLog)); !strings.Contains(string(b), "remove item="+it.ID) {
		t.Fatalf("operator log: %q", b)
	}
	if _, err := Find("../sb-1", root); err == nil {
		t.Fatal("Find took a path")
	}
}

func TestADeleteACrashCutShortIsFinishedBySweep(t *testing.T) {
	root := t.TempDir()
	mkdir(t, root, "sb-1"+Tombstone, map[string]string{"mem": "m"})
	mkdir(t, root, Folder+"/item-1"+Tombstone, map[string]string{"mem": "m"})
	mkdir(t, root, "sb-2", map[string]string{"mem": "m"})
	Sweep(root)
	for _, gone := range []string{"sb-1" + Tombstone, Folder + "/item-1" + Tombstone} {
		if _, err := os.Stat(filepath.Join(root, gone)); !os.IsNotExist(err) {
			t.Errorf("%s survived the sweep", gone)
		}
	}
	if err := Delete(filepath.Join(root, "sb-2")); err != nil {
		t.Fatal(err)
	}
	if err := Delete(filepath.Join(root, "sb-2")); err != nil {
		t.Fatalf("deleting what is gone: %v", err)
	}
	ents, _ := os.ReadDir(root)
	for _, e := range ents {
		if e.Name() != Folder {
			t.Errorf("left: %s", e.Name())
		}
	}
}

func TestOnlyOneHolderOfARootsLock(t *testing.T) {
	root := t.TempDir()
	r1, err := Lock(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Lock(root); err == nil {
		t.Fatal("two holders")
	}
	r1()
	r2, err := Lock(root)
	if err != nil {
		t.Fatal(err)
	}
	r2()
}

// The engine's layout: a checkpoint folder in a trust domain's folder, with its record beside it. Both move as one
// item and come back together.
func TestACheckpointFolderMovesWithItsRecordAndComesBackWithIt(t *testing.T) {
	root := t.TempDir()
	mkdir(t, root, "d7/vm-1-ck", map[string]string{"mem": "m"})
	rec := filepath.Join(root, "d7", "vm-1-ck.record")
	if err := os.WriteFile(rec, []byte(`{"gid":7}`), 0o640); err != nil {
		t.Fatal(err)
	}
	it, err := Move(root, "d7/vm-1-ck", "vm", "a domain the map does not know", "d7/vm-1-ck.record", "d7/absent.record")
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(it.ID, `/\`) || len(it.With) != 1 || it.With[0] != "d7/vm-1-ck.record" {
		t.Fatalf("item %+v", it)
	}
	for _, gone := range []string{"d7/vm-1-ck", "d7/vm-1-ck.record"} {
		if _, err := os.Stat(filepath.Join(root, gone)); !os.IsNotExist(err) {
			t.Fatalf("%s is still in place", gone)
		}
	}
	items, _ := List(root)
	if len(items) != 1 || items[0].Name != "d7/vm-1-ck" || len(items[0].With) != 1 {
		t.Fatalf("list: %+v", items)
	}
	if err := Restore(items[0], "test", "", nil); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(rec); err != nil || string(b) != `{"gid":7}` {
		t.Fatalf("record: %q %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(root, "d7", "vm-1-ck", "mem")); err != nil {
		t.Fatal(err)
	}
	for _, extra := range []string{Meta, withDir} {
		if _, err := os.Stat(filepath.Join(root, "d7", "vm-1-ck", extra)); !os.IsNotExist(err) {
			t.Fatalf("%s came back with the data", extra)
		}
	}
}

// A move a crash cut short after its record went into the folder: the next move keeps what was carried.
func TestAMoveACrashCutShortKeepsWhatItCarried(t *testing.T) {
	root := t.TempDir()
	mkdir(t, root, "d7/vm-1-ck", map[string]string{"mem": "m"})
	mkdir(t, root, "d7/vm-1-ck/"+withDir, map[string]string{"d7~vm-1-ck.record": "r"})
	if err := os.WriteFile(filepath.Join(root, "d7", "vm-1-ck", Meta), []byte(`{"name":"d7/vm-1-ck","with":["d7/vm-1-ck.record"]}`), 0o640); err != nil {
		t.Fatal(err)
	}
	it, err := Move(root, "d7/vm-1-ck", "vm", "no record")
	if err != nil {
		t.Fatal(err)
	}
	if len(it.With) != 1 {
		t.Fatalf("lost what the first move carried: %+v", it)
	}
	if err := Restore(it, "test", "", nil); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(root, "d7", "vm-1-ck.record")); err != nil || string(b) != "r" {
		t.Fatalf("%q %v", b, err)
	}
}

func TestOnlyPathsInsideTheRootMove(t *testing.T) {
	root := t.TempDir()
	for _, bad := range []string{"", ".", "../x", "/etc", Folder, Folder + "/x", "a/../../x", "a//b"} {
		if _, err := Move(root, bad, "vm", "x"); err == nil {
			t.Errorf("moved %q", bad)
		}
	}
	mkdir(t, root, "ok", nil)
	if _, err := Move(root, "ok", "vm", "x", "../outside"); err == nil {
		t.Error("carried a path outside the root")
	}
}

// Review of #420: the quarantine never follows a link out of its root.
func TestTheQuarantineFollowsNoLinks(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	mkdir(t, outside, "victim", map[string]string{Meta: `{"name":"x"}`, "sandbox.json": "keep"})
	if err := os.MkdirAll(filepath.Join(root, Folder), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "victim"), filepath.Join(root, Folder, "x-1")); err != nil {
		t.Fatal(err)
	}
	if _, err := Find("x-1", root); err == nil {
		t.Fatal("Find returned a link as an item")
	}
	it := Item{Name: "x", ID: "x-1", Root: root}
	called := false
	if err := Restore(it, "test", "", func(string) error { called = true; return nil }); err == nil || called {
		t.Fatalf("restored through a link (prepare ran: %v): %v", called, err)
	}
	if _, err := os.Stat(filepath.Join(outside, "victim", Meta)); err != nil {
		t.Fatal("a restore through a link touched data outside the root")
	}
	// A domain folder that is a link out of the root is neither moved from nor restored into.
	if err := os.Symlink(outside, filepath.Join(root, "d7")); err != nil {
		t.Fatal(err)
	}
	if _, err := Move(root, "d7/victim", "vm", "x"); err == nil {
		t.Fatal("moved through a link")
	}
}

// Third review of #420: what a move carries is listed before it moves, so a crash part way never orphans it, and a
// restore never deletes a carried file quarantine.json does not name.
func TestCarriedFilesAreListedBeforeTheyMoveAndNeverDeleted(t *testing.T) {
	root := t.TempDir()
	mkdir(t, root, "d7/vm-1-ck", map[string]string{"mem": "m"})
	if err := os.WriteFile(filepath.Join(root, "d7", "vm-1-ck.record"), []byte("r"), 0o640); err != nil {
		t.Fatal(err)
	}
	// A crash after the record moved in but before the final metadata: the provisional quarantine.json names it.
	mkdir(t, root, "d7/vm-1-ck/"+withDir, nil)
	if err := os.Rename(filepath.Join(root, "d7", "vm-1-ck.record"), filepath.Join(root, "d7", "vm-1-ck", withDir, "d7~vm-1-ck.record")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "d7", "vm-1-ck", Meta), []byte(`{"name":"d7/vm-1-ck","with":["d7/vm-1-ck.record","d7/other.record"]}`), 0o640); err != nil {
		t.Fatal(err)
	}
	it, err := Move(root, "d7/vm-1-ck", "vm", "no record")
	if err != nil {
		t.Fatal(err)
	}
	// A file nobody listed, put in by hand: the restore leaves it and says so.
	if err := os.WriteFile(filepath.Join(it.Path(), withDir, "stray"), []byte("s"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := Restore(it, "test", "", nil); err == nil || !strings.Contains(err.Error(), "does not name") {
		t.Fatalf("a restore with an unlisted carried file: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(root, "d7", "vm-1-ck.record")); err != nil || string(b) != "r" {
		t.Fatalf("the listed record: %q %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(root, "d7", "vm-1-ck", withDir, "stray")); err != nil {
		t.Fatalf("the unlisted file was deleted: %v", err)
	}
}

// Fourth review of #420, finding 2: a crash after a carried file was listed but before it moved; the next Move
// carries it (even when called without it), and Restore puts everything back without asking for the real record's
// removal.
func TestACarriedFileListedBeforeACrashStillMoves(t *testing.T) {
	root := t.TempDir()
	mkdir(t, root, "d7/vm-1-ck", map[string]string{"mem": "m"})
	rec := filepath.Join(root, "d7", "vm-1-ck.record")
	if err := os.WriteFile(rec, []byte("r"), 0o640); err != nil {
		t.Fatal(err)
	}
	// The provisional quarantine.json names the record; the crash came before it moved and before the rename.
	if err := os.WriteFile(filepath.Join(root, "d7", "vm-1-ck", Meta), []byte(`{"name":"d7/vm-1-ck","with":["d7/vm-1-ck.record"]}`), 0o640); err != nil {
		t.Fatal(err)
	}
	it, err := Move(root, "d7/vm-1-ck", "vm", "no record")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(rec); !os.IsNotExist(err) {
		t.Fatalf("the listed record stayed at the root: %v", err)
	}
	if len(it.With) != 1 {
		t.Fatalf("with %v", it.With)
	}
	if err := Restore(it, "test", "", nil); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(rec); err != nil || string(b) != "r" {
		t.Fatalf("%q %v", b, err)
	}
}

// Fourth review of #420, note 4: places are checked before prepare writes anything.
func TestARefusedRestoreWritesNothing(t *testing.T) {
	root := t.TempDir()
	mkdir(t, root, "sb-1", map[string]string{"mem": "m"})
	it, err := Move(root, "sb-1", "sbx", "no record")
	if err != nil {
		t.Fatal(err)
	}
	mkdir(t, root, "sb-1", nil) // the place is taken
	called := false
	if err := Restore(it, "test", "", func(string) error { called = true; return nil }); err == nil || called {
		t.Fatalf("a restore to a taken place ran prepare (%v): %v", called, err)
	}
}
