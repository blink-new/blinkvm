package sbx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/quarantine"
)

// An operator restores a quarantined sandbox: with --owner when its record was what was missing, and the next start
// serves it under that owner.
func TestAQuarantinedSandboxIsRestoredWithTheOwnerTheOperatorNames(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.goLocal()
	name := filepath.Base(c.dir)                                                       // the checkpoint's own name (its clone's ID), not the sandbox's ID
	if err := os.WriteFile(filepath.Join(c.dir, recordName), nil, 0o640); err != nil { // torn by a crash
		t.Fatal(err)
	}
	if n := recoverOn(t, root); n != 0 {
		t.Fatalf("%d served with a torn record", n)
	}
	items, _ := quarantine.List(root)
	if len(items) != 1 || items[0].Name != name {
		t.Fatalf("quarantine: %+v", items)
	}
	it := items[0]
	prep := func(o RestoreOptions) func(string) error {
		return func(dir string) error { return PrepareRestore(dir, o) }
	}
	target := RestoreTarget(it.Name)
	if err := quarantine.Restore(it, "test", target, prep(RestoreOptions{})); err == nil || !strings.Contains(err.Error(), "--owner") {
		t.Fatalf("a restore without the owner it lacks: %v", err)
	}
	if err := quarantine.Restore(it, "test", target, prep(RestoreOptions{Owner: "team-b/s-9", Template: "t2", ID: id})); err != nil {
		t.Fatal(err)
	}
	h2 := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	if n := h2.m.Recover(); n != 1 {
		t.Fatalf("%d served after the restore", n)
	}
	h2.m.rootLock()
	s, err := h2.m.get(Owner{Team: "team-b", Session: "s-9"}, id)
	if err != nil {
		t.Fatalf("not served under the operator's owner: %v", err)
	}
	if s.template != "t2" || s.idle.state != StateLocal {
		t.Fatalf("restored as %+v", s)
	}
}

// A quarantined checkpoint whose record is whole comes back under its own name, with the sandbox's ID from its record
// (the directory is named by the clone's ID, never the sandbox's).
func TestAQuarantinedSandboxWithItsRecordIsRestoredAsItWas(t *testing.T) {
	root := t.TempDir()
	h := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	id, c := h.goLocal()
	name := filepath.Base(c.dir)
	if name == id {
		t.Fatal("the test needs a checkpoint named apart from its sandbox")
	}
	it, err := quarantine.Move(root, name, layer, "a test")
	if err != nil {
		t.Fatal(err)
	}
	prep := func(dir string) error { return PrepareRestore(dir, RestoreOptions{}) }
	if err := quarantine.Restore(it, "test", RestoreTarget(it.Name), prep); err != nil {
		t.Fatalf("restoring a checkpoint with its record: %v", err)
	}
	h2 := newIdleHarness(t, root, Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second})
	if n := h2.m.Recover(); n != 1 {
		t.Fatalf("%d served after the restore", n)
	}
	h2.m.rootLock()
	if _, err := h2.m.get(me, id); err != nil {
		t.Fatalf("not served under its own ID and owner: %v", err)
	}
}

func TestPrepareRestore(t *testing.T) {
	mk := func(files map[string]string) string {
		d := t.TempDir()
		for f, v := range files {
			if err := os.WriteFile(filepath.Join(d, f), []byte(v), 0o640); err != nil {
				t.Fatal(err)
			}
		}
		return d
	}
	rec := `{"id":"sb-1","team":"a","session":"b","template":"t2"}`
	// A wake the scan could not tell: the operator vouches the VM is gone, and the record comes back.
	d := mk(map[string]string{wakingName: rec, wakeName: "{}"})
	if err := PrepareRestore(d, RestoreOptions{}); err != nil {
		t.Fatal(err)
	}
	if r, err := readRecord(d); err != nil || r.Team != "a" || r.ID != "sb-1" {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := os.Stat(filepath.Join(d, wakeName)); !os.IsNotExist(err) {
		t.Fatal("the wake's process note stayed")
	}
	// Issue 495: a quarantined checkpoint a wake retired keeps its record: its generation, lifetime and events come back.
	retired := `{"id":"sb-2","team":"a","session":"b","template":"t2","gen":7,"idleAfterMs":45000,"events":[{"type":"rolled_back"}]}`
	d = mk(map[string]string{retiredName: retired})
	if err := PrepareRestore(d, RestoreOptions{}); err != nil {
		t.Fatal(err)
	}
	// Its owner is told that what ran after the checkpoint is gone: a rolled_back event is added.
	if r, err := readRecord(d); err != nil || r.ID != "sb-2" || r.Gen != 7 || r.IdleAfter != 45000 || len(r.Events) != 2 ||
		r.Events[1].Type != "rolled_back" || !strings.Contains(r.Events[1].Message, "Restored by an operator") {
		t.Fatalf("a retired checkpoint's record after its restore: %+v %v", r, err)
	}
	if _, err := os.Stat(filepath.Join(d, retiredName)); !os.IsNotExist(err) {
		t.Fatal("the retired record stayed beside the restored one")
	}
	// A record that names its owner is kept: --owner would replace it.
	d = mk(map[string]string{recordName: rec})
	if err := PrepareRestore(d, RestoreOptions{Owner: "x/y", Template: "t2", ID: "sb-9"}); err == nil {
		t.Fatal("--owner replaced a readable record")
	}
	// A half-done move's copy comes back under its checkpoint's own name.
	d = mk(map[string]string{recordName: rec})
	if err := PrepareRestore(d, RestoreOptions{}); err != nil || RestoreTarget("ck-1.new") != "ck-1" {
		t.Fatalf("%q %v", RestoreTarget("ck-1.new"), err)
	}
	d = mk(map[string]string{"mem": "m"})
	for _, o := range []RestoreOptions{{Owner: "x", Template: "t", ID: "sb-1"}, {Owner: "x/y", ID: "sb-1"},
		{Owner: "x/y", Template: "t2"}, {Owner: "x/y", Template: "t2", ID: "../x"}} {
		if err := PrepareRestore(d, o); err == nil {
			t.Fatalf("accepted %+v", o)
		}
	}
	if err := PrepareRestore(d, RestoreOptions{Owner: "x/y", Template: "t2"}); err == nil ||
		!strings.Contains(err.Error(), "--id") {
		t.Fatalf("--owner without --id: %v", err)
	}
	if err := PrepareRestore(d, RestoreOptions{Owner: "x/y", Template: "t2", ID: "sb-1"}); err != nil || RestoreTarget("ck-1.run-3") != "ck-1" {
		t.Fatalf("%q %v", RestoreTarget("ck-1.run-3"), err)
	}
	if r, err := readRecord(d); err != nil || r.ID != "sb-1" || r.Team != "x" {
		t.Fatalf("the operator's record: %+v %v", r, err)
	}
	// A sandbox ID a checkpoint under the local root holds already (under any of its record's names) is refused:
	// one ID, one checkpoint.
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "ck-9"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "ck-9", retiredName), []byte(rec), 0o640); err != nil {
		t.Fatal(err)
	}
	d = mk(map[string]string{recordName: rec})
	if err := PrepareRestore(d, RestoreOptions{Root: root}); err == nil || !strings.Contains(err.Error(), "held by the checkpoint ck-9") {
		t.Fatalf("a restore of a held ID: %v", err)
	}
	if _, err := readRecord(d); err != nil {
		t.Fatalf("a refused restore changed the item: %v", err)
	}
	d = mk(map[string]string{"mem": "m"})
	if err := PrepareRestore(d, RestoreOptions{Root: root, Owner: "x/y", Template: "t2", ID: "sb-1"}); err == nil {
		t.Fatal("a restore naming a held ID with --id was accepted")
	}
	if err := PrepareRestore(d, RestoreOptions{Root: root, Owner: "x/y", Template: "t2", ID: "sb-2"}); err != nil {
		t.Fatalf("a restore of a free ID: %v", err)
	}
	// --id or --template without --owner is refused, not ignored.
	d = mk(map[string]string{recordName: rec})
	for _, o := range []RestoreOptions{{ID: "sb-1"}, {Template: "t2"}} {
		if err := PrepareRestore(d, o); err == nil || !strings.Contains(err.Error(), "go with --owner") {
			t.Fatalf("%+v without --owner: %v", o, err)
		}
	}
}
