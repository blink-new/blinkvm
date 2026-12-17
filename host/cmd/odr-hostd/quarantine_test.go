package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blink-new/blinkvm/host/internal/jail"
	"github.com/blink-new/blinkvm/host/internal/quarantine"
	"github.com/blink-new/blinkvm/host/internal/sbx"
)

// Fourth review of #420: the operator command refuses --owner without --id, and writes nothing when it does.
func TestQuarantineRestoreRefusesOwnerWithoutID(t *testing.T) {
	work := t.TempDir()
	cfg := filepath.Join(work, "hostd.json")
	if err := os.WriteFile(cfg, []byte(`{"work": "`+work+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	root := quarantineRoots(ServeConfig{Work: work})[0]
	if err := os.MkdirAll(filepath.Join(root, "ck-1"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "ck-1", "mem"), []byte("m"), 0o640); err != nil {
		t.Fatal(err)
	}
	it, err := quarantine.Move(root, "ck-1", "sbx", "no record")
	if err != nil {
		t.Fatal(err)
	}
	err = cmdQuarantine([]string{"restore", it.ID, "--owner", "team-a/s-1", "--template", "default", "--config", cfg})
	if err == nil || !strings.Contains(err.Error(), "--id") {
		t.Fatalf("--owner without --id: %v", err)
	}
	if _, err := os.Stat(filepath.Join(it.Path(), "sandbox.json")); !os.IsNotExist(err) {
		t.Fatalf("a refused restore wrote a record: %v", err)
	}
	if items, _ := quarantine.List(root); len(items) != 1 {
		t.Fatalf("the item left the quarantine: %+v", items)
	}
}

// Check of #420 at 73061f0f: `odr-hostd quarantine remove` of the last copy of a sandbox its owner deleted drops that
// delete's mark, and a restore of a copy is refused while the mark stands.
func TestQuarantineRemoveOfTheLastCopyDropsTheDeleteMark(t *testing.T) {
	work := t.TempDir()
	cfg := filepath.Join(work, "hostd.json")
	if err := os.WriteFile(cfg, []byte(`{"work": "`+work+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	root := quarantineRoots(ServeConfig{Work: work})[0]
	const id = "h1-00000000000000aa"
	rec := `{"id":"` + id + `","team":"a","session":"b","template":"default"}`
	var items []quarantine.Item
	for _, name := range []string{"ck-1", "ck-2"} {
		if err := os.MkdirAll(filepath.Join(root, name), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name, "sandbox.json"), []byte(rec), 0o640); err != nil {
			t.Fatal(err)
		}
		it, err := quarantine.Move(root, name, "sbx", "its owner deleted sandbox "+id)
		if err != nil {
			t.Fatal(err)
		}
		items = append(items, it)
	}
	mark := filepath.Join(root, ".deleted", id) // the mark an owner's delete writes (sbx.markIDDeleted)
	if err := os.MkdirAll(filepath.Dir(mark), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mark, nil, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := cmdQuarantine([]string{"restore", items[0].ID, "--config", cfg}); err == nil ||
		!strings.Contains(err.Error(), "deleted by its owner") {
		t.Fatalf("a restore of a deleted sandbox's copy: %v", err)
	}
	if err := cmdQuarantine([]string{"remove", items[0].ID, "--yes", "--config", cfg}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(mark); err != nil {
		t.Fatalf("the mark went while a copy remains: %v", err)
	}
	if err := cmdQuarantine([]string{"remove", items[1].ID, "--yes", "--config", cfg}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(mark); !os.IsNotExist(err) {
		t.Fatalf("the mark stands after the last copy was removed: %v", err)
	}
}

func TestQuarantineRemoveCleansUnreferencedJailedCheckpoint(t *testing.T) {
	work := t.TempDir()
	c := ServeConfig{Work: work, Shared: true}
	cfg := filepath.Join(work, "hostd.json")
	if err := os.WriteFile(cfg, []byte(`{"work": "`+work+`", "shared": true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	sbxRoot := quarantineRoots(c)[0]
	jailRoot := jailedLocalRoot(c)
	domDir := filepath.Join(jailRoot, "d810001")
	entry := jail.NewKeptEntry(810001, "h1-00000000000000bb", "c-1", 1)
	if err := os.MkdirAll(filepath.Join(domDir, entry), 0o750); err != nil {
		t.Fatal(err)
	}
	keptRec, _ := json.Marshal(jail.KeptRecord{GID: 810001, Team: "sbx:100001", VM: "h1-00000000000000bb", Name: "c-1", Key: entry, Gen: 1, VCPUs: 1, MemMiB: 256})
	if err := os.WriteFile(filepath.Join(domDir, entry+jail.RecordSuffix), keptRec, 0o600); err != nil {
		t.Fatal(err)
	}
	// An unrelated CI checkpoint with the same numeric id stays untouched.
	ciDom := filepath.Join(jailRoot, "d810000")
	ciEntry := jail.NewKeptEntry(810000, "h1-00000000000000bb", "c-1", 1)
	if err := os.MkdirAll(filepath.Join(ciDom, ciEntry), 0o750); err != nil {
		t.Fatal(err)
	}
	ciRec, _ := json.Marshal(jail.KeptRecord{GID: 810000, Team: "100001", VM: "h1-00000000000000bb", Name: "c-1", Key: ciEntry, Gen: 1, VCPUs: 1, MemMiB: 256})
	if err := os.WriteFile(filepath.Join(ciDom, ciEntry+jail.RecordSuffix), ciRec, 0o600); err != nil {
		t.Fatal(err)
	}
	metaBytes, _ := json.Marshal(sbx.JailedMeta{Jailed: true, Team: "100001", VM: "h1-00000000000000bb", Name: "c-1", Entry: entry, VCPUs: 1, MemMiB: 256})
	recBytes := []byte(`{"id":"h1-00000000000000bb","team":"100001","session":"s","template":"default"}`)
	itemDir := filepath.Join(sbxRoot, "h1-00000000000000bb")
	if err := os.MkdirAll(itemDir, 0o750); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(itemDir, "local.json"), metaBytes, 0o640)
	_ = os.WriteFile(filepath.Join(itemDir, "sandbox.json"), recBytes, 0o640)
	it, err := quarantine.Move(sbxRoot, "h1-00000000000000bb", "sbx", "no lease")
	if err != nil {
		t.Fatal(err)
	}
	if err := cmdQuarantine([]string{"remove", it.ID, "--yes", "--config", cfg}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(domDir, entry)); !os.IsNotExist(err) {
		t.Fatalf("sandbox jailed checkpoint %s was not removed on quarantine remove", entry)
	}
	if _, err := os.Stat(filepath.Join(ciDom, ciEntry)); err != nil {
		t.Fatalf("CI checkpoint %s must remain untouched: %v", ciEntry, err)
	}
}

func TestQuarantineRemoveRefusesWildcardJailedMetadataAndHonorsDaemonLocks(t *testing.T) {
	work := t.TempDir()
	c := ServeConfig{Work: work, Shared: true}
	cfg := filepath.Join(work, "hostd.json")
	if err := os.WriteFile(cfg, []byte(`{"work": "`+work+`", "shared": true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	sbxRoot := quarantineRoots(c)[0]
	jailRoot := jailedLocalRoot(c)
	domDir := filepath.Join(jailRoot, "d810001")
	const vmID = "h1-00000000000000cc"
	liveEntry := jail.NewKeptEntry(810001, vmID, "c-live", 2)
	if err := os.MkdirAll(filepath.Join(domDir, liveEntry), 0o750); err != nil {
		t.Fatal(err)
	}
	keptRec, _ := json.Marshal(jail.KeptRecord{GID: 810001, Team: "sbx:100001", VM: vmID, Name: "c-live", Key: liveEntry, Gen: 2, VCPUs: 1, MemMiB: 256})
	if err := os.WriteFile(filepath.Join(domDir, liveEntry+jail.RecordSuffix), keptRec, 0o600); err != nil {
		t.Fatal(err)
	}

	plantItem := func(dirName string, meta sbx.JailedMeta) quarantine.Item {
		t.Helper()
		itemDir := filepath.Join(sbxRoot, dirName)
		if err := os.MkdirAll(itemDir, 0o750); err != nil {
			t.Fatal(err)
		}
		mb, _ := json.Marshal(meta)
		_ = os.WriteFile(filepath.Join(itemDir, "local.json"), mb, 0o640)
		_ = os.WriteFile(filepath.Join(itemDir, "sandbox.json"), []byte(`{"id":"`+vmID+`","team":"100001","session":"s","template":"default"}`), 0o640)
		it, err := quarantine.Move(sbxRoot, dirName, "sbx", "torn meta")
		if err != nil {
			t.Fatal(err)
		}
		return it
	}

	// Both entry and name empty must be refused instead of wildcard-deleting all checkpoints for (sbx:100001, vmID).
	wild := plantItem(vmID+"-wild", sbx.JailedMeta{Jailed: true, Team: "100001", VM: vmID})
	if err := cmdQuarantine([]string{"remove", wild.ID, "--yes", "--config", cfg}); err == nil {
		t.Fatal("expected quarantine remove to refuse metadata omitting both entry and name")
	}
	if _, err := os.Stat(filepath.Join(domDir, liveEntry)); err != nil {
		t.Fatalf("live jailed checkpoint was deleted by wildcard metadata: %v", err)
	}
	if err := deleteMatchingJailedKept(jailRoot, "sbx:100001", vmID, "", ""); err == nil {
		t.Fatal("expected deleteMatchingJailedKept to refuse empty entry and name")
	}

	// Holding quarantine.Lock on either the sandbox root or the jailed root must refuse jailed removal.
	exact := plantItem(vmID+"-exact", sbx.JailedMeta{Jailed: true, Team: "100001", VM: vmID, Name: "c-live", Entry: liveEntry})
	for _, tc := range []struct {
		label string
		root  string
	}{
		{"sandbox root", sbxRoot},
		{"jailed root", jailRoot},
	} {
		unlock, err := quarantine.Lock(tc.root)
		if err != nil {
			t.Fatalf("lock %s: %v", tc.label, err)
		}
		err = cmdQuarantine([]string{"remove", exact.ID, "--yes", "--config", cfg})
		unlock()
		if err == nil {
			t.Fatalf("expected quarantine remove to fail while %s is locked", tc.label)
		}
		if _, serr := os.Stat(filepath.Join(domDir, liveEntry)); serr != nil {
			t.Fatalf("jailed checkpoint removed despite %s lock: %v", tc.label, serr)
		}
		if _, serr := os.Stat(exact.Path()); serr != nil {
			t.Fatalf("quarantined sandbox item removed despite %s lock: %v", tc.label, serr)
		}
	}
}

func TestDeleteMatchingJailedKeptValidatesRecordAndReportsReadErrors(t *testing.T) {
	jailRoot := t.TempDir()
	const vmID = "h1-00000000000000ff"
	const team = "sbx:100001"

	// Real checkpoint in domain d810002 that must NOT be touched by a forged record inside d810001.
	dom2 := filepath.Join(jailRoot, "d810002")
	realEntry := jail.NewKeptEntry(810002, vmID, "c-1", 1)
	if err := os.MkdirAll(filepath.Join(dom2, realEntry), 0o750); err != nil {
		t.Fatal(err)
	}
	realRec, _ := json.Marshal(jail.KeptRecord{GID: 810002, Team: "sbx:100002", VM: vmID, Name: "c-1", Key: realEntry, Gen: 1, VCPUs: 1, MemMiB: 256})
	if err := os.WriteFile(filepath.Join(dom2, realEntry+jail.RecordSuffix), realRec, 0o600); err != nil {
		t.Fatal(err)
	}

	dom1 := filepath.Join(jailRoot, "d810001")
	if err := os.MkdirAll(dom1, 0o750); err != nil {
		t.Fatal(err)
	}
	// 1. Cross-domain spoof: record inside d810001 claims GID 810002 and realEntry.
	spoofRec, _ := json.Marshal(jail.KeptRecord{GID: 810002, Team: team, VM: vmID, Name: "c-1", Key: realEntry, Gen: 1, VCPUs: 1, MemMiB: 256})
	if err := os.WriteFile(filepath.Join(dom1, realEntry+jail.RecordSuffix), spoofRec, 0o600); err != nil {
		t.Fatal(err)
	}
	// 2. Path-traversal key inside d810001.
	badEntry := "../escape"
	badRec, _ := json.Marshal(jail.KeptRecord{GID: 810001, Team: team, VM: vmID, Name: "c-1", Key: badEntry, Gen: 1, VCPUs: 1, MemMiB: 256})
	if err := os.WriteFile(filepath.Join(dom1, "bad"+jail.RecordSuffix), badRec, 0o600); err != nil {
		t.Fatal(err)
	}
	// 3. Record failing rec.Valid (VCPUs == 0) in d810001.
	invalidEntry := jail.NewKeptEntry(810001, vmID, "c-invalid", 2)
	if err := os.MkdirAll(filepath.Join(dom1, invalidEntry), 0o750); err != nil {
		t.Fatal(err)
	}
	invalidRec, _ := json.Marshal(jail.KeptRecord{GID: 810001, Team: team, VM: vmID, Name: "c-invalid", Key: invalidEntry, Gen: 2, VCPUs: 0, MemMiB: 256})
	if err := os.WriteFile(filepath.Join(dom1, invalidEntry+jail.RecordSuffix), invalidRec, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := deleteMatchingJailedKept(jailRoot, team, vmID, "c-1", realEntry); err != nil {
		t.Fatalf("deleteMatchingJailedKept (spoof): %v", err)
	}
	if _, err := os.Stat(filepath.Join(dom2, realEntry)); err != nil {
		t.Fatalf("cross-domain checkpoint in d810002 was deleted via spoofed record in d810001: %v", err)
	}
	if err := deleteMatchingJailedKept(jailRoot, team, vmID, "c-1", badEntry); err != nil {
		t.Fatalf("deleteMatchingJailedKept (bad entry): %v", err)
	}
	if err := deleteMatchingJailedKept(jailRoot, team, vmID, "c-invalid", invalidEntry); err != nil {
		t.Fatalf("deleteMatchingJailedKept (invalid record): %v", err)
	}
	if _, err := os.Stat(filepath.Join(dom1, invalidEntry)); err != nil {
		t.Fatalf("checkpoint with invalid KeptRecord was deleted: %v", err)
	}

	// 4. Non-os.ErrNotExist read error must be returned rather than silently ignored.
	if os.Geteuid() == 0 {
		t.Skip("chmod unreadable record check requires non-root user")
	}
	unreadable := filepath.Join(dom1, "unreadable"+jail.RecordSuffix)
	if err := os.WriteFile(unreadable, []byte(`{}`), 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(unreadable, 0o600) })
	if err := deleteMatchingJailedKept(jailRoot, team, vmID, "c-1", realEntry); err == nil {
		t.Fatal("expected deleteMatchingJailedKept to report non-ErrNotExist read error")
	}
}
