package sbx

import (
	"os"
	"path/filepath"
	"sort"
	"testing"
)

// A jailed checkpoint is in two places: its files in the team's kept folder and its record under the local root. The
// store gets one folder with the checkpoint's files and its record files, never this host's local.json, and the kept
// files are copied, never linked (they must keep their one name).
func TestStageJailedForStoreJoinsTheKeptFilesAndTheRecord(t *testing.T) {
	root := t.TempDir()
	kept := filepath.Join(t.TempDir(), "d810000", "e1")
	meta := filepath.Join(root, "h-1-abc")
	for _, d := range []string{kept, meta} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	write := func(dir, name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(kept, "mem", "memory")
	write(kept, "vmstate", "state")
	write(kept, "rootfs.ext4", "disk")
	write(kept, "workingset", "pages")
	write(meta, retiredName, `{"id":"h-1-abc"}`)
	write(meta, wakeName, `{}`)
	write(meta, "local.json", `{"jailed":true}`)
	write(meta, "stray", "not a record file")
	got, err := stageJailedForStore(root, "h-1-abc", kept, meta)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(filepath.Dir(got)) != root || filepath.Base(filepath.Dir(got)) != jailedStoreStage {
		t.Fatalf("staged at %s, want under %s", got, filepath.Join(root, jailedStoreStage))
	}
	ents, err := os.ReadDir(got)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	// Never this host's own files: local.json, a waking VM's process (wake.json).
	want := []string{"mem", "rootfs.ext4", retiredName, "vmstate", "workingset"}
	sort.Strings(want)
	if len(names) != len(want) {
		t.Fatalf("staged %v, want %v", names, want)
	}
	for i := range want {
		if names[i] != want[i] {
			t.Fatalf("staged %v, want %v", names, want)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(got, "mem")); string(b) != "memory" {
		t.Fatalf("mem holds %q", b)
	}
	var a, b os.FileInfo
	a, _ = os.Stat(filepath.Join(kept, "mem"))
	b, _ = os.Stat(filepath.Join(got, "mem"))
	if os.SameFile(a, b) {
		t.Fatal("the kept file was linked, not copied")
	}
}

func TestJailedMetaFilesStayUnderTheLocalRoot(t *testing.T) {
	for _, n := range []string{recordName, retiredName, wakingName, wakeName, "local.json", scratchName, spentName} {
		if !jailedMetaFile(n) {
			t.Fatalf("%s is a record file", n)
		}
	}
	for _, n := range []string{"mem", "vmstate", "rootfs.ext4", "workingset"} {
		if jailedMetaFile(n) {
			t.Fatalf("%s is a checkpoint file", n)
		}
	}
}
