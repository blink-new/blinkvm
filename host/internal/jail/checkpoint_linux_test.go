//go:build linux

package jail

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOpenFileRefusesLinksAndStrangers(t *testing.T) {
	dir := t.TempDir()
	j := &Jail{Dir: dir, UID: os.Getuid(), GID: os.Getgid()}
	if err := os.WriteFile(filepath.Join(dir, "rootfs.ext4"), []byte("disk"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := j.OpenFile("rootfs.ext4")
	if err != nil {
		t.Fatalf("the VM's own file: %v", err)
	}
	f.Close()
	// A link the VMM left must never lead the daemon out of the jail.
	if err := os.Symlink("/etc/hostname", filepath.Join(dir, "evil")); err != nil {
		t.Fatal(err)
	}
	if _, err := j.OpenFile("evil"); err == nil {
		t.Fatal("followed a symbolic link")
	}
	if err := os.Symlink("/etc", filepath.Join(dir, "image")); err != nil {
		t.Fatal(err)
	}
	if _, err := j.OpenFile("image/hostname"); err == nil {
		t.Fatal("followed a linked directory")
	}
	// A file of the VM's with a second name may be another file in disguise.
	if err := os.Link(filepath.Join(dir, "rootfs.ext4"), filepath.Join(dir, "twin")); err != nil {
		t.Fatal(err)
	}
	if _, err := j.OpenFile("rootfs.ext4"); err == nil {
		t.Fatal("accepted a file of the VM's with two names")
	}
	if _, err := j.OpenFile("/"); err == nil {
		t.Fatal("opened the jail's root as a file")
	}
	// Below the jail's root, a file counts only inside a directory root owns: the VMM can make its own directories.
	if os.Geteuid() != 0 {
		if err := os.MkdirAll(filepath.Join(dir, "made"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "made", "base.mem"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := j.OpenFile("made/base.mem"); err == nil {
			t.Fatal("trusted a file in a directory the VM made")
		}
	}
}

func TestDomainProject(t *testing.T) {
	if got := DomainProject(810000, 810000); got != 300000 {
		t.Fatalf("first domain: %d", got)
	}
	if got := DomainProject(810042, 810000); got != 300042 {
		t.Fatalf("domain 42: %d", got)
	}
	if got := DomainProject(700005, 700000); got != 300005 {
		t.Fatalf("a host whose domains start elsewhere: %d", got)
	}
	for _, c := range [][2]int{{1000, 810000}, {810000, 0}, {910000, 810000}} {
		if got := DomainProject(c[0], c[1]); got != 0 {
			t.Fatalf("gid %d with domains from %d has no project, got %d", c[0], c[1], got)
		}
	}
}

func TestCheckpointUnlinkFileDropsInJailDiskAndRefusesKept(t *testing.T) {
	dir := t.TempDir()
	inJailDir := filepath.Join(dir, "in-jail")
	keptDir := filepath.Join(dir, "kept")
	for _, d := range []string{inJailDir, keptDir} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	wantDisk := []byte("durable-rootfs-bytes-must-survive-in-kept-copy")
	wantMem := []byte("mem-diff-source-pages")
	wantList := []byte("working-set-entries")
	for name, body := range map[string][]byte{
		"rootfs.ext4":      wantDisk,
		"mem":              wantMem,
		"working-set.list": wantList,
	} {
		if err := os.WriteFile(filepath.Join(inJailDir, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(keptDir, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	inJailFD, err := os.Open(inJailDir)
	if err != nil {
		t.Fatal(err)
	}
	defer inJailFD.Close()
	keptFD, err := os.Open(keptDir)
	if err != nil {
		t.Fatal(err)
	}
	defer keptFD.Close()

	inJail := &Checkpoint{Name: "r-1", dir: inJailFD, kept: false}
	kept := &Checkpoint{Name: "r-1", dir: keptFD, kept: true}

	// Path traversal or empty names are refused on any checkpoint.
	for _, bad := range []string{"", ".", "..", "../rootfs.ext4", "sub/rootfs.ext4", `sub\rootfs.ext4`} {
		if err := inJail.UnlinkFile(bad); err == nil {
			t.Fatalf("UnlinkFile(%q) succeeded, want error", bad)
		}
	}

	// Kept checkpoints outside the jail must never have files unlinked via UnlinkFile.
	if err := kept.UnlinkFile("rootfs.ext4"); err == nil {
		t.Fatal("kept.UnlinkFile(rootfs.ext4) succeeded, want refusal")
	}
	if got, err := os.ReadFile(filepath.Join(keptDir, "rootfs.ext4")); err != nil || string(got) != string(wantDisk) {
		t.Fatalf("kept rootfs.ext4 altered: %q (%v)", got, err)
	}

	// Dropping rootfs.ext4 from the unkept in-jail checkpoint removes only rootfs.ext4 and leaves mem + lists
	// intact as in.memSource, while kept/rootfs.ext4 stays byte-identical even if the jail dir is wiped on crash.
	if err := inJail.UnlinkFile("rootfs.ext4"); err != nil {
		t.Fatalf("inJail.UnlinkFile(rootfs.ext4): %v", err)
	}
	// Idempotent second call succeeds cleanly.
	if err := inJail.UnlinkFile("rootfs.ext4"); err != nil {
		t.Fatalf("second inJail.UnlinkFile(rootfs.ext4): %v", err)
	}
	if _, err := os.Stat(filepath.Join(inJailDir, "rootfs.ext4")); !os.IsNotExist(err) {
		t.Fatalf("in-jail rootfs.ext4 survived UnlinkFile: %v", err)
	}
	for name, want := range map[string][]byte{"mem": wantMem, "working-set.list": wantList} {
		got, err := os.ReadFile(filepath.Join(inJailDir, name))
		if err != nil || string(got) != string(want) {
			t.Fatalf("in-jail %s damaged after UnlinkFile: %q (%v)", name, got, err)
		}
	}
	// Simulate crash wiping the entire jail directory; the kept copy remains byte-identical.
	if err := os.RemoveAll(inJailDir); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(keptDir, "rootfs.ext4")); err != nil || string(got) != string(wantDisk) {
		t.Fatalf("kept rootfs.ext4 missing after jail wipe: %q (%v)", got, err)
	}
}
