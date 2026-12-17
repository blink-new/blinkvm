//go:build linux

package jail

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// These tests play a hostile VMM against the daemon's checkpoint handling. They need root and a directory on XFS
// mounted with prjquota, named by ODR_JAIL_TEST_DIR (the engine workflow's VMM job runs them).
func rootJail(t *testing.T) (*Jail, string) {
	t.Helper()
	base := os.Getenv("ODR_JAIL_TEST_DIR")
	if os.Geteuid() != 0 || base == "" {
		t.Skip("needs root and ODR_JAIL_TEST_DIR on XFS with prjquota")
	}
	root := filepath.Join(base, strings.ReplaceAll(t.Name(), "/", "-"))
	_ = os.RemoveAll(root)
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	j := &Jail{cfg: Config{Kind: KindNative, Root: root, VMM: "/bin/true"}, ID: "vm1", Slot: 1, UID: 970001, GID: 810000}
	j.Dir = Dir(root, j.cfg.VMM, j.ID)
	// A real VMM is chrooted into its jail; here it walks the host's path to it, so every parent lets it through.
	if err := os.MkdirAll(j.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for p := filepath.Dir(j.Dir); len(p) >= len(root); p = filepath.Dir(p) {
		if err := os.Chmod(p, 0o711); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chown(j.Dir, j.UID, j.GID); err != nil {
		t.Fatal(err)
	}
	return j, root
}

// asVMM runs f as the jail's user, on a thread of its own, as the VMM would act.
func asVMM(t *testing.T, j *Jail, f func() error) {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		// The thread is never returned to the runtime: its credentials stay changed.
		lockThread()
		if _, _, e := unix.RawSyscall(unix.SYS_SETRESGID, uintptr(j.GID), uintptr(j.GID), uintptr(j.GID)); e != 0 {
			done <- e
			return
		}
		if _, _, e := unix.RawSyscall(unix.SYS_SETRESUID, uintptr(j.UID), uintptr(j.UID), uintptr(j.UID)); e != 0 {
			done <- e
			return
		}
		done <- f()
	}()
	if err := <-done; err != nil {
		t.Fatalf("as the VMM: %v", err)
	}
}

func TestSealKeepsOnlyTheCheckpointsOwnFiles(t *testing.T) {
	j, root := rootJail(t)
	// The domain's VMM binary, linked into the jail as Open does.
	bin := filepath.Join(root, "bin", "vmm")
	if err := os.MkdirAll(filepath.Dir(bin), 0o711); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, []byte("vmm"), 0o555); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(bin, filepath.Join(j.Dir, "vmm")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(j.Dir, "mine"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(filepath.Join(j.Dir, "mine"), j.UID, j.GID); err != nil {
		t.Fatal(err)
	}
	ck, err := j.NewCheckpoint("c")
	if err != nil {
		t.Fatal(err)
	}
	defer ck.Remove()
	mem, err := ck.Create("mem") // the daemon's copy the VMM writes into
	if err != nil {
		t.Fatal(err)
	}
	mem.Chown(j.UID, j.GID)
	mem.Close()
	d := filepath.Join(j.Dir, "ckpt", "c")
	asVMM(t, j, func() error {
		if err := os.WriteFile(filepath.Join(d, "vmstate"), []byte("state"), 0o600); err != nil {
			return err
		}
		// Planted under names the seal allows.
		if err := os.Symlink("/etc/shadow", filepath.Join(d, "zero-runs.list")); err != nil {
			return err
		}
		if err := unix.Mkfifo(filepath.Join(d, "working-set.list"), 0o600); err != nil {
			return err
		}
		if err := os.Mkdir(filepath.Join(d, "rootfs.ext4"), 0o700); err != nil {
			return err
		}
		if err := os.Link(filepath.Join(j.Dir, "mine"), filepath.Join(d, "twin")); err != nil {
			return err
		}
		// The domain's VMM binary, renamed in: a rename, which protected_hardlinks does not stop.
		return os.Rename(filepath.Join(j.Dir, "vmm"), filepath.Join(d, "reset"))
	})
	err = ck.Seal("vmstate", "mem", "zero-runs.list", "working-set.list", "rootfs.ext4", "twin", "reset")
	if err == nil {
		t.Fatal("the seal reported nothing planted")
	}
	left, _ := os.ReadDir(d)
	var names []string
	for _, e := range left {
		names = append(names, e.Name())
	}
	if strings.Join(names, ",") != "mem,vmstate" {
		t.Fatalf("left after the seal: %v (%v)", names, err)
	}
	for _, n := range names {
		var st unix.Stat_t
		if err := unix.Lstat(filepath.Join(d, n), &st); err != nil {
			t.Fatal(err)
		}
		if st.Uid != 0 || int(st.Gid) != j.GID || st.Mode&0o777 != 0o440 {
			t.Fatalf("%s sealed as %d:%d %o", n, st.Uid, st.Gid, st.Mode&0o777)
		}
	}
	// The binary was not changed, only its name in the jail removed.
	if st, err := os.Stat(bin); err != nil || st.Mode().Perm() != 0o555 {
		t.Fatalf("the domain's VMM binary was changed: %v %v", st.Mode(), err)
	}
	// The daemon's own files written after the seal (lists written to a temporary file and renamed) stay.
	if err := os.WriteFile(filepath.Join(d, "lists.tmp"), []byte("R 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(d, "lists.tmp"), filepath.Join(d, "working-set.list")); err != nil {
		t.Fatal(err)
	}
	if err := ck.Seal("vmstate", "mem", "working-set.list"); err != nil {
		t.Fatalf("a second seal refused the daemon's file: %v", err)
	}
	// After the seal the VMM can add nothing.
	done := make(chan error, 1)
	go func() {
		lockThread()
		unix.RawSyscall(unix.SYS_SETRESUID, uintptr(j.UID), uintptr(j.UID), uintptr(j.UID))
		done <- os.WriteFile(filepath.Join(d, "late"), nil, 0o600)
	}()
	if err := <-done; err == nil {
		t.Fatal("the VMM wrote into a sealed checkpoint")
	}
}

func TestKeepMovesTheHeldDirectoryOnly(t *testing.T) {
	j, root := rootJail(t)
	ck, err := j.NewCheckpoint("c")
	if err != nil {
		t.Fatal(err)
	}
	defer ck.Remove()
	f, err := ck.Create("mem")
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("ours")
	f.Close()
	if err := ck.Seal("mem"); err != nil {
		t.Fatal(err)
	}
	// The VMM moves ckpt/ away and puts a link to a decoy in its place before the daemon keeps the checkpoint.
	decoy := filepath.Join(root, "decoy")
	if err := os.MkdirAll(filepath.Join(decoy, "c"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(decoy, "c", "mem"), []byte("decoy"), 0o644); err != nil {
		t.Fatal(err)
	}
	asVMM(t, j, func() error {
		if err := os.Rename(filepath.Join(j.Dir, "ckpt"), filepath.Join(j.Dir, "moved")); err != nil {
			return err
		}
		return os.Symlink(decoy, filepath.Join(j.Dir, "ckpt"))
	})
	local := LocalDir(j.cfg, j.GID)
	if err := ck.Keep(local, 0, 0, testRecord(j)); err != nil {
		t.Fatal(err)
	}
	entry := ck.Entry()
	if b, err := os.ReadFile(filepath.Join(local, entry, "mem")); err != nil || string(b) != "ours" {
		t.Fatalf("kept %q (%v), want the held checkpoint", b, err)
	}
	if b, _ := os.ReadFile(filepath.Join(decoy, "c", "mem")); string(b) != "decoy" {
		t.Fatal("the decoy was touched")
	}
	if b, err := os.ReadFile(filepath.Join(ck.Path(), "mem")); err != nil || string(b) != "ours" {
		t.Fatalf("the handle no longer names the kept directory: %q %v", b, err)
	}
}

func TestKeepChargesTheDomainBeforeItMoves(t *testing.T) {
	j, _ := rootJail(t)
	if err := j.DiskQuota(1 << 30); err != nil {
		t.Skipf("no project quotas here: %v", err)
	}
	ck, err := j.NewCheckpoint("c")
	if err != nil {
		t.Fatal(err)
	}
	defer ck.Remove()
	f, err := ck.Create("mem")
	if err != nil {
		t.Fatal(err)
	}
	f.Write(make([]byte, 1<<20))
	f.Close()
	if got := projectOf(t, filepath.Join(ck.Path(), "mem")); got != j.QuotaProject() {
		t.Fatalf("in the jail the file is on project %d, want the slot's %d", got, j.QuotaProject())
	}
	proj := DomainProject(j.GID, 810000)
	if err := DomainQuota(j.cfg, proj, 1<<30); err != nil {
		t.Fatal(err)
	}
	if err := ck.Keep(LocalDir(j.cfg, j.GID), proj, 1<<30, testRecord(j)); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{ck.Path(), filepath.Join(ck.Path(), "mem")} {
		if got := projectOf(t, p); got != proj {
			t.Fatalf("%s kept on project %d, want the domain's %d", p, got, proj)
		}
	}
	// Over the domain's limit, the move is refused before anything leaves the jail.
	ck2, err := j.NewCheckpoint("c2")
	if err != nil {
		t.Fatal(err)
	}
	f, _ = ck2.Create("mem")
	f.Write(make([]byte, 4<<20))
	f.Close()
	if err := ck2.Keep(LocalDir(j.cfg, j.GID), proj, 2<<20, testRecord(j)); err == nil {
		t.Fatal("kept a checkpoint over the domain's limit")
	}
	if ents, _ := os.ReadDir(LocalDir(j.cfg, j.GID)); len(ents) != 2 || ck2.Entry() != "" {
		t.Fatalf("a refused checkpoint reached the domain's directory: %d names there", len(ents))
	}
	if got := projectOf(t, filepath.Join(ck2.Path(), "mem")); got != j.QuotaProject() {
		t.Fatalf("a refused checkpoint moved to project %d", got)
	}
	_ = ck2.Remove()
	before := KeptBytes(j.GID)
	_ = ck.Remove()
	if KeptBytes(j.GID) >= before {
		t.Fatal("removing a kept checkpoint did not give its bytes back to the domain")
	}
}

func lockThread() { runtime.LockOSThread() }

func projectOf(t *testing.T, path string) uint32 {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var x fsxattr
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, f.Fd(), fsIocFSGetXattr, uintptr(unsafe.Pointer(&x))); e != 0 {
		t.Fatal(e)
	}
	return x.ProjID
}

// testRecord is a kept checkpoint's record for jail j's VM.
func testRecord(j *Jail) KeptRecord {
	return KeptRecord{GID: j.GID, VM: "vm1", Name: "c", VCPUs: 1, MemMiB: 128, From: j.HostPath("ckpt/c")}
}

// A quarantined keep is root's alone; an operator's restore puts it back as it is, and adoption seals it for its domain
// again (root, the domain's group, 0750 and 0440), so the owner's VMM can read it. Without that the wake fails.
func TestKeepAdoptionResealsARestoredItem(t *testing.T) {
	j, _ := rootJail(t)
	dir, entry := LocalDir(j.cfg, j.GID), NewKeptEntry(j.GID, "vm1", "c", NextKeptGen())
	p := filepath.Join(dir, entry)
	if err := os.MkdirAll(p, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p, "mem"), []byte("ours"), 0o400); err != nil {
		t.Fatal(err)
	}
	ck, err := AdoptCheckpoint(dir, entry, j.GID, false)
	if err != nil {
		t.Fatal(err)
	}
	defer ck.Close()
	for path, mode := range map[string]uint32{p: 0o750, filepath.Join(p, "mem"): 0o440} {
		var st unix.Stat_t
		if err := unix.Lstat(path, &st); err != nil {
			t.Fatal(err)
		}
		if st.Uid != 0 || int(st.Gid) != j.GID || st.Mode&0o777 != mode {
			t.Errorf("%s: %d:%d %o, want 0:%d %o", path, st.Uid, st.Gid, st.Mode&0o777, j.GID, mode)
		}
	}
}

// A checkpoint fetched from the store becomes the domain's kept checkpoint as a jail's does: each file a fresh inode of
// root's, readable by the domain only (0440, group gid), the folder 0750, on the domain's project and under its limit,
// with its record; its source is left as it was, and a restart adopts it. Anything but plain files of root's is refused.
func TestKeepImportsAFetchedCheckpointForItsDomainOnly(t *testing.T) {
	j, root := rootJail(t)
	if err := j.DiskQuota(1 << 30); err != nil {
		t.Skipf("no project quotas here: %v", err)
	}
	src := filepath.Join(root, "fetched")
	if err := os.MkdirAll(src, 0o700); err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{"mem": make([]byte, 1<<20), "vmstate": []byte("state"), "rootfs.ext4": []byte("disk")}
	for n, b := range files {
		if err := os.WriteFile(filepath.Join(src, n), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	proj := DomainProject(j.GID, 810000)
	if err := DomainQuota(j.cfg, proj, 1<<30); err != nil {
		t.Fatal(err)
	}
	dir := LocalDir(j.cfg, j.GID)
	rec := KeptRecord{Team: "sbx:acme", VM: "h-1-abc", Name: "s-1", VCPUs: 2, MemMiB: 2048}
	// The fetched memory shares its blocks with another file of root's (the store's copy of it): the domain is booked
	// for every block all the same.
	if in, err := os.Open(filepath.Join(src, "mem")); err == nil {
		if out, err := os.Create(filepath.Join(src, ".stores-copy")); err == nil {
			_ = unix.IoctlFileClone(int(out.Fd()), int(in.Fd()))
			out.Close()
		}
		in.Close()
	}
	bookOf := func() int64 {
		keptMu.Lock()
		defer keptMu.Unlock()
		return keptBook[j.GID]
	}
	before := bookOf()
	ck, err := ImportKept(src, []string{"mem", "vmstate", "rootfs.ext4"}, dir, j.GID, proj, 1<<30, rec)
	if err != nil {
		t.Fatal(err)
	}
	if got := bookOf() - before; got < 1<<20 {
		t.Fatalf("the import booked %d bytes for 1 MiB of memory", got)
	}
	entry := ck.Entry()
	if entry == "" || !ck.Kept() {
		t.Fatalf("not kept: entry %q", entry)
	}
	kept := filepath.Join(dir, entry)
	var st unix.Stat_t
	if err := unix.Lstat(kept, &st); err != nil || st.Uid != 0 || int(st.Gid) != j.GID || st.Mode&0o777 != 0o750 {
		t.Fatalf("kept folder %+v (%v), want root:%d 0750", st, err, j.GID)
	}
	for n, b := range files {
		p := filepath.Join(kept, n)
		if err := unix.Lstat(p, &st); err != nil || st.Uid != 0 || int(st.Gid) != j.GID || st.Mode&0o777 != 0o440 || st.Nlink != 1 {
			t.Fatalf("%s: %+v (%v), want root:%d 0440 with one name", n, st, err, j.GID)
		}
		if got := projectOf(t, p); got != proj {
			t.Fatalf("%s on project %d, want the domain's %d", n, got, proj)
		}
		if got, _ := os.ReadFile(p); string(got) != string(b) {
			t.Fatalf("%s differs from the fetched file", n)
		}
		if _, err := os.Stat(filepath.Join(src, n)); err != nil {
			t.Fatalf("the source lost %s: %v", n, err)
		}
	}
	b, err := os.ReadFile(filepath.Join(dir, entry+RecordSuffix))
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseKeptRecord(b)
	if err != nil || got.GID != j.GID || got.Team != "sbx:acme" || got.VM != "h-1-abc" || got.Name != "s-1" || got.Key != entry {
		t.Fatalf("record %+v (%v)", got, err)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 2 {
		t.Fatalf("the domain's folder holds %d names, want the entry and its record (no stage left)", len(ents))
	}
	if !got.AllBlocks {
		t.Fatal("the record of an import does not say it books every block")
	}
	// A restart adopts it as any kept checkpoint, booking every block it holds as the import did (its blocks are
	// shared with the fetched copy, so counting only unshared ones would book almost nothing).
	ck.Close()
	b0 := bookOf()
	again, err := AdoptCheckpoint(dir, entry, j.GID, got.AllBlocks)
	if err != nil {
		t.Fatalf("a restart could not adopt the imported checkpoint: %v", err)
	}
	if adopted := bookOf() - b0; adopted < 1<<20 {
		t.Fatalf("a restart booked %d bytes for the imported checkpoint, want every block it holds", adopted)
	}
	if err := again.Remove(); err != nil {
		t.Fatal(err)
	}
	// Refused: a link, a file with two names, a file of another user, a folder others may write, a name with a slash,
	// a VM id a restart would not serve, and the domain's limit.
	if err := os.Symlink("/etc/passwd", filepath.Join(src, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(src, "vmstate"), filepath.Join(src, "twice")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "theirs"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(filepath.Join(src, "theirs"), j.UID, j.GID); err != nil {
		t.Fatal(err)
	}
	for _, names := range [][]string{{"link"}, {"twice"}, {"theirs"}, {"../fetched/mem"}, {}} {
		if _, err := ImportKept(src, names, dir, j.GID, proj, 1<<30, rec); err == nil {
			t.Fatalf("imported %v", names)
		}
	}
	if _, err := ImportKept(src, []string{"mem"}, dir, j.GID, proj, 1<<30, KeptRecord{VM: "../x", Name: "s-2"}); err == nil {
		t.Fatal("imported under a VM id a restart would not serve")
	}
	if _, err := ImportKept(src, []string{"mem"}, dir, j.GID, proj, 1<<10, rec); err == nil {
		t.Fatal("imported past the domain's limit")
	}
	if err := os.Chmod(src, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := ImportKept(src, []string{"mem"}, dir, j.GID, proj, 1<<30, rec); err == nil {
		t.Fatal("imported from a folder others may write")
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatalf("refused imports left %d names in the domain's folder", len(ents))
	}
}

// KeepCopy reflinks sealed files before assigning the domain's XFS quota project (matching Keep's root-exempt
// setProjectFd), so shared template/base extents do not trigger XFS ENOSPC before keptBook's unshared-extent limit
// (EDQUOT) is reached.
func TestKeepCopyReflinksBeforeChargingDomainProject(t *testing.T) {
	j, root := rootJail(t)
	if err := j.DiskQuota(1 << 30); err != nil {
		t.Skipf("no project quotas here: %v", err)
	}
	basePath := filepath.Join(root, "shared-base.bin")
	baseData := make([]byte, 4<<20)
	for i := range baseData {
		baseData[i] = byte(i*31 + 7)
	}
	if err := os.WriteFile(basePath, baseData, 0o600); err != nil {
		t.Fatal(err)
	}
	// Verify reflinks work on this filesystem before testing XFS shared-extent project quota behavior.
	probePath := filepath.Join(root, "shared-probe.bin")
	baseF, err := os.Open(basePath)
	if err != nil {
		t.Fatal(err)
	}
	probeF, err := os.OpenFile(probePath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		baseF.Close()
		t.Fatal(err)
	}
	cloneErr := unix.IoctlFileClone(int(probeF.Fd()), int(baseF.Fd()))
	probeF.Close()
	baseF.Close()
	_ = os.Remove(probePath)
	if cloneErr != nil {
		t.Skipf("filesystem does not support reflinks: %v", cloneErr)
	}

	proj := DomainProject(j.GID, 810000)
	const limit = 6 << 20 // 6 MiB: fits 2x 1 MiB unshared, but < 2x (4 MiB shared + 1 MiB unshared) = 10 MiB XFS total
	if err := DomainQuota(j.cfg, proj, limit); err != nil {
		t.Fatal(err)
	}
	dir := LocalDir(j.cfg, j.GID)

	makeSealed := func(name string, unsharedMiB int) *Checkpoint {
		t.Helper()
		ck, err := j.NewCheckpoint(name)
		if err != nil {
			t.Fatal(err)
		}
		sharedDst := filepath.Join(ck.Path(), "rootfs.ext4")
		srcF, err := os.Open(basePath)
		if err != nil {
			t.Fatal(err)
		}
		dstF, err := os.OpenFile(sharedDst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			srcF.Close()
			t.Fatal(err)
		}
		if err := unix.IoctlFileClone(int(dstF.Fd()), int(srcF.Fd())); err != nil {
			dstF.Close()
			srcF.Close()
			t.Fatal(err)
		}
		srcF.Close()
		// Append unshared data past the shared 4 MiB base.
		extra := make([]byte, unsharedMiB<<20)
		for i := range extra {
			extra[i] = byte(i + len(name))
		}
		if _, err := dstF.WriteAt(extra, 4<<20); err != nil {
			dstF.Close()
			t.Fatal(err)
		}
		if err := dstF.Sync(); err != nil {
			dstF.Close()
			t.Fatal(err)
		}
		dstF.Close()
		if err := os.Chown(sharedDst, j.UID, j.GID); err != nil {
			t.Fatal(err)
		}
		if err := ck.Seal("rootfs.ext4"); err != nil {
			t.Fatal(err)
		}
		return ck
	}

	ck1 := makeSealed("c1", 1)
	defer ck1.Remove()
	kept1, err := ck1.KeepCopy(dir, proj, limit, KeptRecord{GID: j.GID, Team: "sbx:acme", VM: "vm1", Name: "c1", VCPUs: 1, MemMiB: 128})
	if err != nil {
		t.Fatalf("first KeepCopy failed: %v", err)
	}
	defer kept1.Remove()

	ck2 := makeSealed("c2", 1)
	defer ck2.Remove()
	kept2, err := ck2.KeepCopy(dir, proj, limit, KeptRecord{GID: j.GID, Team: "sbx:acme", VM: "vm2", Name: "c2", VCPUs: 1, MemMiB: 128})
	if err != nil {
		t.Fatalf("second KeepCopy failed under shared-extent XFS quota (want success): %v", err)
	}
	defer kept2.Remove()
	if got := projectOf(t, filepath.Join(dir, kept2.Entry(), "rootfs.ext4")); got != proj {
		t.Fatalf("kept2 rootfs project %d, want %d", got, proj)
	}
	if got := projectOf(t, filepath.Join(dir, kept2.Entry())); got != proj {
		t.Fatalf("kept2 dir project %d, want %d", got, proj)
	}

	// Third checkpoint pushes unshared keptBook past 6 MiB -> must return unix.EDQUOT (never ENOSPC).
	ck3 := makeSealed("c3", 5)
	defer ck3.Remove()
	if _, err := ck3.KeepCopy(dir, proj, limit, KeptRecord{GID: j.GID, Team: "sbx:acme", VM: "vm3", Name: "c3", VCPUs: 1, MemMiB: 128}); !errors.Is(err, unix.EDQUOT) {
		t.Fatalf("third KeepCopy err = %v, want unix.EDQUOT", err)
	}
}

func TestMoveImportKeptPreservesInodeOnSameFS(t *testing.T) {
	j, root := rootJail(t)
	srcDir := filepath.Join(root, "stage-src")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	memPath := filepath.Join(srcDir, "mem")
	if err := os.WriteFile(memPath, []byte("hot-page-cache-mem"), 0o600); err != nil {
		t.Fatal(err)
	}
	var srcSt unix.Stat_t
	if err := unix.Stat(memPath, &srcSt); err != nil {
		t.Fatal(err)
	}
	dstRoot := LocalDir(j.cfg, j.GID)
	kept, err := MoveImportKept(srcDir, []string{"mem"}, dstRoot, j.GID, 0, 0, KeptRecord{
		GID: j.GID, Team: "sbx:acme", VM: "vm-move", Name: "c1", VCPUs: 1, MemMiB: 128,
	})
	if err != nil {
		t.Fatalf("MoveImportKept: %v", err)
	}
	defer kept.Remove()
	movedPath := filepath.Join(dstRoot, kept.Entry(), "mem")
	var dstSt unix.Stat_t
	if err := unix.Lstat(movedPath, &dstSt); err != nil {
		t.Fatal(err)
	}
	if dstSt.Ino != srcSt.Ino {
		t.Fatalf("MoveImportKept changed inode (%d -> %d); want same inode to preserve Linux page cache", srcSt.Ino, dstSt.Ino)
	}
	if dstSt.Uid != 0 || int(dstSt.Gid) != j.GID || dstSt.Mode&0o777 != 0o440 {
		t.Fatalf("moved file sealed as %d:%d %o, want 0:%d 440", dstSt.Uid, dstSt.Gid, dstSt.Mode&0o777, j.GID)
	}
	if _, err := os.Stat(memPath); !os.IsNotExist(err) {
		t.Fatalf("source file still present after MoveImportKept (err=%v)", err)
	}
}
