//go:build linux

package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blink-new/blinkvm/host/internal/jail"
	"github.com/blink-new/blinkvm/host/internal/pool"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

func TestVMRuntimeSharedFailClosedGuards(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	goldenDir := filepath.Join(dir, "golden")
	if err := os.MkdirAll(goldenDir, 0o750); err != nil {
		t.Fatal(err)
	}
	for _, f := range []struct {
		name string
		size int64
	}{
		{"rootfs.ext4", 64 << 20},
		{"mem", 64 << 20},
		{"vmstate", 1 << 20},
	} {
		p := filepath.Join(goldenDir, f.name)
		data := []byte("x")
		if f.name == "rootfs.ext4" {
			data = nil // a disk of holes (a byte of inline data would make some file systems allocate it all)
		}
		if err := os.WriteFile(p, data, 0o640); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(p, f.size); err != nil {
			t.Fatal(err)
		}
	}

	disk := pool.NewDiskBudget(pool.DiskReserveBytes + (3 << 30))
	rt := &VMRuntime{
		Goldens:        map[string]*vm.Golden{"default": {Dir: goldenDir, VCPUs: 2, MemMiB: 256}},
		WorkRoot:       filepath.Join(dir, "sbx"),
		Checkpointable: map[string]bool{"default": true},
		Isolation: &SharedIsolation{
			Host:         &vm.SharedHost{},
			Disk:         disk,
			DiskHeadroom: 2 << 30,
		},
	}
	if !rt.Shared() {
		t.Fatal("Shared() = false with Isolation set")
	}
	// Direct Restore / RestoreFresh / Recover without a team fail closed on a jailed runtime.
	if _, err := rt.Restore(ctx, "default", "s1"); !errors.Is(err, ErrBadTeam) {
		t.Fatalf("Restore without team = %v, want ErrBadTeam", err)
	}
	if _, err := rt.RestoreFresh(ctx, "default", "s1"); !errors.Is(err, ErrBadTeam) {
		t.Fatalf("RestoreFresh without team = %v, want ErrBadTeam", err)
	}
	for _, bad := range []string{"", "Acme", "-acme", "acme_1", "a/b", "sbx:1", strings.Repeat("a", 41)} {
		if _, err := rt.RestoreFor(ctx, bad, "default", "s1", true); !errors.Is(err, ErrBadTeam) {
			t.Fatalf("RestoreFor team %q = %v, want ErrBadTeam", bad, err)
		}
	}
	if _, err := rt.RestoreFor(ctx, "tq3k2a7bc5de9", "missing", "s1", true); !errors.Is(err, ErrUnknownTemplate) {
		t.Fatalf("RestoreFor named team, unknown template = %v, want ErrUnknownTemplate (the name passes)", err)
	}
	if _, err := rt.RestoreFor(ctx, "100001", "missing", "s1", true); !errors.Is(err, ErrUnknownTemplate) {
		t.Fatalf("RestoreFor unknown template = %v, want ErrUnknownTemplate", err)
	}

	// Disk quota enforcement via shared pool.DiskBudget: the VM's own files count whole (its disk at the most its guest
	// can write), and checkpointable clones reserve 2x mem + 1x what the disk holds (k=1: runningLocal unlinks its
	// in-jail rootfs.ext4 once KeepLocal publishes it outside the jail, keeping only mem + lists as in.memSource).
	g := rt.Goldens["default"]
	most, _, err := g.Footprint()
	if err != nil {
		t.Fatalf("Footprint: %v", err)
	}
	held, err := allocatedBytes(g.RootfsPath())
	if err != nil || held >= 64<<20 {
		t.Fatalf("setup: the sparse disk holds %d bytes (%v)", held, err)
	}
	wantNonCheckpointable := most + (2 << 30)
	wantCheckpointable := wantNonCheckpointable + 2*(int64(g.MemMiB)<<20) + held
	plain, err := rt.takeSharedDisk(g, g.MemMiB, false, "s1")
	if err != nil {
		t.Fatalf("non-checkpointable takeSharedDisk: %v", err)
	}
	if plain.quota() != wantNonCheckpointable {
		t.Fatalf("non-checkpointable quota = %d, want %d", plain.quota(), wantNonCheckpointable)
	}
	plain.give()

	d1, err := rt.takeSharedDisk(g, g.MemMiB, true, "s1")
	if err != nil {
		t.Fatalf("first takeSharedDisk: %v", err)
	}
	if d1.quota() != wantCheckpointable {
		t.Fatalf("checkpointable quota = %d, want %d", d1.quota(), wantCheckpointable)
	}
	if _, err := rt.takeSharedDisk(g, g.MemMiB, true, "s2"); !errors.Is(err, ErrDiskFull) {
		t.Fatalf("second takeSharedDisk = %v, want ErrDiskFull", err)
	}
	d1.give()
	d2, err := rt.takeSharedDisk(g, g.MemMiB, true, "s2")
	if err != nil {
		t.Fatalf("takeSharedDisk after give: %v", err)
	}
	d2.give()

	// Cross-domain and jailed/unjailed recovery checks.
	ckptDir := filepath.Join(dir, "ckpt")
	if err := os.MkdirAll(ckptDir, 0o750); err != nil {
		t.Fatal(err)
	}
	jb, _ := json.Marshal(JailedMeta{Jailed: true, Team: "100001", VM: "vm1", Name: "c-1", VCPUs: 2, MemMiB: 256})
	if err := os.WriteFile(filepath.Join(ckptDir, "local.json"), jb, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.Recover(ckptDir); !errors.Is(err, ErrBadTeam) {
		t.Fatalf("jailed Recover without team = %v, want ErrBadTeam", err)
	}
	if _, err := rt.RecoverFor("100002", ckptDir); err == nil {
		t.Fatal("RecoverFor accepted team 100002 for team 100001 metadata")
	}
	if _, err := rt.RecoverFor("100001", ckptDir); err == nil {
		t.Fatal("RecoverFor accepted metadata without an adopted SharedHost.KeptFor handle")
	}
	// Unjailed runtime refuses a jailed local.json.
	unjailed := &VMRuntime{WorkRoot: filepath.Join(dir, "unjailed")}
	if _, err := unjailed.Recover(ckptDir); err == nil {
		t.Fatal("unjailed Recover accepted jailed local.json")
	}
	// Jailed runtime refuses an unjailed local.json.
	ub, _ := json.Marshal(vm.Local{Dir: ckptDir, VCPUs: 2, MemMiB: 256})
	if err := os.WriteFile(filepath.Join(ckptDir, "local.json"), ub, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := rt.RecoverFor("100001", ckptDir); err == nil {
		t.Fatal("jailed RecoverFor accepted unjailed local.json")
	}

	// Running checkpoint names must satisfy jail.ServableName (no dots).
	if name := jailedRunningCheckpointName(123456789); !jail.ServableName(name) {
		t.Fatalf("jailedRunningCheckpointName(%q) failed jail.ServableName", name)
	}

	// AllowedTeams is enforced in RestoreFor, RecoverFor, and fromLocalShared.
	rt.Isolation.AllowedTeams = []string{"100001"}
	if _, err := rt.RestoreFor(ctx, "100002", "default", "s2", true); !errors.Is(err, ErrTeamNotAllowed) {
		t.Fatalf("RestoreFor disallowed team = %v, want ErrTeamNotAllowed", err)
	}
	if _, err := rt.RecoverFor("100002", ckptDir); !errors.Is(err, ErrTeamNotAllowed) {
		t.Fatalf("RecoverFor disallowed team = %v, want ErrTeamNotAllowed", err)
	}
	disallowedClone := &vmClone{rt: rt, id: "s2", team: "100002", local: &vm.Local{Dir: ckptDir}}
	if err := disallowedClone.fromLocalShared(ctx); !errors.Is(err, ErrTeamNotAllowed) {
		t.Fatalf("fromLocalShared disallowed team = %v, want ErrTeamNotAllowed", err)
	}
}

func TestPromoteRunningSharedAndOwnerDeleteRetainSupersededHandles(t *testing.T) {
	dir := t.TempDir()
	rt := &VMRuntime{
		WorkRoot:  filepath.Join(dir, "sbx"),
		Isolation: &SharedIsolation{Host: &vm.SharedHost{}},
	}
	root := rt.LocalRoot()
	if err := os.MkdirAll(root, 0o750); err != nil {
		t.Fatal(err)
	}
	const vmID = "h1-00000000000000dd"
	base := filepath.Join(root, vmID)
	ofRec := filepath.Join(root, vmID+".run-1")
	for _, entry := range []struct {
		path string
		file string
		gen  int64
	}{
		{base, recordName, 2}, // newer than ofRec so deleteSuperseded refuses
		{ofRec, retiredName, 1},
	} {
		if err := os.MkdirAll(entry.path, 0o750); err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(localRecord{ID: vmID, Team: "100001", Session: "s", Template: "default", Gen: entry.gen})
		if err := os.WriteFile(filepath.Join(entry.path, entry.file), b, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	lockedParent := filepath.Join(dir, "kept-locked")
	oldBacking := filepath.Join(lockedParent, "old-kept")
	newBacking := filepath.Join(dir, "new-kept")
	unsyncedBacking := filepath.Join(dir, "unsynced-kept")
	for _, p := range []string{oldBacking, newBacking, unsyncedBacking} {
		if err := os.MkdirAll(p, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "mem"), []byte("data"), 0o640); err != nil {
			t.Fatal(err)
		}
	}

	c := &vmClone{
		rt:            rt,
		id:            vmID,
		team:          "100001",
		local:         &vm.Local{Dir: oldBacking},
		ofRecord:      ofRec,
		ofRecordLocal: &vm.Local{Dir: newBacking},
		metaDir:       base,
	}
	if err := c.promoteRunningShared(); err != nil {
		t.Fatalf("promoteRunningShared: %v", err)
	}
	if len(c.staleLocals) != 1 {
		t.Fatalf("staleLocals = %d after refused supersede, want 1", len(c.staleLocals))
	}
	if err := c.drainStaleLocals(false); err != nil {
		t.Fatalf("drainStaleLocals(false): %v", err)
	}
	if _, err := os.Stat(oldBacking); err != nil {
		t.Fatalf("superseded backing removed while older metadata remains: %v", err)
	}
	// Simulate an unsynced prior local from toLocalShared when syncDir(LocalRoot()) fails.
	c.retainDomainLocal(&vm.Local{Dir: unsyncedBacking}, "", "", false)

	// When os.Lstat(base) reports missing, promoteRunningShared retires prevLocal instead of dropping it.
	const vmMissing = "h1-00000000000000de"
	missingRun := filepath.Join(root, vmMissing+".run-1")
	orphanBacking := filepath.Join(dir, "orphan-kept")
	curBacking := filepath.Join(dir, "cur-kept")
	for _, p := range []string{missingRun, orphanBacking, curBacking} {
		if err := os.MkdirAll(p, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	c2 := &vmClone{
		rt:            rt,
		id:            vmMissing,
		team:          "100001",
		local:         &vm.Local{Dir: orphanBacking},
		ofRecord:      missingRun,
		ofRecordLocal: &vm.Local{Dir: curBacking},
	}
	if err := c2.promoteRunningShared(); err != nil {
		t.Fatalf("promoteRunningShared (missing base): %v", err)
	}
	if _, err := os.Stat(orphanBacking); !os.IsNotExist(err) {
		t.Fatalf("prevLocal was leaked when base directory was missing: %v", err)
	}

	// Owner delete must retain .deleted/<id> while a superseded same-process checkpoint cannot be deleted.
	if os.Geteuid() == 0 {
		t.Skip("chmod read-only parent check requires non-root user")
	}
	if err := os.Chmod(lockedParent, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(lockedParent, 0o755) })
	m := New(rt, Options{Max: 2, Idle: -1, Sizes: map[string]Size{"default": {VCPUs: 1, MemMiB: 256}}}, "h1")
	owner := Owner{Team: "100001", Session: "s"}
	m.live[vmID] = &sandbox{id: vmID, owner: owner, template: "default", clone: c, idle: idleState{state: StateLocal}}
	if err := m.Destroy(owner, vmID); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if !idMarkedDeleted(root, vmID) {
		t.Fatal("delete mark cleared while superseded same-process checkpoint remained undeleted")
	}
	if _, err := os.Stat(newBacking); !os.IsNotExist(err) {
		t.Fatalf("current backing checkpoint was not deleted: %v", err)
	}
	if _, err := os.Stat(oldBacking); err != nil {
		t.Fatalf("expected locked superseded backing to remain on disk: %v", err)
	}
	if err := os.Chmod(lockedParent, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := c.RemoveCheckpoint(); err != nil {
		t.Fatalf("retry RemoveCheckpoint after unlock: %v", err)
	}
	if _, err := os.Stat(oldBacking); !os.IsNotExist(err) {
		t.Fatalf("superseded backing survived retry RemoveCheckpoint: %v", err)
	}
	if _, err := os.Stat(unsyncedBacking); !os.IsNotExist(err) {
		t.Fatalf("unsynced backing survived RemoveCheckpoint: %v", err)
	}
	if len(c.staleLocals) != 0 {
		t.Fatalf("staleLocals not drained after successful retry: %d", len(c.staleLocals))
	}
}

func TestPromoteRunningSharedCleansPriorAlternateMetaDirAndSyncsRoot(t *testing.T) {
	dir := t.TempDir()
	rt := &VMRuntime{
		WorkRoot:  filepath.Join(dir, "sbx"),
		Isolation: &SharedIsolation{Host: &vm.SharedHost{}},
	}
	root := rt.LocalRoot()
	if err := os.MkdirAll(root, 0o750); err != nil {
		t.Fatal(err)
	}

	writeMeta := func(path, file, vmID string, gen int64) {
		t.Helper()
		if err := os.MkdirAll(path, 0o750); err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(localRecord{ID: vmID, Team: "100001", Session: "s", Template: "default", Gen: gen})
		if err := os.WriteFile(filepath.Join(path, file), b, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	makeBacking := func(name string) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(p, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "mem"), []byte("data"), 0o640); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// Case 1: prior promotion lived in alternate dir <id>.run-1 (base absent); promoting <id>.run-2 cleans <id>.run-1
	// and retires prevLocal while moving <id>.run-2 to base.
	const vm1 = "h1-00000000000000e1"
	run1 := filepath.Join(root, vm1+".run-1")
	run2 := filepath.Join(root, vm1+".run-2")
	writeMeta(run1, recordName, vm1, 1)
	writeMeta(run2, retiredName, vm1, 2)
	old1, new1 := makeBacking("alt-old-1"), makeBacking("alt-new-1")
	c1 := &vmClone{
		rt:            rt,
		id:            vm1,
		team:          "100001",
		local:         &vm.Local{Dir: old1},
		ofRecord:      run2,
		ofRecordLocal: &vm.Local{Dir: new1},
		metaDir:       run1,
	}
	if err := c1.promoteRunningShared(); err != nil {
		t.Fatalf("promoteRunningShared (alt clean): %v", err)
	}
	if _, err := os.Stat(run1); !os.IsNotExist(err) {
		t.Fatalf("prior alternate metaDir %s survived promotion: %v", run1, err)
	}
	if _, err := os.Stat(old1); !os.IsNotExist(err) {
		t.Fatalf("prior backing %s was not retired after cleaning alternate metaDir: %v", old1, err)
	}
	if c1.metaDir != filepath.Join(root, vm1) {
		t.Fatalf("metaDir = %q, want %q", c1.metaDir, filepath.Join(root, vm1))
	}

	// Case 2: prior alternate dir <id>.run-1 cannot be superseded (newer gen) while base is absent; promoting <id>.run-2
	// renames to base but MUST retain prevLocal referencing <id>.run-1 rather than retiring it prematurely.
	const vm2 = "h1-00000000000000e2"
	keepRun1 := filepath.Join(root, vm2+".run-1")
	keepRun2 := filepath.Join(root, vm2+".run-2")
	writeMeta(keepRun1, recordName, vm2, 5) // newer than keepRun2 so deleteSuperseded refuses
	writeMeta(keepRun2, retiredName, vm2, 3)
	old2, new2 := makeBacking("alt-old-2"), makeBacking("alt-new-2")
	c2 := &vmClone{
		rt:            rt,
		id:            vm2,
		team:          "100001",
		local:         &vm.Local{Dir: old2},
		ofRecord:      keepRun2,
		ofRecordLocal: &vm.Local{Dir: new2},
		metaDir:       keepRun1,
	}
	if err := c2.promoteRunningShared(); err != nil {
		t.Fatalf("promoteRunningShared (alt retained): %v", err)
	}
	if _, err := os.Stat(old2); err != nil {
		t.Fatalf("prevLocal backing %s removed while alternate metaDir %s still exists: %v", old2, keepRun1, err)
	}
	if len(c2.staleLocals) != 1 || c2.staleLocals[0].metaDir != keepRun1 || !c2.staleLocals[0].synced {
		t.Fatalf("staleLocals = %+v, want 1 entry with metaDir=%q synced=true", c2.staleLocals, keepRun1)
	}

	// Case 3: when LocalRoot() cannot be synced and Rename fails (keeping alternate dir), promotedSynced must stay false
	// and prevLocal must be retained instead of retired.
	if os.Geteuid() == 0 {
		t.Skip("chmod read-only LocalRoot check requires non-root user")
	}
	unsyncRT := &VMRuntime{
		WorkRoot:  filepath.Join(dir, "sbx-unsync"),
		Isolation: &SharedIsolation{Host: &vm.SharedHost{}},
	}
	unsyncRoot := unsyncRT.LocalRoot()
	if err := os.MkdirAll(unsyncRoot, 0o750); err != nil {
		t.Fatal(err)
	}
	const vm3 = "h1-00000000000000e3"
	run3 := filepath.Join(unsyncRoot, vm3+".run-1")
	writeMeta(run3, retiredName, vm3, 2)
	old3, new3 := makeBacking("unsync-old-3"), makeBacking("unsync-new-3")
	// Remove execute+read permission on unsyncRoot so os.Rename fails (keeping run3) AND syncDir(unsyncRoot) fails.
	if err := os.Chmod(unsyncRoot, 0o111); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(unsyncRoot, 0o750) })
	c3 := &vmClone{
		rt:            unsyncRT,
		id:            vm3,
		team:          "100001",
		local:         &vm.Local{Dir: old3},
		ofRecord:      run3,
		ofRecordLocal: &vm.Local{Dir: new3},
	}
	if err := c3.promoteRunningShared(); err != nil {
		t.Fatalf("promoteRunningShared (unsynced root): %v", err)
	}
	if c3.metaDir != run3 {
		t.Fatalf("metaDir = %q, want fallback %q when rename fails", c3.metaDir, run3)
	}
	if _, err := os.Stat(old3); err != nil {
		t.Fatalf("prevLocal backing %s removed despite unsynced LocalRoot: %v", old3, err)
	}
	if len(c3.staleLocals) != 1 || c3.staleLocals[0].synced {
		t.Fatalf("staleLocals = %+v, want 1 unsynced entry", c3.staleLocals)
	}
}

func TestTeamTemplateCheckpointableAndImportValidation(t *testing.T) {
	tpl := "u" + strings.Repeat("a", 32)
	first := "f" + strings.Repeat("b", 32)
	rt := &VMRuntime{
		WorkRoot:           t.TempDir(),
		Goldens:            map[string]*vm.Golden{},
		TeamCheckpointable: true,
		TeamTemplateSize:   Size{VCPUs: 2, MemMiB: 2048},
		Isolation:          &SharedIsolation{Host: &vm.SharedHost{}},
	}
	if !rt.checkpointableFor(tpl) {
		t.Fatal("checkpointableFor(team template without golden) = false, want true when TeamCheckpointable is set")
	}
	rt.TeamCheckpointable = false
	if rt.checkpointableFor(tpl) {
		t.Fatal("checkpointableFor(team template) = true, want false when TeamCheckpointable is unset")
	}

	writeDir := func(id, template string, vcpus, memMiB int, memBytes int64) string {
		d := filepath.Join(t.TempDir(), id)
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(localRecord{
			ID: id, Team: "acme", Template: template, VCPUs: vcpus, MemMiB: memMiB,
		})
		if err := os.WriteFile(filepath.Join(d, recordName), b, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "mem"), make([]byte, memBytes), 0o600); err != nil {
			t.Fatal(err)
		}
		return d
	}

	// First-create golden stays refused before import.
	if _, err := rt.ImportStored("acme", "sbx-first", writeDir("sbx-first", first, 2, 2048, 16)); !errors.Is(err, ErrTeamTemplateNotImported) {
		t.Fatalf("ImportStored(first-create) = %v, want ErrTeamTemplateNotImported", err)
	}
	// Team template without golden refuses mismatched or missing record shape.
	if _, err := rt.ImportStored("acme", "sbx-wrong-shape", writeDir("sbx-wrong-shape", tpl, 4, 8192, 16)); err == nil || !strings.Contains(err.Error(), "not served to team") {
		t.Fatalf("ImportStored(mismatched shape without golden) = %v, want not served error", err)
	}
	if _, err := rt.ImportStored("acme", "sbx-no-shape", writeDir("sbx-no-shape", tpl, 0, 0, 16)); err == nil || !strings.Contains(err.Error(), "not served to team") {
		t.Fatalf("ImportStored(missing shape without golden) = %v, want not served error", err)
	}
	// Matching record shape without golden still enforces exact checkpoint memory file size (checkpointShapeFits).
	if _, err := rt.ImportStored("acme", "sbx-bad-mem", writeDir("sbx-bad-mem", tpl, 2, 2048, 16)); err == nil || !strings.Contains(err.Error(), "checkpoint_shape_mismatch") {
		t.Fatalf("ImportStored(wrong mem file size) = %v, want checkpoint_shape_mismatch", err)
	}
	// Even with a prepared team golden present, a legacy checkpoint missing vCPU/MemMiB shape metadata must be refused.
	rt.teamGoldens = map[string]teamGolden{
		tpl: {team: "acme", g: &vm.Golden{VCPUs: 2, MemMiB: 2048}},
	}
	if _, err := rt.ImportStored("acme", "sbx-golden-missing-shape", writeDir("sbx-golden-missing-shape", tpl, 0, 0, 16)); err == nil || !strings.Contains(err.Error(), "checkpoint_shape_mismatch") {
		t.Fatalf("ImportStored(missing shape with prepared golden) = %v, want checkpoint_shape_mismatch", err)
	}
	if _, err := rt.ImportStored("acme", "sbx-golden-wrong-vcpu", writeDir("sbx-golden-wrong-vcpu", tpl, 4, 2048, 16)); err == nil || !strings.Contains(err.Error(), "checkpoint_shape_mismatch") {
		t.Fatalf("ImportStored(wrong vCPU with prepared golden) = %v, want checkpoint_shape_mismatch", err)
	}
}

// TestK1RunningLocalNeverReadForDiskState verifies the Item 5 (k=1) invariant across the three recovery/evacuation
// paths:
//  1. StoreSource (used by S3 upload, re-upload after failed upload, and evacuate) reads ofRecordLocal (kept outside
//     the jail) and never runningLocal (whose in-jail rootfs.ext4 is dropped right after KeepLocal).
//  2. Crash recovery / promoteRunningShared promotes ofRecordLocal (kept) with byte-identical rootfs.ext4 even after
//     runningLocal/rootfs.ext4 is gone and the jail directory is wiped.
//  3. After a transient EDQUOT in toLocalShared, pendingLocal retains rootfs.ext4 for retry, whereas Destroy/Resume
//     drops it cleanly so a subsequent checkpoint never sees two in-jail checkpoint disks.
func TestK1RunningLocalNeverReadForDiskState(t *testing.T) {
	dir := t.TempDir()
	rt := &VMRuntime{
		WorkRoot:  filepath.Join(dir, "sbx"),
		Isolation: &SharedIsolation{Host: &vm.SharedHost{}},
	}
	root := rt.LocalRoot()
	if err := os.MkdirAll(root, 0o750); err != nil {
		t.Fatal(err)
	}

	const vmID = "h1-00000000000000k1"
	runMeta := filepath.Join(root, vmID+".run-1")
	if err := os.MkdirAll(runMeta, 0o750); err != nil {
		t.Fatal(err)
	}
	recBytes, _ := json.Marshal(localRecord{ID: vmID, Team: "100001", Session: "s", Template: "default", Gen: 1})
	if err := os.WriteFile(filepath.Join(runMeta, retiredName), recBytes, 0o640); err != nil {
		t.Fatal(err)
	}

	// Simulate post-KeepLocal state: in-jail runningLocal has only mem + working-set.list (rootfs.ext4 already
	// dropped by DropDisk), while ofRecordLocal (kept outside the jail) holds the full checkpoint including rootfs.ext4.
	inJailRunning := filepath.Join(dir, "jail-ckpt")
	keptDir := filepath.Join(dir, "domain-kept")
	for _, d := range []string{inJailRunning, keptDir} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	wantRootfs := []byte("customer-disk-state-byte-identical")
	if err := os.WriteFile(filepath.Join(inJailRunning, "mem"), []byte("mem-source"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(inJailRunning, "working-set.list"), []byte("ws"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string][]byte{
		"rootfs.ext4":      wantRootfs,
		"mem":              []byte("mem-source"),
		"vmstate":          []byte("vmstate"),
		"working-set.list": []byte("ws"),
	} {
		if err := os.WriteFile(filepath.Join(keptDir, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	c := &vmClone{
		rt:            rt,
		id:            vmID,
		team:          "100001",
		runningLocal:  &vm.Local{Dir: inJailRunning},
		ofRecord:      runMeta,
		ofRecordLocal: &vm.Local{Dir: keptDir},
	}

	// 1. S3 store / re-checkpoint after failed upload / evacuate reads StoreSource() -> keptDir, NEVER inJailRunning.
	gotKept, gotMeta := c.StoreSource()
	if gotKept != keptDir || gotMeta != runMeta {
		t.Fatalf("StoreSource() = (%q, %q), want (%q, %q)", gotKept, gotMeta, keptDir, runMeta)
	}
	if got, err := os.ReadFile(filepath.Join(gotKept, "rootfs.ext4")); err != nil || string(got) != string(wantRootfs) {
		t.Fatalf("StoreSource rootfs.ext4 = %q (%v), want %q", got, err, wantRootfs)
	}

	// 2. Wipe the entire jail directory (crash/slot teardown); promoteRunningShared still promotes the kept copy intact.
	if err := os.RemoveAll(inJailRunning); err != nil {
		t.Fatal(err)
	}
	if err := c.promoteRunningShared(); err != nil {
		t.Fatalf("promoteRunningShared after jail wipe: %v", err)
	}
	if c.local == nil || c.local.Path() != keptDir {
		t.Fatalf("promoted local = %+v, want Path=%q", c.local, keptDir)
	}
	if got, err := os.ReadFile(filepath.Join(c.local.Path(), "rootfs.ext4")); err != nil || string(got) != string(wantRootfs) {
		t.Fatalf("promoted rootfs.ext4 = %q (%v), want %q", got, err, wantRootfs)
	}
	// StoreSource continues pointing at the promoted kept checkpoint after promotion (evacuate/retry upload).
	gotKept2, gotMeta2 := c.StoreSource()
	if gotKept2 != keptDir || gotMeta2 != filepath.Join(root, vmID) {
		t.Fatalf("post-promote StoreSource() = (%q, %q), want (%q, %q)", gotKept2, gotMeta2, keptDir, filepath.Join(root, vmID))
	}

	// 3. Unjailed DropDisk() is a safe no-op; Destroy clears pendingLocal without touching kept state.
	c.pendingLocal = &vm.Local{Dir: filepath.Join(dir, "pending-edquot")}
	c.pendingLocalName = "c-1"
	if err := c.pendingLocal.DropDisk(); err != nil {
		t.Fatalf("unjailed DropDisk: %v", err)
	}
	if err := c.Destroy(); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if c.pendingLocal != nil || c.pendingLocalName != "" {
		t.Fatalf("pendingLocal not cleared by Destroy: %+v %q", c.pendingLocal, c.pendingLocalName)
	}
}

// Issue 2059: a shaped sandbox adopted from the store on a host without its shaped golden must still checkpoint, or a
// moved box could never pause to disk, be stored or move again: a configured base's setting, else the team policy.
func TestAGoldenLessShapedTemplateKeepsItsBasesCheckpointPolicy(t *testing.T) {
	team := "u" + strings.Repeat("c", 32)
	rt := &VMRuntime{
		WorkRoot:           t.TempDir(),
		Goldens:            map[string]*vm.Golden{},
		Checkpointable:     map[string]bool{"default": true, "nockpt": false},
		TeamCheckpointable: true,
		Isolation:          &SharedIsolation{Host: &vm.SharedHost{}},
	}
	for name, want := range map[string]bool{
		"default~4c4096m": true,  // configured base, checkpointable
		"nockpt~4c4096m":  false, // configured base that is not
		team + "~4c4096m": true,  // a team template's shape: the host's team policy
	} {
		if got := rt.checkpointableFor(name); got != want {
			t.Errorf("checkpointableFor(%s) = %v, want %v", name, got, want)
		}
	}
	rt.TeamCheckpointable = false
	if rt.checkpointableFor(team + "~4c4096m") {
		t.Error("a team template's shape is checkpointable with the team policy off")
	}
}
