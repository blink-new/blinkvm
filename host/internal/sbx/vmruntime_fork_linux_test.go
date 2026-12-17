//go:build linux

package sbx

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/blink-new/blinkvm/host/internal/vm"
)

func writeTestCheckpointDir(t *testing.T, dir string, withRecords bool, id string, gen int64) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"mem":         "guest-memory-pages",
		"rootfs.ext4": "guest-rootfs-bytes",
		"vmstate":     "guest-vmstate-bytes",
	}
	if withRecords {
		rec := fmt.Sprintf(`{"id":%q,"gen":%d,"checkpointN":%d}`, id, gen, gen*100)
		files["local.json"] = `{"VCPUs":2,"MemMiB":1024}`
		files[recordName] = rec
		files[retiredName] = rec
		files[wakeName] = rec
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o640); err != nil {
			t.Fatal(err)
		}
	}
}

func withCopyCloneForTest(t *testing.T) {
	t.Helper()
	prev := cloneFileForFork
	cloneFileForFork = func(src, dst string) error { return copyRegularFile(src, dst, false) }
	t.Cleanup(func() { cloneFileForFork = prev })
}

func TestUnjailedForkSourceSurvivesCheckpointsAndGrandchildForkUntilTeardown(t *testing.T) {
	withCopyCloneForTest(t)
	root := t.TempDir()
	parentDir := filepath.Join(root, "h1-parent.run-1")
	writeTestCheckpointDir(t, parentDir, true, "h1-parent", 1)

	// 1. cloneCheckpointForFork creates scratch-marked child dir with mem/rootfs/vmstate and strips parent records.
	forkDir := filepath.Join(root, "h1-child.fork-1")
	if err := cloneCheckpointForFork(parentDir, forkDir); err != nil {
		t.Fatalf("cloneCheckpointForFork: %v", err)
	}
	for _, mustExist := range []string{scratchName, "mem", "rootfs.ext4", "vmstate"} {
		if _, err := os.Stat(filepath.Join(forkDir, mustExist)); err != nil {
			t.Fatalf("expected %s in forkDir: %v", mustExist, err)
		}
	}
	for _, mustOmit := range []string{"local.json", recordName, retiredName, wakeName} {
		if _, err := os.Stat(filepath.Join(forkDir, mustOmit)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected %s to be omitted from forkDir, got err=%v", mustOmit, err)
		}
	}

	// Deleting parent checkpoint must not disturb child's forkSource.
	if err := os.RemoveAll(parentDir); err != nil {
		t.Fatal(err)
	}

	// 2. Child vmClone holds forkDir in forkSource (NOT running). Repeated running checkpoints and grandchild forks
	// must NEVER unlink forkDir/mem while the VMM is alive.
	child := &vmClone{
		id:             "h1-child",
		checkpointable: true,
		forkSource:     forkDir,
	}

	run1 := filepath.Join(root, "h1-child.run-1")
	writeTestCheckpointDir(t, run1, true, "h1-child", 1)
	child.rotateRunningCheckpoint(run1, nil)
	if _, err := os.Stat(filepath.Join(forkDir, "mem")); err != nil {
		t.Fatalf("forkSource/mem was unlinked on first checkpoint: %v", err)
	}
	if child.ofRecord != run1 || child.running != run1 || child.forkSource != forkDir {
		t.Fatalf("unexpected state after run1: running=%q ofRecord=%q forkSource=%q", child.running, child.ofRecord, child.forkSource)
	}

	// Grandchild fork clones from child's first checkpoint (run1).
	grandchildDir := filepath.Join(root, "h1-grandchild.fork-1")
	if err := cloneCheckpointForFork(run1, grandchildDir); err != nil {
		t.Fatalf("grandchild cloneCheckpointForFork: %v", err)
	}

	// Second running checkpoint supersedes run1, yet BOTH forkSource/mem (child's in.mapped) and grandchildDir/mem stay intact.
	run2 := filepath.Join(root, "h1-child.run-2")
	writeTestCheckpointDir(t, run2, true, "h1-child", 2)
	child.rotateRunningCheckpoint(run2, nil)
	if _, err := os.Stat(filepath.Join(forkDir, "mem")); err != nil {
		t.Fatalf("forkSource/mem was unlinked on second checkpoint: %v", err)
	}
	if _, err := os.Stat(run1); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected superseded run1 to be removed, got err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(grandchildDir, "mem")); err != nil {
		t.Fatalf("grandchild fork dir damaged when run1 was superseded: %v", err)
	}

	// Failed running checkpoint marks runFail scratch and still leaves forkSource/mem intact.
	runFail := filepath.Join(root, "h1-child.run-3")
	writeTestCheckpointDir(t, runFail, false, "h1-child", 3)
	child.rotateRunningCheckpoint(runFail, errors.New("disk sync failed"))
	if _, err := os.Stat(filepath.Join(forkDir, "mem")); err != nil {
		t.Fatalf("forkSource/mem was unlinked on failed checkpoint: %v", err)
	}
	if _, err := os.Stat(filepath.Join(runFail, scratchName)); err != nil {
		t.Fatalf("failed checkpoint should be marked scratch: %v", err)
	}

	// 3. Destroy reclaims forkSource and scratch running checkpoint only after VMM teardown, leaving ofRecord and grandchild intact.
	if err := child.Destroy(); err != nil {
		t.Fatalf("Destroy: %v", err)
	}
	if child.forkSource != "" {
		t.Fatalf("expected forkSource cleared after Destroy, got %q", child.forkSource)
	}
	if _, err := os.Stat(forkDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected forkSource deleted after Destroy, got err=%v", err)
	}
	if _, err := os.Stat(runFail); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected scratch running checkpoint deleted after Destroy, got err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(grandchildDir, "mem")); err != nil {
		t.Fatalf("grandchild fork dir damaged by child Destroy: %v", err)
	}
}

func TestUnjailedForkSourceCleanedByAbortWakeAndCleanupHelper(t *testing.T) {
	withCopyCloneForTest(t)
	root := t.TempDir()
	parentDir := filepath.Join(root, "h1-parent.run-1")
	writeTestCheckpointDir(t, parentDir, true, "h1-parent", 1)

	// AbortWake cleans forkSource when rolling back to a promoted local checkpoint.
	forkDir1 := filepath.Join(root, "h1-child1.fork-1")
	if err := cloneCheckpointForFork(parentDir, forkDir1); err != nil {
		t.Fatal(err)
	}
	c1 := &vmClone{
		id:         "h1-child1",
		local:      &vm.Local{Dir: filepath.Join(root, "h1-child1")},
		forkSource: forkDir1,
	}
	c1.AbortWake()
	if c1.forkSource != "" {
		t.Fatalf("AbortWake did not clear forkSource: %q", c1.forkSource)
	}
	if _, err := os.Stat(forkDir1); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("AbortWake did not remove forkSource: %v", err)
	}

	// cleanupForkSource (used post-endVMM in ToLocal) removes forkSource and is idempotent.
	forkDir2 := filepath.Join(root, "h1-child2.fork-1")
	if err := cloneCheckpointForFork(parentDir, forkDir2); err != nil {
		t.Fatal(err)
	}
	c2 := &vmClone{id: "h1-child2", forkSource: forkDir2}
	if err := c2.cleanupForkSource(); err != nil {
		t.Fatalf("cleanupForkSource: %v", err)
	}
	if c2.forkSource != "" {
		t.Fatalf("cleanupForkSource did not clear field: %q", c2.forkSource)
	}
	if _, err := os.Stat(forkDir2); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cleanupForkSource did not remove dir: %v", err)
	}
	if err := c2.cleanupForkSource(); err != nil {
		t.Fatalf("second cleanupForkSource should be nil: %v", err)
	}
}
