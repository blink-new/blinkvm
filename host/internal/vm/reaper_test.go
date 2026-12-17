package vm

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDiscardMovesToTrashAndReaps(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "clone-1")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "rootfs.ext4"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	restoring.Add(1) // a restore in progress: the reaper waits
	if err := discard(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("the clone's directory is still in place")
	}
	if ents, _ := os.ReadDir(filepath.Join(root, trashName)); len(ents) != 1 {
		t.Fatalf("trash holds %d entries, want 1", len(ents))
	}
	restoring.Add(-1)
	for i := 0; i < 100; i++ {
		if ents, _ := os.ReadDir(filepath.Join(root, trashName)); len(ents) == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the reaper did not empty the trash")
}
