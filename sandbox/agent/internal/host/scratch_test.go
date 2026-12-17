package host

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// A build's scratch files go on the scratch root with the most room free: /tmp may be a small memory file system
// while /var/tmp is on the disk.
func TestScratchDirTakesTheRoomiest(t *testing.T) {
	prev := scratchRoots
	defer func() { scratchRoots = prev }()
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	free := func(d string) uint64 {
		var st syscall.Statfs_t
		if err := syscall.Statfs(d, &st); err != nil {
			t.Fatal(err)
		}
		return st.Bavail * uint64(st.Bsize)
	}
	// /dev/shm (a memory file system) beside the test's directory: whichever has more room wins, and one that cannot
	// be read is passed over.
	shm := "/dev/shm"
	if _, err := os.Stat(shm); err != nil {
		t.Skip("no /dev/shm")
	}
	scratchRoots = []string{missing, shm, dir}
	want := dir
	if free(shm) > free(dir) {
		want = shm
	}
	if got := scratchDir(); got != want {
		t.Fatalf("scratchDir() = %q; want %q", got, want)
	}
	scratchRoots = []string{missing}
	if got := scratchDir(); got != "" {
		t.Fatalf("scratchDir() with none readable = %q; want the system's default", got)
	}
	// One that cannot be written (a read-only mount, or a directory without write permission) is passed over,
	// however much room it has.
	if os.Geteuid() != 0 {
		ro := filepath.Join(dir, "ro")
		if err := os.Mkdir(ro, 0o555); err != nil {
			t.Fatal(err)
		}
		scratchRoots = []string{ro, missing}
		if got := scratchDir(); got != "" {
			t.Fatalf("scratchDir() with only an unwritable root = %q; want the system's default", got)
		}
	}
}
