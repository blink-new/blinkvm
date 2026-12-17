package vm

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// A destroyed clone's directory is not removed while the clone is destroyed: removing its disk, a reflink of the
// golden disk, updates the same shared extents' reference counts that every new clone's reflink updates, and in a
// burst of 100 creates whose sandboxes were deleted meanwhile the creates waited 429 ms for their disks (102 ms with
// the deletes held back). Destroy moves the directory into the work root's trash instead (a rename), and a reaper
// removes trash while no restore is running, and at least one directory a second when restores never stop.

// restoring counts restores in progress; the reaper waits while it is above zero.
var restoring atomic.Int64

// Restoring is how many restores are in progress on this host; work that can wait (a refill) waits for none.
func Restoring() int64 { return restoring.Load() }

var reapers sync.Map // trash directory -> struct{}

const trashName = ".trash"

// discard moves dir into its parent's trash and makes sure a reaper empties it. If the move fails, dir is removed now.
func discard(dir string) error {
	trash := filepath.Join(filepath.Dir(dir), trashName)
	if err := os.MkdirAll(trash, 0o750); err == nil {
		dst := filepath.Join(trash, fmt.Sprintf("%s-%d", filepath.Base(dir), time.Now().UnixNano()))
		if err := os.Rename(dir, dst); err == nil {
			if _, loaded := reapers.LoadOrStore(trash, struct{}{}); !loaded {
				go reap(trash)
			}
			return nil
		}
	}
	return os.RemoveAll(dir)
}

// reap empties trash for good, one directory at a time, yielding to restores.
func reap(trash string) {
	last := time.Now()
	for {
		if restoring.Load() > 0 && time.Since(last) < time.Second {
			time.Sleep(20 * time.Millisecond)
			continue
		}
		ents, err := os.ReadDir(trash)
		if err != nil || len(ents) == 0 {
			time.Sleep(200 * time.Millisecond)
			continue
		}
		_ = os.RemoveAll(filepath.Join(trash, ents[0].Name()))
		last = time.Now()
	}
}
