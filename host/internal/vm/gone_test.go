package vm

import (
	"sync/atomic"
	"testing"
	"time"
)

// Issue 486: a VM is gone only once its VMM has exited and, when jailed, its cgroup holds no process. A VMM that ignores
// the kill keeps it open (here 300 ms stands in for 10 s); so does a jailed cgroup still populated after the exit.
func TestAVMIsGoneOnlyOnceItsVMMExitedAndItsCgroupIsEmpty(t *testing.T) {
	closedWithin := func(c <-chan struct{}, d time.Duration) bool {
		select {
		case <-c:
			return true
		case <-time.After(d):
			return false
		}
	}
	// Unjailed: the process's exit alone.
	exited := make(chan struct{})
	gone := watchGone(exited, nil, time.Millisecond)
	if closedWithin(gone, 300*time.Millisecond) {
		t.Fatal("gone while the VMM still runs")
	}
	close(exited)
	if !closedWithin(gone, time.Second) {
		t.Fatal("not gone after the VMM exited")
	}
	// Jailed: the exit, then an empty cgroup.
	exited = make(chan struct{})
	var populated atomic.Bool
	populated.Store(true)
	gone = watchGone(exited, populated.Load, time.Millisecond)
	close(exited)
	if closedWithin(gone, 300*time.Millisecond) {
		t.Fatal("gone while the jail's cgroup still holds a process")
	}
	populated.Store(false)
	if !closedWithin(gone, time.Second) {
		t.Fatal("not gone after the cgroup emptied")
	}
	// No VMM at all: gone at once.
	if !closedWithin((&Instance{}).Gone(), 100*time.Millisecond) {
		t.Fatal("an instance without a VMM is not gone")
	}
}
