package sbx

import (
	"errors"
	"log"
	"sync"
)

// diskTaker hands out a jailed host's disk budget (pool.DiskBudget).
type diskTaker interface {
	Take(quota int64) bool
	Give(quota int64)
}

// sharedDisk is a jailed sandbox VM's charge on the host's disk budget, which is also the hard XFS quota of its jail:
//
//	need(A) = k·A + fixed, fixed = disk + mem + state + headroom (+ 2·mem when checkpointable)
//
// The VM's own files count at their apparent sizes, its disk at the most its guest can write, so the guest can never
// write into the room its checkpoints take (main's invariant). That room is two copies of its memory and one copy of
// its disk as it holds A bytes now (k 1; a template's disk is mostly holes so A starts small, and each running
// checkpoint unlinks its in-jail rootfs.ext4 once KeepLocal publishes it outside the jail), or nothing for a VM that
// is never checkpointed (k 0). A is measured at launch, before each checkpoint, and again every grow (Manager.Run,
// every 2 s): once less than half the headroom is left above need(A), the charge and the quota rise together to
// need(A), as far as the host's budget has room. A budget without room leaves both where they are; a checkpoint the
// quota then has no room for is skipped before its snapshot (vm ErrCheckpointNoRoom), and the VM keeps running.
// Firecracker passes no discard to the host, so A never falls; the charge never falls either, and goes back whole when
// the VM ends (give).
type sharedDisk struct {
	budget   diskTaker
	k        int64
	fixed    int64 // disk + mem + state + headroom (+ 2·mem when checkpointable)
	headroom int64
	measure  func() (int64, error)   // the VM's disk's allocated bytes
	raise    func(quota int64) error // moves the jail's quota; fails once the VM is gone
	id       string

	mu     sync.Mutex
	taken  int64
	given  bool
	capped bool // the budget had no room for the last rise (logged once until a rise fits)
}

func (d *sharedDisk) need(allocated int64) int64 { return d.k*allocated + d.fixed }

// quota is what the VM holds of the budget now: its jail's quota.
func (d *sharedDisk) quota() int64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.taken
}

// attach starts measuring the launched VM's disk; before it, grow does nothing.
func (d *sharedDisk) attach(measure func() (int64, error), raise func(int64) error) {
	d.mu.Lock()
	d.measure, d.raise = measure, raise
	d.mu.Unlock()
}

// grow raises the charge and the quota to need(A) once the VM's disk leaves less than half the headroom; it reports
// the bytes added. A budget without room leaves both where they are: past them the guest's writes fail, and the host
// never gives a VM disk its budget does not hold.
func (d *sharedDisk) grow() int64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.given || d.measure == nil || d.raise == nil {
		return 0
	}
	a, err := d.measure()
	if err != nil {
		return 0
	}
	// need(A) holds a whole headroom above what the disk holds; what is left of it is taken − need(A) + headroom.
	want := d.need(a)
	if want-d.taken <= d.headroom/2 {
		return 0
	}
	add := want - d.taken
	if !d.budget.Take(add) {
		if !d.capped {
			log.Printf("sandbox %s: its disk holds %d MiB and its quota stays at %d MiB: the host's disk budget has no room for more", d.id, a>>20, d.taken>>20)
		}
		d.capped = true
		return 0
	}
	if err := d.raise(want); err != nil {
		d.budget.Give(add)
		if !errors.Is(err, errDiskVMGone) && !errors.Is(err, errDiskVMBusy) {
			log.Printf("error: sandbox %s: its disk quota could not be raised to %d MiB: %v", d.id, want>>20, err)
		}
		return 0
	}
	d.taken, d.capped = want, false
	return add
}

// give returns the whole charge once the VM is gone. Idempotent.
func (d *sharedDisk) give() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.given {
		return
	}
	d.given = true
	d.budget.Give(d.taken)
}

// errDiskVMGone is a raise refused because the VM's end has begun: its charge goes back with it, so nothing is logged.
var errDiskVMGone = errors.New("the VM is ending")

// errDiskVMBusy is a raise put off because the VM is taking a checkpoint: the next pass tries again.
var errDiskVMBusy = errors.New("the VM is taking a checkpoint")

// diskGrower is a runtime whose running VMs' disk charges follow what their disks hold (a jailed host's quotas).
type diskGrower interface {
	GrowDisks()
}

// sharedDisks is the runtime's set of live charges, grown together (VMRuntime.GrowDisks).
type sharedDisks struct {
	mu  sync.Mutex
	set map[*sharedDisk]struct{}
}

func (s *sharedDisks) add(d *sharedDisk) {
	s.mu.Lock()
	if s.set == nil {
		s.set = map[*sharedDisk]struct{}{}
	}
	s.set[d] = struct{}{}
	s.mu.Unlock()
}

func (s *sharedDisks) remove(d *sharedDisk) {
	s.mu.Lock()
	delete(s.set, d)
	s.mu.Unlock()
}

func (s *sharedDisks) grow() {
	s.mu.Lock()
	all := make([]*sharedDisk, 0, len(s.set))
	for d := range s.set {
		all = append(all, d)
	}
	s.mu.Unlock()
	for _, d := range all {
		d.grow()
	}
}
