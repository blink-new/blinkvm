package pool

import (
	"fmt"
	"sync"
)

// Disk admission on a host shared by teams. The isolation itself (trust domains, limits, private image, core cookies,
// ports, the disk rate) is vm.SharedHost's; the pool decides how much disk each VM may hold.

const (
	// DiskReserveBytes stays free on a shared host's data disk for the daemon and its logs.
	DiskReserveBytes = 10 << 30
	// DiskHeadroomBytes is added to a VM's quota for the file system's own allocations (speculative preallocation,
	// metadata): without it a VM could not fill its own disk.
	DiskHeadroomBytes = 2 << 30
)

// DiskBudget hands each VM on a shared host its disk quota out of the data disk's free space less a reserve, so the
// quotas of all VMs together always fit on the disk: no team can fill it under another.
type DiskBudget struct {
	mu  sync.Mutex
	cap int64
	// taken is every quota handed out with Take, still held; free measures the data disk (nil: no measurement).
	// keptDelta optionally returns the net change in bytes held by kept checkpoints outside running jails since boot.
	taken     int64
	free      func() (int64, error)
	keptDelta func() int64
}

// NewDiskBudget starts from the data disk's free bytes (measured once the golden snapshots are written).
func NewDiskBudget(freeBytes int64) *DiskBudget {
	capBytes := max(0, freeBytes-DiskReserveBytes)
	return &DiskBudget{cap: capBytes}
}

// SharedQuota is a VM's XFS project quota on a shared host: what the VM can ever hold (its full disk and private
// image copies, plus headroom) so a job can fill its disk cleanly without tripping host-side EDQUOT.
func SharedQuota(most int64) int64 {
	return most + DiskHeadroomBytes
}

// WithKeptDelta registers a reader returning the net byte change in kept checkpoints since NewDiskBudget measured
// freeBytes, so checkpoints left on disk after sandbox VMs exit reduce the quota pool available to new VMs.
func (b *DiskBudget) WithKeptDelta(fn func() int64) {
	b.mu.Lock()
	b.keptDelta = fn
	b.mu.Unlock()
}

func (b *DiskBudget) availLocked(kept int64, freeBytes int64, hasFree bool) int64 {
	avail := b.cap - b.taken - kept
	if hasFree && b.taken == 0 {
		avail = min(avail, freeBytes-DiskReserveBytes)
	}
	return max(0, avail)
}

func (b *DiskBudget) sampleKept() int64 {
	b.mu.Lock()
	fn := b.keptDelta
	b.mu.Unlock()
	if fn == nil {
		return 0
	}
	return fn()
}

// Take reserves one VM's quota: what the VM can ever hold (its disk's full size and its image copies, plus headroom),
// so a job can fill its disk as on its own machine. A VM is never given less: when the quota does not fit, ok is false,
// the VM is refused, and its job gets a machine of its own.
func (b *DiskBudget) Take(quota int64) (ok bool) {
	kept := b.sampleKept()
	var freeBytes int64
	var hasFree bool
	if b.free != nil {
		if f, err := b.free(); err == nil {
			freeBytes, hasFree = f, true
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if quota <= 0 || quota > b.availLocked(kept, freeBytes, hasFree) {
		return false
	}
	b.taken += quota
	return true
}

// Give returns a destroyed VM's quota, clamped to what is currently taken so left can never exceed the initial budget.
func (b *DiskBudget) Give(quota int64) {
	if quota <= 0 {
		return
	}
	b.mu.Lock()
	b.taken = max(0, b.taken-quota)
	b.mu.Unlock()
}

// ReserveForVM computes one VM's XFS project quota and admits it against this host's disk budget. Trusted accounts are
// admitted on measured free space (with the full quota still applied as a cap); untrusted customer VMs reserve their
// full quota via Take with zero overcommit. The returned release function is idempotent and returns the reservation
// once the VM is destroyed or if launch fails.
func (b *DiskBudget) ReserveForVM(trusted bool, most, start int64) (quota int64, release func(), err error) {
	if most <= 0 || start < 0 {
		return 0, func() {}, fmt.Errorf("invalid golden disk footprint (most %d, start %d)", most, start)
	}
	quota = SharedQuota(most)
	if trusted {
		if err := b.Admit(start + DiskHeadroomBytes); err != nil {
			return 0, func() {}, err
		}
		return quota, func() {}, nil
	}
	if !b.Take(quota) {
		return 0, func() {}, fmt.Errorf("no room on this host's disk for another VM's full disk (%d GiB of quota left, %d GiB needed)",
			b.Left()>>30, quota>>30)
	}
	var once sync.Once
	return quota, func() { once.Do(func() { b.Give(quota) }) }, nil
}

// MeasureWith sets how the budget measures the data disk's free bytes, for Admit, Free and Available.
func (b *DiskBudget) MeasureWith(free func() (int64, error)) { b.free = free }

// Admit is admission for a trusted domain's VM on measured free space: it starts when the disk's free bytes, less the
// reserve and every quota handed out with Take (customers' VMs, which may yet fill theirs), cover need (what the VM's
// copies hold at start plus headroom). Its quota stays a cap, not a reservation: our own VMs may together fill the
// disk, never a customer's share.
func (b *DiskBudget) Admit(need int64) error {
	if b.free == nil {
		return fmt.Errorf("no disk measurement for admission on free space")
	}
	free, err := b.free()
	if err != nil {
		return err
	}
	b.mu.Lock()
	room := free - DiskReserveBytes - b.taken
	b.mu.Unlock()
	if need > room {
		return fmt.Errorf("no room on this host's disk (%d GiB free after the reserve and customers' quotas, %d GiB needed)", max(0, room)>>30, need>>30)
	}
	return nil
}

// Free is the data disk's free bytes less the reserve, as measured now (0 without a measurement).
func (b *DiskBudget) Free() int64 {
	if b.free == nil {
		return 0
	}
	f, err := b.free()
	if err != nil {
		return 0
	}
	return max(0, f-DiskReserveBytes)
}

// Available is the disk quota remaining for customer VMs on a shared host: the unreserved budget (Left), capped by
// measured free space less the reserve when a measurement is configured (so writes outside customer VMs are seen too).
func (b *DiskBudget) Available() int64 {
	left := b.Left()
	if b.free == nil {
		return left
	}
	return min(left, b.Free())
}

// Left is the budget not yet handed out (net of kept-checkpoint growth and live free space when idle).
func (b *DiskBudget) Left() int64 {
	kept := b.sampleKept()
	var freeBytes int64
	var hasFree bool
	if b.free != nil {
		if f, err := b.free(); err == nil {
			freeBytes, hasFree = f, true
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.availLocked(kept, freeBytes, hasFree)
}

// Taken is the sum of customer quotas currently reserved via Take.
func (b *DiskBudget) Taken() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.taken
}

// Capacity is the total quota budget measured at host start (freeBytes less DiskReserveBytes).
func (b *DiskBudget) Capacity() int64 {
	return b.cap
}

// Room is the bytes currently available to admit new VMs on this host: for a trusted account, measured free space less
// the reserve and every customer quota reserved with Take; otherwise the unreserved quota left.
func (b *DiskBudget) Room(trusted bool) int64 {
	if !trusted {
		return b.Left()
	}
	if b.free == nil {
		return 0
	}
	free, err := b.free()
	if err != nil {
		return 0
	}
	b.mu.Lock()
	room := free - DiskReserveBytes - b.taken
	b.mu.Unlock()
	return max(0, room)
}
