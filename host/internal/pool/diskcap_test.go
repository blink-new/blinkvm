package pool

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/netslot"
)

// diskRuntime is a timedRuntime that also takes a job VM's own disk cap (DiskCapRuntime) and records each one.
type diskRuntime struct {
	timedRuntime
	capMu sync.Mutex
	caps  []control.DiskCap // one per restore: the cap it was given, zero for a plain Restore
}

func (r *diskRuntime) Restore(ctx context.Context, id, size, team string, slot *netslot.Slot) (Guest, error) {
	r.capMu.Lock()
	r.caps = append(r.caps, control.DiskCap{})
	r.capMu.Unlock()
	return r.timedRuntime.Restore(ctx, id, size, team, slot)
}

func (r *diskRuntime) RestoreWithDisk(ctx context.Context, id, size, team string, slot *netslot.Slot, disk control.DiskCap) (Guest, error) {
	r.capMu.Lock()
	r.caps = append(r.caps, disk)
	r.capMu.Unlock()
	return r.timedRuntime.Restore(ctx, id, size, team, slot)
}

func (r *diskRuntime) restoredCaps() []control.DiskCap {
	r.capMu.Lock()
	defer r.capMu.Unlock()
	return append([]control.DiskCap(nil), r.caps...)
}

// A start or prepare order's disk cap reaches the job VM's restore; an order without one, or with one out of bounds,
// restores the VM at the host's cap.
func TestOrderDiskCapReachesRestore(t *testing.T) {
	rt := &diskRuntime{}
	m, _, _ := newPrepareSharedManager(t, rt, 5*time.Second)
	want := control.DiskCap{Ops: 32000, MiBps: 500}

	m.Deliver(control.Msg{Type: "prepare", ReqID: "p-1", PoolKey: "acme/app:linux-x64-4cpu", Team: "1001",
		Size: "linux-x64-4cpu", DiskCap: &want})
	waitFor(t, "prepared clone restored", func() bool { return len(rt.restoredCaps()) == 1 })
	m.Deliver(control.Msg{Type: "start", PoolKey: "acme/app:linux-x64-4cpu", Team: "1002", Size: "linux-x64-4cpu",
		DiskCap: &control.DiskCap{Ops: control.MaxDiskCapOps + 1, MiBps: 500},
		Configs: []control.JitConfig{{RunnerID: 78, RunnerName: "odrf-h1-bbbb", Encoded: "x"}}})
	waitFor(t, "out-of-bounds start restored", func() bool { return len(rt.restoredCaps()) == 2 })
	got := rt.restoredCaps()
	if got[0] != want {
		t.Fatalf("prepared clone restored with %+v, want %+v", got[0], want)
	}
	if got[1] != (control.DiskCap{}) {
		t.Fatalf("out-of-bounds cap restored with %+v, want the host's cap", got[1])
	}

	// A controller that sends no cap (FAST_HOST_CI_DISK unset, or an older one) restores at the host's cap.
	plain := &diskRuntime{}
	m2, _, _ := newPrepareSharedManager(t, plain, 5*time.Second)
	m2.Deliver(control.Msg{Type: "start", PoolKey: "acme/app:linux-x64-4cpu", Team: "1001", Size: "linux-x64-4cpu",
		Configs: []control.JitConfig{{RunnerID: 79, RunnerName: "odrf-h1-cccc", Encoded: "y"}}})
	waitFor(t, "plain start restored", func() bool { return len(plain.restoredCaps()) == 1 })
	if c := plain.restoredCaps()[0]; c != (control.DiskCap{}) {
		t.Fatalf("an order without a cap restored with %+v", c)
	}
}
