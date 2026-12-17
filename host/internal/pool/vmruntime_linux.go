//go:build linux

package pool

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/jail"
	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/protocol"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

// SharedIsolation is how a host shared by teams launches its VMs: through vm.SharedHost, the one launch path that
// applies the rules of a shared host (architecture section 4.8), with each VM's memory from its size and its disk
// quota from the pool's disk budget.
type SharedIsolation struct {
	Host  *vm.SharedHost
	Sizes map[string]control.SizeSpec
	Disk  *DiskBudget
}

// vmRuntime adapts the vm package.
type vmRuntime struct {
	goldens  map[string]*vm.Golden
	workRoot string
	shared   *SharedIsolation
	// checkpointable loads job VMs with dirty-page tracking, so a step can fan them out (Config.Fanout).
	checkpointable bool
}

// NewVMRuntime restores clones from one golden snapshot per size. With shared set, every clone is launched jailed for
// its team by vm.SharedHost, which gives the VM its own slot in its team's namespace; the pool's slots then only
// count capacity.
func NewVMRuntime(goldens map[string]*vm.Golden, workRoot string, shared *SharedIsolation) Runtime {
	return &vmRuntime{goldens: goldens, workRoot: workRoot, shared: shared}
}

// NewForkableVMRuntime is NewVMRuntime with each eligible job VM loaded checkpointable, so a step can fan it out
// (Config.Fanout): every unjailed VM, and trusted accounts' VMs on a jailed host. Untrusted shared-host customer VMs
// are never loaded checkpointable and are never fanned out.
func NewForkableVMRuntime(goldens map[string]*vm.Golden, workRoot string, shared *SharedIsolation) Runtime {
	return &vmRuntime{goldens: goldens, workRoot: workRoot, shared: shared, checkpointable: true}
}

func (r *vmRuntime) Restore(ctx context.Context, id, size, team string, slot *netslot.Slot) (Guest, error) {
	return r.RestoreWithDisk(ctx, id, size, team, slot, control.DiskCap{})
}

// RestoreWithDisk is Restore with the job VM's own disk cap (DiskCapRuntime). Only a jailed VM has a cap to replace: an
// unjailed one has none, so the cap is ignored there.
func (r *vmRuntime) RestoreWithDisk(ctx context.Context, id, size, team string, slot *netslot.Slot, disk control.DiskCap) (Guest, error) {
	g, ok := r.goldens[size]
	if !ok {
		return nil, fmt.Errorf("no golden snapshot for size %s", size)
	}
	if r.shared != nil {
		return r.launchShared(ctx, id, size, team, g, disk)
	}
	in, err := vm.Restore(ctx, vm.RestoreOptions{ID: id, Golden: g, WorkRoot: r.workRoot, Slot: slot, Checkpointable: r.checkpointable})
	if err != nil {
		return nil, err
	}
	return &vmGuest{in: in}, nil
}

// sharedDiskQuota returns the XFS project quota cap for a jailed job VM. A checkpointable trusted job VM reserves
// 2*most beyond its base footprint so a second sequential fan-out can hold base files, the previous checkpoint
// (ckpt/<id1>), and the new checkpoint (ckpt/<id2>) simultaneously while XFS project quotas charge full blocks per
// reflink copy.
func sharedDiskQuota(most int64, checkpointable bool) int64 {
	quota := SharedQuota(most)
	if checkpointable {
		quota += 2 * most
	}
	return quota
}

func (r *vmRuntime) launchShared(ctx context.Context, id, size, team string, g *vm.Golden, disk control.DiskCap) (Guest, error) {
	s := r.shared
	// Every VM on a shared host passes here: its team must be the GitHub account id its trust domain is keyed by.
	if !isAccountID(team) {
		return nil, fmt.Errorf("a VM on a shared host needs its team's GitHub account id, not %q", team)
	}
	spec, ok := s.Sizes[size]
	if !ok {
		return nil, fmt.Errorf("unknown size %s", size)
	}
	most, start, err := g.Footprint()
	if err != nil {
		return nil, err
	}
	// A trusted account's VM is admitted on measured free space with the quota as a cap; a customer's VM reserves the
	// whole quota with zero overcommit and is never loaded checkpointable.
	trusted := s.Host.Trusted(team)
	checkpointable := r.checkpointable && trusted
	quota, give, err := s.Disk.ReserveForVM(trusted, most, start)
	if err != nil {
		return nil, err
	}
	if checkpointable {
		quota = sharedDiskQuota(most, true)
	}
	var guestIO jail.IOLimit
	if disk.Valid() {
		guestIO = jail.IOLimit{RBps: disk.MiBps << 20, WBps: disk.MiBps << 20, RIOps: disk.Ops, WIOps: disk.Ops}
	}
	in, err := s.Host.Launch(ctx, vm.LaunchOptions{
		ID: id, Team: team, Golden: g, WorkRoot: r.workRoot, MemMiB: spec.MemMiB, VCPUs: spec.VCPUs,
		DiskQuota: quota, Checkpointable: checkpointable, GuestIO: guestIO,
	})
	if err != nil {
		give()
		return nil, err
	}
	return &vmGuest{in: in, done: give}, nil
}

type vmGuest struct {
	in *vm.Instance
	// done frees what the VM held beyond its instance (a shared host's disk quota), once.
	done       func()
	once       sync.Once
	destroyErr error
}

// OwnDiskCap is the disk cap of its own the VM's host gave it (ownDiskCapGuest); zero when it has the host's.
func (g *vmGuest) OwnDiskCap() control.DiskCap {
	c := g.in.OwnDiskCap
	return control.DiskCap{Ops: c.RIOps, MiBps: c.RBps >> 20}
}

func (g *vmGuest) Start(req protocol.Request) (<-chan protocol.Event, error) {
	if err := g.in.Start(req); err != nil {
		return nil, err
	}
	return g.in.Events, nil
}

// stopRunnerCommand signals Runner.Listener as Ctrl-C does, so it deletes its GitHub session and exits. The guest's exec
// runs it as the runner's own user (root in a team's image); it reads /proc rather than calling pkill, which an image
// may lack.
const stopRunnerCommand = `for p in /proc/[0-9]*; do [ "$(cat "$p/comm" 2>/dev/null)" = Runner.Listener ] && kill -INT "${p#/proc/}" 2>/dev/null; done; exit 0`

// StopRunner sends stopRunnerCommand on a connection of its own (the start connection carries the runner's events),
// waiting for the guest's answer until ctx's deadline.
func (g *vmGuest) StopRunner(ctx context.Context) error {
	timeout := stopRunnerWait
	if dl, ok := ctx.Deadline(); ok {
		timeout = time.Until(dl)
	}
	ev, err := g.in.ExecOwnConnection(ctx, stopRunnerCommand, timeout)
	if err != nil {
		return err
	}
	if ev.Kind != "exec" {
		return fmt.Errorf("the guest answered %q: %.200s", ev.Kind, ev.Detail)
	}
	return nil
}

func (g *vmGuest) Destroy() error {
	g.once.Do(func() {
		g.destroyErr = g.in.Destroy()
		if g.done != nil {
			g.done()
		}
	})
	return g.destroyErr
}

func (g *vmGuest) Exited() <-chan struct{} { return g.in.Proc.Exited() }

// Gone closes once the VMM has exited and, jailed, its cgroup holds no process (vm.Instance.Gone, issue 585).
func (g *vmGuest) Gone() <-chan struct{} { return g.in.Gone() }

// SetOOMScore updates the VMM process's kernel OOM kill preference (oom_score_adj).
func (g *vmGuest) SetOOMScore(adj int) {
	if g.in == nil || g.in.Proc == nil || g.in.Proc.Cmd == nil || g.in.Proc.Cmd.Process == nil {
		return
	}
	pid := g.in.Proc.Cmd.Process.Pid
	if pid <= 0 {
		return
	}
	select {
	case <-g.in.Proc.Exited():
		return
	default:
	}
	_ = os.WriteFile(fmt.Sprintf("/proc/%d/oom_score_adj", pid), []byte(strconv.Itoa(adj)), 0)
}

// Instance is the engine's VM, for the fan-out package's checkpoint.
func (g *vmGuest) Instance() *vm.Instance { return g.in }

// MeterTarget is the VM's own jail cgroup on a shared host, its VMM's process and its tap.
func (g *vmGuest) MeterTarget() (cgroup string, pid int, tap string) {
	if g.in.Jail != nil {
		cgroup = g.in.Jail.Cgroup
	}
	if g.in.Proc != nil && g.in.Proc.Cmd != nil && g.in.Proc.Cmd.Process != nil {
		pid = g.in.Proc.Cmd.Process.Pid
	}
	if g.in.Slot != nil {
		tap = g.in.Slot.Tap
	}
	return cgroup, pid, tap
}

// ExitReason is how the VMM ended, for a VM that died under its job.
func (g *vmGuest) ExitReason() string { return g.in.ExitReason() }
