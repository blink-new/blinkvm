//go:build linux

package fanout

import (
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/pool"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

// VMHost restores children on this host through the engine (vm.Wake), each in a slot the pool lent, its network
// closed (netslot's closed set) until the child's agent has passed sys.clone.
type VMHost struct {
	WorkRoot string
	// AdmitDisk, when set, admits each fan-out child VM against the host's shared disk door (sbx.Manager.AdmitJob,
	// issue 585) and releases it once the child's VMM is gone (vm.Instance.Gone).
	AdmitDisk pool.DiskAdmitter
}

func (h *VMHost) Restore(ctx context.Context, l vm.Local, _ Job, id string, slot *netslot.Slot) (Child, error) {
	releaseDisk := func() {}
	if h.AdmitDisk != nil {
		diskMiB := 64 << 10
		if st, err := os.Stat(filepath.Join(l.Dir, "rootfs.ext4")); err == nil {
			diskMiB = int((st.Size() + 1<<20 - 1) >> 20)
		} else {
			log.Printf("error: fanout disk: checkpoint %s rootfs unreadable (%v); counted at 64 GiB", l.Dir, err)
		}
		var err error
		releaseDisk, err = h.AdmitDisk(ctx, diskMiB)
		if err != nil {
			return nil, err
		}
	}
	if err := slot.Net().Close(); err != nil {
		releaseDisk()
		return nil, err
	}
	in, err := vm.Wake(ctx, l, vm.RestoreOptions{ID: id, WorkRoot: h.WorkRoot, Slot: slot})
	if err != nil {
		releaseDisk()
		return nil, err
	}
	if h.AdmitDisk != nil {
		gone := in.Gone()
		go func() {
			<-gone
			releaseDisk()
		}()
	}
	return &vmChild{in: in, slot: slot}, nil
}

// JailedHost restores fan-out children inside their parent's trust domain through vm.SharedHost.Launch (same domain
// group, network namespace, cgroup subtree and XFS quota project accounting, Checkpointable forced false so fan-out is
// one level deep, ExpectedParent bound to the requesting parent VM, and Closed true so the child sends zero packets in
// its domain network namespace until Open is called after sys.clone completes). Only accounts listed as trusted on Host
// are admitted; shared untrusted customer teams receive pool.ErrNoFanout.
type JailedHost struct {
	Host     *vm.SharedHost
	Disk     *pool.DiskBudget
	WorkRoot string
	// NoAgent skips connecting to the control guest agent after restore (used by idle-kernel isolation checks).
	NoAgent bool
}

func (h *JailedHost) Restore(ctx context.Context, l vm.Local, job Job, id string, _ *netslot.Slot) (Child, error) {
	if strings.TrimSpace(job.VMID) == "" {
		return nil, errors.New("fan-out restore requires a non-empty parent VM id")
	}
	if h.Host == nil || !h.Host.Trusted(job.Team) {
		return nil, pool.ErrNoFanout
	}
	most, start, err := l.Footprint()
	if err != nil {
		return nil, err
	}
	quota := most + pool.DiskHeadroomBytes
	if h.Disk != nil {
		if err := h.Disk.Admit(start + pool.DiskHeadroomBytes); err != nil {
			return nil, err
		}
	}
	in, err := h.Host.Launch(ctx, vm.LaunchOptions{
		ID:             id,
		Team:           job.Team,
		From:           &l,
		ExpectedParent: job.VMID,
		WorkRoot:       h.WorkRoot,
		VCPUs:          l.VCPUs,
		MemMiB:         l.MemMiB,
		DiskQuota:      quota,
		Checkpointable: false,
		Closed:         true,
		NoAgent:        h.NoAgent,
	})
	if err != nil {
		return nil, err
	}
	return &jailedChild{in: in}, nil
}

type jailedChild struct {
	in   *vm.Instance
	once sync.Once
	err  error
}

func (c *jailedChild) VsockPath() string      { return c.in.VsockPath() }
func (c *jailedChild) Open() error            { return c.in.Open() }
func (c *jailedChild) Instance() *vm.Instance { return c.in }

func (c *jailedChild) Destroy() error {
	c.once.Do(func() {
		c.err = c.in.Destroy()
	})
	return c.err
}

// MeterTarget returns the child's own jail cgroup under its parent's trust domain, its VMM and its tap: the meter reads
// the tap in the slot's network namespace through the VMM (host/internal/meter), so the child's traffic is counted.
func (c *jailedChild) MeterTarget() (cgroup string, pid int, tap string) {
	if c.in.Jail != nil {
		cgroup = c.in.Jail.Cgroup
	}
	if c.in.Proc != nil && c.in.Proc.Cmd != nil && c.in.Proc.Cmd.Process != nil {
		pid = c.in.Proc.Cmd.Process.Pid
	}
	if c.in.Slot != nil {
		tap = c.in.Slot.Tap
	}
	return cgroup, pid, tap
}

type vmChild struct {
	in   *vm.Instance
	slot *netslot.Slot
	once sync.Once
	err  error
}

func (c *vmChild) VsockPath() string { return c.in.VsockPath() }

// Open lifts the child's closed network: the host does this only after the child's sys.clone has closed.
func (c *vmChild) Open() error { return c.slot.Net().Release() }

func (c *vmChild) Destroy() error {
	c.once.Do(func() { c.err = c.in.Destroy() })
	return c.err
}

// MeterTarget is the child's VMM process and tap (an unjailed VM).
func (c *vmChild) MeterTarget() (cgroup string, pid int, tap string) {
	if c.in.Proc != nil && c.in.Proc.Cmd != nil && c.in.Proc.Cmd.Process != nil {
		pid = c.in.Proc.Cmd.Process.Pid
	}
	return "", pid, c.slot.Tap
}

// PoolFanout is the pool's fan-out (pool.Config.Fanout): it watches each job VM the pool restores.
type PoolFanout struct {
	S *Service
	// Max is a team's allowance (the deployment's setting, overridden per team).
	Max func(team string) int
}

func (f PoolFanout) Watch(ctx context.Context, g pool.Guest, id, team string, l pool.Lender) {
	vg, ok := g.(interface{ Instance() *vm.Instance })
	if !ok {
		return
	}
	in := vg.Instance()
	f.S.Watch(ctx, in, Job{VMID: id, Team: team, Max: f.Max(team)}, l, in.Proc.Exited())
}

// Nested reports whether this host runs under a hypervisor, failing closed via vm.HostIsNested.
func Nested() bool {
	return vm.HostIsNested()
}
