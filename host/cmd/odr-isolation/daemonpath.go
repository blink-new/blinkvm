//go:build linux

package main

import (
	"context"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/pool"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

// The account ids the suites use as team keys: the daemon keys a team's trust domain by its GitHub account id.
const accountA, accountB = "583231", "9919"

// daemonLauncher launches VMs with the arguments odr-hostd passes on a shared host (pool's launchShared): the account
// id as the team key, the size's memory, and a disk quota taken from the pool's disk budget: the VM's full disk and
// image copies plus headroom, or no VM.
type daemonLauncher struct {
	h        *vm.SharedHost
	disk     *pool.DiskBudget
	memMiB   int
	releases map[*vm.Instance]func()
	mu       sync.Mutex
}

func newDaemonLauncher(cfg vm.SharedConfig, work string, memMiB int) (*daemonLauncher, error) {
	h, err := vm.NewSharedHost(cfg)
	if err != nil {
		return nil, err
	}
	var st unix.Statfs_t
	if err := unix.Statfs(work, &st); err != nil {
		h.Close()
		return nil, err
	}
	disk := pool.NewDiskBudget(int64(st.Bavail) * int64(st.Bsize))
	disk.MeasureWith(func() (int64, error) {
		var st unix.Statfs_t
		if err := unix.Statfs(work, &st); err != nil {
			return 0, err
		}
		return int64(st.Bavail) * int64(st.Bsize), nil
	})
	return &daemonLauncher{h: h, disk: disk, memMiB: memMiB,
		releases: map[*vm.Instance]func(){}}, nil
}

func (d *daemonLauncher) launch(ctx context.Context, id, account string, g *vm.Golden, work string) (*vm.Instance, int64, error) {
	most, start, err := g.Footprint()
	if err != nil {
		return nil, 0, err
	}
	// As the pool admits (pool.launchShared): a trusted account on measured free space with its quota as a cap,
	// any other account by reserving its whole quota with zero overcommit.
	quota, release, err := d.disk.ReserveForVM(d.h.Trusted(account), most, start)
	if err != nil {
		return nil, 0, err
	}
	in, err := d.h.Launch(ctx, vm.LaunchOptions{ID: id, Team: account, Golden: g, WorkRoot: work, MemMiB: d.memMiB, DiskQuota: quota})
	if err != nil {
		release()
		return nil, 0, err
	}
	d.mu.Lock()
	d.releases[in] = release
	d.mu.Unlock()
	return in, quota, nil
}

// destroy ends a VM and gives its quota back, as the pool's guest does.
func (d *daemonLauncher) destroy(in *vm.Instance) {
	_ = in.Destroy()
	d.mu.Lock()
	release, ok := d.releases[in]
	delete(d.releases, in)
	d.mu.Unlock()
	if ok && release != nil {
		release()
	}
}

// runtime is the pool's own runtime over this launcher, the exact object odr-hostd builds on a shared host.
func (d *daemonLauncher) runtime(size string, g *vm.Golden, work string) pool.Runtime {
	return pool.NewVMRuntime(map[string]*vm.Golden{size: g}, work, &pool.SharedIsolation{Host: d.h,
		Sizes: map[string]control.SizeSpec{size: {VCPUs: 2, MemMiB: d.memMiB}}, Disk: d.disk})
}
