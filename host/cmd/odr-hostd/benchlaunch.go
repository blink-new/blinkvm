package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"

	"github.com/blink-new/blinkvm/host/internal/jail"
	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

// benchLauncher starts the benches' VMs either unjailed in slots of their own, or jailed through the shared host's
// launcher (vm.SharedHost.Launch, wakes with From), so the two can be measured on the same host side by side.
type benchLauncher struct {
	work   string
	golden *vm.Golden
	slots  []*netslot.Slot
	shared *vm.SharedHost
}

// The benches' trust domains, named as a shared host requires (a GitHub account id's form; no real account is meant):
// benchTeam is the one every jailed bench VM runs in by default, benchOwner the snapshot bench's owner, benchNeighbour
// its neighbour, and benchOther(i) its other owners under load.
const (
	benchTeam      = "1000001"
	benchOwner     = "1000002"
	benchNeighbour = "1000003"
)

func benchOther(i int) string { return strconv.Itoa(1000100 + i) }

// benchDiskQuota is a jailed bench VM's disk quota: room for the bench's full snapshot beside its checkpoints, which a
// production VM never takes.
const benchDiskQuota = 64 << 30

func newBenchLauncher(jailed bool, work string, g *vm.Golden, slots int) (*benchLauncher, error) {
	b := &benchLauncher{work: work, golden: g}
	if jailed {
		vmm, err := exec.LookPath("firecracker")
		if err != nil {
			return nil, err
		}
		up, err := netslot.Uplink()
		if err != nil {
			return nil, err
		}
		h, err := vm.NewSharedHost(vm.SharedConfig{Jails: jail.Config{VMM: vmm, Root: filepath.Join(work, "jail")}, Uplink: up,
			SnapshotIO: benchSnapshotIO, GuestIO: benchGuestIO(), ReservedCPUs: benchReservedCPUs,
			OuterBps: benchOuterBps})
		if err != nil {
			return nil, err
		}
		b.shared = h
		return b, nil
	}
	if err := setupNet(); err != nil {
		return nil, err
	}
	for i := 0; i < slots; i++ {
		s, err := netslot.Create(300 + i)
		if err != nil {
			b.close()
			return nil, err
		}
		b.slots = append(b.slots, s)
	}
	return b, nil
}

// benchSnapshotIO is the shared host's snapshot budget for a bench (zero: the default).
var benchSnapshotIO jail.IOLimit

// benchOuterBps is the cgroup's byte limit with patch 0009 for a bench (0: the guest's cap).
var benchOuterBps int64

// benchReservedCPUs is the shared host's ReservedCPUs for a bench ("": none).
var benchReservedCPUs string

// benchGuestOps is the guest's cap in operations a second for a bench (gp3's 3,000 by default).
var benchGuestOps int64 = 3000

// benchGuestIO is the guest's cap for a bench: gp3's bandwidth, and benchGuestOps.
func benchGuestIO() jail.IOLimit {
	l := jail.GP3
	l.RIOps, l.WIOps = benchGuestOps, benchGuestOps
	return l
}

// restore starts a VM from the golden; slot is the unjailed bench's slot number (the launcher picks a jailed one).
func (b *benchLauncher) restore(ctx context.Context, id string, slot int, checkpointable bool) (*vm.Instance, error) {
	return b.restoreAs(ctx, benchTeam, id, slot, checkpointable)
}

// restoreAs is restore for a given team (its own trust domain when jailed).
func (b *benchLauncher) restoreAs(ctx context.Context, team, id string, slot int, checkpointable bool) (*vm.Instance, error) {
	if b.shared != nil {
		return b.shared.Launch(ctx, vm.LaunchOptions{ID: id, Team: team, Golden: b.golden, WorkRoot: b.work,
			Checkpointable: checkpointable, DiskQuota: benchDiskQuota})
	}
	o := vm.RestoreOptions{ID: id, WorkRoot: b.work, Slot: b.slots[slot], Golden: b.golden, Checkpointable: checkpointable}
	return vm.Restore(ctx, o)
}

// wake starts a VM from a checkpoint.
func (b *benchLauncher) wake(ctx context.Context, id string, slot int, l vm.Local) (*vm.Instance, error) {
	return b.wakeAs(ctx, benchTeam, id, slot, l)
}

// wakeAs is wake for a given team.
func (b *benchLauncher) wakeAs(ctx context.Context, team, id string, slot int, l vm.Local) (*vm.Instance, error) {
	if b.shared != nil {
		return b.shared.Launch(ctx, vm.LaunchOptions{ID: id, Team: team, From: &l, WorkRoot: b.work,
			Checkpointable: true, DiskQuota: benchDiskQuota})
	}
	return vm.Wake(ctx, l, vm.RestoreOptions{ID: id, WorkRoot: b.work, Slot: b.slots[slot]})
}

func (b *benchLauncher) close() {
	for _, s := range b.slots {
		s.Destroy()
	}
	if b.shared != nil {
		b.shared.Close()
	}
}

// allocated is the bytes a directory's files hold on disk: what a quota charges them, shared blocks counted again.
func allocated(dir string) int64 {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	var n int64
	for _, e := range entries {
		var st unix.Stat_t
		if unix.Lstat(filepath.Join(dir, e.Name()), &st) == nil {
			n += st.Blocks * 512
		}
	}
	return n
}
