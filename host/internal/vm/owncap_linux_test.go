//go:build linux

package vm

import (
	"sync"
	"sync/atomic"
	"testing"

	"github.com/blink-new/blinkvm/host/internal/fc"
	"github.com/blink-new/blinkvm/host/internal/jail"
)

// A CI job VM's own cap: the VMM holds it as asked, and the cgroup's outer bound sits a quarter above it, never below
// the host's own outer bound, so the VMM's cap binds.
func TestOwnGuestCaps(t *testing.T) {
	c := sharedDefaults(SharedConfig{Jails: jail.Config{Root: t.TempDir()}})
	own := jail.IOLimit{RBps: 500 << 20, WBps: 500 << 20, RIOps: 32000, WIOps: 32000}
	cg, drive := ownGuestCaps(c, own)
	if drive != (fc.DriveLimit{Bps: 500 << 20, IOps: 32000}) {
		t.Fatalf("drive limit %+v, want the VM's own cap", drive)
	}
	if cg.RIOps != 40000 || cg.WIOps != 40000 || cg.RBps != 625<<20 || cg.WBps != 625<<20 {
		t.Fatalf("cgroup cap %+v, want a quarter above the VM's own cap", cg)
	}
	// A cap below the host's outer bound keeps that bound on the cgroup.
	small := jail.IOLimit{RBps: 50 << 20, WBps: 50 << 20, RIOps: 4000, WIOps: 4000}
	cg, drive = ownGuestCaps(c, small)
	if cg.RIOps != c.OuterOps || cg.RBps != c.GuestIO.RBps {
		t.Fatalf("cgroup cap %+v, want the host's outer bound (%d ops, %d B/s)", cg, c.OuterOps, c.GuestIO.RBps)
	}
	if drive != (fc.DriveLimit{Bps: 50 << 20, IOps: 4000}) {
		t.Fatalf("drive limit %+v", drive)
	}
}

// A VM may have its own cap only on local disk, with a VMM that counts operations as a cloud volume does and has
// direct I/O.
func TestOwnCapRefusal(t *testing.T) {
	both := fakeVMM(t, "firecracker-both", `[ "$1" = --odr-features ] && printf 'op-runs\ndirect-io\n'`)
	noDirect := fakeVMM(t, "firecracker-op-runs", `[ "$1" = --odr-features ] && echo op-runs`)
	noRuns := fakeVMM(t, "firecracker-direct", `[ "$1" = --odr-features ] && echo direct-io`)
	stock := fakeVMM(t, "firecracker-stock", `exit 1`)
	ebs := false
	prev := blockDeviceIsEBS
	blockDeviceIsEBS = func(string) bool { return ebs }
	t.Cleanup(func() { blockDeviceIsEBS = prev })
	host := func(vmm string) *SharedHost {
		return &SharedHost{cfg: sharedDefaults(SharedConfig{Jails: jail.Config{VMM: vmm, Root: t.TempDir()}})}
	}
	if why := host(both).ownCapRefusal("259:0"); why != "" {
		t.Fatalf("local NVMe with both patches refused: %s", why)
	}
	for name, vmm := range map[string]string{"no direct-io": noDirect, "no op-runs": noRuns, "stock": stock} {
		if why := host(vmm).ownCapRefusal("259:0"); why == "" {
			t.Fatalf("%s: a VM got its own cap", name)
		}
	}
	ebs = true
	if why := host(both).ownCapRefusal("259:0"); why == "" {
		t.Fatal("an EBS jail disk gave a VM its own cap")
	}
}

// The host's budget for own caps (CIDiskVMs): the VM past it keeps the guest's cap, and a VM's end gives its place back.
func TestOwnCapBudget(t *testing.T) {
	h := &SharedHost{cfg: sharedDefaults(SharedConfig{Jails: jail.Config{Root: t.TempDir()}, CIDiskVMs: 2})}
	if !h.takeOwnCap() || !h.takeOwnCap() {
		t.Fatal("the first two VMs did not get their own cap under a budget of 2")
	}
	if h.takeOwnCap() {
		t.Fatal("a third VM got its own cap past a budget of 2")
	}
	h.giveOwnCap()
	if !h.takeOwnCap() {
		t.Fatal("a VM's end did not give its place in the budget back")
	}
	// Unset is one VM at a time.
	one := &SharedHost{cfg: sharedDefaults(SharedConfig{Jails: jail.Config{Root: t.TempDir()}})}
	if !one.takeOwnCap() || one.takeOwnCap() {
		t.Fatal("the default budget is not one VM")
	}
	// A budget above MaxCIDiskVMs is held there.
	big := &SharedHost{cfg: sharedDefaults(SharedConfig{Jails: jail.Config{Root: t.TempDir()}, CIDiskVMs: 16})}
	if !big.takeOwnCap() || !big.takeOwnCap() || big.takeOwnCap() {
		t.Fatalf("a budget of 16 let more or fewer than %d VMs hold their own cap", MaxCIDiskVMs)
	}
	// Giving back more than was taken never goes below zero.
	one.giveOwnCap()
	one.giveOwnCap()
	if !one.takeOwnCap() || one.takeOwnCap() {
		t.Fatal("an extra give-back let two VMs past a budget of one")
	}
}

// CI job VMs starting at once on a host with the default budget (FAST_HOST_CI_DISK_VMS unset): exactly one takes the
// host's single place and gets its own cap (40,000 operations and 400 MiB a second in its VMM); every other is refused
// for the budget, not the disk or the VMM, and keeps the host's guest cap, which in the VMM is gp3's (3,000 operations,
// 125 MiB a second), the cap a sandbox always has. Once the VM holding the place ends, the next CI VM gets its own cap.
func TestSecondCIVMGetsGP3(t *testing.T) {
	both := fakeVMM(t, "firecracker-both", `[ "$1" = --odr-features ] && printf 'op-runs\ndirect-io\n'`)
	prev := blockDeviceIsEBS
	blockDeviceIsEBS = func(string) bool { return false }
	t.Cleanup(func() { blockDeviceIsEBS = prev })
	h := &SharedHost{cfg: sharedDefaults(SharedConfig{Jails: jail.Config{VMM: both, Root: t.TempDir()}})}
	h.cgroupCap, h.driveLimit = guestCaps(h.cfg)

	// A refused CI VM, like a sandbox, keeps the host's guest cap: gp3's in the VMM.
	gp3 := fc.DriveLimit{Bps: jail.GP3.RBps, IOps: jail.GP3.RIOps}
	if h.driveLimit != gp3 {
		t.Fatalf("the host's guest cap in the VMM is %+v, want gp3's %+v", h.driveLimit, gp3)
	}
	// Local NVMe with both patches: the only refusal left is the budget.
	if why := h.ownCapRefusal("259:0"); why != "" {
		t.Fatalf("local NVMe with both patches refused: %s", why)
	}
	const n = 8
	var took atomic.Int32
	var wg sync.WaitGroup
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if h.takeOwnCap() {
				took.Add(1)
			}
		}()
	}
	wg.Wait()
	if took.Load() != 1 {
		t.Fatalf("%d of %d concurrent CI VMs got their own cap under the default budget, want exactly 1", took.Load(), n)
	}
	// The one VM's cap: 40,000 operations and 400 MiB a second in its VMM, the cgroup a quarter above.
	cg, drive := ownGuestCaps(h.cfg, jail.IOLimit{RBps: 400 << 20, WBps: 400 << 20, RIOps: 40000, WIOps: 40000})
	if drive != (fc.DriveLimit{Bps: 400 << 20, IOps: 40000}) || cg.RIOps != 50000 || cg.RBps != 500<<20 {
		t.Fatalf("own cap drive=%+v cgroup=%+v, want 40,000 operations and 400 MiB/s with the cgroup a quarter above", drive, cg)
	}
	h.giveOwnCap()
	if !h.takeOwnCap() {
		t.Fatal("after the VM holding the host's place ended, the next CI VM did not get its own cap")
	}
}
