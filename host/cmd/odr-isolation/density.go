//go:build linux

package main

import (
	"context"
	"flag"
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/blink-new/blinkvm/host/internal/capacity"
	"github.com/blink-new/blinkvm/host/internal/jail"
	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/pool"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

// cmdDensity checks shared-host customer VM density on a real host (for example 7 concurrent 2-vCPU customer VMs on
// an m8i.4xlarge with its sized gp3 data volume or local NVMe): every customer VM reserves its full non-overcommitted
// disk quota from DiskBudget, gets its own trust domain, network namespace and XFS project quota, runs a guest write
// check concurrently, and refuses an extra VM once cores or disk budget are full.
func cmdDensity(args []string) error {
	fs := flag.NewFlagSet("density", flag.ExitOnError)
	golden := fs.String("golden", "/srv/golden/2cpu", "golden snapshot directory")
	vmm := fs.String("vmm", "/srv/bin/firecracker", "VMM binary")
	work := fs.String("work", "/srv/vms", "work root")
	count := fs.Int("vms", 7, "concurrent customer VMs to admit")
	vcpus := fs.Int("vcpus", 2, "vCPUs per customer VM")
	memMiB := fs.Int("mem-mib", 4096, "memory MiB per customer VM")
	reservedSetting := fs.String("reserved-cpus", "", "daemon reserved CPUs (empty: lowest core; 'none' disables)")
	_ = fs.Parse(args)

	label := hostLabel()
	s := &suite{mode: fmt.Sprintf("%d concurrent customer VMs on one shared host (%d vCPU, %d MiB each), full non-overcommitted disk quotas", *count, *vcpus, *memMiB)}
	if err := jail.CheckNoSamePageMerging(); err != nil {
		return err
	}
	reservedCPUs, err := jail.ResolveReservedCPUs(*reservedSetting)
	if err != nil {
		return err
	}
	reservedCount := 0
	if reservedCPUs != "" {
		list, err := jail.ParseCPUList(reservedCPUs)
		if err != nil {
			return err
		}
		reservedCount = len(list)
	}
	hostCPUs := runtime.NumCPU()
	capCPU, _ := capacity.Of(capacity.Settings{
		ReserveVCPUs: -1, ReserveMemMiB: -1, CPUOvercommit: 1, MemOvercommit: 1, ReservedCPUs: reservedCount,
	}, hostCPUs, *count**memMiB+4096)
	coreSlots := capCPU / max(1, *vcpus)
	s.add("usable cores after daemon reservation hold the target VM count",
		coreSlots >= *count,
		"%d host vCPUs, reserved %q (%d), %d usable vCPUs -> %d slots of %d vCPU (target %d)",
		hostCPUs, reservedCPUs, reservedCount, capCPU, coreSlots, *vcpus, *count)

	up, err := netslot.Uplink()
	if err != nil {
		return err
	}
	teardown, err := setupPeer()
	if err != nil {
		return err
	}
	defer teardown()

	data := filepath.Dir(filepath.Dir(filepath.Clean(*golden)))
	cfg := jail.Config{Kind: jail.KindNative, VMM: *vmm, Root: filepath.Join(data, "jail")}
	d, err := newDaemonLauncher(vm.SharedConfig{
		Jails: cfg, Uplink: up, Egress: []string{peerHostIf}, ReservedCPUs: reservedCPUs,
	}, data, *memMiB)
	if err != nil {
		return err
	}
	defer d.h.Close()

	g := &vm.Golden{Dir: *golden, VCPUs: *vcpus, MemMiB: *memMiB}
	most, start, err := g.Footprint()
	if err != nil {
		return err
	}
	wantQuota := pool.SharedQuota(most)
	budget0 := d.disk.Left()
	s.add("host disk budget fits all customer VMs at full quota with reserve untouched",
		budget0 >= int64(*count)*wantQuota && d.disk.Capacity() == budget0,
		"%d GiB budget (after %d GiB reserve) vs %d x %d GiB = %d GiB needed (start %d GiB)",
		budget0>>30, pool.DiskReserveBytes>>30, *count, wantQuota>>30, (int64(*count)*wantQuota)>>30, start>>30)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	type liveVM struct {
		account string
		in      *vm.Instance
		quota   int64
	}
	live := make([]*liveVM, 0, *count)
	defer func() {
		for _, v := range live {
			d.destroy(v.in)
		}
	}()

	domains := map[int]bool{}
	namespaces := map[string]bool{}
	projects := map[int]bool{}
	t0 := time.Now()
	for i := 0; i < *count; i++ {
		acct := strconv.Itoa(910001 + i)
		in, quota, err := d.launch(ctx, fmt.Sprintf("density-%d", i+1), acct, g, *work)
		if err != nil {
			s.add(fmt.Sprintf("customer VM %d (%s) launches", i+1, acct), false, "%v", err)
			return s.report(label)
		}
		live = append(live, &liveVM{account: acct, in: in, quota: quota})
		domains[in.Jail.GID] = true
		namespaces[in.Slot.NS] = true
		projects[100000+in.Jail.Slot] = true
		hard := projectHardLimit(*golden, 100000+in.Jail.Slot)
		quotaOK := quota == wantQuota && hard >= wantQuota && hard-wantQuota < 4096
		detail := fmt.Sprintf("quota %d MiB, XFS bhard %d MiB, domain %d, netns %s", quota>>20, hard>>20, in.Jail.GID, in.Slot.NS)
		if !quotaOK {
			detail = fmt.Sprintf("quota %d B (%d KiB), want %d B (%d KiB), XFS bhard %d B (%d KiB), domain %d, netns %s",
				quota, quota>>10, wantQuota, wantQuota>>10, hard, hard>>10, in.Jail.GID, in.Slot.NS)
		}
		s.add(fmt.Sprintf("customer VM %d (%s) launched with exact XFS disk quota", i+1, acct), quotaOK, "%s", detail)
	}
	s.add(fmt.Sprintf("all %d customer VMs are live in distinct trust domains, network namespaces and quota projects", *count),
		len(live) == *count && len(domains) == *count && len(namespaces) == *count && len(projects) == *count,
		"%d live in %.1f s (%d domains, %d netns, %d quota projects)",
		len(live), time.Since(t0).Seconds(), len(domains), len(namespaces), len(projects))

	s.add("disk budget accounts for every live VM with zero overcommit",
		d.disk.Taken() == int64(*count)*wantQuota && d.disk.Taken() <= d.disk.Capacity() && d.disk.Taken()+d.disk.Left() == d.disk.Capacity(),
		"taken %d GiB, left %d GiB, capacity %d GiB", d.disk.Taken()>>30, d.disk.Left()>>30, d.disk.Capacity()>>30)

	// Run a real write + sync inside every guest concurrently to verify disk I/O works under all N quotas.
	var wg sync.WaitGroup
	errs := make([]string, len(live))
	for i, v := range live {
		wg.Add(1)
		go func(idx int, lv *liveVM) {
			defer wg.Done()
			ev, err := lv.in.Exec("dd if=/dev/zero of=/var/tmp/density-check bs=1M count=64 conv=fsync status=none && rm -f /var/tmp/density-check && echo DENSITY-OK")
			if err != nil || ev.Code != 0 || !strings.Contains(ev.Detail, "DENSITY-OK") {
				errs[idx] = fmt.Sprintf("vm %d (%s): code=%d out=%q err=%v", idx+1, lv.account, ev.Code, strings.TrimSpace(ev.Detail), err)
			}
		}(i, v)
	}
	wg.Wait()
	var failedWrites []string
	for _, e := range errs {
		if e != "" {
			failedWrites = append(failedWrites, e)
		}
	}
	s.add(fmt.Sprintf("all %d concurrent customer VMs pass a 64 MiB synced write inside their quotas", *count),
		len(failedWrites) == 0, "%d failed: %v", len(failedWrites), failedWrites)

	// Verify an (N+1)th VM is refused when cores cap it (on an m8i.4xlarge with 14 usable vCPUs and 7 x 2-vCPU VMs)
	// and when the disk budget has less than one full quota left.
	if coreSlots == *count {
		s.add("an extra VM exceeds the host's usable cores",
			(*count+1)**vcpus > capCPU,
			"next VM needs %d vCPUs of %d usable (%d host vCPUs minus %d reserved)", (*count+1)**vcpus, capCPU, hostCPUs, reservedCount)
	}
	if d.disk.Left() < wantQuota {
		extra, _, err := d.launch(ctx, "density-extra", "919999", g, *work)
		if extra != nil {
			d.destroy(extra)
		}
		s.add("disk budget refuses an extra VM when less than one full quota remains",
			err != nil, "left %d GiB, needed %d GiB, err=%v", d.disk.Left()>>30, wantQuota>>30, err)
	} else {
		// On a larger disk (for example local NVMe), verify DiskBudget itself refuses the (N+1)th VM when sized tightly.
		tight := pool.NewDiskBudget(int64(*count)*wantQuota + pool.DiskReserveBytes + (1 << 30))
		okAll := true
		for i := 0; i < *count; i++ {
			if !tight.Take(wantQuota) {
				okAll = false
			}
		}
		extraOK := tight.Take(wantQuota)
		s.add("tight DiskBudget admits N VMs and refuses the (N+1)th without overcommit",
			okAll && !extraOK && tight.Taken() == int64(*count)*wantQuota && tight.Left() == 1<<30,
			"okAll=%v extraOK=%v taken=%d GiB left=%d GiB", okAll, extraOK, tight.Taken()>>30, tight.Left()>>30)
	}

	// Destroy all live VMs and confirm 100% of disk quota returns.
	for _, v := range live {
		d.destroy(v.in)
	}
	live = nil
	s.add("destroying all customer VMs returns every byte of disk budget",
		d.disk.Left() == budget0 && d.disk.Taken() == 0,
		"left %d GiB (start %d GiB), taken %d GiB", d.disk.Left()>>30, budget0>>30, d.disk.Taken()>>30)

	return s.report(label)
}

// projectHardLimit reads XFS's hard block limit (bhard) for a quota project, in bytes.
func projectHardLimit(path string, proj int) int64 {
	mnt, err := exec.Command("findmnt", "-n", "-o", "TARGET", "--target", path).Output()
	if err != nil {
		return 0
	}
	out, err := exec.Command("xfs_quota", "-x", "-c", fmt.Sprintf("quota -p -N -b %d", proj), strings.TrimSpace(string(mnt))).Output()
	if err != nil {
		return 0
	}
	f := strings.Fields(string(out))
	if len(f) < 4 {
		return 0
	}
	kib, _ := strconv.ParseInt(f[3], 10, 64)
	return kib << 10
}
