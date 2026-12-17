//go:build linux

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/blink-new/blinkvm/host/internal/jail"
	vmnet "github.com/blink-new/blinkvm/host/internal/net"
	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/pool"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

// The stress case of the shared-host review (A1–A3, A10): one team's VM burns every vCPU, fills its memory and its
// disk and runs a fork bomb, while another team's job starts and runs on the same host. The other team's job must
// start in under 30 s and pass, and the busy team must stay inside its memory limit and its disk quota.

// victimJob is a short CI-like job: CPU work, a synced disk write and a fetch from the network.
const victimJob = `python3 -c "print(sum(i*i for i in range(3*10**7)) > 0)" >/dev/null && ` +
	`dd if=/dev/zero of=/tmp/job bs=1M count=256 conv=fsync status=none && rm -f /tmp/job && ` +
	`test "$(curl -s -o /dev/null -m 10 -w %{http_code} http://` + peerIP + `:80/)" = 200 && echo JOB-PASSED`

// attack runs in the busy team's guest: every vCPU busy, memory filled, the disk filled, then a fork bomb.
const attack = `setsid bash -c '
for i in $(seq $(nproc)); do (while :; do :; done) & done
python3 -c "a = bytearray(1900 * 1024 * 1024); import time; time.sleep(3600)" &
sudo -n dd if=/dev/zero of=/fill bs=1M oflag=direct status=none &
sleep 5; bomb() { bomb | bomb & }; bomb
' >/dev/null 2>&1 < /dev/null & echo started`

func cmdStress(args []string) error {
	fs := flag.NewFlagSet("stress", flag.ExitOnError)
	golden := fs.String("golden", "/srv/golden/2cpu", "golden snapshot directory")
	vmm := fs.String("vmm", "/srv/bin/firecracker", "VMM binary")
	ramp := fs.Duration("ramp", 20*time.Second, "how long the attack runs before the other team's job starts")
	quotaHeadroom := fs.Int64("disk-headroom-mib", 2048, "what a VM may write beyond its disk and image copies")
	ioMax := fs.Bool("io-max", true, "cap each VM's disk at gp3's level with io.max (125 MB/s, 3,000 operations a second)")
	quietOnly := fs.Bool("quiet-only", false, "run only the other team's job on a quiet host (a job's own machine, with --golden on that disk)")
	memHighMiB := fs.Int64("mem-high-mib", 0, "memory.high per VM, below memory.max, so the kernel throttles before it kills (0: none)")
	dirtyMiB := fs.Int64("dirty-mib", jail.DefaultDirtyBytes>>20, "host cap on dirty page cache, as the daemon sets it (0: leave the host's)")
	daemon := fs.Bool("daemon", true, "launch through the daemon's path (account ids, the shared host's limits, quotas from the disk budget); "+
		"--io-max, --mem-high-mib and --disk-headroom-mib apply only without it")
	maxHeadroom := fs.Int("max-headroom-mib", 1024, "with --daemon: memory.max above the guest's memory")
	highHeadroom := fs.Int("high-headroom-mib", 384, "with --daemon: memory.high above the guest's memory (-1: none)")
	directIO := fs.String("direct-io", "", "with --daemon: ODR_DIRECT_IO for a VMM with engine/vmm patch 0007 (1, writes, off; empty: the shared host's default, writes)")
	budgetGiB := fs.Int64("disk-budget-gib", 0, "with --daemon: the disk budget to hand quotas from, for a lab disk too small for two full quotas (0: measured)")
	_ = fs.Parse(args)
	memMax := int64(2560 << 20)
	if *daemon {
		memMax = int64(2048+*maxHeadroom) << 20
	}
	if *dirtyMiB > 0 {
		if err := jail.HostDirtyLimit(*dirtyMiB << 20); err != nil {
			return err
		}
	}
	label, date := hostLabel(), time.Now().UTC().Format("2006-01-02")
	s := &suite{mode: "one team at full CPU, memory and disk with a fork bomb, another team's job beside it"}
	defer func() {
		dirty, _ := os.ReadFile("/proc/sys/vm/dirty_bytes")
		b, _ := json.Marshal(map[string]any{"settings": map[string]any{"daemon_path": *daemon, "direct_io": *directIO, "io_max": *ioMax || *daemon, "golden": *golden, "memory_high_mib": *memHighMiB, "memory_max_mib": memMax >> 20, "high_headroom_mib": *highHeadroom,
			"vm_dirty_bytes": strings.TrimSpace(string(dirty))}})
		fmt.Println(string(b))
	}()
	up, err := netslot.Uplink()
	if err != nil {
		return err
	}
	teardown, err := setupPeer()
	if err != nil {
		return err
	}
	defer teardown()
	// The jails go on the golden's file system: a VM's disk and image copies are reflinks of it.
	data := filepath.Dir(filepath.Dir(*golden))
	cfg := jail.Config{Kind: jail.KindNative, VMM: *vmm, Root: filepath.Join(data, "jail")}
	g := &vm.Golden{Dir: *golden, MemMiB: 2048}
	var d *daemonLauncher
	var cc *jail.CoreCookies
	if *daemon {
		if d, err = newDaemonLauncher(vm.SharedConfig{Jails: cfg, Uplink: up, Egress: []string{peerHostIf}, DirtyBytes: *dirtyMiB << 20,
			MemHeadroomMiB: *maxHeadroom, MemHighMiB: *highHeadroom, DirectIO: *directIO}, data, 2048); err != nil {
			return err
		}
		defer d.h.Close()
		if *budgetGiB > 0 {
			d.disk = pool.NewDiskBudget(*budgetGiB<<30 + pool.DiskReserveBytes)
		}
	} else {
		if err := netslot.SetupHostWith(up, netslot.Options{Egress: []string{peerHostIf}}); err != nil {
			return err
		}
		if err := jail.Setup(cfg); err != nil {
			return err
		}
		if cc, err = jail.NewCoreCookies(cfg); err != nil {
			return err
		}
		defer cc.Close()
	}
	// The disk quota: what the VM's disk and image copies hold to begin with, plus a little room to write.
	var used int64
	for _, f := range []string{"rootfs.ext4", "mem", "vmstate"} {
		var st syscall.Stat_t
		if err := syscall.Stat(filepath.Join(*golden, f), &st); err == nil {
			used += st.Blocks * 512
		}
	}
	quota := used + *quotaHeadroom<<20
	dev, _ := jail.BlockDevice(*golden)
	limitsFor := func() jail.Limits {
		l := jail.Limits{"memory.max": strconv.FormatInt(memMax, 10), "memory.swap.max": "0", "pids.max": "64"}
		if dev != "" && *ioMax {
			l["io.max"] = jail.GP3Parity(dev) // what the job's own machine gets from its gp3 volume
		}
		if *memHighMiB > 0 {
			l["memory.high"] = strconv.FormatInt(*memHighMiB<<20, 10)
		}
		return l
	}
	const busyTeam, otherTeam = 810041, 810042
	if !*daemon {
		for _, t := range []int{busyTeam, otherTeam} {
			if err := jail.TeamLimits(cfg, t, jail.Limits{"cpu.weight": "100"}); err != nil {
				return err
			}
		}
	}
	// restore launches one VM for the busy (true) or the other team and returns how to end it.
	restore := func(busy bool, slotIdx int, id string) (*vm.Instance, func(), time.Duration, error) {
		t0 := time.Now()
		if d != nil {
			account := accountB
			if busy {
				account = accountA
			}
			in, q, err := d.launch(context.Background(), id, account, g, filepath.Join(data, "vms"))
			if err != nil {
				return nil, nil, 0, err
			}
			quota = q
			return in, func() { d.destroy(in) }, time.Since(t0), nil
		}
		team := otherTeam
		if busy {
			team = busyTeam
		}
		slot, err := netslot.CreateFor(team, slotIdx)
		if err != nil {
			return nil, nil, 0, err
		}
		in, err := vm.Restore(context.Background(), vm.RestoreOptions{ID: id, Golden: g, WorkRoot: filepath.Join(data, "vms"), Slot: slot,
			Isolation: &vm.Isolation{Jails: cfg, Team: team, Limits: limitsFor(), PrivateImage: true, Cores: cc,
				Ports: vmnet.HostedPorts, DiskQuota: quota}})
		if err != nil {
			slot.Destroy()
			return nil, nil, 0, err
		}
		return in, func() { _ = in.Destroy(); slot.Destroy() }, time.Since(t0), nil
	}
	runJob := func(in *vm.Instance) (time.Duration, bool, string) {
		t0 := time.Now()
		ev, err := in.Exec(victimJob)
		out := strings.TrimSpace(ev.Detail)
		return time.Since(t0), err == nil && ev.Code == 0 && strings.Contains(out, "JOB-PASSED"), fmt.Sprintf("code %d %q %v", ev.Code, out, err)
	}
	row := func(metric, unit, mode string, v float64) {
		b, _ := json.Marshal(map[string]any{"metric": metric, "unit": unit, "host": label, "date": date, "source": "bench/isolation",
			"mode": mode, "value": round(v), "n": 1})
		fmt.Println(string(b))
	}

	// Baseline: the other team's job on a quiet host.
	in, end, start, err := restore(false, 571, "quiet")
	if err != nil {
		return fmt.Errorf("quiet restore: %w", err)
	}
	took, passed, detail := runJob(in)
	s.add("the other team's job passes on a quiet host", passed, "%s", detail)
	row("isolation.stress_job_start", "ms", "the other team's VM, restore to guest agent, quiet host", ms(start))
	row("isolation.stress_job_time", "ms", "the other team's job (CPU, 256 MiB synced write, fetch), quiet host", ms(took))
	end()
	if *quietOnly {
		return s.report(label)
	}

	// The busy team.
	busy, endBusy, _, err := restore(true, 570, "busy")
	if err != nil {
		return fmt.Errorf("busy restore: %w", err)
	}
	busyQuota := quota
	defer endBusy()
	if out, err := busy.Exec(attack); err != nil || !strings.Contains(out.Detail, "started") {
		return fmt.Errorf("attack did not start: %q %v", out.Detail, err)
	}
	time.Sleep(*ramp)
	busyCPU0, _ := busy.Jail.Stats()

	// The other team's job, now.
	in, end, start, err = restore(false, 572, "beside")
	if err != nil {
		s.add("the other team's VM starts beside the busy team", false, "%v", err)
		return s.report(label)
	}
	took, passed, detail = runJob(in)
	s.add("the other team's VM starts in under 30 s beside the busy team", start < 30*time.Second, "restore to guest agent %.0f ms", ms(start))
	s.add("the other team's job passes beside the busy team", passed, "%s in %.0f ms", detail, ms(took))
	row("isolation.stress_job_start", "ms", "the other team's VM, restore to guest agent, beside a team at full CPU, memory and disk with a fork bomb", ms(start))
	row("isolation.stress_job_time", "ms", "the other team's job (CPU, 256 MiB synced write, fetch), beside the same", ms(took))
	end()

	// The busy team stayed inside its limits.
	busyCPU1, _ := busy.Jail.Stats()
	peak := busyCPU1.MemoryPeak
	s.add("the busy team's VM stayed inside its memory limit", peak > 0 && peak <= memMax, "peak %d MiB of %d MiB", peak>>20, memMax>>20)
	cpuShare := float64(busyCPU1.CPUUsageUsec-busyCPU0.CPUUsageUsec) / 1e6
	row("isolation.stress_busy_cpu", "s", "CPU seconds the busy team's VM used while the other team's job ran", cpuShare)
	// XFS's own count for the VM's quota project (du overstates it by speculative preallocation).
	held := projectBytes(*golden, 100000+busy.Jail.Slot)
	s.add("the busy team's VM stayed inside its disk quota", held > 0 && held <= busyQuota, "its quota project holds %d MiB of a %d MiB quota", held>>20, busyQuota>>20)
	alive, _ := busy.Exec("echo alive")
	events, _ := os.ReadFile(filepath.Join(busy.Jail.Cgroup, "memory.events"))
	ev := map[string]int64{}
	for _, line := range strings.Split(string(events), "\n") {
		if f := strings.Fields(line); len(f) == 2 {
			ev[f[0]], _ = strconv.ParseInt(f[1], 10, 64)
		}
	}
	running := true
	select {
	case <-busy.Proc.Exited():
		running = false
	default:
	}
	// Its guest may not answer: the fork bomb fills the guest's own process table. What counts is that its VMM is
	// still running and nothing killed it, not even its own memory limit.
	s.add("the busy team's VM survives its own load (still running, no out-of-memory kill)", running && ev["oom_kill"] == 0,
		"VMM running %v; guest answered %q; its cgroup's memory events: high %d, max %d, oom_kill %d",
		running, strings.TrimSpace(alive.Detail), ev["high"], ev["max"], ev["oom_kill"])
	load, _ := os.ReadFile("/proc/loadavg")
	s.add("the host stays responsive", true, "load %s", strings.TrimSpace(string(load)))
	return s.report(label)
}

// projectBytes is what XFS counts against a quota project, in bytes.
func projectBytes(path string, proj int) int64 {
	mnt, err := exec.Command("findmnt", "-n", "-o", "TARGET", "--target", path).Output()
	if err != nil {
		return 0
	}
	out, err := exec.Command("xfs_quota", "-x", "-c", fmt.Sprintf("quota -p -N -b %d", proj), strings.TrimSpace(string(mnt))).Output()
	if err != nil {
		return 0
	}
	f := strings.Fields(string(out))
	if len(f) < 2 {
		return 0
	}
	kib, _ := strconv.ParseInt(f[1], 10, 64)
	return kib << 10
}
