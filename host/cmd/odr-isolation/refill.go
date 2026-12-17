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
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/blink-new/blinkvm/host/internal/jail"
	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

// The refill measurement (fleet, the fallback rule of pull request 410): how long a pool's ready clone takes to restore, jailed
// through SharedHost.Launch as the jailed pool does, beside the unjailed vm.Restore the pool uses today; in bursts of
// clones restored at once; and the first command's round trip in a ready clone, which is what a job's start waits on.
func cmdRefill(args []string) error {
	fs := flag.NewFlagSet("refill", flag.ExitOnError)
	golden := fs.String("golden", "/srv/golden/2cpu", "golden snapshot directory")
	vmm := fs.String("vmm", "/srv/bin/firecracker", "VMM binary")
	mode := fs.String("mode", "jailed", "jailed (SharedHost.Launch, one account) or unjailed (vm.Restore, as the pool today)")
	memMiB := fs.Int("mem", 2048, "the VM size's memory")
	burst := fs.Int("burst", 1, "clones restored at once")
	rounds := fs.Int("rounds", 10, "bursts")
	execs := fs.Int("execs", 20, "first-command round trips timed in each ready clone")
	reservedFlag := fs.String("reserved", "", "jailed: CPUs reserved for the daemon and starting VMs (empty: the host's default, a whole core; none: off)")
	load := fs.Bool("load", false, "keep every job CPU busy (a busy loop each and a buffered disk writer) while measuring")
	loadDisk := fs.Bool("load-disk", true, "with --load: the buffered disk writer too (false: CPU only)")
	loadVMs := fs.Int("load-vms", 0, "jailed: this many busy job VMs of other accounts (each burning every vCPU) as the load, instead of --load's loops")
	loadVMDisk := fs.Bool("load-vm-disk", false, "with --load-vms: each load VM also writes its disk without pause, as a job does (direct I/O, its gp3-level cap)")
	_ = fs.Parse(args)
	label, date := hostLabel(), time.Now().UTC().Format("2006-01-02")
	data := filepath.Dir(filepath.Dir(*golden))
	work := filepath.Join(data, "vms")
	g := &vm.Golden{Dir: *golden, MemMiB: *memMiB}
	up, err := netslot.Uplink()
	if err != nil {
		return err
	}
	var launch func(ctx context.Context, id string, i int) (*vm.Instance, func(), error)
	switch *mode {
	case "jailed":
		reserved, err := jail.ResolveReservedCPUs(*reservedFlag)
		if err != nil {
			return err
		}
		d, err := newDaemonLauncher(vm.SharedConfig{Jails: jail.Config{VMM: *vmm, Root: filepath.Join(data, "jail")}, Uplink: up,
			Trusted: &vm.TrustedDomain{Teams: []string{accountA}, AllPorts: true}, ReservedCPUs: reserved}, data, *memMiB)
		if err != nil {
			return err
		}
		defer d.h.Close()
		if *load {
			// The load runs where jobs run: every CPU but the reserved ones.
			cpus := ""
			if reserved != "" {
				if cpus, err = jail.CPUsWithout(reserved); err != nil {
					return err
				}
			} else {
				online, err := jail.OnlineCPUs()
				if err != nil {
					return err
				}
				cpus = jail.FormatCPUList(online)
			}
			stop, err := startLoad(cpus, data, *loadDisk)
			if err != nil {
				return err
			}
			defer stop()
		}
		for k := 0; k < *loadVMs; k++ {
			// Other accounts' jobs at full CPU, each in its own domain: load as a jailed host really sees it.
			in, _, err := d.launch(context.Background(), fmt.Sprintf("load-%d", k), fmt.Sprint(70000+k), g, work)
			if err != nil {
				return fmt.Errorf("load VM %d: %w", k, err)
			}
			defer d.destroy(in)
			job := `for i in $(seq $(nproc)); do (while :; do :; done) & done`
			if *loadVMDisk {
				job += `; (while :; do sudo -n dd if=/dev/zero of=/var/tmp/fill bs=1M count=4096 conv=fsync status=none; sudo -n rm -f /var/tmp/fill; done) &`
			}
			if _, err := in.Exec(`setsid sh -c '` + job + `' >/dev/null 2>&1 < /dev/null & echo started`); err != nil {
				return fmt.Errorf("load VM %d: %w", k, err)
			}
		}
		fmt.Fprintf(os.Stderr, "reserved CPUs %q, load %v (disk %v), load VMs %d (disk %v)\n", reserved, *load, *loadDisk, *loadVMs, *loadVMDisk)
		launch = func(ctx context.Context, id string, _ int) (*vm.Instance, func(), error) {
			in, _, err := d.launch(ctx, id, accountA, g, work)
			if err != nil {
				return nil, nil, err
			}
			return in, func() { d.destroy(in) }, nil
		}
	case "unjailed":
		if err := netslot.SetupHostWith(up, netslot.Options{}); err != nil {
			return err
		}
		launch = func(ctx context.Context, id string, i int) (*vm.Instance, func(), error) {
			slot, err := netslot.Create(700 + i)
			if err != nil {
				return nil, nil, err
			}
			in, err := vm.Restore(ctx, vm.RestoreOptions{ID: id, Golden: g, WorkRoot: work, Slot: slot})
			if err != nil {
				slot.Destroy()
				return nil, nil, err
			}
			return in, func() { _ = in.Destroy(); slot.Destroy() }, nil
		}
	default:
		return fmt.Errorf("unknown mode %q", *mode)
	}
	var restores, firsts []float64
	phases := map[string][]float64{} // the launch's own timings, cumulative from its start (vm.Instance.Timings)
	failed := 0
	for r := 0; r < *rounds; r++ {
		var mu sync.Mutex
		var wg sync.WaitGroup
		var ends []func()
		for k := 0; k < *burst; k++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				t0 := time.Now()
				in, end, err := launch(context.Background(), fmt.Sprintf("refill-%d-%d", r, k), k)
				took := time.Since(t0)
				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					failed++
					fmt.Fprintf(os.Stderr, "launch failed: %v\n", err)
					return
				}
				restores = append(restores, ms(took))
				for k, d := range in.Timings {
					phases[k] = append(phases[k], ms(d))
				}
				if in.Jail != nil {
					// What the launch read from disk and how often its CPU limit stopped it: the disk cap and cpu.max.
					io, _ := os.ReadFile(filepath.Join(in.Jail.Cgroup, "io.stat"))
					cpu, _ := os.ReadFile(filepath.Join(in.Jail.Cgroup, "cpu.stat"))
					pressure, _ := os.ReadFile("/proc/pressure/io")
					fmt.Fprintf(os.Stderr, "launch %s: %.0f ms; phases disk %.0f image %.0f vmm %.0f restored %.0f agent %.0f; io.stat %s; cpu.stat %s; io pressure %s\n",
						in.ID, ms(took), ms(in.Timings["disk"]), ms(in.Timings["image"]), ms(in.Timings["vmm"]), ms(in.Timings["restored"]),
						ms(in.Timings["agent"]), strings.TrimSpace(string(io)), strings.Join(strings.Fields(string(cpu)), " "),
						strings.Join(strings.Fields(strings.SplitN(string(pressure), "\n", 2)[0]), " "))
				}
				ends = append(ends, end)
				for e := 0; e < *execs; e++ {
					t1 := time.Now()
					if _, err := in.Exec("true"); err == nil {
						firsts = append(firsts, ms(time.Since(t1)))
					}
					if e == 0 && in.Jail != nil {
						io, _ := os.ReadFile(filepath.Join(in.Jail.Cgroup, "io.stat"))
						fmt.Fprintf(os.Stderr, "first command %s: %.0f ms; io.stat after it %s\n", in.ID, ms(time.Since(t1)), strings.TrimSpace(string(io)))
					}
				}
			}()
		}
		wg.Wait()
		for _, end := range ends {
			end()
		}
	}
	row := func(metric, what string, xs []float64) {
		sort.Float64s(xs)
		pct := func(p float64) float64 {
			if len(xs) == 0 {
				return 0
			}
			return round(xs[min(len(xs)-1, int(p*float64(len(xs))))])
		}
		b, _ := json.Marshal(map[string]any{"metric": metric, "unit": "ms", "host": label, "date": date, "source": "bench/isolation",
			"mode": fmt.Sprintf("%s, %s, burst of %d", *mode, what, *burst), "value": pct(0.5), "p95": pct(0.95), "p99": pct(0.99), "n": len(xs),
			"failed": failed})
		fmt.Println(string(b))
	}
	row("isolation.refill_restore", "restore to guest agent", restores)
	names := make([]string, 0, len(phases))
	for k := range phases {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		row("isolation.refill_phase_"+k, "time from the launch's start to the end of "+k, phases[k])
	}
	row("isolation.refill_first_command", "a ready clone's command round trip", firsts)
	if failed > 0 {
		return fmt.Errorf("%d launches failed", failed)
	}
	return nil
}

// startLoad keeps cpus busy as CI jobs would: a busy loop on each and a buffered disk writer, in a cgroup of their own
// confined to those CPUs. stop ends every process in it.
func startLoad(cpus, dataDir string, disk bool) (stop func(), err error) {
	cg := "/sys/fs/cgroup/odrload"
	_ = os.WriteFile("/sys/fs/cgroup/cgroup.subtree_control", []byte("+cpuset"), 0)
	if err := os.MkdirAll(cg, 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(cg, "cpuset.cpus"), []byte(cpus), 0); err != nil {
		return nil, err
	}
	list, _ := jail.ParseCPUList(cpus)
	join := "echo $$ > " + cg + "/cgroup.procs && exec "
	var cmds []*exec.Cmd
	for range list {
		cmds = append(cmds, exec.Command("sh", "-c", join+"sh -c 'while :; do :; done'"))
	}
	file := filepath.Join(dataDir, "loadfile")
	if disk {
		cmds = append(cmds, exec.Command("sh", "-c", join+"sh -c 'while :; do dd if=/dev/zero of="+file+" bs=1M count=2048 status=none; rm -f "+file+"; done'"))
	}
	for _, c := range cmds {
		if err := c.Start(); err != nil {
			return nil, err
		}
	}
	time.Sleep(3 * time.Second)
	return func() {
		_ = os.WriteFile(filepath.Join(cg, "cgroup.kill"), []byte("1"), 0)
		for _, c := range cmds {
			_ = c.Wait()
		}
		_ = os.Remove(file)
		_ = os.Remove(cg)
	}, nil
}
