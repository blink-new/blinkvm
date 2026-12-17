//go:build linux

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/blink-new/blinkvm/host/internal/jail"
	vmnet "github.com/blink-new/blinkvm/host/internal/net"
	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

// teamVM is one team's VM restored through the daemon's launch path.
type teamVM struct {
	name string
	team int
	in   *vm.Instance
	slot *netslot.Slot
}

func (t *teamVM) run(cmd string) (string, error) {
	ev, err := t.in.Exec(cmd)
	return ev.Detail, err
}

// cmdCoreSched measures what core scheduling costs when two teams are busy: two VMs of two teams each run CPU-bound
// work on all their vCPUs at once, with and without one cookie per team; it reports the work each got done.
func cmdCoreSched(args []string) error {
	fs := flag.NewFlagSet("coresched", flag.ExitOnError)
	golden := fs.String("golden", "/srv/golden/2cpu", "golden snapshot directory")
	vmm := fs.String("vmm", "/srv/bin/firecracker", "VMM binary")
	seconds := fs.Int("seconds", 20, "length of each run")
	procs := fs.Int("procs", 0, "busy processes in each guest (0: one per vCPU)")
	nVMs := fs.Int("vms", 2, "VMs at once (a full host: host vCPUs / 2)")
	_ = fs.Parse(args)
	label := hostLabel()
	up, err := netslot.Uplink()
	if err != nil {
		return err
	}
	if err := netslot.SetupHost(up); err != nil {
		return err
	}
	cfg := jail.Config{Kind: jail.KindNative, VMM: *vmm, Root: "/srv/jail"}
	if err := jail.Setup(cfg); err != nil {
		return err
	}
	cc, err := jail.NewCoreCookies(cfg)
	if err != nil {
		return err
	}
	defer cc.Close()
	g := &vm.Golden{Dir: *golden}
	work := fmt.Sprintf(`python3 -c '
import multiprocessing as m, time
def spin(q):
    n = 0; end = time.time() + %d
    while time.time() < end:
        for _ in range(10000): n += 1
    q.put(n)
q = m.Queue(); ps = [m.Process(target=spin, args=(q,)) for _ in range(%d or m.cpu_count())]
[p.start() for p in ps]; print(sum(q.get() for _ in ps))'`, *seconds, *procs)
	// Three runs: no core scheduling; every VM one owner's (one cookie); every VM a different owner's (one cookie each).
	for _, kind := range []string{"off", "one owner", "mixed owners"} {
		on := kind != "off"
		var vms []*teamVM
		for i := 0; i < *nVMs; i++ {
			team := 810011
			if kind == "mixed owners" {
				team += i
			}
			slot, err := netslot.CreateFor(team, 520+i)
			if err != nil {
				return err
			}
			iso := &vm.Isolation{Jails: cfg, Team: team, PrivateImage: true, Ports: vmnet.HostedPorts, Limits: jail.Limits{"memory.max": strconv.Itoa(2560 << 20)}}
			if on {
				iso.Cores = cc
			}
			in, err := vm.Restore(context.Background(), vm.RestoreOptions{ID: fmt.Sprintf("core-%d", i), Golden: g, WorkRoot: "/srv/vms", Slot: slot, Isolation: iso})
			if err != nil {
				slot.Destroy()
				return err
			}
			vms = append(vms, &teamVM{name: fmt.Sprintf("team %d", i), team: team, in: in, slot: slot})
		}
		res := make(chan string, len(vms))
		for _, t := range vms {
			go func(t *teamVM) { out, _ := t.run(work); res <- strings.TrimSpace(out) }(t)
		}
		total := 0.0
		var each []string
		for range vms {
			v := <-res
			n, _ := strconv.ParseFloat(v, 64)
			total += n
			each = append(each, v)
		}
		busy := "every vCPU"
		if *procs > 0 {
			busy = fmt.Sprintf("%d vCPU(s) each", *procs)
		}
		mode := fmt.Sprintf("%d VMs busy on %s, no core scheduling", len(vms), busy)
		switch kind {
		case "one owner":
			mode = fmt.Sprintf("%d VMs of one owner busy on %s, one core-scheduling cookie", len(vms), busy)
		case "mixed owners":
			mode = fmt.Sprintf("%d VMs of %d owners busy on %s, one core-scheduling cookie per owner", len(vms), len(vms), busy)
		}
		row, _ := json.Marshal(map[string]any{"metric": "isolation.coresched_work", "unit": "Mops", "host": label,
			"date": time.Now().UTC().Format("2006-01-02"), "source": "bench/isolation", "mode": mode,
			"value": round(total / 1e6), "n": len(vms), "per_vm": each, "seconds": *seconds})
		fmt.Println(string(row))
		for _, t := range vms {
			_ = t.in.Destroy()
			t.slot.Destroy()
		}
	}
	return nil
}

// cmdCookies prints every thread's core-scheduling cookie and forced-idle time for a process.
func cmdCookies(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: cookies PID")
	}
	dir := "/proc/" + args[0] + "/task"
	tasks, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, t := range tasks {
		tid, _ := strconv.Atoi(t.Name())
		c, err := jail.CoreCookie(tid)
		comm, _ := os.ReadFile(filepath.Join(dir, t.Name(), "comm"))
		idle := ""
		if b, err := os.ReadFile(filepath.Join(dir, t.Name(), "sched")); err == nil {
			for _, line := range strings.Split(string(b), "\n") {
				if strings.Contains(line, "core_forceidle_sum") {
					idle = strings.Join(strings.Fields(line), " ")
				}
			}
		}
		fmt.Printf("%d %-16s cookie %#x %v %s\n", tid, strings.TrimSpace(string(comm)), c, err, idle)
	}
	return nil
}
