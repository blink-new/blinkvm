package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

// cmdSandbox measures how fast a sandbox can be handed out and used, three ways:
//   - cold: a new VMM restores the snapshot, then one command runs over vsock;
//   - paused: clones restored ahead and held paused are resumed and used;
//   - density: how much host memory each idle clone really costs.
func cmdSandbox(args []string) error {
	fs := flag.NewFlagSet("sandbox", flag.ExitOnError)
	golden := fs.String("golden", "/srv/golden/linux-x64-4cpu", "golden snapshot directory")
	work := fs.String("work", "/srv/vms", "clone work root")
	n := fs.Int("n", 30, "hand-outs per mode")
	idle := fs.Int("idle", 0, "density: idle clones to keep running")
	_ = fs.Parse(args)
	if err := setupNet(); err != nil {
		return err
	}
	g := loadGolden(*golden, 0, 0)
	ctx := context.Background()
	slots := map[int]*netslot.Slot{}
	slot := func(i int) (*netslot.Slot, error) {
		if s, ok := slots[i]; ok {
			return s, nil
		}
		s, err := netslot.Create(i)
		if err == nil {
			slots[i] = s
		}
		return s, err
	}
	defer func() {
		for _, s := range slots {
			s.Destroy()
		}
	}()

	report := func(name string, xs []float64) {
		sort.Float64s(xs)
		if len(xs) == 0 {
			return
		}
		fmt.Printf("%-34s p50=%7.2fms p90=%7.2fms p99=%7.2fms min=%6.2fms n=%d\n", name, pct(xs, 50), pct(xs, 90), pct(xs, 99), xs[0], len(xs))
	}

	// Cold: restore + resume + connect + exec.
	var coldAgent, coldExec, coldTotal []float64
	for i := 0; i < *n; i++ {
		s, err := slot(1)
		if err != nil {
			return err
		}
		t0 := time.Now()
		in, err := vm.Restore(ctx, vm.RestoreOptions{ID: fmt.Sprintf("cold-%d", i), Golden: g, WorkRoot: *work, Slot: s})
		if err != nil {
			return err
		}
		ta := time.Since(t0)
		t1 := time.Now()
		ev, err := in.Exec("true")
		if err != nil || ev.Kind != "exec" {
			return fmt.Errorf("cold exec: %v %+v", err, ev)
		}
		coldAgent = append(coldAgent, ms(ta))
		coldExec = append(coldExec, ms(time.Since(t1)))
		coldTotal = append(coldTotal, ms(time.Since(t0)))
		_ = in.Destroy()
	}
	report("cold: restore to live agent", coldAgent)
	report("cold: exec `true` round trip", coldExec)
	report("cold: hand-out to command done", coldTotal)

	// Paused: restore ahead, hold paused; hand-out = resume + connect + exec.
	var pausedRestore, handout, handoutExec []float64
	for i := 0; i < *n; i++ {
		s, err := slot(2 + i%8)
		if err != nil {
			return err
		}
		in, err := vm.RestorePaused(ctx, vm.RestoreOptions{ID: fmt.Sprintf("paused-%d", i), Golden: g, WorkRoot: *work, Slot: s})
		if err != nil {
			return err
		}
		pausedRestore = append(pausedRestore, ms(in.Timings["paused"]))
		time.Sleep(20 * time.Millisecond) // held in the pool
		t0 := time.Now()
		if err := in.Activate(ctx); err != nil {
			return err
		}
		ta := time.Since(t0)
		ev, err := in.Exec("true")
		if err != nil || ev.Kind != "exec" {
			return fmt.Errorf("paused exec: %v %+v", err, ev)
		}
		handout = append(handout, ms(ta))
		handoutExec = append(handoutExec, ms(time.Since(t0)))
		_ = in.Destroy()
	}
	report("paused: restore ahead (not on path)", pausedRestore)
	report("paused: hand-out to live agent", handout)
	report("paused: hand-out to command done", handoutExec)

	// Warm paused: each clone is restored, resumed once to run the warm-up command (its pages and page tables are
	// then populated), and paused again with its agent connection open. A hand-out only resumes it and runs the
	// command over the open connection.
	var warmPrep, warmResume, warmExec []float64
	for i := 0; i < *n; i++ {
		s, err := slot(2 + i%8)
		if err != nil {
			return err
		}
		t0 := time.Now()
		in, err := vm.RestorePaused(ctx, vm.RestoreOptions{ID: fmt.Sprintf("warm-%d", i), Golden: g, WorkRoot: *work, Slot: s})
		if err != nil {
			return err
		}
		if err := in.Activate(ctx); err != nil {
			return err
		}
		for k := 0; k < 3; k++ {
			if _, err := in.Exec("true"); err != nil {
				return err
			}
		}
		if err := in.Pause(ctx); err != nil {
			return err
		}
		warmPrep = append(warmPrep, ms(time.Since(t0)))
		time.Sleep(20 * time.Millisecond) // held in the pool
		t1 := time.Now()
		if err := in.Resume(ctx); err != nil {
			return err
		}
		warmResume = append(warmResume, ms(time.Since(t1)))
		ev, err := in.Exec("true")
		if err != nil || ev.Kind != "exec" {
			return fmt.Errorf("warm exec: %v %+v", err, ev)
		}
		warmExec = append(warmExec, ms(time.Since(t1)))
		_ = in.Destroy()
	}
	report("warm paused: prepare (not on path)", warmPrep)
	report("warm paused: resume", warmResume)
	report("warm paused: hand-out to command done", warmExec)

	if *idle > 0 {
		return density(ctx, g, *work, *idle, slot)
	}
	return nil
}

func meminfo() map[string]int {
	b, _ := os.ReadFile("/proc/meminfo")
	out := map[string]int{}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 {
			v, _ := strconv.Atoi(f[1])
			out[strings.TrimSuffix(f[0], ":")] = v / 1024
		}
	}
	return out
}

func readInt(path string) int {
	b, _ := os.ReadFile(path)
	v, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return v
}

// density starts n idle clones and reports what each costs in host memory, before and after KSM merges their pages.
func density(ctx context.Context, g *vm.Golden, work string, n int, slot func(int) (*netslot.Slot, error)) error {
	_ = os.WriteFile("/proc/sys/vm/drop_caches", []byte("1"), 0)
	before := meminfo()
	var ins []*vm.Instance
	for i := 0; i < n; i++ {
		s, err := slot(20 + i)
		if err != nil {
			return err
		}
		in, err := vm.Restore(ctx, vm.RestoreOptions{ID: fmt.Sprintf("idle-%d", i), Golden: g, WorkRoot: work, Slot: s})
		if err != nil {
			return err
		}
		if _, err := in.Exec("true"); err != nil {
			return err
		}
		ins = append(ins, in)
	}
	time.Sleep(10 * time.Second)
	after := meminfo()
	used := (before["MemAvailable"] - after["MemAvailable"])
	fmt.Printf("density: %d idle clones use %d MiB of host memory (%.0f MiB each; guest RAM %d MiB each)\n", n, used, float64(used)/float64(n), g.MemMiB)
	// KSM: let the host merge identical anonymous pages across clones.
	pids := []string{}
	for _, in := range ins {
		if in.Proc.Cmd.Process != nil {
			pids = append(pids, strconv.Itoa(in.Proc.Cmd.Process.Pid))
		}
	}
	_ = os.WriteFile("/sys/kernel/mm/ksm/pages_to_scan", []byte("20000"), 0)
	_ = os.WriteFile("/sys/kernel/mm/ksm/sleep_millisecs", []byte("5"), 0)
	_ = os.WriteFile("/sys/kernel/mm/ksm/run", []byte("1"), 0)
	if out, err := exec.Command("sh", "-c", "for p in "+strings.Join(pids, " ")+"; do echo 1 > /proc/$p/ksm_merging_pages 2>/dev/null; done; true").CombinedOutput(); err != nil {
		fmt.Printf("ksm opt-in: %v %s\n", err, out)
	}
	time.Sleep(60 * time.Second)
	sharing := readInt("/sys/kernel/mm/ksm/pages_sharing")
	shared := readInt("/sys/kernel/mm/ksm/pages_shared")
	fmt.Printf("ksm: pages_shared=%d pages_sharing=%d → %d MiB saved across %d clones\n", shared, sharing, sharing*4/1024, n)
	_ = os.WriteFile("/sys/kernel/mm/ksm/run", []byte("2"), 0)
	for _, in := range ins {
		_ = in.Destroy()
	}
	_ = filepath.Join
	return nil
}
