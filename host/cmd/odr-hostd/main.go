// Command odr-hostd runs single-use GitHub Actions runners as Firecracker microVMs restored from a warm snapshot.
//
//	odr-hostd golden  --kernel K --rootfs R --dir D --vcpus 4 --mem 8192   boot, warm and snapshot one size
//	odr-hostd restore --golden D --n 20                                    time N clone restores (no runner)
//	odr-hostd run     --golden D --jit FILE                                restore one clone and start a runner
//	odr-hostd serve   --config FILE                                        keep a warm pool for the controller
//	odr-hostd serve-local --golden D [--listen 127.0.0.1:8080]             serve the sandbox API on this host alone
//	odr-hostd restart                                                      restart the daemon as one that comes back (root)
//	odr-hostd quarantine list|restore|remove                               checkpoint data a restart set aside
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/protocol"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: odr-hostd golden|restore|run|serve|serve-local|restart|sandbox|sbxbench|localbench|quarantine [flags]")
		os.Exit(2)
	}
	if os.Args[1] != "wake-readahead" {
		vm.EnableSelfWakeReadAhead()
	}
	var err error
	switch os.Args[1] {
	case "golden":
		err = cmdGolden(os.Args[2:])
	case "restore":
		err = cmdRestore(os.Args[2:])
	case "run":
		err = cmdRun(os.Args[2:])
	case "serve":
		err = cmdServe(os.Args[2:])
	case "serve-local":
		err = cmdServeLocal(os.Args[2:])
	case "restart":
		err = cmdRestart(os.Args[2:])
	case "sandbox":
		err = cmdSandbox(os.Args[2:])
	case "sbxbench":
		err = cmdSbxBench(os.Args[2:])
	case "localbench":
		err = cmdLocalBench(os.Args[2:])
	case "trackcost":
		err = cmdTrackCost(os.Args[2:])
	case "forkbench":
		err = cmdForkBench(os.Args[2:])
	case "clockbench":
		err = cmdClockBench(os.Args[2:])
	case "clockprobe":
		err = cmdClockProbe(os.Args[2:])
	case "snapbench":
		err = cmdSnapBench(os.Args[2:])
	case "ioprobe":
		err = cmdIOProbe(os.Args[2:])
	case "fanoutcheck":
		err = cmdFanoutCheck(os.Args[2:])
	case "dnscheck":
		err = cmdDNSCheck(os.Args[2:])
	case "quarantine":
		err = cmdQuarantine(os.Args[2:])
	case "reset-caps":
		err = cmdResetCaps(os.Args[2:])
	case "wake-readahead":
		err = cmdWakeReadAhead(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "odr-hostd:", err)
		os.Exit(1)
	}
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func printTimings(label string, t map[string]time.Duration) {
	keys := make([]string, 0, len(t))
	for k := range t {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return t[keys[i]] < t[keys[j]] })
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%.1fms", k, ms(t[k])))
	}
	fmt.Printf("%s %s\n", label, strings.Join(parts, " "))
}

func setupNet() error {
	up, err := netslot.Uplink()
	if err != nil {
		return err
	}
	return netslot.SetupHost(up)
}

func cmdGolden(args []string) error {
	fs := flag.NewFlagSet("golden", flag.ExitOnError)
	kernel := fs.String("kernel", "/srv/vmlinux", "guest kernel (vmlinux)")
	rootfs := fs.String("rootfs", "/srv/rootfs.ext4", "base root filesystem")
	dir := fs.String("dir", "/srv/golden/4cpu", "output directory")
	vcpus := fs.Int("vcpus", 4, "vCPUs")
	mem := fs.Int("mem", 8192, "memory MiB")
	slotIdx := fs.Int("slot", 0, "network slot for the golden boot")
	warmFile := fs.String("warm", "", "file of warm-up commands, one per line, run before the snapshot")
	fpr := fs.Bool("free-page-reporting", false, "a balloon device through which the guest hands freed memory back")
	fan := fs.Bool("fanout", false, "boot with "+vm.FanoutArg+", which starts the guest's fan-out agent (as a host that allows fan-out does)")
	initPath := fs.String("init", "", "guest first process, such as /sbin/odr-init, for a root filesystem whose own /sbin/init should stay untouched; empty uses the kernel's default")
	_ = fs.Parse(args)
	var warm []string
	if *warmFile != "" {
		b, err := os.ReadFile(*warmFile)
		if err != nil {
			return err
		}
		for _, l := range strings.Split(string(b), "\n") {
			if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
				warm = append(warm, l)
			}
		}
	}
	if err := setupNet(); err != nil {
		return err
	}
	slot, err := netslot.Create(*slotIdx)
	if err != nil {
		return err
	}
	defer slot.Destroy()
	g, t, err := vm.MakeGolden(context.Background(), vm.GoldenOptions{
		Kernel: *kernel, BaseRootfs: *rootfs, Dir: *dir, VCPUs: *vcpus, MemMiB: *mem, Slot: slot, Timeout: 3 * time.Minute,
		Warm: warm, WorkingSet: runnerWorkingSetCommands, FreePageReporting: *fpr, Init: *initPath, Args: fanoutArgs(*fan),
	})
	if t != nil {
		printTimings("golden", t)
	}
	if err != nil {
		return err
	}
	fmt.Printf("golden snapshot ready: %s (%d vCPU, %d MiB); extents rewritten: disk %d to %d, memory %d to %d\n", g.Dir,
		g.VCPUs, g.MemMiB, g.RootfsExtentsBefore, g.RootfsExtents, g.MemExtentsBefore, g.MemExtents)
	return nil
}

// fanoutArgs are a golden's extra kernel arguments: the fan-out agent's, when on.
func fanoutArgs(on bool) []string {
	if on {
		return []string{vm.FanoutArg}
	}
	return nil
}

func loadGolden(dir string, vcpus, mem int) *vm.Golden {
	return &vm.Golden{Dir: dir, VCPUs: vcpus, MemMiB: mem}
}

// cmdRestore restores N clones at once and reports how long each took to reach a live guest agent.
func cmdRestore(args []string) error {
	fs := flag.NewFlagSet("restore", flag.ExitOnError)
	golden := fs.String("golden", "/srv/golden/4cpu", "golden snapshot directory")
	work := fs.String("work", "/srv/vms", "clone work root (XFS with reflink)")
	n := fs.Int("n", 10, "clones")
	par := fs.Int("parallel", 10, "clones restored at once")
	keep := fs.Duration("keep", 0, "keep the clones running this long before destroying them")
	huge := fs.String("huge-pages", "", "None or Transparent")
	firstSlot := fs.Int("first-slot", 1, "first network slot index")
	_ = fs.Parse(args)
	if err := setupNet(); err != nil {
		return err
	}
	slots := make([]*netslot.Slot, *n)
	for i := range slots {
		s, err := netslot.Create(*firstSlot + i)
		if err != nil {
			return err
		}
		slots[i] = s
		defer s.Destroy()
	}
	g := loadGolden(*golden, 0, 0)
	type result struct {
		t   map[string]time.Duration
		err error
		in  *vm.Instance
	}
	results := make([]result, *n)
	sem := make(chan struct{}, *par)
	var wg sync.WaitGroup
	t0 := time.Now()
	for i := 0; i < *n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			in, err := vm.Restore(context.Background(), vm.RestoreOptions{
				ID: fmt.Sprintf("bench-%d", i), Golden: g, WorkRoot: *work, Slot: slots[i], HugePages: *huge,
			})
			if err == nil {
				pt := time.Now()
				if _, perr := in.Ping(); perr != nil {
					err = perr
				}
				in.Timings["ping_rtt"] = time.Since(pt)
				results[i] = result{t: in.Timings, in: in, err: err}
				return
			}
			results[i] = result{err: err}
		}(i)
	}
	wg.Wait()
	wall := time.Since(t0)
	var agent []float64
	for i, r := range results {
		if r.err != nil {
			fmt.Printf("clone %d: error: %v\n", i, r.err)
			continue
		}
		printTimings(fmt.Sprintf("clone %d", i), r.t)
		agent = append(agent, ms(r.t["agent"]))
	}
	sort.Float64s(agent)
	if len(agent) > 0 {
		fmt.Printf("restore-to-agent ms: p50=%.1f p95=%.1f max=%.1f (n=%d, %d at once, wall %.0fms)\n",
			pct(agent, 50), pct(agent, 95), agent[len(agent)-1], len(agent), *par, ms(wall))
	}
	if *keep > 0 {
		time.Sleep(*keep)
	}
	for _, r := range results {
		if r.in != nil {
			_ = r.in.Destroy()
		}
	}
	return nil
}

func pct(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	i := int(float64(len(sorted)-1) * p / 100)
	return sorted[i]
}

// cmdRun restores one clone and runs a runner with a JIT configuration read from a file, printing every event.
func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	golden := fs.String("golden", "/srv/golden/4cpu", "golden snapshot directory")
	work := fs.String("work", "/srv/vms", "clone work root")
	jit := fs.String("jit", "", "file holding the encoded JIT config")
	slotIdx := fs.Int("slot", 1, "network slot")
	console := fs.Bool("console", true, "keep the guest console in the clone directory")
	_ = fs.Parse(args)
	cfg, err := os.ReadFile(*jit)
	if err != nil {
		return err
	}
	if err := setupNet(); err != nil {
		return err
	}
	slot, err := netslot.Create(*slotIdx)
	if err != nil {
		return err
	}
	defer slot.Destroy()
	t0 := time.Now()
	in, err := vm.Restore(context.Background(), vm.RestoreOptions{
		ID: fmt.Sprintf("run-%d", time.Now().UnixNano()), Golden: loadGolden(*golden, 0, 0), WorkRoot: *work, Slot: slot, Console: *console,
	})
	if err != nil {
		return err
	}
	defer in.Destroy()
	printTimings("restore", in.Timings)
	if err := in.Start(protocol.Request{JitConfig: strings.TrimSpace(string(cfg)), MaxLifetimeSec: 3600}); err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	for ev := range in.Events {
		fmt.Printf("+%.0fms ", ms(time.Since(t0)))
		_ = enc.Encode(ev)
	}
	<-in.Proc.Exited()
	fmt.Printf("+%.0fms vm exited\n", ms(time.Since(t0)))
	return nil
}

func cmdWakeReadAhead(args []string) error {
	fs := flag.NewFlagSet("wake-readahead", flag.ContinueOnError)
	syncBytes := fs.Int64("sync", 0, "Tier-1 synchronous parallel pread cap in bytes")
	timeoutMS := fs.Int64("timeout-ms", 0, "Tier-1 synchronous pread wall timeout in milliseconds")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pos := fs.Args()
	if len(pos) < 2 {
		return fmt.Errorf("usage: odr-hostd wake-readahead [--sync bytes] [--timeout-ms ms] <mem-path> <working-set-path> [max-bytes]")
	}
	maxBytes := vm.MaxWakeReadAheadBytes
	if len(pos) >= 3 {
		if n, err := strconv.ParseInt(pos[2], 10, 64); err == nil && n >= 0 {
			maxBytes = n
		}
	}
	if *syncBytes > 0 {
		return vm.RunWakeReadAheadSync(pos[0], pos[1], *syncBytes, maxBytes, time.Duration(*timeoutMS)*time.Millisecond)
	}
	return vm.RunWakeReadAhead(pos[0], pos[1], maxBytes)
}
