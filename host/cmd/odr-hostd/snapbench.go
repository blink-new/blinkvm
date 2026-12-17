package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/blink-new/blinkvm/host/internal/vm"
)

// cmdSnapBench is issue 519's proof: K VMs of one owner checkpoint at once (each after writing --write-mib), end, and
// wake at once, while another owner's disk latency is probed from inside that owner's VM cgroup (4 KiB direct reads at
// random places in its own disk), against the same probe with nothing else running. Rows: each checkpoint's pause,
// each wake until a command answers, and the neighbour's median and p99 read latency, idle and busy.
//
//	odr-hostd snapbench --golden /srv/golden/ci-2cpu --k 1,4 [--jailed]
func cmdSnapBench(args []string) error {
	fs := flag.NewFlagSet("snapbench", flag.ExitOnError)
	golden := fs.String("golden", "/srv/golden/ci-2cpu", "golden snapshot directory")
	local := fs.String("local", "/srv/local", "where unjailed checkpoints are written")
	work := fs.String("work", "/srv/vms", "clone work root")
	vcpus := fs.Int("vcpus", 2, "the golden's vCPUs")
	mem := fs.Int("mem", 4096, "the golden's memory in MiB")
	ks := fs.String("k", "1,4", "VMs that checkpoint and wake at once, per round")
	writeMiB := fs.Int("write-mib", 256, "what each VM writes before its checkpoint")
	idle := fs.Duration("idle", 10*time.Second, "the neighbour's probe with nothing else running")
	jailed := fs.Bool("jailed", false, "launch through the shared host's launcher, with the disk caps")
	label := fs.String("label", "", "a label for the rows")
	snapMiB := fs.Int64("snapshot-mib", 0, "the owner's snapshot budget in MiB/s each way (0: the default)")
	snapIOPS := fs.Int64("snapshot-iops", 0, "the owner's snapshot budget in operations a second each way (0: the default)")
	buffered := fs.Bool("buffered-window", false, "a windowed wake reads its drive through the host's page cache (shows the read-ahead direct reads close)")
	readAhead := fs.Bool("readahead", true, "jailed: check that a wake's window reads from disk no more than its guest asked for")
	guestRate := fs.Bool("guest-rate", true, "jailed: measure a woken guest's own disk rate in and after its window, flat out")
	profile := fs.Bool("disk-profile", true, "jailed: a guest's disk rates in a launched VM and in a woken one (direct reads)")
	driveLimit := fs.Bool("drive-limit", true, "jailed: the VMM holds the guest's cap on its drives (false: the cgroup alone, as before issue 519)")
	guestOps := fs.Int64("guest-ops", 0, "jailed: the guest's cap in operations a second, in the VMM and the cgroup (0: 3,000)")
	reservedCPUs := fs.String("reserved-cpus", "", "jailed: CPUs kept for the daemon, as the shared host's ReservedCPUs (\"0\")")
	outerMiB := fs.Int64("outer-mibps", 0, "jailed: the cgroup's byte limit each way with patch 0009, MiB/s (0: the guest's cap)")
	patterns := fs.String("load-patterns", "random,sequential", "neighbour-load: random, sequential, sequential-write")
	wdPause := fs.Duration("watchdog-pause", 0, "jailed: pause one VM in memory and one on disk this long while the rest runs, then read its systemd units (issue 549)")
	runBehind := fs.String("op-run-behind", "", "jailed: the VMM's ODR_OP_RUN_BEHIND in KiB (patch 0009; \"\": 128)")
	runAhead := fs.String("op-run-ahead", "", "jailed: the VMM's ODR_OP_RUN_AHEAD in KiB (patch 0009; \"\": 128)")
	opRuns := fs.String("op-runs", "", "jailed: the VMM's ODR_OP_RUNS, the runs its limiter keeps (patch 0009; \"\": its default)")
	loadWoken := fs.Bool("load-woken", false, "neighbour-load: the load VMs are woken, so their VMMs read and write with direct I/O")
	unlimited := fs.Bool("load-unlimited", false, "neighbour-load: one load VM whose VMM holds no limiter (the cgroup's cap only)")
	runCharge := fs.String("op-run-charge", "", "jailed: the VMM's ODR_OP_RUN_CHARGE (\"bytes\": the accounting before the stride fix)")
	load := fs.Bool("neighbour-load", false, "jailed: the neighbour's latency under 4 other owners' VMs at full random and sequential load")
	_ = fs.Parse(args)
	if *snapMiB > 0 {
		benchSnapshotIO.RBps, benchSnapshotIO.WBps = *snapMiB<<20, *snapMiB<<20
		benchSnapshotIO.RIOps, benchSnapshotIO.WIOps = 50000, 50000
	}
	if *snapIOPS > 0 {
		benchSnapshotIO.RIOps, benchSnapshotIO.WIOps = *snapIOPS, *snapIOPS
	}
	vm.WindowDirectReads = !*buffered
	vm.NoDriveLimit = !*driveLimit
	benchReservedCPUs = *reservedCPUs
	vm.OpRuns = *opRuns
	vm.OpRunBehind, vm.OpRunAhead = *runBehind, *runAhead
	vm.OpRunCharge = *runCharge
	benchOuterBps = *outerMiB << 20
	vm.BlockMetrics = *jailed
	if *guestOps > 0 {
		benchGuestOps = *guestOps
	}
	ctx := context.Background()
	g := &vm.Golden{Dir: *golden, VCPUs: *vcpus, MemMiB: *mem}
	var counts []int
	maxK := 0
	for _, s := range splitList(*ks) {
		k, err := strconv.Atoi(s)
		if err != nil || k < 1 {
			return fmt.Errorf("bad --k %q", s)
		}
		counts = append(counts, k)
		maxK = max(maxK, k)
	}
	bl, err := newBenchLauncher(*jailed, *work, g, maxK+1)
	if err != nil {
		return err
	}
	defer bl.close()
	_ = os.MkdirAll(*local, 0o750)
	row := func(m map[string]any) {
		m["jailed"], m["label"], m["direct_window"] = *jailed, *label, vm.WindowDirectReads
		m["drive_limit"], m["guest_ops"], m["op_runs"] = !vm.NoDriveLimit, benchGuestIO().RIOps, vm.OpRuns
		m["op_run_behind"], m["op_run_ahead"], m["op_run_charge"] = vm.OpRunBehind, vm.OpRunAhead, vm.OpRunCharge
		m["load_woken"], m["load_unlimited"] = *loadWoken, *unlimited
		b, _ := json.Marshal(m)
		fmt.Println(string(b))
	}
	// The neighbour: another owner's VM, whose disk the probe reads from inside its cgroup.
	nb, err := bl.restoreAs(ctx, benchNeighbour, "nb", maxK, false)
	if err != nil {
		return fmt.Errorf("neighbour: %w", err)
	}
	defer nb.Destroy()
	// The probe reads a file written full of data in the neighbour's own space: a sparse disk's holes are answered
	// without touching the device, so they measure nothing.
	probeFile, probeCgroup := filepath.Join(nb.Dir, "probe.data"), ""
	if nb.Jail != nil {
		probeFile, probeCgroup = nb.Jail.HostPath("probe.data"), nb.Jail.Cgroup
	}
	if err := writeProbeFile(probeFile, 512<<20); err != nil {
		return fmt.Errorf("probe file: %w", err)
	}
	lat, err := probe(ctx, probeFile, probeCgroup, *idle)
	if err != nil {
		return fmt.Errorf("probe: %w", err)
	}
	row(map[string]any{"metric": "neighbour_read_ms", "phase": "idle", "k": 0, "p50": pct(lat, 50), "p99": pct(lat, 99), "n": len(lat)})
	var wd *watchdogPause
	bl0 = bl
	if *jailed && *wdPause > 0 {
		if wd, err = startWatchdogPause(ctx, bl, *local); err != nil {
			return fmt.Errorf("watchdog pause: %w", err)
		}
		defer wd.close()
	}
	for _, k := range counts {
		ins := make([]*vm.Instance, k)
		for i := range ins {
			in, err := bl.restoreAs(ctx, benchOwner, fmt.Sprintf("sb-%d-%d", k, i), i, true)
			if err != nil {
				return err
			}
			ins[i] = in
			if err := execOK(in, fmt.Sprintf("dd if=/dev/urandom of=/home/runner/w bs=1M count=%d status=none", *writeMiB)); err != nil {
				return err
			}
		}
		// The probe runs through every checkpoint and every wake of the round.
		probeCtx, stop := context.WithCancel(ctx)
		busy := make(chan []float64, 1)
		go func() {
			l, _ := probe(probeCtx, probeFile, probeCgroup, time.Hour)
			busy <- l
		}()
		time.Sleep(500 * time.Millisecond)
		locals := make([]vm.Local, k)
		var wg sync.WaitGroup
		var mu sync.Mutex
		// Keyed by whether the VM ran raised: at most 2 raise at once on a host, so at 4 at once two run under the cap.
		pauses, wakes := map[bool][]float64{}, map[bool][]float64{}
		var firstErr error
		note := func(err error) {
			mu.Lock()
			if firstErr == nil {
				firstErr = err
			}
			mu.Unlock()
		}
		for i, in := range ins {
			wg.Add(1)
			go func(i int, in *vm.Instance) {
				defer wg.Done()
				l, err := in.Checkpoint(ctx, filepath.Join(*local, fmt.Sprintf("sb-%d-%d", k, i)), false)
				_ = in.Destroy()
				if err != nil {
					note(err)
					return
				}
				r := l.Steps["raised"] > 0
				mu.Lock()
				locals[i], pauses[r] = l, append(pauses[r], ms(l.Paused))
				mu.Unlock()
			}(i, in)
		}
		wg.Wait()
		for _, l := range locals {
			evictDir(l.Path())
		}
		for i, l := range locals {
			wg.Add(1)
			go func(i int, l vm.Local) {
				defer wg.Done()
				t := time.Now()
				w, err := bl.wakeAs(ctx, benchOwner, fmt.Sprintf("sb-%d-%d-w", k, i), i, l)
				if err == nil {
					err = execOK(w, "true")
					d := ms(time.Since(t))
					r := w.WindowRaised() > 0
					_ = w.Destroy()
					mu.Lock()
					wakes[r] = append(wakes[r], d)
					mu.Unlock()
				}
				if err != nil {
					note(err)
				}
				_ = l.Remove()
			}(i, l)
		}
		wg.Wait()
		stop()
		bl2 := <-busy
		if firstErr != nil {
			return firstErr
		}
		for _, set := range []struct {
			metric string
			by     map[bool][]float64
		}{{"checkpoint_paused_ms", pauses}, {"wake_to_command_ms", wakes}} {
			for _, r := range []bool{true, false} {
				v := set.by[r]
				if len(v) == 0 {
					continue
				}
				sort.Float64s(v)
				row(map[string]any{"metric": set.metric, "k": k, "raised": r, "p50": pct(v, 50), "max": v[len(v)-1], "n": len(v)})
			}
		}
		row(map[string]any{"metric": "neighbour_read_ms", "phase": "busy", "k": k, "p50": pct(bl2, 50), "p99": pct(bl2, 99), "n": len(bl2)})
	}
	if *jailed && *load {
		lo := loadOptions{woken: *loadWoken, unlimited: *unlimited, local: *local}
		if err := neighbourLoad(ctx, bl, nb, probeFile, probeCgroup, cpuSet(*reservedCPUs), splitList(*patterns), lo, row); err != nil {
			return fmt.Errorf("neighbour load: %w", err)
		}
	}
	if wd != nil {
		m, err := wd.finish(ctx, *wdPause)
		if err != nil {
			return fmt.Errorf("watchdog pause: %w", err)
		}
		row(m)
	}
	if *jailed && *readAhead {
		m, err := readAheadCheck(ctx, bl, *local)
		if err != nil {
			return fmt.Errorf("read-ahead check: %w", err)
		}
		row(m)
	}
	if *jailed && *guestRate {
		for _, kind := range []string{"bytes", "ops"} {
			m, err := guestRateCheck(ctx, bl, *local, kind)
			if err != nil {
				return fmt.Errorf("guest rate (%s): %w", kind, err)
			}
			row(m)
		}
	}
	if *jailed && *profile {
		for _, woken := range []bool{false, true} {
			m, err := diskProfile(ctx, bl, *local, woken)
			if err != nil {
				return fmt.Errorf("disk profile: %w", err)
			}
			row(m)
		}
	}
	return nil
}

// checkpointed launches a VM of owner, runs prep in it, checkpoints it and ends it, and evicts the checkpoint from the
// host's page cache: a wake then reads it from disk.
func checkpointed(ctx context.Context, bl *benchLauncher, local, id, prep string) (vm.Local, error) {
	return checkpointedAs(ctx, bl, local, benchOwner, id, prep)
}

// checkpointedAs is checkpointed for a given team.
func checkpointedAs(ctx context.Context, bl *benchLauncher, local, team, id, prep string) (vm.Local, error) {
	in, err := bl.restoreAs(ctx, team, id, 0, true)
	if err != nil {
		return vm.Local{}, err
	}
	if err := execOK(in, prep); err != nil {
		_ = in.Destroy()
		return vm.Local{}, err
	}
	l, err := in.Checkpoint(ctx, filepath.Join(local, id), false)
	_ = in.Destroy()
	if err != nil {
		return vm.Local{}, err
	}
	evictDir(l.Path())
	return l, nil
}

// ioCount is a cgroup's disk counters (io.stat, every device).
type ioCount struct {
	at                         time.Time
	rbytes, wbytes, rios, wios int64
}

func readIOStat(cgroup string) ioCount {
	c := ioCount{at: time.Now()}
	b, _ := os.ReadFile(filepath.Join(cgroup, "io.stat"))
	for _, f := range strings.Fields(string(b)) {
		k, v, ok := strings.Cut(f, "=")
		if !ok {
			continue
		}
		n, _ := strconv.ParseInt(v, 10, 64)
		switch k {
		case "rbytes":
			c.rbytes += n
		case "wbytes":
			c.wbytes += n
		case "rios":
			c.rios += n
		case "wios":
			c.wios += n
		}
	}
	return c
}

// guestRateCheck is principle 1 measured where the guest's requests arrive: a woken guest whose first command does disk
// I/O flat out for 2 s (1 MiB direct writes for "bytes", 4 KiB direct reads one after another for "ops") stays within
// its cap in its raised window (which ends after 1 s on the daemon's clock, the command still running) and after it.
// The VMM's own block counters are read every 500 ms: what the guest asked, without the VMM's page-ins.
func guestRateCheck(ctx context.Context, bl *benchLauncher, local, kind string) (map[string]any, error) {
	id := "rate-" + kind
	l, err := checkpointed(ctx, bl, local, id, "dd if=/dev/urandom of=/home/runner/r bs=1M count=64 conv=fsync status=none")
	if err != nil {
		return nil, err
	}
	defer l.Remove()
	w, err := bl.wakeAs(ctx, benchOwner, id+"-w", 0, l)
	if err != nil {
		return nil, err
	}
	defer w.Destroy()
	cmd := "timeout 2 dd if=/dev/zero of=/home/runner/wx bs=1M count=4000 oflag=direct status=none; true"
	if kind == "ops" {
		cmd = "timeout 2 dd if=/home/runner/r of=/dev/null bs=4k iflag=direct status=none; true"
	}
	type sample struct {
		at time.Time
		c  vm.BlockCounters
	}
	var samples []sample
	stop, done := make(chan struct{}), make(chan struct{})
	_, _ = w.BlockCounters(ctx)
	start := time.Now()
	go func() {
		defer close(done)
		t := time.NewTicker(500 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				if c, err := w.BlockCounters(ctx); err == nil {
					samples = append(samples, sample{time.Now(), c})
				}
			}
		}
	}()
	err = execOK(w, cmd)
	close(stop)
	<-done
	if err != nil {
		return nil, err
	}
	window := w.WindowRaised()
	m := map[string]any{"metric": "guest_rate_" + kind, "window_raised_ms": ms(window), "cap_mibps": float64(benchGuestIO().RBps) / (1 << 20),
		"cap_ops": benchGuestIO().RIOps}
	prev := start
	var inMiB, inOps, outMiB, outOps float64
	for _, x := range samples {
		dt := x.at.Sub(prev).Seconds()
		mib := float64(x.c.ReadBytes+x.c.WriteBytes) / (1 << 20) / dt
		ops := float64(x.c.ReadCount+x.c.WriteCount) / dt
		if x.at.Sub(start) <= window {
			inMiB, inOps = max(inMiB, mib), max(inOps, ops)
		} else {
			outMiB, outOps = max(outMiB, mib), max(outOps, ops)
		}
		prev = x.at
	}
	m["window_max_mibps"], m["window_max_ops"], m["after_max_mibps"], m["after_max_ops"] = inMiB, inOps, outMiB, outOps
	return m, nil
}

// guestTools puts an I/O helper in the guest: rio.py r|w <file> <seconds> [<first block> <blocks>] does 4 KiB O_DIRECT
// requests at random places (of the file, or of the given blocks), one at a time, and prints how many; sr|sw do them
// forward in a stride of 33 blocks (132 KiB, a window's far edge past the last), from a random start, wrapping.
const guestTools = `command -v python3 >/dev/null && cat > /tmp/rio.py <<'PY'
import os, mmap, random, sys, time
mode, path, secs = sys.argv[1], sys.argv[2], float(sys.argv[3])
fd = os.open(path, os.O_DIRECT | (os.O_RDONLY if mode in ("r", "sr") else os.O_WRONLY))
n = os.lseek(fd, 0, os.SEEK_END) // 4096
base = 0
if len(sys.argv) > 5:
    base, n = int(sys.argv[4]), int(sys.argv[5])
buf = mmap.mmap(-1, 4096)
op = os.preadv if mode in ("r", "sr") else os.pwritev
end, c = time.time() + secs, 0
at = random.randrange(n)
while time.time() < end:
    if mode in ("sr", "sw"):
        at = (at + 33) % n
        op(fd, [buf], (base + at) * 4096)
    else:
        op(fd, [buf], (base + random.randrange(n)) * 4096)
    c += 1
print(c)
PY
test -f /tmp/rio.py`

// stepCounters is one timed guest command: its seconds, what the guest asked of its drive (the VMM's counters), and
// what reached the disk on the host (the VM's cgroup).
func stepCounters(ctx context.Context, in *vm.Instance, cmd string) (map[string]any, error) {
	_, _ = in.BlockCounters(ctx)
	h0 := readIOStat(in.Jail.Cgroup)
	t := time.Now()
	if err := execOK(in, cmd); err != nil {
		return nil, err
	}
	d := time.Since(t).Seconds()
	g, err := in.BlockCounters(ctx)
	if err != nil {
		return nil, err
	}
	h1 := readIOStat(in.Jail.Cgroup)
	gb, gn := g.ReadBytes+g.WriteBytes, g.ReadCount+g.WriteCount
	hb, hn := h1.rbytes+h1.wbytes-h0.rbytes-h0.wbytes, h1.rios+h1.wios-h0.rios-h0.wios
	m := map[string]any{"s": d, "guest_mibps": float64(gb) / (1 << 20) / d, "guest_ops": float64(gn) / d,
		"throttled": g.Throttled, "host_mibps": float64(hb) / (1 << 20) / d, "host_ops": float64(hn) / d}
	if gn > 0 {
		m["guest_req_kib"] = float64(gb) / float64(gn) / 1024
	}
	if hn > 0 {
		m["host_req_kib"] = float64(hb) / float64(hn) / 1024
	}
	return m, nil
}

// diskProfile is a guest's disk as its sandbox sees it, in a launched VM or a woken one (after its window, host reads
// direct unless --buffered-window): sequential 1 MiB O_DIRECT writes, a first and a repeated sequential read of the
// same file (O_DIRECT in the guest, so only the host's cache can differ), and 4 KiB O_DIRECT reads and writes at random
// places, 4 at a time, for 3 s each. Each step reports the guest's rate and request size from the VMM's counters, and
// the host's from the VM's cgroup.
func diskProfile(ctx context.Context, bl *benchLauncher, local string, woken bool) (map[string]any, error) {
	var in *vm.Instance
	var err error
	if woken {
		l, cerr := checkpointed(ctx, bl, local, "prof", "true")
		if cerr != nil {
			return nil, cerr
		}
		defer l.Remove()
		in, err = bl.wakeAs(ctx, benchOwner, "prof-w", 0, l)
		if err == nil {
			err = execOK(in, "true") // its window ends here
		}
	} else {
		in, err = bl.restoreAs(ctx, benchOwner, "prof-l", 0, false)
	}
	if err != nil {
		return nil, err
	}
	defer in.Destroy()
	m := map[string]any{"metric": "guest_disk_profile", "woken": woken, "window_raised_ms": ms(in.WindowRaised())}
	if err := execOK(in, guestTools); err != nil {
		m["random"] = "no python3 in the guest"
	}
	const mib = 128
	steps := []struct{ name, cmd string }{
		{"seq_write", fmt.Sprintf("dd if=/dev/zero of=/home/runner/p bs=1M count=%d oflag=direct status=none", mib)},
		// The same blocks written again: a first write's extra host bytes (allocation, the host's journal, a shared
		// extent's copy) are gone here, what remains is the guest's own.
		{"seq_rewrite", fmt.Sprintf("dd if=/dev/zero of=/home/runner/p bs=1M count=%d oflag=direct conv=notrunc status=none", mib)},
		{"seq_read", "dd if=/home/runner/p of=/dev/null bs=1M iflag=direct status=none"},
		{"seq_reread", "dd if=/home/runner/p of=/dev/null bs=1M iflag=direct status=none"},
	}
	streams := func(n int, write bool) string {
		per := mib / n
		cmd := "for i in $(seq 0 %d); do dd if=/home/runner/p of=/dev/null bs=1M count=%d skip=$((i*%d)) iflag=direct status=none & done; wait"
		if write {
			cmd = "for i in $(seq 0 %d); do dd if=/dev/zero of=/home/runner/p bs=1M count=%d seek=$((i*%d)) oflag=direct conv=notrunc status=none & done; wait"
		}
		return fmt.Sprintf(cmd, n-1, per, per)
	}
	steps = append(steps,
		struct{ name, cmd string }{"streams8_read", streams(8, false)},
		struct{ name, cmd string }{"streams8_write", streams(8, true)},
		struct{ name, cmd string }{"streams16_read", streams(16, false)},
		struct{ name, cmd string }{"streams32_read", streams(32, false)})
	if m["random"] == nil {
		steps = append(steps,
			// Inside the 128 MiB a stream just passed over: requests near each other's windows can ride as runs.
			struct{ name, cmd string }{"rand_read", "for i in 1 2 3 4; do python3 /tmp/rio.py r /home/runner/p 3 & done; wait"},
			// Across the whole disk (the raw device, read only).
			struct{ name, cmd string }{"rand_read_disk", "for i in 1 2 3 4; do sudo -n python3 /tmp/rio.py r /dev/vda 3 & done; wait"},
			struct{ name, cmd string }{"rand_write", "for i in 1 2 3 4; do python3 /tmp/rio.py w /home/runner/p 3 & done; wait"})
	}
	for _, st := range steps {
		r, err := stepCounters(ctx, in, st.cmd)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", st.name, err)
		}
		m[st.name] = r
	}
	return m, nil
}

// loadOptions say how neighbourLoad's VMs are made: woken (direct reads and writes), and one VM alone whose VMM holds no
// limiter (unlimited, the cgroup's cap only); checkpoints for the wakes go under local.
type loadOptions struct {
	woken, unlimited bool
	local            string
}

// neighbourLoad is the neighbour's latency while 4 VMs of 4 other owners drive their disks flat out, first with 4 KiB
// O_DIRECT requests at random places (4 readers and 2 writers in each guest), then sequentially (1 MiB O_DIRECT reads
// and writes, which reach the VMM as the guest's requests), for 10 s each.
func neighbourLoad(ctx context.Context, bl *benchLauncher, nb *vm.Instance, probeFile, probeCgroup string, reserved map[int]bool,
	patterns []string, loadOpts loadOptions, row func(map[string]any)) error {
	// The neighbour's own sequential reads run beside its probe: its rate must hold too.
	if err := execOK(nb, "dd if=/dev/urandom of=/home/runner/n bs=1M count=64 conv=fsync status=none"); err != nil {
		return err
	}
	var vms []*vm.Instance
	defer func() {
		for _, in := range vms {
			_ = in.Destroy()
		}
	}()
	n := 4
	if loadOpts.unlimited {
		n = 1
	}
	for i := 0; i < n; i++ {
		var in *vm.Instance
		var err error
		team, id := benchOther(i), fmt.Sprintf("load-%d", i)
		vm.NoDriveLimit = loadOpts.unlimited // only this VM's VMM holds no limiter, as one a guest broke into
		if loadOpts.woken {
			// Woken, so its VMM reads its drive with direct I/O as well as writing it: every request reaches the disk.
			var l vm.Local
			if l, err = checkpointedAs(ctx, bl, loadOpts.local, team, id, "true"); err == nil {
				in, err = bl.wakeAs(ctx, team, id+"-w", i+1, l)
				if err == nil {
					err = execOK(in, "true") // its window ends here
				}
				defer l.Remove()
			}
		} else {
			in, err = bl.restoreAs(ctx, team, id, i+1, false)
		}
		vm.NoDriveLimit = false
		if err != nil {
			return err
		}
		vms = append(vms, in)
		if err := execOK(in, "dd if=/dev/urandom of=/home/runner/f bs=1M count=128 conv=fsync status=none"); err != nil {
			return err
		}
		if err := execOK(in, guestTools); err != nil {
			return fmt.Errorf("the load needs python3 in the guest: %w", err)
		}
	}
	all := []struct{ name, cmd string }{
		{"random", "for i in 1 2 3 4; do python3 /tmp/rio.py r /home/runner/f 10 & done; " +
			"for i in 1 2; do python3 /tmp/rio.py w /home/runner/f 10 & done; wait"},
		{"sequential", "(timeout 10 sh -c 'while :; do dd if=/home/runner/f of=/dev/null bs=1M iflag=direct status=none; done' &) ; " +
			"timeout 10 dd if=/dev/zero of=/home/runner/g bs=1M count=100000 oflag=direct status=none; sleep 0.2; true"},
		{"sequential-write", "timeout 10 dd if=/dev/zero of=/home/runner/g bs=1M count=100000 oflag=direct status=none; true"},
		// 4 KiB requests at random inside 8 regions of 128 KiB, 16 MiB apart, one process each: every request lands in
		// the window of a run the limiter tracks, so it is charged by bytes, not as an operation.
		{"window-write", "for i in 0 1 2 3 4 5 6 7; do python3 /tmp/rio.py w /home/runner/f 10 $((i*4096)) 32 & done; wait"},
		{"window-read", "for i in 0 1 2 3 4 5 6 7; do python3 /tmp/rio.py r /home/runner/f 10 $((i*4096)) 32 & done; wait"},
		// 4 KiB requests stepping forward 132 KiB at a time, 8 streams each: reads across the whole disk, writes across
		// the 128 MiB file.
		{"stride-read", "for i in 0 1 2 3 4 5 6 7; do sudo -n python3 /tmp/rio.py sr /dev/vda 10 & done; wait"},
		{"stride-write", "for i in 0 1 2 3 4 5 6 7; do python3 /tmp/rio.py sw /home/runner/f 10 & done; wait"},
		// 4 KiB writes at random places, 8 at a time.
		{"random-write", "for i in 0 1 2 3 4 5 6 7; do python3 /tmp/rio.py w /home/runner/f 10 & done; wait"},
	}
	var loads []struct{ name, cmd string }
	for _, l := range all {
		for _, p := range patterns {
			if l.name == p {
				loads = append(loads, l)
			}
		}
	}
	for _, ld := range loads {
		for _, in := range vms {
			_, _ = in.BlockCounters(ctx)
		}
		probeCtx, stop := context.WithCancel(ctx)
		lat := make(chan []float64, 1)
		go func() {
			l, _ := probe(probeCtx, probeFile, probeCgroup, time.Hour)
			lat <- l
		}()
		time.Sleep(300 * time.Millisecond)
		_, _ = nb.BlockCounters(ctx)
		cpu0 := make([]cpuStat, len(vms))
		for i, in := range vms {
			cpu0[i] = readCPUStat(in.Jail.Cgroup)
		}
		t := time.Now()
		var wg sync.WaitGroup
		errs := make([]error, len(vms))
		var nbErr error
		wg.Add(1)
		go func() {
			defer wg.Done()
			nbErr = execOK(nb, "timeout 8 sh -c 'while :; do dd if=/home/runner/n of=/dev/null bs=1M iflag=direct status=none; done'; true")
		}()
		// Where the loaded VMs' VMM threads run, sampled through the load.
		onReserved, samples := 0, 0
		sampling := make(chan struct{})
		go func() {
			for {
				select {
				case <-sampling:
					return
				case <-time.After(100 * time.Millisecond):
				}
				for _, in := range vms {
					for _, c := range threadCPUs(in.Proc.Cmd.Process.Pid) {
						samples++
						if reserved[c] {
							onReserved++
						}
					}
				}
			}
		}()
		for i, in := range vms {
			wg.Add(1)
			go func(i int, in *vm.Instance) {
				defer wg.Done()
				errs[i] = execOK(in, ld.cmd)
			}(i, in)
		}
		wg.Wait()
		close(sampling)
		d := time.Since(t).Seconds()
		stop()
		l := <-lat
		if nbErr != nil {
			return fmt.Errorf("the neighbour's reads: %w", nbErr)
		}
		nc, _ := nb.BlockCounters(ctx)
		var cpuPct, limitPct float64
		var throttled int64
		for i, in := range vms {
			c := readCPUStat(in.Jail.Cgroup)
			cpuPct = max(cpuPct, float64(c.usage-cpu0[i].usage)/1e4/d) // % of one CPU
			limitPct = c.limitPct
			throttled += c.throttled - cpu0[i].throttled
		}
		for _, err := range errs {
			if err != nil {
				return fmt.Errorf("%s load: %w", ld.name, err)
			}
		}
		var gb, gn int64
		for _, in := range vms {
			c, _ := in.BlockCounters(ctx)
			gb, gn = gb+c.ReadBytes+c.WriteBytes, gn+c.ReadCount+c.WriteCount
		}
		row(map[string]any{"metric": "neighbour_read_ms", "phase": "load-" + ld.name, "k": len(vms), "p50": pct(l, 50),
			"p99": pct(l, 99), "n": len(l), "load_guest_mibps": float64(gb) / (1 << 20) / d, "load_guest_ops": float64(gn) / d,
			"neighbour_seq_mibps": float64(nc.ReadBytes) / (1 << 20) / 8, "load_vm_max_cpu_pct": cpuPct, "cpu_limit_pct": limitPct,
			"load_throttled_periods": throttled, "vmm_thread_samples": samples, "on_reserved_cpu": onReserved})
	}
	return nil
}

// readAheadCheck is issue 519's read-ahead condition: in a wake's raised window, what the VM's drive really reads
// from disk stays within 1.1 times what its guest asked for. The guest's first command reads 4 consecutive 4 KiB
// blocks at random places of a file on its disk with O_DIRECT (so its own page cache adds nothing), for 0.7 s: a
// pattern that makes the host's read-ahead read several times that. Every byte the host read for the drive beyond the
// direct reads lands in its page cache, cold at the wake, so the drive file's resident pages bound the excess.
func readAheadCheck(ctx context.Context, bl *benchLauncher, local string) (map[string]any, error) {
	in, err := bl.restoreAs(ctx, benchOwner, "ra-0", 0, true)
	if err != nil {
		return nil, err
	}
	if err := execOK(in, "dd if=/dev/urandom of=/home/runner/r bs=1M count=64 conv=fsync status=none"); err != nil {
		_ = in.Destroy()
		return nil, err
	}
	l, err := in.Checkpoint(ctx, filepath.Join(local, "ra-0"), false)
	_ = in.Destroy()
	if err != nil {
		return nil, err
	}
	defer l.Remove()
	evictDir(l.Path())
	w, err := bl.wakeAs(ctx, benchOwner, "ra-0-w", 0, l)
	if err != nil {
		return nil, err
	}
	defer w.Destroy()
	before, _ := w.Jail.Stats()
	out := execOut(w, `bash -c 'e=$(( $(date +%s%N) + 700000000 )); n=0; while [ $(date +%s%N) -lt $e ]; do `+
		`dd if=/home/runner/r of=/dev/null bs=4k count=4 skip=$(( (RANDOM*32768+RANDOM) % 16380 )) iflag=direct status=none || exit 1; `+
		`n=$((n+1)); done; echo $n'`)
	after, _ := w.Jail.Stats()
	n, err := strconv.Atoi(strings.TrimSpace(out))
	if err != nil || n == 0 {
		return nil, fmt.Errorf("the guest's reads: %q", out)
	}
	resident, err := residentBytes(w.Jail.HostPath("rootfs.ext4"))
	if err != nil {
		return nil, err
	}
	asked := int64(n) * 4 * 4096
	return map[string]any{"metric": "window_read_ratio", "ratio": float64(asked+resident) / float64(asked),
		"asked_mib": float64(asked) / (1 << 20), "readahead_mib": float64(resident) / (1 << 20),
		"cgroup_read_mib": float64(after.IORead-before.IORead) / (1 << 20), "reads": n * 4,
		"window_raised_ms": ms(w.WindowRaised())}, nil
}

// residentBytes is how much of a file is in the host's page cache.
func residentBytes(path string) (int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Size() == 0 {
		return 0, err
	}
	b, err := unix.Mmap(int(f.Fd()), 0, int(st.Size()), unix.PROT_READ, unix.MAP_SHARED)
	if err != nil {
		return 0, err
	}
	defer unix.Munmap(b)
	page := int64(os.Getpagesize())
	vec := make([]byte, (st.Size()+page-1)/page)
	if _, _, e := unix.Syscall(unix.SYS_MINCORE, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)),
		uintptr(unsafe.Pointer(&vec[0]))); e != 0 {
		return 0, e
	}
	var n int64
	for _, v := range vec {
		n += int64(v & 1)
	}
	return n * page, nil
}

// probe reads 4 KiB at random places of file with O_DIRECT, one at a time, for d (or until ctx ends), from a child
// process inside cgroup ("": the daemon's own), and returns each read's milliseconds, sorted.
func probe(ctx context.Context, file, cgroup string, d time.Duration) ([]float64, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, self, "ioprobe", "--file", file, "--for", d.String())
	if cgroup != "" {
		cg, err := os.Open(cgroup)
		if err != nil {
			return nil, err
		}
		defer cg.Close()
		cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cg.Fd())}
	}
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	out, err := cmd.Output()
	if len(out) == 0 && err != nil {
		return nil, err
	}
	var lat []float64
	if err := json.Unmarshal(out, &lat); err != nil {
		return nil, fmt.Errorf("ioprobe: %w: %s", err, out)
	}
	sort.Float64s(lat)
	return lat, nil
}

// cmdIOProbe is probe's child: it reads until --for ends or it is interrupted, then prints the latencies as JSON.
func cmdIOProbe(args []string) error {
	fs := flag.NewFlagSet("ioprobe", flag.ExitOnError)
	file := fs.String("file", "", "the file to read")
	d := fs.Duration("for", 10*time.Second, "how long")
	_ = fs.Parse(args)
	fd, err := unix.Open(*file, unix.O_RDONLY|unix.O_DIRECT|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	blocks := st.Size / 4096
	if blocks < 1 {
		return fmt.Errorf("%s is empty", *file)
	}
	buf, err := unix.Mmap(-1, 0, 4096, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	if err != nil {
		return err
	}
	stopped := make(chan os.Signal, 1)
	signalNotify(stopped)
	var lat []float64
	end := time.Now().Add(*d)
	for time.Now().Before(end) {
		select {
		case <-stopped:
			end = time.Now()
			continue
		default:
		}
		t := time.Now()
		if _, err := unix.Pread(fd, buf, rand.Int63n(blocks)*4096); err != nil {
			return err
		}
		lat = append(lat, ms(time.Since(t)))
	}
	b, _ := json.Marshal(lat)
	fmt.Println(string(b))
	return nil
}

func signalNotify(c chan os.Signal) { signal.Notify(c, os.Interrupt) }

// writeProbeFile writes size bytes of random data to path, flushes them to disk and drops them from the page cache.
func writeProbeFile(path string, size int64) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	buf := make([]byte, 1<<20)
	for n := int64(0); n < size; n += int64(len(buf)) {
		rand.Read(buf)
		if _, err := f.Write(buf); err != nil {
			return err
		}
	}
	if err := f.Sync(); err != nil {
		return err
	}
	return unix.Fadvise(int(f.Fd()), 0, size, unix.FADV_DONTNEED)
}

func splitList(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// cpuStat is a cgroup's CPU time (microseconds), its throttled periods, and its limit in % of one CPU.
type cpuStat struct {
	usage, throttled int64
	limitPct         float64
}

func readCPUStat(cgroup string) cpuStat {
	var c cpuStat
	b, _ := os.ReadFile(filepath.Join(cgroup, "cpu.stat"))
	f := strings.Fields(string(b))
	for i := 0; i+1 < len(f); i += 2 {
		n, _ := strconv.ParseInt(f[i+1], 10, 64)
		switch f[i] {
		case "usage_usec":
			c.usage = n
		case "nr_throttled":
			c.throttled = n
		}
	}
	if b, err := os.ReadFile(filepath.Join(cgroup, "cpu.max")); err == nil {
		var q, p float64
		if n, _ := fmt.Sscanf(string(b), "%g %g", &q, &p); n == 2 && p > 0 {
			c.limitPct = q / p * 100
		}
	}
	return c
}

// threadCPUs are the CPUs a process's threads last ran on (/proc/<pid>/task/<tid>/stat, field 39).
func threadCPUs(pid int) []int {
	tasks, _ := os.ReadDir(fmt.Sprintf("/proc/%d/task", pid))
	var out []int
	for _, t := range tasks {
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/task/%s/stat", pid, t.Name()))
		if err != nil {
			continue
		}
		s := string(b)
		i := strings.LastIndexByte(s, ')')
		if i < 0 {
			continue
		}
		f := strings.Fields(s[i+1:])
		if len(f) > 36 {
			if c, err := strconv.Atoi(f[36]); err == nil {
				out = append(out, c)
			}
		}
	}
	return out
}

// cpuSet reads a CPU list ("0", "0-1,4") into a set.
func cpuSet(list string) map[int]bool {
	out := map[int]bool{}
	for _, part := range splitList(list) {
		lo, hi, ok := strings.Cut(part, "-")
		a, _ := strconv.Atoi(lo)
		b := a
		if ok {
			b, _ = strconv.Atoi(hi)
		}
		for c := a; c <= b; c++ {
			out[c] = true
		}
	}
	return out
}

// bl0 is the bench's launcher, for the watchdog check's wake.
var bl0 *benchLauncher

// watchdogPause is issue 549's check: a VM paused in memory and one checkpointed to disk, each for longer than
// systemd's 3-minute service watchdog, then resumed or woken, and their systemd units read.
type watchdogPause struct {
	paused *vm.Instance
	ck     vm.Local
	at     time.Time
	woken  *vm.Instance
}

func startWatchdogPause(ctx context.Context, bl *benchLauncher, local string) (*watchdogPause, error) {
	a, err := bl.restoreAs(ctx, "wd", "wd-mem", 0, false)
	if err != nil {
		return nil, err
	}
	b, err := bl.restoreAs(ctx, "wd", "wd-disk", 0, true)
	if err != nil {
		_ = a.Destroy()
		return nil, err
	}
	time.Sleep(10 * time.Second) // the units are up and pinging their watchdogs
	w := &watchdogPause{paused: a}
	if err := a.Pause(ctx); err != nil {
		w.close()
		_ = b.Destroy()
		return nil, err
	}
	w.ck, err = b.Checkpoint(ctx, filepath.Join(local, "wd-disk"), false)
	_ = b.Destroy()
	if err != nil {
		w.close()
		return nil, err
	}
	w.at = time.Now()
	return w, nil
}

// finish waits until both have been away d, brings them back, gives systemd 15 s to notice, and reads the units.
func (w *watchdogPause) finish(ctx context.Context, d time.Duration) (map[string]any, error) {
	time.Sleep(time.Until(w.at.Add(d)))
	if err := w.paused.Resume(ctx); err != nil {
		return nil, err
	}
	var err error
	if w.woken, err = bl0.wakeAs(ctx, "wd", "wd-disk-w", 0, w.ck); err != nil {
		return nil, err
	}
	time.Sleep(15 * time.Second)
	const units = "sudo -n systemctl show -p Id -p NRestarts -p ActiveState systemd-journald systemd-udevd systemd-logind 2>&1 | paste -sd' '; " +
		"sudo -n journalctl -b --no-pager 2>/dev/null | grep -i 'watchdog timeout' | tail -5"
	return map[string]any{"metric": "watchdog_pause", "away_s": d.Seconds(),
		"in_memory": strings.TrimSpace(execOut(w.paused, units)), "on_disk": strings.TrimSpace(execOut(w.woken, units))}, nil
}

func (w *watchdogPause) close() {
	if w.paused != nil {
		_ = w.paused.Destroy()
	}
	if w.woken != nil {
		_ = w.woken.Destroy()
	}
	if w.ck.Dir != "" {
		_ = w.ck.Remove()
	}
}
