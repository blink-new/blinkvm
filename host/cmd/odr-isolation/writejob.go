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
	"sync"
	"time"

	"github.com/blink-new/blinkvm/host/internal/jail"
	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

// The write-heavy job case: an ordinary job that writes many GiB (a large checkout or build) in a VM at full size on a
// shared host, each run in a fresh VM as the hosted service runs jobs. The guest fills its own page cache until all of
// its memory is touched while the host caches the same writes again inside the VM's limit. The job must never kill
// its VM and should run about as fast as on its own machine (--own: the same job on the host, in a cgroup of the VM's
// size, on a gp3 volume).

// writeScripts are the jobs, each writing gib GiB under dir and syncing: one large file, or a build tree of 1 MiB files.
var writeScripts = map[string]string{
	// none: no job, for timing launches alone (a refill burst with --parallel).
	"none": `: %[1]s %[2]d; true`,
	// read: the clone's first reads, every file of its image under /usr read cold (the directory and size are unused).
	"read": `: %[1]s %[2]d; sudo -n sh -c 'echo 3 > /proc/sys/vm/drop_caches' && tar -cf - /usr 2>/dev/null | wc -c >/dev/null`,
	"dd":   `dd if=/dev/zero of=%[1]s/big bs=1M count=$((%[2]d*1024)) conv=fsync status=none`,
	"files": `python3 -c "
import os, sys
d, n = sys.argv[1], int(sys.argv[2]) * 1024
buf = os.urandom(1 << 20)
for i in range(n):
    sub = os.path.join(d, 'obj', str(i // 256))
    if i %% 256 == 0: os.makedirs(sub, exist_ok=True)
    with open(os.path.join(sub, '%%d.o' %% i), 'wb') as f: f.write(buf[i %% 4096:] + buf[:i %% 4096])
" %[1]s %[2]d && sync`,
}

func cmdWriteJob(args []string) error {
	fs := flag.NewFlagSet("write-job", flag.ExitOnError)
	golden := fs.String("golden", "/srv/golden/8g", "golden snapshot directory (the VM's size)")
	vmm := fs.String("vmm", "/srv/bin/firecracker", "VMM binary")
	memMiB := fs.Int("mem", 8192, "the VM's memory, as its size gives it")
	maxMiB := fs.Int("max-headroom-mib", 1024, "memory.max above the guest's memory")
	highMiB := fs.Int("high-headroom-mib", 384, "memory.high above the guest's memory (-1: none)")
	directIO := fs.String("direct-io", "", "ODR_DIRECT_IO for a VMM with engine/vmm patch 0007: 1 (aligned reads and writes), writes, off (buffered); empty: the shared host's default, writes")
	dirtyMiB := fs.Int64("dirty-mib", jail.DefaultDirtyBytes>>20, "host cap on dirty page cache")
	gib := fs.Int("gib", 20, "GiB the job writes")
	kind := fs.String("kind", "dd", "dd (one file) or files (a build tree of 1 MiB files)")
	runs := fs.Int("runs", 10, "runs, each in a fresh VM")
	parallel := fs.Int("parallel", 1, "VMs launched at once in each run, each running the job (many clones starting together)")
	own := fs.String("own", "", "run the job on the host under this directory instead (its own machine: a cgroup of the VM's size)")
	_ = fs.Parse(args)
	script, ok := writeScripts[*kind]
	if !ok {
		return fmt.Errorf("unknown kind %q", *kind)
	}
	label, date := hostLabel(), time.Now().UTC().Format("2006-01-02")
	s := &suite{mode: fmt.Sprintf("a job writing %d GiB (%s), %d runs", *gib, *kind, *runs)}
	row := func(mode string, v float64, extra map[string]any) {
		m := map[string]any{"metric": "isolation.write_job_time", "unit": "s", "host": label, "date": date, "source": "bench/isolation",
			"mode": mode, "value": round(v), "n": 1}
		for k, x := range extra {
			m[k] = x
		}
		b, _ := json.Marshal(m)
		fmt.Println(string(b))
	}
	if *own != "" {
		for i := 0; i < *runs; i++ {
			dir := filepath.Join(*own, fmt.Sprintf("job-%d", i))
			_ = os.RemoveAll(dir)
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return err
			}
			_ = os.WriteFile("/proc/sys/vm/drop_caches", []byte("3"), 0)
			t0 := time.Now()
			cmd := exec.Command("systemd-run", "--scope", "-q", "-p", fmt.Sprintf("MemoryMax=%dM", *memMiB), "-p", "MemorySwapMax=0",
				"bash", "-c", fmt.Sprintf(script, dir, *gib))
			out, err := cmd.CombinedOutput()
			took := time.Since(t0)
			s.add(fmt.Sprintf("run %d on its own machine finishes", i+1), err == nil, "%.0f s, %.0f MB/s %s", took.Seconds(),
				float64(*gib<<30)/took.Seconds()/1e6, strings.TrimSpace(string(out)))
			row(fmt.Sprintf("its own machine (%d MiB cgroup, gp3), %s", *memMiB, *kind), took.Seconds(), nil)
			_ = os.RemoveAll(dir)
		}
		return s.report(label)
	}
	up, err := netslot.Uplink()
	if err != nil {
		return err
	}
	data := filepath.Dir(filepath.Dir(*golden))
	d, err := newDaemonLauncher(vm.SharedConfig{Jails: jail.Config{VMM: *vmm, Root: filepath.Join(data, "jail")}, Uplink: up,
		MemHeadroomMiB: *maxMiB, MemHighMiB: *highMiB, DirtyBytes: *dirtyMiB << 20, DirectIO: *directIO, DirectIOStats: true}, data, *memMiB)
	if err != nil {
		return err
	}
	defer d.h.Close()
	g := &vm.Golden{Dir: *golden, MemMiB: *memMiB}
	kills := 0
	var mu sync.Mutex
	// one runs the job in one fresh VM: run i, clone k of --parallel.
	one := func(i, k int) {
		l0 := time.Now()
		in, _, err := d.launch(context.Background(), fmt.Sprintf("write-%d-%d", i, k), accountA, g, filepath.Join(data, "vms"))
		launched := time.Since(l0)
		if err != nil {
			mu.Lock()
			s.add(fmt.Sprintf("run %d clone %d launches", i+1, k+1), false, "%v", err)
			mu.Unlock()
			return
		}
		job := fmt.Sprintf(script, "/work", *gib)
		start := `sudo -n mkdir -p /work && sudo -n chown $(id -u) /work && setsid bash -c '` + strings.ReplaceAll(job, `'`, `'\''`) +
			`; echo $? > /work/rc' >/dev/null 2>&1 < /dev/null & echo started`
		t0 := time.Now()
		ev, err := in.Exec(start)
		finished, rc := false, ""
		if err == nil && strings.Contains(ev.Detail, "started") {
		poll:
			for {
				select {
				case <-in.Proc.Exited():
					break poll
				case <-time.After(2 * time.Second):
				}
				ev, err := in.Exec("cat /work/rc 2>/dev/null")
				if err == nil && strings.TrimSpace(ev.Detail) != "" {
					finished, rc = true, strings.TrimSpace(ev.Detail)
					break
				}
				if time.Since(t0) > 30*time.Minute {
					break
				}
			}
		}
		took := time.Since(t0)
		st, _ := in.Jail.Stats()
		events := memEvents(in.Jail.Cgroup)
		written, wios := ioWritten(in.Jail.Cgroup)
		stats, _ := os.ReadFile(in.Jail.HostPath(vm.DirectIOStatsFile))
		direct, fallback := directStats(string(stats))
		alive := true
		select {
		case <-in.Proc.Exited():
			alive = false
		default:
		}
		mu.Lock()
		defer mu.Unlock()
		if !alive || events["oom_kill"] > 0 {
			kills++
		}
		s.add(fmt.Sprintf("run %d clone %d: the job finishes and its VM lives", i+1, k+1), finished && rc == "0" && alive && events["oom_kill"] == 0,
			"%.0f s, %.0f MB/s, exit %q; VMM running %v; memory events high %d, max %d, oom_kill %d; peak %d MiB; %d MiB written to the disk in %d requests",
			took.Seconds(), float64(*gib<<30)/took.Seconds()/1e6, rc, alive, events["high"], events["max"], events["oom_kill"], st.MemoryPeak>>20, written>>20, wios)
		row(fmt.Sprintf("a %d MiB VM on a shared host (memory.max +%d MiB, memory.high +%d MiB, direct I/O %q), %s", *memMiB, *maxMiB, *highMiB, *directIO, *kind),
			took.Seconds(), map[string]any{"finished": finished, "oom_kill": events["oom_kill"], "memory_high_events": events["high"],
				"memory_max_events": events["max"], "memory_peak_mib": st.MemoryPeak >> 20,
				"disk_written_mib": written >> 20, "disk_write_requests": wios, "launch_ms": ms(launched),
				"direct_requests": direct, "buffered_fallbacks": fallback, "parallel": *parallel})
		d.destroy(in)
	}
	for i := 0; i < *runs; i++ {
		var wg sync.WaitGroup
		for k := 0; k < *parallel; k++ {
			wg.Add(1)
			go func() { defer wg.Done(); one(i, k) }()
		}
		wg.Wait()
	}
	s.add("no VM was killed", kills == 0, "%d of %d VMs", kills, *runs**parallel)
	return s.report(label)
}

// ioWritten is the bytes and write requests a cgroup sent to block devices (io.stat wbytes and wios, every device).
func ioWritten(cg string) (bytes, requests int64) {
	b, _ := os.ReadFile(filepath.Join(cg, "io.stat"))
	for _, f := range strings.Fields(string(b)) {
		if v, ok := strings.CutPrefix(f, "wbytes="); ok {
			x, _ := strconv.ParseInt(v, 10, 64)
			bytes += x
		}
		if v, ok := strings.CutPrefix(f, "wios="); ok {
			x, _ := strconv.ParseInt(v, 10, 64)
			requests += x
		}
	}
	return bytes, requests
}

// directStats reads a VMM's direct I/O counts (-1 when it wrote none: buffered, or a VMM without patch 0007).
func directStats(s string) (direct, fallback int64) {
	direct, fallback = -1, -1
	for _, line := range strings.Split(s, "\n") {
		if f := strings.Fields(line); len(f) == 2 {
			n, _ := strconv.ParseInt(f[1], 10, 64)
			switch f[0] {
			case "direct":
				direct = n
			case "fallback":
				fallback = n
			}
		}
	}
	return direct, fallback
}

// memEvents reads a cgroup's memory.events.
func memEvents(cg string) map[string]int64 {
	b, _ := os.ReadFile(filepath.Join(cg, "memory.events"))
	ev := map[string]int64{}
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) == 2 {
			ev[f[0]], _ = strconv.ParseInt(f[1], 10, 64)
		}
	}
	return ev
}
