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
	"sync"
	"time"

	"github.com/blink-new/blinkvm/host/internal/vm"
)

// cmdClockProbe measures what a guest's clocks do across a pause in memory, a stay on disk and a 30-day stay
// (issue 576). Each guest runs /usr/local/bin/clklog, which writes its CLOCK_REALTIME, CLOCK_MONOTONIC and
// CLOCK_BOOTTIME every 100 ms; the host notes when it paused, resumed and sent the first command. A row per guest
// lists every step of the wall clock against the monotonic clock over 1 ms (forward or back) with the guest's own
// times, so a step can be matched to the host's event that made it; whether the wall clock ever went back; the RCU
// stall lines in the kernel log up to 10 s after the wake; and whether journald still writes the journal file it wrote
// before. Cases run at once, n guests each:
//
//	pause          a pause in memory, then a first command carrying the host's time (as every exec does)
//	pause-nostamp  the same, the commands carrying no time: what the guest's own clock does
//	disk           a checkpoint, the VM ended, a wake from it after the time away
//	30d            the same with the checkpoint's clock mark 30 days back
//
//	odr-hostd clockprobe --golden /srv/golden/ci-2cpu --away 5m --n 10 [--cases pause,pause-nostamp,disk,30d]
func cmdClockProbe(args []string) error {
	fs := flag.NewFlagSet("clockprobe", flag.ExitOnError)
	golden := fs.String("golden", "/srv/golden/ci-2cpu", "golden snapshot directory")
	local := fs.String("local", "/srv/local", "where checkpoints are written")
	work := fs.String("work", "/srv/vms", "clone work root")
	vcpus := fs.Int("vcpus", 2, "the golden's vCPUs")
	mem := fs.Int("mem", 4096, "the golden's memory in MiB")
	away := fs.Duration("away", 5*time.Minute, "time paused or on disk")
	after := fs.Duration("after", 10*time.Second, "how long the log is watched after the wake")
	n := fs.Int("n", 10, "guests per pause case (disk and 30d run one each)")
	cases := fs.String("cases", "pause,pause-nostamp,disk,30d", "cases to run at once")
	label := fs.String("label", "", "a label for the rows (the build)")
	load := fs.String("load", "", "a shell command each guest runs in the background before it is paused (for example one that keeps RCU grace periods going, so a pause interrupts one)")
	hold := fs.Bool("hold-stalls", vm.HoldStallsOnPause, "ask each guest's agent to hold its stall warnings before a pause (default: on arm64 hosts only, as production)")
	_ = fs.Parse(args)
	vm.HoldStallsOnPause = *hold
	type job struct {
		name string
		i    int
	}
	var jobs []job
	for _, c := range strings.Split(*cases, ",") {
		switch c {
		case "pause", "pause-nostamp":
			for i := 0; i < *n; i++ {
				jobs = append(jobs, job{c, i})
			}
		case "disk", "30d":
			jobs = append(jobs, job{c, 0})
		default:
			return fmt.Errorf("unknown case %q", c)
		}
	}
	g := &vm.Golden{Dir: *golden, VCPUs: *vcpus, MemMiB: *mem}
	bl, err := newBenchLauncher(false, *work, g, len(jobs))
	if err != nil {
		return err
	}
	defer bl.close()
	if err := os.MkdirAll(*local, 0o750); err != nil {
		return err
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for slot, j := range jobs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id := fmt.Sprintf("cp-%s-%d", j.name, j.i)
			row, err := probeOne(context.Background(), bl, j.name, id, slot, filepath.Join(*local, id), *away, *after, *load)
			if row == nil {
				row = map[string]any{}
			}
			row["case"], row["guest"], row["label"] = j.name, j.i, *label
			if err != nil {
				row["error"] = err.Error()
			}
			b, _ := json.Marshal(row)
			mu.Lock()
			fmt.Println(string(b))
			mu.Unlock()
		}()
	}
	wg.Wait()
	return nil
}

// restarts names each loaded service that restarted, with its NRestarts (issue 549); empty when none did.
const restarts = `systemctl list-units --type=service --all --no-legend --plain 2>/dev/null | awk '{print $1}' | ` +
	`while read -r u; do n=$(systemctl show -p NRestarts --value "$u" 2>/dev/null); [ "${n:-0}" -gt 0 ] && echo "$u=$n"; done | tr '\n' ' '; echo`

// clockSteps prints each step of the wall clock against the monotonic clock over 1 ms in the clklog file: the guest's
// wall clock after the step (ns), its monotonic clock (s), the step (ms, negative: the wall clock went back) and how
// far the monotonic clock moved over the same sample (ms).
const clockSteps = `awk 'NR>1{drt=$1-prt; dm=$2-pm; st=drt-dm; if (st>1000000||st< -1000000) printf "%.0f %.3f %.3f %.3f\n",$1,$2/1e9,st/1e6,dm/1e6} {prt=$1;pm=$2}' /var/tmp/clk.log`

func probeOne(ctx context.Context, bl *benchLauncher, name, id string, slot int, dir string, away, after time.Duration, load string) (map[string]any, error) {
	row := map[string]any{"away_s": away.Seconds(), "load": load}
	in, err := bl.restore(ctx, id, slot, name == "disk" || name == "30d")
	if err != nil {
		return nil, err
	}
	live := in
	defer func() { _ = live.Destroy() }()
	in.NoClockStamp = name == "pause-nostamp"
	if execOK(in, "test -x /usr/local/bin/clklog") != nil {
		return row, fmt.Errorf("the guest has no /usr/local/bin/clklog")
	}
	// Commands run as the guest's runner user: the kernel log and the journal are read through sudo where it is allowed.
	_ = execOK(in, "(sudo -n dmesg -C 2>/dev/null || dmesg -C); rm -f /var/tmp/clk.log; setsid /usr/local/bin/clklog /var/tmp/clk.log </dev/null >/dev/null 2>&1 &")
	row["clocksource"] = strings.TrimSpace(execOut(in, "cat /sys/devices/system/clocksource/clocksource0/current_clocksource"))
	journal := "(sudo -n sh -c 'ls -i /var/log/journal/*/system.journal' 2>/dev/null || ls -i /var/log/journal/*/system.journal 2>/dev/null) | awk '{print $1}'"
	row["journal_before"] = strings.TrimSpace(execOut(in, journal))
	row["restarts_before"] = strings.TrimSpace(execOut(in, restarts))
	if load != "" {
		_ = execOK(in, "setsid sh -c "+shellQuote(load)+" </dev/null >/dev/null 2>&1 &")
	}
	time.Sleep(2 * time.Second)
	events := map[string]int64{}
	events["away"] = time.Now().UnixNano()
	if name == "pause" || name == "pause-nostamp" {
		if err := in.Pause(ctx); err != nil {
			return row, err
		}
		row["quiet_ms"] = float64(in.QuietTook().Microseconds()) / 1000
		time.Sleep(away)
		events["resume"] = time.Now().UnixNano()
		if err := in.Resume(ctx); err != nil {
			return row, err
		}
		events["resumed"] = time.Now().UnixNano()
	} else {
		_ = os.RemoveAll(dir)
		l, err := in.Checkpoint(ctx, dir, false)
		row["quiet_ms"] = float64(in.QuietTook().Microseconds()) / 1000
		_ = in.Destroy()
		if err != nil {
			return row, fmt.Errorf("checkpoint: %w", err)
		}
		defer l.Remove()
		if name == "30d" {
			mark := filepath.Join(l.Path(), vm.AdvanceClockFile)
			if err := os.WriteFile(mark, []byte(strconv.FormatInt(time.Now().Add(-thirtyDays).UnixNano(), 10)), 0o644); err != nil {
				return row, err
			}
		}
		time.Sleep(away)
		events["resume"] = time.Now().UnixNano()
		w, err := bl.wake(ctx, id+"-w", slot, l)
		if err != nil {
			return row, fmt.Errorf("wake: %w", err)
		}
		live = w
		w.NoClockStamp = in.NoClockStamp
		events["resumed"] = time.Now().UnixNano()
	}
	// The first command, as a sandbox's arrives after its wake.
	events["first_command"] = time.Now().UnixNano()
	_ = execOK(live, "true")
	time.Sleep(after)
	row["host_ns"] = events
	stalls := strings.TrimSpace(execOut(live, "(sudo -n dmesg 2>/dev/null || dmesg) | grep -E 'rcu.*stall|soft lockup|hung task' || true"))
	row["stall_lines"] = 0
	if stalls != "" {
		row["stall_lines"] = len(strings.Split(stalls, "\n"))
	}
	if len(stalls) > 600 {
		stalls = stalls[:600]
	}
	row["stall_log"] = stalls
	row["journal_after"] = strings.TrimSpace(execOut(live, journal))
	// Issue 549: no unit restarted (the sum of NRestarts over every loaded service, and the units with any), and no
	// watchdog line in the journal.
	row["restarts_after"] = strings.TrimSpace(execOut(live, restarts))
	row["watchdog_lines"] = strings.TrimSpace(execOut(live, "(sudo -n journalctl --no-pager -q 2>/dev/null || journalctl --no-pager -q 2>/dev/null) | grep -ci 'watchdog timeout' || true"))
	row["watchdog_sec"] = strings.TrimSpace(execOut(live, "systemctl show -p WatchdogUSec --value systemd-journald systemd-udevd systemd-logind 2>/dev/null | tr '\\n' ' '"))
	row["journal_jumped"] = strings.TrimSpace(execOut(live, "(sudo -n journalctl --no-pager -q 2>/dev/null || journalctl --no-pager -q 2>/dev/null) | grep -ci 'time jumped' || true"))
	var steps []string
	back := 0.0
	for _, line := range strings.Split(strings.TrimSpace(execOut(live, clockSteps)), "\n") {
		f := strings.Fields(line)
		if len(f) != 4 {
			continue
		}
		steps = append(steps, line)
		if st, err := strconv.ParseFloat(f[2], 64); err == nil && st < 0 {
			back += st
		}
	}
	row["steps"], row["wall_back_ms"] = steps, back
	row["wall_went_back"] = back < 0
	row["last"] = strings.TrimSpace(execOut(live, "tail -1 /var/tmp/clk.log"))
	return row, nil
}

// shellQuote quotes s for sh as one word.
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
