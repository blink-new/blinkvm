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

	"github.com/blink-new/blinkvm/host/internal/vm"
)

// cmdClockBench checks that a guest cannot tell a pause in memory from a stay on disk (issue 416). A guest starts a
// timer due in --timer and a one-second ticker; a second later it is either paused or checkpointed and ended; after
// the given time it is resumed or woken. Each row says how late the timer fired against when it was due (its own time,
// or the wake if that came later), the guest's uptime gain against the host's elapsed time over the same span (equal
// when the guest saw the whole time away), whether its monotonic clock ever went back, how many ticks came in the 3 s
// after the wake (a storm would show many), which clock source it reads, whether its vCPUs' clocks agree, and its log
// after the wake.
//
// Cases: pause and disk, each kept past the timer (--long) and before it (--short); "future" (the checkpoint's mark set
// an hour ahead: the guest's clock must not go back); "30d" (the mark set 30 days back: on arm64, where the mark is the
// only clock reading, the guest's counter moves 30 days; on x86-64 the snapshot's own reading is used). The last two
// need the engine's VMM.
//
//	odr-hostd clockbench --golden /srv/golden/ci-2cpu --timer 10s --long 20s --short 4s [--cases ...] [--jailed]
func cmdClockBench(args []string) error {
	fs := flag.NewFlagSet("clockbench", flag.ExitOnError)
	golden := fs.String("golden", "/srv/golden/ci-2cpu", "golden snapshot directory")
	local := fs.String("local", "/srv/local", "where checkpoints are written")
	work := fs.String("work", "/srv/vms", "clone work root")
	vcpus := fs.Int("vcpus", 2, "the golden's vCPUs")
	mem := fs.Int("mem", 4096, "the golden's memory in MiB")
	timer := fs.Duration("timer", 10*time.Second, "when the guest's timer is due, from its start")
	long := fs.Duration("long", 20*time.Second, "time paused or on disk, past the timer")
	short := fs.Duration("short", 4*time.Second, "time paused or on disk, before the timer")
	n := fs.Int("n", 3, "rounds")
	cases := fs.String("cases", "pause-long,disk-long,pause-short,disk-short", "cases: pause-long, disk-long, pause-short, disk-short, future, 30d")
	jailed := fs.Bool("jailed", false, "launch through the shared host's launcher")
	label := fs.String("label", "", "a label for the rows (the VMM)")
	_ = fs.Parse(args)
	ctx := context.Background()
	g := &vm.Golden{Dir: *golden, VCPUs: *vcpus, MemMiB: *mem}
	bl, err := newBenchLauncher(*jailed, *work, g, 1)
	if err != nil {
		return err
	}
	defer bl.close()
	if err := os.MkdirAll(*local, 0o750); err != nil {
		return err
	}
	for round := 0; round < *n; round++ {
		for _, name := range strings.Split(*cases, ",") {
			c := clockCase{name: name, timer: *timer}
			switch name {
			case "pause-long", "disk-long":
				c.away = *long
			case "pause-short", "disk-short":
				c.away = *short
			case "future", "30d":
				c.away = *long
			default:
				return fmt.Errorf("unknown case %q", name)
			}
			c.paused = strings.HasPrefix(name, "pause")
			row, err := c.run(ctx, bl, filepath.Join(*local, fmt.Sprintf("clk-%d-%s", round, name)), fmt.Sprintf("clk-%d-%s", round, name))
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			row["round"], row["jailed"], row["label"], row["vcpus"] = round, *jailed, *label, *vcpus
			b, _ := json.Marshal(row)
			fmt.Println(string(b))
		}
	}
	return nil
}

type clockCase struct {
	name        string
	timer, away time.Duration
	paused      bool
}

const thirtyDays = 30 * 24 * time.Hour

func (c clockCase) run(ctx context.Context, bl *benchLauncher, dir, id string) (map[string]any, error) {
	row := map[string]any{"case": c.name, "timer_s": c.timer.Seconds(), "away_s": c.away.Seconds()}
	in, err := bl.restore(ctx, id, 0, true)
	if err != nil {
		return nil, err
	}
	live := in
	defer func() { _ = live.Destroy() }()
	row["clocksource"] = strings.TrimSpace(execOut(in, "cat /sys/devices/system/clocksource/clocksource0/current_clocksource"))
	_ = execOK(in, "dmesg -C; rm -f /tmp/fired /tmp/ticks")
	if err := execOK(in, fmt.Sprintf("sh -c 'sleep %.3f; date +%%s%%N > /tmp/fired' >/dev/null 2>&1 &", c.timer.Seconds())); err != nil {
		return nil, err
	}
	if err := execOK(in, "sh -c 'while sleep 1; do echo x >> /tmp/ticks; done' >/dev/null 2>&1 &"); err != nil {
		return nil, err
	}
	upBefore, upBeforeAt := uptime(in), time.Now()
	started := time.Now()
	time.Sleep(time.Second)
	var woken time.Time
	if c.paused {
		if err := in.Pause(ctx); err != nil {
			return nil, err
		}
		time.Sleep(time.Until(started.Add(time.Second + c.away)))
		if err := in.Resume(ctx); err != nil {
			return nil, err
		}
		woken = time.Now()
	} else {
		_ = os.RemoveAll(dir)
		l, err := in.Checkpoint(ctx, dir, false)
		_ = in.Destroy()
		if err != nil {
			return nil, fmt.Errorf("checkpoint: %w", err)
		}
		defer l.Remove()
		mark := filepath.Join(l.Path(), vm.AdvanceClockFile)
		switch c.name {
		case "future":
			err = os.WriteFile(mark, []byte(strconv.FormatInt(time.Now().Add(time.Hour).UnixNano(), 10)), 0o644)
		case "30d":
			// On arm64 the mark is the only clock reading, so this moves the guest's counter 30 days. On x86-64 the
			// snapshot's own reading is later and is used: there this is an ordinary stay.
			err = os.WriteFile(mark, []byte(strconv.FormatInt(time.Now().Add(-thirtyDays).UnixNano(), 10)), 0o644)
		}
		if err != nil {
			return nil, err
		}
		time.Sleep(time.Until(started.Add(time.Second + c.away)))
		w, err := bl.wake(ctx, id+"-w", 0, l)
		if err != nil {
			return nil, fmt.Errorf("wake: %w", err)
		}
		woken = time.Now()
		live = w
		row["wake_ms"] = ms(w.Timings["agent"])
	}
	due := started.Add(c.timer)
	if woken.After(due) {
		due = woken
	}
	limit := c.timer + c.away + 5*time.Second
	if c.name == "future" {
		limit += c.away // a clock that stood still fires late by the time away
	}
	var fired time.Time
	for deadline := time.Now().Add(limit); time.Now().Before(deadline); time.Sleep(2 * time.Millisecond) {
		if execOK(live, "test -f /tmp/fired") == nil {
			fired = time.Now()
			break
		}
	}
	if fired.IsZero() {
		row["late_ms"] = nil
	} else {
		// Seen by the host's polling, which includes the first command's time after a wake.
		row["late_ms"] = ms(fired.Sub(due))
		// The guest's own record of when its timer fired, on its wall clock: right with the engine's VMM, which moves
		// that clock on with the counter, until the next command sets it to the host's.
		if g, err := strconv.ParseInt(strings.TrimSpace(execOut(live, "cat /tmp/fired")), 10, 64); err == nil {
			row["guest_late_ms"] = float64(g-due.UnixNano()) / 1e6
		}
	}
	upAfter, upAfterAt := uptime(live), time.Now()
	row["uptime_before_s"], row["uptime_after_s"] = upBefore, upAfter
	row["monotonic_went_back"] = upAfter < upBefore
	// The guest's monotonic clock against the host's, over the same span: equal when the guest saw the whole time away.
	// (The guest's wall clock is no test: every command sets it to the host's first.)
	row["uptime_gain_s"], row["host_elapsed_s"] = upAfter-upBefore, upAfterAt.Sub(upBeforeAt).Seconds()
	t0 := ticks(live)
	time.Sleep(3 * time.Second)
	row["ticks_in_3s"] = ticks(live) - t0
	row["vcpu_clocks_agree"] = vcpuClocksAgree(live)
	row["log"] = strings.TrimSpace(execOut(live, "dmesg | grep -iE 'soft lockup|stall|unstable|watchdog|hung task' | grep -v 'Perf NMI watchdog permanently disabled' || true"))
	// The guest's whole log after the wake, for a reader to judge (the kernel warns of a soft lockup after 20 s, an RCU
	// stall after 21 s and a hung task after 120 s).
	row["dmesg_tail"] = strings.TrimSpace(execOut(live, "(sudo -n dmesg 2>/dev/null || dmesg) | tail -40"))
	return row, nil
}

// execOut runs a command in the guest and returns its output ("" on any failure).
func execOut(in *vm.Instance, command string) string {
	ev, err := in.Exec(command)
	if err != nil || ev.Kind != "exec" {
		return ""
	}
	return ev.Detail
}

func uptime(in *vm.Instance) float64 {
	f := strings.Fields(execOut(in, "cat /proc/uptime"))
	if len(f) == 0 {
		return -1
	}
	v, _ := strconv.ParseFloat(f[0], 64)
	return v
}

func ticks(in *vm.Instance) int {
	n, _ := strconv.Atoi(strings.TrimSpace(execOut(in, "wc -l < /tmp/ticks 2>/dev/null || echo 0")))
	return n
}

// vcpuClocksAgree reads the guest's clock on each vCPU in turn, many times over; a vCPU whose counter is behind
// another's shows as a reading lower than the one before it. Nil when the guest has one vCPU or no taskset.
func vcpuClocksAgree(in *vm.Instance) any {
	out := execOut(in, `n=$(nproc); [ "$n" -gt 1 ] && command -v taskset >/dev/null || exit 0
for r in $(seq 50); do c=0; while [ $c -lt $n ]; do taskset -c $c date +%s%N; c=$((c+1)); done; done`)
	var prev int64
	seen := 0
	for _, line := range strings.Fields(out) {
		v, err := strconv.ParseInt(line, 10, 64)
		if err != nil {
			continue
		}
		if v < prev {
			return false
		}
		prev = v
		seen++
	}
	if seen == 0 {
		return nil
	}
	return true
}
