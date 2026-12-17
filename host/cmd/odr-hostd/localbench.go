package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

// cmdLocalBench measures the local state of architecture section 4.13 through the daemon's own primitives: a clone
// works, Checkpoint writes the pages it owns to the host's disk, the checkpoint is compared with a full snapshot of
// the same pause, and Wake restores it with the page cache dropped (from disk) and again from the page cache. A second
// generation (work after the wake, checkpoint again, wake) checks that a chain keeps every write.
//
//	odr-hostd localbench --golden /srv/golden/ci-2cpu --local /srv/local --n 5 \
//	  --work 'dd if=/dev/urandom of=/home/runner/w1 bs=1M count=256' --check 'test -s /home/runner/w1'
func cmdLocalBench(args []string) error {
	fs := flag.NewFlagSet("localbench", flag.ExitOnError)
	golden := fs.String("golden", "/srv/golden/ci-2cpu", "golden snapshot directory")
	local := fs.String("local", "/srv/local", "where checkpoints are written (local disk)")
	work := fs.String("work", "/srv/vms", "clone work root")
	n := fs.Int("n", 5, "sandboxes, one after another")
	vcpus := fs.Int("vcpus", 2, "the golden's vCPUs")
	mem := fs.Int("mem", 4096, "the golden's memory in MiB")
	workCmd := fs.String("work-cmd", "true", "first workload")
	checkCmd := fs.String("check-cmd", "true", "must succeed after the first wake")
	work2 := fs.String("work2-cmd", "true", "second workload, after the first wake")
	check2 := fs.String("check2-cmd", "true", "must succeed after the second wake")
	ws := fs.String("working-set", vm.CheckpointWorkingSet, "written pages in a checkpoint's working set: written, read or base")
	readahead := fs.String("readahead", vm.WakeReadAhead, "how a wake reads the working set first: parallel or advise")
	evict := fs.String("evict", "checkpoint", "before a wake from disk: checkpoint (only the checkpoint's own files, as on a working host) or all (every cache, the VMM binary and file system metadata included)")
	handback := fs.String("handback-cmd", "", "run after the first workload and before the checkpoint, then wait for the guest to report its freed pages (the golden needs free page reporting)")
	noReconnect := fs.Bool("no-reconnect", false, "after the second checkpoint (the VM keeps running), run the next command on the same connection: with VMM patch 0005 it survives the snapshot")
	staging := fs.String("staging", vm.CheckpointStaging, "memory file system for the diff while paused (\"\": none)")
	jailed := fs.Bool("jailed", false, "launch every VM jailed through the shared host's launcher, wakes included (needs the work root on XFS with prjquota)")
	_ = fs.Parse(args)
	vm.CheckpointWorkingSet = *ws
	vm.CheckpointStaging = *staging
	vm.WakeReadAhead = *readahead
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
	series := map[string][]float64{}
	add := func(k string, v float64) { series[k] = append(series[k], v) }
	for i := 0; i < *n; i++ {
		in, err := bl.restore(ctx, fmt.Sprintf("lb-%d", i), 0, true)
		if err != nil {
			return err
		}
		if err := execOK(in, *workCmd); err != nil {
			_ = in.Destroy()
			return fmt.Errorf("work: %w", err)
		}
		if *handback != "" {
			before := vmmAnonMiB(in)
			if err := execOK(in, *handback); err != nil {
				_ = in.Destroy()
				return fmt.Errorf("hand-back: %w", err)
			}
			// Free page reporting batches what the guest frees every 2 s; wait until the VMM's memory stops falling.
			after := before
			for j := 0; j < 30; j++ {
				time.Sleep(time.Second)
				now := vmmAnonMiB(in)
				if j >= 3 && now >= after-1 {
					after = now
					break
				}
				after = now
			}
			add("handback_owned_before_mib", before)
			add("handback_owned_after_mib", after)
		}
		dir := filepath.Join(*local, fmt.Sprintf("ck-%d", i))
		_ = os.RemoveAll(dir)
		l, err := in.Checkpoint(ctx, dir, false)
		if err != nil {
			_ = in.Destroy()
			return fmt.Errorf("checkpoint: %w", err)
		}
		add("checkpoint_ms", ms(l.Took))
		add("checkpoint_paused_ms", ms(l.Paused))
		for k, d := range l.Steps {
			add("checkpoint_step_"+k+"_ms", ms(d))
		}
		add("owned_mib", float64(l.OwnedBytes)/(1<<20))
		add("checkpoint_charged_mib", float64(allocated(l.Path()))/(1<<20))
		if b, err := os.ReadFile(filepath.Join(l.Path(), vm.WorkingSetName)); err == nil {
			add("working_set_pages", float64(bytes.Count(b, []byte("\n"))))
		}
		// The same pause, written whole by the VMM: the checkpoint must match it.
		full, vmmFull := dir+".full", dir+".full"
		if in.Jail != nil {
			full, vmmFull = in.Jail.HostPath("full"), in.Jail.VMMPath("full")
		}
		_ = os.MkdirAll(full, 0o750)
		if in.Jail != nil {
			_ = os.Chown(full, in.Jail.UID, in.Jail.GID)
		}
		if err := in.Proc.Snapshot(ctx, filepath.Join(vmmFull, "vmstate"), filepath.Join(vmmFull, "mem")); err != nil {
			_ = in.Destroy()
			return fmt.Errorf("full snapshot: %w", err)
		}
		bad, err := differentPages(filepath.Join(l.Path(), "mem"), filepath.Join(full, "mem"))
		if err != nil {
			return err
		}
		add("pages_unlike_full_snapshot", float64(bad))
		_ = os.RemoveAll(full)
		_ = in.Destroy()
		// Wake from disk, then from the page cache.
		var woken *vm.Instance
		for _, cold := range []bool{true, false} {
			if cold {
				if *evict == "all" {
					_ = os.WriteFile("/proc/sys/vm/drop_caches", []byte("3"), 0)
				} else {
					evictDir(l.Path())
				}
			}
			t := time.Now()
			w, err := bl.wake(ctx, fmt.Sprintf("lw-%d", i), 0, l)
			if err != nil {
				return fmt.Errorf("wake: %w", err)
			}
			// The wake ends when a command has answered; the workload's own check runs after, untimed.
			if err := execOK(w, "true"); err != nil {
				_ = w.Destroy()
				return fmt.Errorf("first command after the wake: %w", err)
			}
			key := "wake_from_page_cache_ms"
			if cold {
				key = "wake_from_disk_ms"
			}
			add(key, ms(time.Since(t)))
			if d, ok := w.Timings["readahead"]; ok {
				add(key[:len(key)-3]+"_readahead_ms", ms(d))
			}
			if err := execOK(w, *checkCmd); err != nil {
				_ = w.Destroy()
				return fmt.Errorf("after the wake: %w", err)
			}
			if cold {
				_ = w.Destroy()
				continue
			}
			woken = w
		}
		// Second generation: more work, checkpoint, wake; both workloads must still be there.
		if err := execOK(woken, *work2); err != nil {
			_ = woken.Destroy()
			return fmt.Errorf("work2: %w", err)
		}
		dir2 := dir + "-2"
		_ = os.RemoveAll(dir2)
		// The second checkpoint keeps the VM running, as a fork's parent does: its pause includes the resume.
		l2, err := woken.Checkpoint(ctx, dir2, true)
		if err == nil {
			t := time.Now()
			if !*noReconnect {
				err = woken.Reconnect(ctx)
			}
			if err == nil {
				err = execOK(woken, "true")
			}
			add("second_checkpoint_reconnect_ms", ms(time.Since(t)))
		}
		_ = woken.Destroy()
		if err != nil {
			return fmt.Errorf("second checkpoint: %w", err)
		}
		add("second_checkpoint_ms", ms(l2.Took))
		add("second_checkpoint_paused_ms", ms(l2.Paused))
		for k, d := range l2.Steps {
			add("second_checkpoint_step_"+k+"_ms", ms(d))
		}
		w2, err := bl.wake(ctx, fmt.Sprintf("lw2-%d", i), 0, l2)
		if err != nil {
			return fmt.Errorf("second wake: %w", err)
		}
		err = execOK(w2, *checkCmd)
		if err == nil {
			err = execOK(w2, *check2)
		}
		_ = w2.Destroy()
		if err != nil {
			return fmt.Errorf("after the second wake: %w", err)
		}
		_ = l.Remove()
		_ = l2.Remove()
	}
	keys := make([]string, 0, len(series))
	for k := range series {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		xs := append([]float64(nil), series[k]...)
		sort.Float64s(xs)
		out, _ := json.Marshal(map[string]any{"metric": k, "n": len(xs), "p50": pct(xs, 50), "p95": pct(xs, 95), "max": xs[len(xs)-1]})
		fmt.Println(string(out))
	}
	return nil
}

func execOK(in *vm.Instance, command string) error {
	ev, err := in.Exec(command)
	if err != nil {
		return err
	}
	if ev.Kind != "exec" || ev.Code != 0 {
		return fmt.Errorf("%q: %s %d %s", command, ev.Kind, ev.Code, ev.Detail)
	}
	return nil
}

// differentPages counts the 4 KiB pages that differ between two files of the same size.
func differentPages(a, b string) (int, error) {
	fa, err := os.Open(a)
	if err != nil {
		return 0, err
	}
	defer fa.Close()
	fb, err := os.Open(b)
	if err != nil {
		return 0, err
	}
	defer fb.Close()
	ba, bb := make([]byte, 4<<20), make([]byte, 4<<20)
	bad := 0
	for {
		na, ea := io.ReadFull(fa, ba)
		nb, eb := io.ReadFull(fb, bb)
		if na != nb {
			return bad, fmt.Errorf("%s and %s differ in size", a, b)
		}
		for off := 0; off < na; off += 4096 {
			if !bytes.Equal(ba[off:min(off+4096, na)], bb[off:min(off+4096, na)]) {
				bad++
			}
		}
		if ea != nil || eb != nil {
			return bad, nil
		}
	}
}

// evictDir writes back and drops the page cache of every file in dir.
func evictDir(dir string) {
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		f, err := os.Open(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		_ = unix.Fdatasync(int(f.Fd()))
		_ = unix.Fadvise(int(f.Fd()), 0, 0, unix.FADV_DONTNEED)
		_ = f.Close()
	}
}

// cmdTrackCost measures what dirty-page tracking costs a running workload: the same command, timed in clones loaded
// with and without tracking (RestoreOptions.Checkpointable), alternating so drift hits both alike.
//
//	odr-hostd trackcost --golden /srv/golden/ci-2cpu --n 5 --cmd 'head -c 2147483648 /dev/zero > /dev/shm/x'
func cmdTrackCost(args []string) error {
	fs := flag.NewFlagSet("trackcost", flag.ExitOnError)
	golden := fs.String("golden", "/srv/golden/ci-2cpu", "golden snapshot directory")
	work := fs.String("work", "/srv/vms", "clone work root")
	n := fs.Int("n", 5, "runs per mode")
	vcpus := fs.Int("vcpus", 2, "the golden's vCPUs")
	mem := fs.Int("mem", 4096, "the golden's memory in MiB")
	label := fs.String("label", "", "the workload's name in the output")
	cmd := fs.String("cmd", "true", "the workload")
	_ = fs.Parse(args)
	if err := setupNet(); err != nil {
		return err
	}
	slot, err := netslot.Create(301)
	if err != nil {
		return err
	}
	defer slot.Destroy()
	ctx := context.Background()
	g := &vm.Golden{Dir: *golden, VCPUs: *vcpus, MemMiB: *mem}
	series := map[bool][]float64{}
	for i := 0; i < *n; i++ {
		for _, tracked := range []bool{false, true} {
			o := vm.RestoreOptions{ID: fmt.Sprintf("tc-%d-%t", i, tracked), WorkRoot: *work, Slot: slot}
			o.Golden, o.Checkpointable = g, tracked
			in, err := vm.Restore(ctx, o)
			if err != nil {
				return err
			}
			t := time.Now()
			err = execOK(in, *cmd)
			d := time.Since(t)
			_ = in.Destroy()
			if err != nil {
				return err
			}
			series[tracked] = append(series[tracked], ms(d))
		}
	}
	for _, tracked := range []bool{false, true} {
		xs := series[tracked]
		sort.Float64s(xs)
		out, _ := json.Marshal(map[string]any{"metric": "workload_ms", "workload": *label, "tracked": tracked, "n": len(xs),
			"p50": pct(xs, 50), "max": xs[len(xs)-1], "min": xs[0]})
		fmt.Println(string(out))
	}
	return nil
}

// vmmAnonMiB is the VMM's anonymous memory: the pages the VM owns.
func vmmAnonMiB(in *vm.Instance) float64 {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", in.Proc.Cmd.Process.Pid))
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == "RssAnon:" {
			kb, _ := strconv.ParseFloat(f[1], 64)
			return kb / 1024
		}
	}
	return 0
}

// cmdForkBench measures fork children against their parent and a fresh VM: a parent restored from the golden runs
// the parent workload, is checkpointed while it keeps running (Checkpoint, or CheckpointForFork with the parent's
// resident pages in the list), and children woken from the checkpoint at once run the child workload. A fresh VM runs
// both workloads, as a VM that did the parent's work itself.
//
//	odr-hostd forkbench --golden /srv/golden/ci-2cpu --children 4 --mode resident \
//	  --parent-cmd 'head -c 1536M /dev/urandom > /dev/shm/big' --child-cmd 'sha256sum /dev/shm/big'
func cmdForkBench(args []string) error {
	fs := flag.NewFlagSet("forkbench", flag.ExitOnError)
	golden := fs.String("golden", "/srv/golden/ci-2cpu", "golden snapshot directory")
	local := fs.String("local", "/srv/local", "where checkpoints are written")
	work := fs.String("work", "/srv/vms", "clone work root")
	vcpus := fs.Int("vcpus", 2, "the golden's vCPUs")
	mem := fs.Int("mem", 4096, "the golden's memory in MiB")
	children := fs.Int("children", 4, "children woken at once")
	rounds := fs.Int("rounds", 3, "forks")
	mode := fs.String("mode", "resident", "the checkpoint's working set: base (Checkpoint), resident or resident-written (CheckpointForFork)")
	parentCmd := fs.String("parent-cmd", "true", "what the parent does before the fork")
	childCmd := fs.String("child-cmd", "true", "what each child does, timed")
	label := fs.String("label", "", "the workload's name in the output")
	jailed := fs.Bool("jailed", false, "launch every VM jailed through the shared host's launcher, children included (needs the work root on XFS with prjquota)")
	_ = fs.Parse(args)
	ctx := context.Background()
	g := &vm.Golden{Dir: *golden, VCPUs: *vcpus, MemMiB: *mem}
	bl, err := newBenchLauncher(*jailed, *work, g, *children+1)
	if err != nil {
		return err
	}
	defer bl.close()
	series := map[string][]float64{}
	var mu sync.Mutex
	add := func(k string, v float64) { mu.Lock(); series[k] = append(series[k], v); mu.Unlock() }
	if err := os.MkdirAll(*local, 0o750); err != nil {
		return err
	}
	if *mode != "base" {
		vm.ForkWorkingSet = *mode
	}
	for r := 0; r < *rounds; r++ {
		// A fresh VM doing the parent's work and the child's.
		f, err := bl.restore(ctx, fmt.Sprintf("fresh-%d", r), 0, false)
		if err != nil {
			return err
		}
		t := time.Now()
		err = execOK(f, *parentCmd)
		add("fresh_parent_cmd_ms", ms(time.Since(t)))
		if err == nil {
			t = time.Now()
			err = execOK(f, *childCmd)
			add("fresh_child_cmd_ms", ms(time.Since(t)))
		}
		_ = f.Destroy()
		if err != nil {
			return fmt.Errorf("fresh VM: %w", err)
		}
		// The parent.
		p, err := bl.restore(ctx, fmt.Sprintf("parent-%d", r), 0, true)
		if err != nil {
			return err
		}
		if err := execOK(p, *parentCmd); err != nil {
			_ = p.Destroy()
			return fmt.Errorf("parent: %w", err)
		}
		dir := filepath.Join(*local, fmt.Sprintf("fork-%d", r))
		_ = os.RemoveAll(dir)
		var l vm.Local
		if *mode == "base" {
			l, err = p.Checkpoint(ctx, dir, true)
		} else {
			l, err = p.CheckpointForFork(ctx, dir)
		}
		if err != nil {
			_ = p.Destroy()
			return fmt.Errorf("checkpoint: %w", err)
		}
		add("parent_paused_ms", ms(l.Paused))
		add("parent_checkpoint_ms", ms(l.Took))
		add("checkpoint_charged_mib", float64(allocated(l.Path()))/(1<<20))
		if b, err := os.ReadFile(filepath.Join(l.Path(), vm.WorkingSetName)); err == nil {
			add("working_set_pages", float64(bytes.Count(b, []byte("\n"))))
		}
		// The same work in the parent, after the fork: the floor a child can reach. A jailed parent's checkpoint lives
		// in its jail, so the parent stays until its children are done.
		_ = p.Reconnect(ctx)
		t = time.Now()
		err = execOK(p, *childCmd)
		add("parent_child_cmd_ms", ms(time.Since(t)))
		if err != nil {
			_ = p.Destroy()
			return fmt.Errorf("parent after the fork: %w", err)
		}
		// The children, at once.
		var wg sync.WaitGroup
		errs := make(chan error, *children)
		for c := 0; c < *children; c++ {
			wg.Add(1)
			go func(c int) {
				defer wg.Done()
				t := time.Now()
				w, err := bl.wake(ctx, fmt.Sprintf("child-%d-%d", r, c), c+1, l)
				if err != nil {
					errs <- err
					return
				}
				defer w.Destroy()
				if err := execOK(w, "true"); err != nil {
					errs <- err
					return
				}
				add("child_wake_ms", ms(time.Since(t)))
				t = time.Now()
				if err := execOK(w, *childCmd); err != nil {
					errs <- err
					return
				}
				add("child_cmd_ms", ms(time.Since(t)))
				if st, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", w.Proc.Cmd.Process.Pid)); err == nil {
					if f := strings.Fields(string(st)); len(f) > 10 {
						v, _ := strconv.ParseFloat(f[9], 64)
						add("child_vmm_minor_faults", v)
					}
				}
			}(c)
		}
		wg.Wait()
		t = time.Now()
		_ = p.Destroy()
		add("parent_destroy_ms", ms(time.Since(t)))
		close(errs)
		if err := <-errs; err != nil {
			return fmt.Errorf("child: %w", err)
		}
		_ = l.Remove()
	}
	keys := make([]string, 0, len(series))
	for k := range series {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		xs := append([]float64(nil), series[k]...)
		sort.Float64s(xs)
		out, _ := json.Marshal(map[string]any{"metric": k, "workload": *label, "mode": *mode, "jailed": *jailed, "n": len(xs),
			"p50": pct(xs, 50), "p95": pct(xs, 95), "max": xs[len(xs)-1]})
		fmt.Println(string(out))
	}
	return nil
}
