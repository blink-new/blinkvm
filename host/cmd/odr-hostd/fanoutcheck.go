package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/blink-new/blinkvm/host/internal/fanout"
	"github.com/blink-new/blinkvm/host/internal/guestmux"
	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/pool"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

// cmdFanoutCheck proves fan-out inside a job (engine/mux/SPEC.md section 5.6) through the daemon's own code: a job VM
// restored as the pool restores it, watched by the fan-out service the pool hook starts, runs a real project's tests
// serially and then with `blink-guest fanout`, and the shards' results must equal the serial run's. It also checks
// that a shard cannot fan out again and that the step going away destroys the children.
//
//	odr-hostd fanoutcheck --golden /srv/golden/ci --n 8
func cmdFanoutCheck(args []string) error {
	fs := flag.NewFlagSet("fanoutcheck", flag.ExitOnError)
	golden := fs.String("golden", "/srv/golden/ci", "golden snapshot directory (the CI image with blink-guest)")
	work := fs.String("work", "/srv/vms", "clone work root")
	vcpus := fs.Int("vcpus", 2, "the golden's vCPUs")
	mem := fs.Int("mem", 4096, "the golden's memory in MiB")
	n := fs.Int("n", 8, "shards")
	maxN := fs.Int("max", fanout.DefaultMax, "the job's allowance")
	repo := fs.String("repo", "https://github.com/excalidraw/excalidraw", "project")
	sha := fs.String("sha", "c22fb7990998bc16cc5643b5e91f071032e25fb2", "commit")
	setup := fs.String("setup", "corepack enable && COREPACK_ENABLE_DOWNLOAD_PROMPT=0 pnpm install --frozen-lockfile", "setup in the checkout")
	test := fs.String("test", "pnpm test:app --watch=false --reporter=json --outputFile=%s", "the tests, %s is the JSON report's file")
	shard := fs.String("shard", "--shard={i}/{n}", "the runner's shard flag")
	quick := fs.Bool("quick", false, "only a fan-out of a short command, its output printed (debugging)")
	race := fs.Int("race", 0, "fan-outs of 2 that race a runner stand-in: none of its iterations may run in a shard")
	goldenOff := fs.String("golden-off", "", "a golden of the same image booted without "+vm.FanoutArg+": checks that nothing listens on the fan-out agent's port there")
	_ = fs.Parse(args)
	if !vm.VMMFeatures("firecracker")[vm.FeatureVsockResetOnRestore] {
		return fmt.Errorf("fan-out needs the engine's VMM (engine/vmm, patch 0005 keeps the job VM's connections through the checkpoint)")
	}
	if err := setupNet(); err != nil {
		return err
	}
	slot, err := netslot.Create(310)
	if err != nil {
		return err
	}
	defer slot.Destroy()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	g := &vm.Golden{Dir: *golden, VCPUs: *vcpus, MemMiB: *mem}
	in, err := vm.Restore(ctx, vm.RestoreOptions{ID: "fanout-job", Golden: g, WorkRoot: *work, Slot: slot, Checkpointable: true})
	if err != nil {
		return err
	}
	defer in.Destroy()
	svc := &fanout.Service{Host: &fanout.VMHost{WorkRoot: *work}, WorkRoot: *work, Nested: fanout.Nested()}
	// Every shard's processes just before its network opens: none of the job's runner, odr-guest or the job's steps
	// may be among them (issue 465's test).
	var seenMu sync.Mutex
	inspected, outside := 0, []string{}
	svc.BeforeOpen = func(ctx context.Context, shard int, agent *guestmux.Client) error {
		procs, err := procList(ctx, agent)
		seenMu.Lock()
		defer seenMu.Unlock()
		if err != nil {
			outside = append(outside, fmt.Sprintf("shard %d: proc.list: %v", shard, err))
			return nil
		}
		inspected++
		for _, p := range procs {
			if c := strings.Join(p.Cmd, " "); strings.Contains(c, "Runner.") || strings.Contains(c, "odr-guest") ||
				strings.Contains(c, "standin") || strings.Contains(c, "sleep 600") || strings.Contains(c, "/tmp/") {
				outside = append(outside, fmt.Sprintf("shard %d: pid %d %s", shard, p.PID, c))
			}
		}
		return nil
	}
	lend := &checkLender{}
	for i := 0; i < *n; i++ {
		s, err := netslot.Create(320 + i)
		if err != nil {
			return err
		}
		defer s.Destroy()
		lend.slots = append(lend.slots, s)
	}
	go svc.Watch(ctx, in, fanout.Job{VMID: "fanout-job", Team: "team-1", Max: *maxN}, lend, in.Proc.Exited())

	// step runs a command as the job's step would, detached (the control agent answers within 30 s), and waits.
	step := func(name, cmd string, limit time.Duration) (string, int, time.Duration, error) {
		t0 := time.Now()
		script := fmt.Sprintf("rm -f /tmp/%[1]s.exit\n(mkdir -p /w; cd /w; export CI=true HOME=/root; %[2]s) > /tmp/%[1]s.log 2>&1\necho $? > /tmp/%[1]s.exit\n", name, cmd)
		write := fmt.Sprintf("cat > /tmp/%s.sh <<'FANOUT_STEP_EOF'\n%sFANOUT_STEP_EOF", name, script)
		if err := execOK(in, write); err != nil {
			return "", 0, 0, err
		}
		// As root, as the project's own setup needs (corepack enable writes to /usr/local).
		if err := execOK(in, fmt.Sprintf("nohup sudo -n bash /tmp/%[1]s.sh >/dev/null 2>&1 & echo $! > /tmp/%[1]s.pid", name)); err != nil {
			return "", 0, 0, err
		}
		for time.Since(t0) < limit {
			time.Sleep(time.Second)
			ev, err := in.Exec(fmt.Sprintf("cat /tmp/%s.exit 2>/dev/null", name))
			if err != nil || strings.TrimSpace(ev.Detail) == "" {
				continue
			}
			code := 0
			_, _ = fmt.Sscanf(strings.TrimSpace(ev.Detail), "%d", &code)
			out, _ := in.Exec(fmt.Sprintf("tail -c 20000 /tmp/%s.log", name))
			return out.Detail, code, time.Since(t0), nil
		}
		return "", 0, 0, fmt.Errorf("%s: still running after %v", name, limit)
	}
	ok := true
	check := func(cond bool, format string, a ...any) {
		if !cond {
			ok = false
		}
		mark := "ok"
		if !cond {
			mark = "FAIL"
		}
		log.Printf("%s: %s", mark, fmt.Sprintf(format, a...))
	}

	if *quick {
		// A short fan-out instead of the project, then the checks that follow it.
		name := "quick"
		script := fmt.Sprintf("cd /tmp && blink-guest fanout -n %d -- sh -c 'echo hello {i} of {n}; echo $BLINK_SHARD $CI_NODE_INDEX'", *n)
		_ = execOK(in, fmt.Sprintf("cat > /tmp/%[1]s.sh <<'Q_EOF'\n(%[2]s) > /tmp/%[1]s.log 2>&1; echo $? > /tmp/%[1]s.exit\nQ_EOF", name, script))
		_ = execOK(in, fmt.Sprintf("nohup sudo -n bash /tmp/%[1]s.sh >/dev/null 2>&1 & echo started", name))
		for i := 0; i < 60; i++ {
			time.Sleep(time.Second)
			ev, _ := in.Exec("cat /tmp/quick.exit 2>/dev/null; echo ---; cat /tmp/quick.log; echo ---; ls -la /run/blink; pgrep -fl blink-guest")
			if i%10 == 9 || strings.HasPrefix(strings.TrimSpace(ev.Detail), "0") || strings.HasPrefix(strings.TrimSpace(ev.Detail), "1") {
				log.Printf("after %d s:\n%s", i+1, ev.Detail)
			}
			if !strings.HasPrefix(strings.TrimSpace(ev.Detail), "---") {
				log.Printf("ended after %d s:\n%s", i+1, ev.Detail)
				check(strings.HasPrefix(strings.TrimSpace(ev.Detail), "0") && strings.Contains(ev.Detail, "hello 1 of"), "a short fan-out ran and exited 0")
				break
			}
		}
	}
	var serialTook, fanTook time.Duration
	if !*quick {
		out, code, took, err := step("setup", fmt.Sprintf("mkdir -p /w && cd /w && git init -q && git fetch -q --depth 1 %s %s && git checkout -q FETCH_HEAD && %s", *repo, *sha, *setup), 20*time.Minute)
		if err != nil || code != 0 {
			return fmt.Errorf("setup (%v): exit %d %v\n%s", took, code, err, out)
		}
		log.Printf("setup %.1f s", took.Seconds())
		_, code, st, err := step("serial", fmt.Sprintf(*test, "serial.json"), 30*time.Minute)
		if err != nil {
			return err
		}
		serialTook = st
		log.Printf("serial tests %.1f s (exit %d)", serialTook.Seconds(), code)

		fanCmd := fmt.Sprintf("blink-guest fanout -n %d --collect fanout.json -- %s %s", *n, strings.Replace(*test, "%s", "fanout.json", 1), *shard)
		out, code, ft, err := step("fanout", fanCmd, 30*time.Minute)
		if err != nil {
			return err
		}
		fanTook = ft
		head := out
		if i := strings.Index(out, "\n"); i > 0 {
			head = out[:i]
		}
		log.Printf("fan-out %.1f s (exit %d): %s", fanTook.Seconds(), code, head)
		check(strings.Contains(out, fmt.Sprintf("%d shards", *n)) && strings.Count(out, "::group::shard") == *n,
			"the step printed %d shard groups", *n)
		cmp := `node -e '
const fs=require("fs"); const key=r=>{const m=new Map(); for(const f of r.testResults) for(const a of f.assertionResults) m.set(f.name+" › "+a.fullName,a.status); return m};
const s=key(JSON.parse(fs.readFileSync("serial.json"))); const u=new Map(); let dup=0;
for(const d of fs.readdirSync(".blink-fanout")) for(const [k,v] of key(JSON.parse(fs.readFileSync(".blink-fanout/"+d+"/fanout.json")))){ if(u.has(k)) dup++; u.set(k,v) }
let diff=0; for(const [k,v] of s) if(u.get(k)!==v) diff++; for(const k of u.keys()) if(!s.has(k)) diff++;
console.log(JSON.stringify({serial:s.size, shards:u.size, dup, diff, files:fs.readdirSync(".blink-fanout").length}))'`
		res, err := in.Exec("cd /w && sudo -n " + cmp)
		if err != nil {
			return err
		}
		check(res.Code == 0 && strings.Contains(res.Detail, `"dup":0,"diff":0`) && strings.Contains(res.Detail, fmt.Sprintf(`"files":%d`, *n)),
			"the shards' results, collected from %d children, equal the serial run's: %s", *n, strings.TrimSpace(res.Detail))

	}
	out, code, _, err := step("nested", `blink-guest fanout -n 2 -- sh -c 'blink-guest fanout -n 2 -- true; echo inner=$?'`, 10*time.Minute)
	if err != nil {
		return err
	}
	check(code == 0 && strings.Count(out, "inner=1") == 2 && strings.Contains(out, "fanout_refused"),
		"a shard cannot fan out again (each shard's own request was refused)")

	// A shard is a copy of the job VM: the job's runner, which the image names in /etc/odr/shard-stop, and everything
	// under it (the job's steps) must not run there, or the shard's copy goes on with the job and reports it. A
	// runner-shaped tree stands in: Runner.Listener, Runner.Worker, a step's shell, its command and one in its own
	// session.
	standin := "exec -a Runner.Listener bash -c 'exec -a Runner.Worker bash -c \"bash -c \\\"sleep 6001 & setsid sleep 6002 & wait\\\" & wait\"'\n"
	if err := execOK(in, "cat > /tmp/runner-standin.sh <<'STANDIN_EOF'\n"+standin+"STANDIN_EOF"); err != nil {
		return err
	}
	_ = execOK(in, "nohup sudo -n bash /tmp/runner-standin.sh >/dev/null 2>&1 & sleep 1; echo started")
	const tree = `pgrep -f "Runner[.]|sleep 600[12]" | wc -l`
	before, _ := in.Exec(tree)
	listed, _ := in.Exec("cat /etc/odr/shard-stop")
	out, code, _, err = step("runner-copy", `blink-guest fanout -n 2 -- sh -c 'echo leftovers=$(`+tree+`)'`, 10*time.Minute)
	if err != nil {
		return err
	}
	after, _ := in.Exec(tree)
	check(code == 0 && strings.Count(out, "leftovers=0") == 2 && strings.TrimSpace(before.Detail) != "0" && strings.TrimSpace(after.Detail) == strings.TrimSpace(before.Detail),
		"no shard runs the job's runner or its steps (the job VM keeps all %s of them; /etc/odr/shard-stop lists %s)",
		strings.TrimSpace(after.Detail), strings.Join(strings.Fields(listed.Detail), ", "))
	_ = execOK(in, `sudo -n pkill -f "Runner[.]|sleep 600[12]"; true`)

	// Fail closed: an image that does not say what a shard stops, or lists a cgroup that does not exist, gets no
	// fan-out at all; no shard is made, so none has a network.
	refusedWith := func(name, setup, want string) {
		seenMu.Lock()
		before := inspected
		seenMu.Unlock()
		_ = execOK(in, "sudo -n cp -a /etc/odr/shard-stop /tmp/shard-stop.keep && sudo -n sh -c '"+setup+"'")
		out, code, _, err := step(strings.NewReplacer(" ", "-", "/", "-").Replace(name), `blink-guest fanout -n 2 -- true`, 3*time.Minute)
		_ = execOK(in, "sudo -n cp -a /tmp/shard-stop.keep /etc/odr/shard-stop")
		seenMu.Lock()
		after := inspected
		seenMu.Unlock()
		check(err == nil && code != 0 && strings.Contains(out, want) && after == before && lend.children() == 0,
			"%s: the fan-out is refused (%q) and no shard is made or opened", name, firstLine(out, want))
	}
	refusedWith("no shard-stop file", "rm -f /etc/odr/shard-stop", "does not say what a fan-out shard stops")
	refusedWith("a listed cgroup that does not exist", "echo /system.slice/no-such.service >> /etc/odr/shard-stop", "does not exist")
	// Issue 507: when a second listed cgroup fails to freeze, earlier frozen cgroups are thawed at once so the
	// fan-out is refused and the job VM's step keeps running instead of hanging frozen.
	const unfreezable = "/sys/fs/cgroup/odr-fanout-unfreezable"
	_ = execOK(in, fmt.Sprintf("sudo -n sh -c 'mkdir -p %[1]s && mount --bind /dev/null %[1]s/cgroup.freeze && mount -o remount,bind,ro %[1]s/cgroup.freeze'", unfreezable))
	refusedWith("a second listed cgroup that cannot freeze", "echo "+unfreezable+" >> /etc/odr/shard-stop", "quiesce:")
	_ = execOK(in, fmt.Sprintf("sudo -n sh -c 'umount -l %[1]s/cgroup.freeze 2>/dev/null; rmdir %[1]s 2>/dev/null; true'", unfreezable))

	// What a shard keeps: a container running before the fan-out (with dockerd), never the runner.
	_ = execOK(in, "nohup sudo -n bash /tmp/runner-standin.sh >/dev/null 2>&1 & sleep 1; echo started")
	if err := execOK(in, "sudo -n docker run -d --name keepme alpine:3 sleep 100000 >/dev/null 2>&1 || sudo -n docker start keepme"); err != nil {
		check(false, "a container to keep could not start: %v", err)
	} else {
		out, code, _, err := step("keep-container", `blink-guest fanout -n 2 -- sh -c 'docker ps --format "{{.Names}}" | grep -qx keepme && echo KEPT; pgrep -f "Runner[.]|sleep 600[12]" >/dev/null && echo RUNNER-LEFT || echo NO-RUNNER'`, 5*time.Minute)
		check(err == nil && code == 0 && strings.Count(out, "KEPT") == 2 && strings.Count(out, "NO-RUNNER") == 2 && !strings.Contains(out, "RUNNER-LEFT"),
			"a container running before the fan-out is alive in both shards while the runner is not")
		_ = execOK(in, "sudo -n docker rm -f keepme >/dev/null 2>&1; true")
	}
	_ = execOK(in, `sudo -n pkill -f "Runner[.]|sleep 600[12]"; true`)

	// A job that runs in a container asks from the container's cgroup, where a shard's stop would miss it: refused
	// before any snapshot.
	out, code, _, err = step("container-job", `docker run --rm -v /run/blink:/run/blink -v /usr/local/bin/blink-guest:/usr/local/bin/blink-guest:ro alpine:3 /usr/local/bin/blink-guest fanout -n 2 -- true`, 5*time.Minute)
	check(err == nil && code != 0 && strings.Contains(out, "fan-out from a container job is not supported yet") && lend.children() == 0,
		"a fan-out asked from inside a job container is refused: %q", firstLine(out, "container job"))

	// The race: a runner stand-in, named as the runner and in the runner's cgroup (odr-guest's), loops, logging each iteration and
	// each connection it makes to an outside address. A shard must never run one of its iterations, not even before
	// its agent stops it: the job VM froze it for the snapshot and the shard kills it frozen. Each shard reports the
	// last line of its copy of the log; every such line must already be in the job VM's own log.
	if *race > 0 {
		// The runner's registration lives on a tmpfs at /run/odr-runner (odr-guest mounts it); a stand-in one holds a
		// stand-in key. A shard must have neither the mount nor the file.
		_ = execOK(in, "sudo -n sh -c 'mountpoint -q /run/odr-runner || { mkdir -p /run/odr-runner && mount -t tmpfs -o size=1m,mode=0700 tmpfs /run/odr-runner; }; echo standin-key > /run/odr-runner/.credentials_rsaparams'")
		loop := "while :; do t=$(date +%s%N); echo \"try $t\" >> /tmp/standin.log; if timeout 0.5 bash -c 'exec 3<>/dev/tcp/broker.actions.githubusercontent.com/443' 2>/dev/null; then echo \"ok $t\" >> /tmp/standin.log; fi; done\n"
		if err := execOK(in, "rm -f /tmp/standin.log /tmp/shard-lasts /tmp/shard-reg /tmp/race-missing; cat > /tmp/standin.sh <<'STANDIN_EOF'\n"+loop+"STANDIN_EOF"); err != nil {
			return err
		}
		_ = execOK(in, "nohup sudo -n bash -c 'exec -a Runner.Listener bash /tmp/standin.sh' >/dev/null 2>&1 & sleep 2; echo started")
		cg, _ := in.Exec("cat /proc/$(pgrep -f standin.sh | head -1)/cgroup")
		bad := 0
		for i := 0; i < *race; i++ {
			out, code, _, err := step(fmt.Sprintf("race%d", i), `blink-guest fanout -n 2 -- sh -c 'echo "last=$(tail -n1 /tmp/standin.log)"; mountpoint -q /run/odr-runner && echo REG=mounted; test -e /run/odr-runner/.credentials_rsaparams && echo REG=key' > /tmp/race.out; grep -o 'last=.*' /tmp/race.out >> /tmp/shard-lasts; grep -o 'REG=[a-z]*' /tmp/race.out >> /tmp/shard-reg; [ "$(grep -c last= /tmp/race.out)" = 2 ] || cat /tmp/race.out >> /tmp/race-missing; true`, 2*time.Minute)
			if err != nil || code != 0 {
				bad++
				log.Printf("race %d: exit %d %v %s", i, code, err, out)
			}
		}
		res, _ := in.Exec(`n=$(wc -l < /tmp/shard-lasts); new=$(cut -d= -f2- /tmp/shard-lasts | grep -v -x -F -f /tmp/standin.log | wc -l); ok=$(grep -c '^ok' /tmp/standin.log); alive=$(pgrep -fc standin.sh); reg=$(cat /tmp/shard-reg 2>/dev/null | wc -l); echo "lasts=$n new=$new ok=$ok alive=$alive reg=$reg"`)
		d := strings.TrimSpace(res.Detail)
		if miss, _ := in.Exec("tail -c 3000 /tmp/race-missing 2>/dev/null"); strings.TrimSpace(miss.Detail) != "" {
			log.Printf("race: steps whose shards sent no report:\n%s", miss.Detail)
		}
		check(bad == 0 && strings.Contains(d, fmt.Sprintf("lasts=%d ", 2**race)) && strings.Contains(d, " new=0 ") && !strings.Contains(d, " ok=0 ") && !strings.Contains(d, "alive=0"),
			"over %d fan-outs no shard ran one iteration of the runner stand-in, so none reached GitHub's broker, while the job VM's copy kept reaching it (%s; its cgroup %s)", *race, d, strings.TrimSpace(cg.Detail))
		check(strings.HasSuffix(d, " reg=0"), "no shard had the runner's registration mount or its key (%s)", d)
		seenMu.Lock()
		check(inspected >= 2**race && len(outside) == 0, "before its network opened, none of %d shards had the runner, odr-guest or a step's process: %v", inspected, outside)
		seenMu.Unlock()
		_ = execOK(in, `sudo -n pkill -f standin.sh; true`)
	}

	// The step goes away while its shards run: the children are destroyed.
	_ = execOK(in, `nohup sudo -n bash -c 'cd /w && blink-guest fanout -n 4 -- sleep 600 > /tmp/cancel.log 2>&1' >/dev/null 2>&1 & echo started`)
	deadline := time.Now().Add(3 * time.Minute)
	for lend.children() < 4 && time.Now().Before(deadline) {
		time.Sleep(200 * time.Millisecond)
	}
	running := lend.children()
	t0 := time.Now()
	_ = execOK(in, `sudo -n pkill -f "blink-guest fanout -n 4" ; true`)
	for lend.children() > 0 && time.Since(t0) < 30*time.Second {
		time.Sleep(100 * time.Millisecond)
	}
	check(running == 4 && lend.children() == 0, "the step going away destroyed its %d children in %.1f s", running, time.Since(t0).Seconds())

	// The fan-out agent runs only where the host booted the job's golden with its kernel argument: here it answers on
	// its port, and in a VM of a golden booted without the argument nothing listens there and its unit did not start.
	if *goldenOff != "" {
		offSlot, err := netslot.Create(340)
		if err != nil {
			return err
		}
		defer offSlot.Destroy()
		off, err := vm.Restore(ctx, vm.RestoreOptions{ID: "fanout-off", Golden: &vm.Golden{Dir: *goldenOff, VCPUs: *vcpus, MemMiB: *mem}, WorkRoot: *work, Slot: offSlot})
		if err != nil {
			return err
		}
		defer off.Destroy()
		ev, _ := off.Exec("systemctl is-active blink-guest; pgrep -x blink-guest || echo no-process")
		check(!vsockListens(off.VsockPath(), fanoutAgentPort) && strings.Contains(ev.Detail, "inactive") && strings.Contains(ev.Detail, "no-process"),
			"a VM booted without %s: nothing listens on vsock port %d, the agent's unit did not start (%s)", vm.FanoutArg, fanoutAgentPort, strings.Join(strings.Fields(ev.Detail), " "))
	}
	// Last, because the agent serves one link and the probe takes it from the fan-out service's watcher.
	ev, _ := in.Exec("systemctl is-active blink-guest")
	check(strings.TrimSpace(ev.Detail) == "active" && vsockListens(in.VsockPath(), fanoutAgentPort),
		"the job VM (booted with %s) runs the agent's unit and answers on vsock port %d", vm.FanoutArg, fanoutAgentPort)

	if !*quick {
		log.Printf("serial %.1f s; fan-out %d ways %.1f s (%.1f times faster)", serialTook.Seconds(), *n, fanTook.Seconds(), serialTook.Seconds()/fanTook.Seconds())
	}
	if !ok {
		return fmt.Errorf("a check failed")
	}
	return nil
}

// checkLender stands in for the pool: it lends its own slots and counts the running children.
type checkLender struct {
	mu    sync.Mutex
	slots []*netslot.Slot
	kids  map[string]pool.ChildGuest
}

func (l *checkLender) Grant(ctx context.Context, n int) ([]*netslot.Slot, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	k := min(n, len(l.slots))
	out := l.slots[:k:k]
	l.slots = l.slots[k:]
	return out, nil
}

func (l *checkLender) Child(id string, g pool.ChildGuest) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.kids == nil {
		l.kids = map[string]pool.ChildGuest{}
	}
	l.kids[id] = g
}

func (l *checkLender) ChildGone(id string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.kids, id)
}

func (l *checkLender) Return(slots []*netslot.Slot) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.slots = append(l.slots, slots...)
}

func (l *checkLender) children() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.kids)
}

// fanoutAgentPort is the guest's fan-out agent's vsock port (blink-guest, mux v1).
const fanoutAgentPort = 10790

// vsockListens reports whether something in the guest accepts a connection on port, through Firecracker's vsock
// proxy: "CONNECT <port>" is answered "OK <host port>" only when a guest socket listens there.
func vsockListens(uds string, port int) bool {
	c, err := net.DialTimeout("unix", uds, 3*time.Second)
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := fmt.Fprintf(c, "CONNECT %d\n", port); err != nil {
		return false
	}
	line, _ := bufio.NewReader(c).ReadString('\n')
	return strings.HasPrefix(line, "OK ")
}

type procEntry struct {
	PID int      `json:"pid"`
	Cmd []string `json:"cmd"`
}

// procList is the guest agent's proc.list: one JSON line per process.
func procList(ctx context.Context, agent *guestmux.Client) ([]procEntry, error) {
	st, err := agent.Open("proc.list", nil, nil, false)
	if err != nil {
		return nil, err
	}
	defer st.Abort()
	if _, err := st.Reply(ctx); err != nil {
		return nil, err
	}
	var buf []byte
	for {
		c, err := st.Next(ctx)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		buf = append(buf, c.Data...)
	}
	var out []procEntry
	for _, l := range strings.Split(string(buf), "\n") {
		var p procEntry
		if json.Unmarshal([]byte(l), &p) == nil && p.PID > 0 {
			out = append(out, p)
		}
	}
	return out, nil
}

// firstLine is the first line of out that contains want, or out's first line.
func firstLine(out, want string) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	for _, l := range lines {
		if strings.Contains(l, want) {
			return l
		}
	}
	return lines[0]
}
