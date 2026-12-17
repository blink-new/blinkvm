//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/fanout"
	"github.com/blink-new/blinkvm/host/internal/jail"
	vmnet "github.com/blink-new/blinkvm/host/internal/net"
	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/pool"
	"github.com/blink-new/blinkvm/host/internal/protocol"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

// cmdFanoutCheck verifies the six single-owner jailed fan-out isolation, limit and teardown guarantees (issue 447):
//  1. Domains & reserved core: each child of trusted account A runs with its slot UID and A's domain GID, inside A's
//     network namespace and cgroup subtree, excluding reserved CPUs with cpu.max and memory.max matching its size.
//  2. Network: each child starts in domain A's nftables closed set until Open is called, and domain A's namespace is
//     separate from domain B's with drop rules on closed, peer slots, host and denied ranges.
//  3. Files & quota: from B's credentials, openat2 on A's sealed ckpt/ (root:<gidA> 0440) and every child's files is
//     refused; each child's reflinked disk stays on its own quota project while B's allocated bytes do not change.
//  4. Forged requests: B cannot wake A's checkpoint (domain check), a second VM of A cannot wake parent A's checkpoint
//     (parent-VM binding), a child cannot be checkpointed again (one level only), and an untrusted account gets
//     pool.ErrNoFanout.
//  5. Limits: pool.Manager lends only what fits within vCPU, full memory and disk headroom (returning 0 when full so a
//     caller waits instead of oversubscribing), and a shared customer host refuses with pool.ErrNoFanout.
//  6. Teardown: destroying A's parent and abruptly SIGKILLing a second parent VMM (simulating a memory-limit kill)
//     both end every running child, remove child cgroups/files and wipe the parent's ckpt/ without promoting it to
//     LocalDir, leaving B's VM untouched.
func cmdFanoutCheck(args []string) error {
	fs := flag.NewFlagSet("fanout-check", flag.ExitOnError)
	vmm := fs.String("vmm", "", "the VMM binary")
	kernel := fs.String("kernel", "", "a kernel the VMM boots (an idle kernel works, matching checkpoint-check)")
	root := fs.String("root", "/srv/odr-fanout-check", "the work root, on XFS mounted with prjquota")
	memMiB := fs.Int("mem", 128, "each VM's memory in MiB")
	bootArgs := fs.String("boot-args", "console=ttyS0", "the kernel's command line")
	fs.Parse(args)
	if *vmm == "" || *kernel == "" {
		return errors.New("usage: fanout-check --vmm BIN --kernel FILE [--root DIR]")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	report := map[string]any{}
	defer func() {
		b, _ := json.Marshal(report)
		fmt.Println(string(b))
	}()
	expect := func(step string, ok bool, detail string) error {
		report[step] = ok
		fmt.Fprintln(os.Stderr, "fanout-check:", step, ok)
		if !ok {
			return fmt.Errorf("%s: %s", step, detail)
		}
		return nil
	}

	ga, gb, err := buildGoldens(ctx, *vmm, *kernel, *root, *memMiB, *bootArgs)
	if err != nil {
		return fmt.Errorf("golden: %w", err)
	}
	up, err := netslot.Uplink()
	if err != nil {
		return err
	}
	reserved := ""
	if runtime.NumCPU() >= 2 {
		if r, rerr := jail.ResolveReservedCPUs(""); rerr == nil {
			reserved = r
		}
	}
	jailsCfg := jail.Config{VMM: *vmm, Root: filepath.Join(*root, "jail"), Cgroup: "odr-fanout-check"}
	hostCfg := vm.SharedConfig{
		Jails:         jailsCfg,
		Uplink:        up,
		KeptPerDomain: 2 << 30,
		ReservedCPUs:  reserved,
		Trusted:       &vm.TrustedDomain{Teams: []string{ownerA, ownerB}, AllPorts: true},
	}
	h, err := vm.NewSharedHost(hostCfg)
	if err != nil {
		return err
	}
	defer h.Close()

	workDir := filepath.Join(*root, "work")
	var statfs unix.Statfs_t
	if err := unix.Statfs(*root, &statfs); err != nil {
		return err
	}
	freeFn := func() (int64, error) {
		var st unix.Statfs_t
		if err := unix.Statfs(*root, &st); err != nil {
			return 0, err
		}
		return int64(st.Bavail) * int64(st.Bsize), nil
	}
	disk := pool.NewDiskBudget(int64(statfs.Bavail) * int64(statfs.Bsize))
	disk.MeasureWith(freeFn)
	// Use Disk only when the test filesystem is larger than the production 10 GiB daemon reserve (CI loop images are 3 GiB).
	var fanDisk *pool.DiskBudget
	if int64(statfs.Bavail)*int64(statfs.Bsize) > pool.DiskReserveBytes+pool.DiskHeadroomBytes {
		fanDisk = disk
	}
	jhost := &fanout.JailedHost{Host: h, Disk: fanDisk, WorkRoot: workDir, NoAgent: true}

	var live []*vm.Instance
	defer func() {
		for _, in := range live {
			_ = in.Destroy()
		}
	}()
	track := func(in *vm.Instance) *vm.Instance {
		live = append(live, in)
		return in
	}
	untrack := func(target *vm.Instance) {
		for i, in := range live {
			if in == target {
				live = append(live[:i], live[i+1:]...)
				return
			}
		}
	}

	parentA, err := h.Launch(ctx, vm.LaunchOptions{ID: "parent-a", Team: ownerA, Golden: ga, WorkRoot: workDir, Checkpointable: true, NoAgent: true})
	if err != nil {
		return fmt.Errorf("launch parent A: %w", err)
	}
	track(parentA)
	parentA2, err := h.Launch(ctx, vm.LaunchOptions{ID: "parent-a2", Team: ownerA, Golden: ga, WorkRoot: workDir, Checkpointable: true, NoAgent: true})
	if err != nil {
		return fmt.Errorf("launch parent A2: %w", err)
	}
	track(parentA2)
	parentB, err := h.Launch(ctx, vm.LaunchOptions{ID: "parent-b", Team: ownerB, Golden: gb, WorkRoot: workDir, Checkpointable: true, NoAgent: true})
	if err != nil {
		return fmt.Errorf("launch parent B: %w", err)
	}
	track(parentB)

	gidA, gidB := parentA.Jail.GID, parentB.Jail.GID
	uidB := parentB.Jail.UID
	projB := parentB.Jail.QuotaProject()
	allocBBefore := dirAllocated(parentB.Jail.Dir)
	parentAMemMax, _ := os.ReadFile(filepath.Join(parentA.Jail.Cgroup, "memory.max"))
	jobCPUs := ""
	if reserved != "" {
		jobCPUs, _ = jail.CPUsWithout(reserved)
	}

	var la vm.Local
	if fanout.Nested() {
		la, err = parentA.CheckpointForFork(ctx, "fa")
	} else {
		la, err = parentA.CheckpointForFanout(ctx, "fa")
	}
	if err != nil {
		return fmt.Errorf("checkpoint parent A: %w", err)
	}
	ckptDir := parentA.Jail.HostPath(filepath.Join("ckpt", "fa"))
	if err := expect("parent checkpoint stays in parent jail sealed root:<gid> 0440",
		checkSealedCheckpoint(ckptDir, gidA) == nil, fmt.Sprint(checkSealedCheckpoint(ckptDir, gidA))); err != nil {
		return err
	}

	const nChildren = 4
	jobA := fanout.Job{VMID: "parent-a", Team: ownerA, Max: nChildren}
	children := make([]fanout.Child, nChildren)
	childInsts := make([]*vm.Instance, nChildren)
	defer func() {
		for _, ch := range children {
			if ch != nil {
				_ = ch.Destroy()
			}
		}
	}()
	restoreErrs := make([]error, nChildren)
	startRestore := make(chan struct{})
	var restoreWG sync.WaitGroup
	for i := range nChildren {
		restoreWG.Add(1)
		go func(i int) {
			defer restoreWG.Done()
			<-startRestore
			ch, rerr := jhost.Restore(ctx, la, jobA, fmt.Sprintf("parent-a-f1-%d", i+1), &netslot.Slot{Index: i + 1})
			if rerr != nil {
				restoreErrs[i] = fmt.Errorf("restore child %d: %w", i+1, rerr)
				return
			}
			children[i] = ch
			childInsts[i] = ch.(interface{ Instance() *vm.Instance }).Instance()
		}(i)
	}
	close(startRestore)
	restoreWG.Wait()
	for _, rerr := range restoreErrs {
		if rerr != nil {
			return rerr
		}
	}

	// 1. Domains, reserved core, limits and metering target.
	domainPrefixA := jail.DomainCgroup(jailsCfg, gidA) + "/"
	domainOK, domainDetail := true, ""
	meterOK, meterDetail := true, ""
	for i, in := range childInsts {
		pid := in.Proc.Cmd.Process.Pid
		uids := procStatusField(pid, "Uid:")
		gids := procStatusField(pid, "Gid:")
		wantUID := strconv.Itoa(in.Jail.UID)
		wantGID := strconv.Itoa(gidA)
		memMax, _ := os.ReadFile(filepath.Join(in.Jail.Cgroup, "memory.max"))
		cpuMax, _ := os.ReadFile(filepath.Join(in.Jail.Cgroup, "cpu.max"))
		cpuset, _ := os.ReadFile(filepath.Join(in.Jail.Cgroup, "cpuset.cpus"))
		if !allFieldsEqual(uids, wantUID) || !allFieldsEqual(gids, wantGID) || gidA == gidB {
			domainOK, domainDetail = false, fmt.Sprintf("child %d uid=%q gid=%q want %s:%s", i+1, uids, gids, wantUID, wantGID)
			break
		}
		if in.Slot.NS != parentA.Slot.NS || in.Slot.NS == parentB.Slot.NS {
			domainOK, domainDetail = false, fmt.Sprintf("child %d netns=%q parentA=%q parentB=%q", i+1, in.Slot.NS, parentA.Slot.NS, parentB.Slot.NS)
			break
		}
		if !strings.HasPrefix(in.Jail.Cgroup, domainPrefixA) {
			domainOK, domainDetail = false, fmt.Sprintf("child %d cgroup=%q want prefix %q", i+1, in.Jail.Cgroup, domainPrefixA)
			break
		}
		if strings.TrimSpace(string(memMax)) != strings.TrimSpace(string(parentAMemMax)) || !strings.HasPrefix(strings.TrimSpace(string(cpuMax)), "110000 100000") {
			domainOK, domainDetail = false, fmt.Sprintf("child %d mem.max=%q cpu.max=%q", i+1, memMax, cpuMax)
			break
		}
		if jobCPUs != "" && strings.TrimSpace(string(cpuset)) == "" {
			domainOK, domainDetail = false, fmt.Sprintf("child %d empty cpuset.cpus (reserved %s)", i+1, reserved)
			break
		}
		if reserved != "" {
			overlap, cerr := cpuListsOverlap(reserved, strings.TrimSpace(string(cpuset)))
			if cerr != nil {
				domainOK, domainDetail = false, fmt.Sprintf("child %d parse cpuset %q vs reserved %q: %v", i+1, cpuset, reserved, cerr)
				break
			}
			if overlap {
				domainOK, domainDetail = false, fmt.Sprintf("child %d cpuset %q overlaps reserved CPUs %q", i+1, cpuset, reserved)
				break
			}
		}
		cg, mpid, mtap := children[i].MeterTarget()
		if cg != in.Jail.Cgroup || mpid != 0 || mtap != "" {
			meterOK, meterDetail = false, fmt.Sprintf("child %d meter=(%q,%d,%q) want (%q,0,\"\")", i+1, cg, mpid, mtap, in.Jail.Cgroup)
			break
		}
	}
	if err := expect("1. domains, cgroup subtree, reserved core and size limits", domainOK, domainDetail); err != nil {
		return err
	}
	if err := expect("1b. children meter via jailed cgroup only", meterOK, meterDetail); err != nil {
		return err
	}

	// 2. Closed network inside domain A's own namespace table until Open is called.
	netOK, netDetail := true, ""
	preChain, preErr := netnsNFT(parentA.Slot.NS, "list", "chain", "inet", vmnet.Table, "slot_pre")
	fwdChain, fwdErr := netnsNFT(parentA.Slot.NS, "list", "chain", "inet", vmnet.Table, "slot_forward")
	inChain, inErr := netnsNFT(parentA.Slot.NS, "list", "chain", "inet", vmnet.Table, "slot_input")
	switch {
	case preErr != nil || !strings.Contains(preChain, "iif @closed drop"):
		netOK, netDetail = false, fmt.Sprintf("domain A slot_pre missing iif @closed drop: %v", preErr)
	case fwdErr != nil || !strings.Contains(fwdChain, "iif @closed drop") || !strings.Contains(fwdChain, "oif @closed drop") || !strings.Contains(fwdChain, "oif @slots drop"):
		netOK, netDetail = false, fmt.Sprintf("domain A slot_forward missing drop rules: %v", fwdErr)
	case inErr != nil || !strings.Contains(inChain, "iif @closed drop") || !strings.Contains(inChain, "iif @slots drop"):
		netOK, netDetail = false, fmt.Sprintf("domain A slot_input missing drop rules: %v", inErr)
	}
	for i, in := range childInsts {
		if !netOK {
			break
		}
		if !in.Slot.Net().Closed() || !slotInClosedSet(parentA.Slot.NS, in.Slot.Tap) {
			netOK, netDetail = false, fmt.Sprintf("child %d (%s) is not closed in domain A namespace %s before Open", i+1, in.Slot.Tap, parentA.Slot.NS)
			break
		}
		if parentB.Slot.Net().Closed() {
			netOK, netDetail = false, "closing A's child affected B's slot"
			break
		}
		if err := children[i].Open(); err != nil || in.Slot.Net().Closed() || slotInClosedSet(parentA.Slot.NS, in.Slot.Tap) {
			netOK, netDetail = false, fmt.Sprintf("child %d (%s) did not leave closed set after Open: %v", i+1, in.Slot.Tap, err)
			break
		}
	}
	if err := expect("2. closed-until-open network in team namespace table", netOK, netDetail); err != nil {
		return err
	}

	// 3. Cross-domain openat2 refusal on A's ckpt/ and child files, plus project quota separation.
	filesOK, filesDetail := true, ""
	for _, rel := range []string{"vmstate", "mem", "rootfs.ext4"} {
		opened, oerr := canOpenAt2(uidB, gidB, ckptDir, rel)
		if oerr != nil {
			filesOK, filesDetail = false, fmt.Sprintf("owner B openat2 check on parent A checkpoint file %s failed: %v", rel, oerr)
			break
		}
		if opened {
			filesOK, filesDetail = false, fmt.Sprintf("owner B opened parent A checkpoint file %s", rel)
			break
		}
	}
	for i, in := range childInsts {
		if !filesOK {
			break
		}
		for _, rel := range []string{"rootfs.ext4", filepath.Join("image", "base.mem")} {
			opened, oerr := canOpenAt2(uidB, gidB, in.Jail.Dir, rel)
			if oerr != nil {
				filesOK, filesDetail = false, fmt.Sprintf("owner B openat2 check on child %d file %s failed: %v", i+1, rel, oerr)
				break
			}
			if opened {
				filesOK, filesDetail = false, fmt.Sprintf("owner B opened child %d file %s", i+1, rel)
				break
			}
		}
		p := projectOf(filepath.Join(in.Jail.Dir, "rootfs.ext4"))
		if p == 0 || p != in.Jail.QuotaProject() || (projB != 0 && p == projB) {
			filesOK, filesDetail = false, fmt.Sprintf("child %d rootfs project %d (jail %d, B %d)", i+1, p, in.Jail.QuotaProject(), projB)
			break
		}
	}
	if filesOK && dirAllocated(parentB.Jail.Dir) != allocBBefore {
		filesOK, filesDetail = false, fmt.Sprintf("owner B allocated bytes changed from %d to %d", allocBBefore, dirAllocated(parentB.Jail.Dir))
	}
	if err := expect("3. owner B openat2 refused and quota isolated", filesOK, filesDetail); err != nil {
		return err
	}

	// 4. Forged requests: foreign trust domain (PR 391), same-owner other VM, one-level child checkpoint, untrusted account.
	_, foreignErr := jhost.Restore(ctx, la, fanout.Job{VMID: "parent-b", Team: ownerB, Max: 4}, "forged-b", &netslot.Slot{Index: 90})
	_, foreignLaunchErr := h.Launch(ctx, vm.LaunchOptions{ID: "forged-launch-b", Team: ownerB, From: &la, WorkRoot: workDir, NoAgent: true})
	_, siblingParentErr := jhost.Restore(ctx, la, fanout.Job{VMID: "parent-a2", Team: ownerA, Max: 4}, "forged-a2", &netslot.Slot{Index: 91})
	_, nestedCkptErr := childInsts[0].Checkpoint(ctx, "nested", true)
	_, untrustedErr := jhost.Restore(ctx, la, fanout.Job{VMID: "parent-c", Team: ownerC, Max: 4}, "forged-c", &netslot.Slot{Index: 92})
	forgedOK := foreignErr != nil && foreignLaunchErr != nil && siblingParentErr != nil &&
		errors.Is(nestedCkptErr, vm.ErrNotCheckpointable) && errors.Is(untrustedErr, pool.ErrNoFanout)
	if err := expect("4. forged requests refused (cross-domain, cross-parent, nested child, untrusted)", forgedOK,
		fmt.Sprintf("foreign=%v launch=%v sibling=%v nested=%v untrusted=%v",
			foreignErr, foreignLaunchErr, siblingParentErr, nestedCkptErr, untrustedErr)); err != nil {
		return err
	}
	untrack(parentA2)
	_ = parentA2.Destroy()

	// Seccomp check on one running child before teardown.
	time.Sleep(200 * time.Millisecond)
	bad, _ := seccompRefusalsApart(childInsts[0].Proc.Cmd.Process.Pid)
	if err := expect("4b. fan-out child keeps seccomp filter clean", len(bad) == 0, strings.Join(bad, "; ")); err != nil {
		return err
	}

	// 5. Limits via pool.Manager (vCPU, full memory, disk cap, and shared host ErrNoFanout).
	if err := checkPoolFanoutLimits(ctx, *memMiB, expect); err != nil {
		return err
	}

	// 6a. Concurrent teardown of initial children plus concurrent restore/open/teardown cycles in domain A's shared
	// nftables connection (verifying every newly restored child starts in @closed while sibling shards destroy).
	type snap struct {
		dir, cgroup string
		exited      <-chan struct{}
	}
	snaps := make([]snap, len(childInsts))
	var tearWG sync.WaitGroup
	for i, in := range childInsts {
		snaps[i] = snap{dir: in.Jail.Dir, cgroup: in.Jail.Cgroup, exited: in.Proc.Exited()}
		ch := children[i]
		tearWG.Add(1)
		go func(ch fanout.Child) {
			defer tearWG.Done()
			_ = ch.Destroy()
		}(ch)
	}
	tearWG.Wait()
	children = nil

	concOK, concDetail := true, ""
	var concMu sync.Mutex
	setConcErr := func(msg string) {
		concMu.Lock()
		if concOK {
			concOK, concDetail = false, msg
		}
		concMu.Unlock()
	}
	const concWorkers, concRounds = 4, 3
	concStart := make(chan struct{})
	var concWG sync.WaitGroup
	for w := range concWorkers {
		concWG.Add(1)
		go func(w int) {
			defer concWG.Done()
			<-concStart
			for round := range concRounds {
				id := fmt.Sprintf("parent-a-conc-%d-%d", w, round)
				ch, rerr := jhost.Restore(ctx, la, jobA, id, &netslot.Slot{Index: 20 + w})
				if rerr != nil {
					setConcErr(fmt.Sprintf("%s restore: %v", id, rerr))
					return
				}
				in := ch.(interface{ Instance() *vm.Instance }).Instance()
				if !in.Slot.Net().Closed() || !slotInClosedSet(parentA.Slot.NS, in.Slot.Tap) {
					_ = ch.Destroy()
					setConcErr(fmt.Sprintf("%s (%s) was not closed during concurrent restore/teardown", id, in.Slot.Tap))
					return
				}
				if (w+round)%2 == 0 {
					if oerr := ch.Open(); oerr != nil || in.Slot.Net().Closed() || slotInClosedSet(parentA.Slot.NS, in.Slot.Tap) {
						_ = ch.Destroy()
						setConcErr(fmt.Sprintf("%s (%s) failed to open during concurrent restore/teardown: %v", id, in.Slot.Tap, oerr))
						return
					}
				}
				if derr := ch.Destroy(); derr != nil {
					setConcErr(fmt.Sprintf("%s destroy: %v", id, derr))
					return
				}
			}
		}(w)
	}
	close(concStart)
	concWG.Wait()
	if err := expect("6. concurrent restore, open and teardown preserve closed-set isolation", concOK, concDetail); err != nil {
		return err
	}

	untrack(parentA)
	_ = parentA.Destroy()
	keptA, _ := os.ReadDir(jail.LocalDir(jailsCfg, gidA))
	tearOK, tearDetail := !fileExists(ckptDir) && len(keptA) == 0 && procAlive(parentB), ""
	if !tearOK {
		tearDetail = fmt.Sprintf("ckptExists=%v keptA=%d parentBAlive=%v", fileExists(ckptDir), len(keptA), procAlive(parentB))
	}
	for i, s := range snaps {
		if !tearOK {
			break
		}
		if fileExists(s.cgroup) || fileExists(filepath.Join(s.dir, "rootfs.ext4")) || fileExists(filepath.Join(s.dir, "image")) {
			tearOK, tearDetail = false, fmt.Sprintf("child %d leftovers dir=%s cgroup=%s", i+1, s.dir, s.cgroup)
		}
	}
	if err := expect("6a. teardown removes parent checkpoint and all child files and cgroups", tearOK, tearDetail); err != nil {
		return err
	}

	// 6b. Parent VMM killed abruptly (SIGKILL, simulating a memory-limit kill) while children run under pool.Manager.
	pKill, err := h.Launch(ctx, vm.LaunchOptions{ID: "parent-a-kill", Team: ownerA, Golden: ga, WorkRoot: workDir, Checkpointable: true, NoAgent: true})
	if err != nil {
		return fmt.Errorf("launch parent-a-kill: %w", err)
	}
	track(pKill)
	var lk vm.Local
	if fanout.Nested() {
		lk, err = pKill.CheckpointForFork(ctx, "fk")
	} else {
		lk, err = pKill.CheckpointForFanout(ctx, "fk")
	}
	if err != nil {
		return fmt.Errorf("checkpoint parent-a-kill: %w", err)
	}
	killCkptDir := pKill.Jail.HostPath(filepath.Join("ckpt", "fk"))
	kGuest := newIsoGuest(pKill)
	lenderCh := make(chan pool.Lender, 1)
	sender := &isoSender{}
	pm := pool.New(pool.Config{
		Sizes:    map[string]control.SizeSpec{"s": {VCPUs: 1, MemMiB: *memMiB}},
		Trusted:  &pool.Trusted{Accounts: []string{ownerA}, Egress: "open"},
		CapVCPUs: 8, CapMemMiB: 8 * *memMiB,
		Fanout: isoFanoutFunc(func(_ context.Context, _ pool.Guest, _, _ string, l pool.Lender) {
			lenderCh <- l
		}),
	}, isoRuntime{g: kGuest}, sender, []*netslot.Slot{{Index: 1}, {Index: 2}, {Index: 3}})
	pmCtx, pmCancel := context.WithCancel(ctx)
	defer pmCancel()
	go pm.Run(pmCtx)
	pm.Deliver(control.Msg{Type: "start", PoolKey: "a/*:s", AccountID: ownerA, Size: "s", Configs: []control.JitConfig{{RunnerID: 42, RunnerName: "r-42"}}})
	var kl pool.Lender
	select {
	case kl = <-lenderCh:
	case <-time.After(10 * time.Second):
		return errors.New("6b: pool did not register fan-out lender for parent-a-kill")
	}
	lent, err := kl.Grant(ctx, 2)
	if err != nil || len(lent) != 2 {
		return fmt.Errorf("6b: Grant(2) = %d, %v", len(lent), err)
	}
	defer kl.Return(lent)
	killSnaps := make([]snap, 0, 2)
	for i := 1; i <= 2; i++ {
		ch, err := jhost.Restore(ctx, lk, fanout.Job{VMID: "parent-a-kill", Team: ownerA, Max: 4}, fmt.Sprintf("parent-a-kill-f1-%d", i), lent[i-1])
		if err != nil {
			return fmt.Errorf("6b: restore child %d: %w", i, err)
		}
		in := ch.(interface{ Instance() *vm.Instance }).Instance()
		killSnaps = append(killSnaps, snap{dir: in.Jail.Dir, cgroup: in.Jail.Cgroup, exited: in.Proc.Exited()})
		kl.Child(fmt.Sprintf("parent-a-kill-f1-%d", i), ch)
	}
	untrack(pKill)
	if err := syscall.Kill(pKill.Proc.Cmd.Process.Pid, syscall.SIGKILL); err != nil {
		return fmt.Errorf("6b: kill parent VMM: %w", err)
	}
	killOK := waitUntil(15*time.Second, func() bool {
		if fileExists(killCkptDir) {
			return false
		}
		for _, s := range killSnaps {
			select {
			case <-s.exited:
			default:
				return false
			}
			if fileExists(s.cgroup) || fileExists(filepath.Join(s.dir, "rootfs.ext4")) || fileExists(filepath.Join(s.dir, "image")) {
				return false
			}
		}
		return true
	})
	keptAfterKill, _ := os.ReadDir(jail.LocalDir(jailsCfg, gidA))
	if err := expect("6b. killing parent VMM tears down running children, cgroups, files and ckpt",
		killOK && len(keptAfterKill) == 0 && procAlive(parentB),
		fmt.Sprintf("cleaned=%v kept=%d parentBAlive=%v", killOK, len(keptAfterKill), procAlive(parentB))); err != nil {
		return err
	}
	return nil
}

func checkPoolFanoutLimits(ctx context.Context, memMiB int, expect func(string, bool, string) error) error {
	type teamLender struct {
		team string
		l    pool.Lender
	}
	lenders := make(chan teamLender, 2)
	sender := &isoSender{}
	var diskLimit atomic.Int64
	diskLimit.Store(4)
	m := pool.New(pool.Config{
		Sizes:     map[string]control.SizeSpec{"s": {VCPUs: 1, MemMiB: memMiB}},
		Trusted:   &pool.Trusted{Accounts: []string{ownerA, ownerB}, Egress: "open"},
		CapVCPUs:  4,
		CapMemMiB: 4 * memMiB,
		Fanout: isoFanoutFunc(func(_ context.Context, _ pool.Guest, _, team string, l pool.Lender) {
			lenders <- teamLender{team: team, l: l}
		}),
	}, isoMemRuntime{}, sender, []*netslot.Slot{{Index: 1}, {Index: 2}, {Index: 3}, {Index: 4}})
	m.FitChildren = func(_, _ string, want int) int { return min(want, int(diskLimit.Load())) }
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go m.Run(cctx)
	m.Deliver(control.Msg{Type: "start", PoolKey: "a/*:s", AccountID: ownerA, Size: "s", Configs: []control.JitConfig{{RunnerID: 1, RunnerName: "a-1"}}})
	m.Deliver(control.Msg{Type: "start", PoolKey: "b/*:s", AccountID: ownerB, Size: "s", Configs: []control.JitConfig{{RunnerID: 2, RunnerName: "b-1"}}})
	gotLenders := map[string]pool.Lender{}
	deadline := time.After(5 * time.Second)
	for len(gotLenders) < 2 {
		select {
		case tl := <-lenders:
			gotLenders[tl.team] = tl.l
		case <-deadline:
			return expect("5. pool limits bound fan-out and wait when memory is full; shared host refuses", false,
				fmt.Sprintf("only %d of 2 lenders registered", len(gotLenders)))
		}
	}
	la := gotLenders[ownerA]
	if la == nil {
		return expect("5. pool limits bound fan-out and wait when memory is full; shared host refuses", false, "missing lender for owner A")
	}
	got, err := la.Grant(ctx, 4)
	more, merr := la.Grant(ctx, 2)
	zeroMem := waitUntil(3*time.Second, func() bool {
		st, has := sender.lastState()
		return has && st.FreeMemMiB == 0
	})
	if len(got) > 0 {
		la.Return(got)
	}
	diskLimit.Store(1)
	capped, cerr := la.Grant(ctx, 4)
	if len(capped) > 0 {
		la.Return(capped)
	}
	ok := err == nil && len(got) == 2 && merr == nil && len(more) == 0 && zeroMem && cerr == nil && len(capped) == 1
	// Shared untrusted host never watches and explicitly refuses Grant with pool.ErrNoFanout.
	var watchedFlag bool
	var wmu sync.Mutex
	sharedRestored := make(chan string, 1)
	sharedSender := &isoSender{}
	ms := pool.New(pool.Config{
		Sizes:     map[string]control.SizeSpec{"s": {VCPUs: 1, MemMiB: memMiB}},
		Shared:    true,
		CapVCPUs:  4,
		CapMemMiB: 4 * memMiB,
		Fanout: isoFanoutFunc(func(_ context.Context, _ pool.Guest, _, _ string, _ pool.Lender) {
			wmu.Lock()
			watchedFlag = true
			wmu.Unlock()
		}),
	}, isoMemRuntime{restored: sharedRestored}, sharedSender, []*netslot.Slot{{Index: 1}, {Index: 2}})
	sctx, scancel := context.WithCancel(ctx)
	defer scancel()
	go ms.Run(sctx)
	ms.Deliver(control.Msg{Type: "start", PoolKey: "c/*:s", AccountID: ownerC, Size: "s", Configs: []control.JitConfig{{RunnerID: 3, RunnerName: "c-1"}}})
	var sharedID string
	select {
	case sharedID = <-sharedRestored:
	case <-time.After(5 * time.Second):
		return expect("5. pool limits bound fan-out and wait when memory is full; shared host refuses", false, "shared VM did not restore")
	}
	waitUntil(5*time.Second, func() bool { return sharedSender.sawEvent("restored") })
	sharedSlots, serr := ms.LenderFor(sharedID, "s").Grant(ctx, 2)
	wmu.Lock()
	sw := watchedFlag
	wmu.Unlock()
	return expect("5. pool limits bound fan-out and wait when memory is full; shared host refuses",
		ok && !sw && len(sharedSlots) == 0 && errors.Is(serr, pool.ErrNoFanout),
		fmt.Sprintf("got=%d (%v) more=%d (%v) zeroMem=%v capped=%d (%v) sharedWatched=%v sharedGrant=(%d,%v)",
			len(got), err, len(more), merr, zeroMem, len(capped), cerr, sw, len(sharedSlots), serr))
}

func checkSealedCheckpoint(dir string, gid int) error {
	var dst unix.Stat_t
	if err := unix.Lstat(dir, &dst); err != nil {
		return err
	}
	if dst.Uid != 0 || int(dst.Gid) != gid || dst.Mode&0o777 != 0o750 {
		return fmt.Errorf("dir %s uid=%d gid=%d mode=%o", dir, dst.Uid, dst.Gid, dst.Mode&0o777)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) == 0 {
		return fmt.Errorf("dir %s entries=%d err=%v", dir, len(entries), err)
	}
	for _, e := range entries {
		var st unix.Stat_t
		if err := unix.Lstat(filepath.Join(dir, e.Name()), &st); err != nil {
			return err
		}
		if st.Uid != 0 || int(st.Gid) != gid || st.Mode&0o777 != 0o440 {
			return fmt.Errorf("file %s uid=%d gid=%d mode=%o", e.Name(), st.Uid, st.Gid, st.Mode&0o777)
		}
	}
	return nil
}

func canOpenAt2(uid, gid int, dir, rel string) (bool, error) {
	type result struct {
		opened bool
		err    error
	}
	res := make(chan result, 1)
	go func() {
		runtime.LockOSThread() // intentionally remains locked until goroutine exits with switched credentials
		if _, _, e := unix.RawSyscall(unix.SYS_SETGROUPS, 0, 0, 0); e != 0 {
			res <- result{err: fmt.Errorf("setgroups: %w", e)}
			return
		}
		if _, _, e := unix.RawSyscall(unix.SYS_SETRESGID, uintptr(gid), uintptr(gid), uintptr(gid)); e != 0 {
			res <- result{err: fmt.Errorf("setresgid(%d): %w", gid, e)}
			return
		}
		if _, _, e := unix.RawSyscall(unix.SYS_SETRESUID, uintptr(uid), uintptr(uid), uintptr(uid)); e != 0 {
			res <- result{err: fmt.Errorf("setresuid(%d): %w", uid, e)}
			return
		}
		dfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
				res <- result{}
				return
			}
			res <- result{err: fmt.Errorf("open dir %s: %w", dir, err)}
			return
		}
		defer unix.Close(dfd)
		fd, err := unix.Openat2(dfd, rel, &unix.OpenHow{
			Flags:   unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
			Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
		})
		if err == nil {
			_ = unix.Close(fd)
			res <- result{opened: true}
			return
		}
		if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
			res <- result{}
			return
		}
		res <- result{err: fmt.Errorf("openat2 %s/%s: %w", dir, rel, err)}
	}()
	r := <-res
	return r.opened, r.err
}

func netnsNFT(ns string, args ...string) (string, error) {
	cmdArgs := append([]string{"netns", "exec", ns, "nft"}, args...)
	out, err := exec.Command("ip", cmdArgs...).CombinedOutput()
	return string(out), err
}

func slotInClosedSet(ns, tap string) bool {
	out, err := netnsNFT(ns, "list", "set", "inet", vmnet.Table, "closed")
	if err == nil && strings.Contains(out, `"`+tap+`"`) {
		return true
	}
	link, lerr := exec.Command("ip", "-n", ns, "-o", "link", "show", "dev", tap).Output()
	if lerr != nil {
		return false
	}
	idx, _, _ := strings.Cut(strings.TrimSpace(string(link)), ":")
	numOut, nerr := netnsNFT(ns, "-n", "list", "set", "inet", vmnet.Table, "closed")
	if nerr != nil || idx == "" {
		return false
	}
	for _, tok := range strings.FieldsFunc(numOut, func(r rune) bool { return r == ' ' || r == ',' || r == '{' || r == '}' || r == '\n' || r == '\t' }) {
		if tok == idx {
			return true
		}
	}
	return false
}

func procStatusField(pid int, key string) string {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, key) {
			return strings.TrimSpace(strings.TrimPrefix(line, key))
		}
	}
	return ""
}

func allFieldsEqual(s, want string) bool {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return false
	}
	for _, f := range fields {
		if f != want {
			return false
		}
	}
	return true
}

func cpuListsOverlap(a, b string) (bool, error) {
	ca, err := jail.ParseCPUList(a)
	if err != nil {
		return false, err
	}
	cb, err := jail.ParseCPUList(b)
	if err != nil {
		return false, err
	}
	set := make(map[int]bool, len(cb))
	for _, c := range cb {
		set[c] = true
	}
	for _, c := range ca {
		if set[c] {
			return true, nil
		}
	}
	return false, nil
}

func dirAllocated(dir string) int64 {
	var total int64
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		var st unix.Stat_t
		if unix.Lstat(p, &st) == nil {
			total += st.Blocks * 512
		}
		return nil
	})
	return total
}

func procAlive(in *vm.Instance) bool {
	select {
	case <-in.Proc.Exited():
		return false
	default:
		return true
	}
}

func waitUntil(limit time.Duration, fn func() bool) bool {
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		if fn() {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fn()
}

type isoFanoutFunc func(ctx context.Context, g pool.Guest, id, team string, l pool.Lender)

func (f isoFanoutFunc) Watch(ctx context.Context, g pool.Guest, id, team string, l pool.Lender) {
	f(ctx, g, id, team, l)
}

type isoSender struct {
	mu     sync.Mutex
	has    bool
	last   control.Msg
	events []string
}

func (s *isoSender) Send(_ context.Context, m control.Msg) error {
	s.mu.Lock()
	switch m.Type {
	case "state":
		s.last, s.has = m, true
	case "event":
		for _, e := range m.Events {
			s.events = append(s.events, e.Kind)
		}
	}
	s.mu.Unlock()
	return nil
}

func (s *isoSender) sawEvent(kind string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range s.events {
		if k == kind {
			return true
		}
	}
	return false
}

func (s *isoSender) lastState() (control.Msg, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last, s.has
}

type isoRuntime struct{ g pool.Guest }

func (r isoRuntime) Restore(context.Context, string, string, string, *netslot.Slot) (pool.Guest, error) {
	return r.g, nil
}

type isoGuest struct {
	in     *vm.Instance
	events chan protocol.Event
	once   sync.Once
}

func newIsoGuest(in *vm.Instance) *isoGuest {
	g := &isoGuest{in: in, events: make(chan protocol.Event, 1)}
	go func() {
		<-in.Proc.Exited()
		close(g.events)
	}()
	return g
}

func (g *isoGuest) Start(protocol.Request) (<-chan protocol.Event, error) { return g.events, nil }
func (g *isoGuest) Exited() <-chan struct{}                               { return g.in.Proc.Exited() }
func (g *isoGuest) Destroy() error {
	var err error
	g.once.Do(func() { err = g.in.Destroy() })
	return err
}

type isoMemRuntime struct {
	restored chan string
}

func (r isoMemRuntime) Restore(_ context.Context, id, _, _ string, _ *netslot.Slot) (pool.Guest, error) {
	if r.restored != nil {
		r.restored <- id
	}
	return &isoMemGuest{events: make(chan protocol.Event), exited: make(chan struct{})}, nil
}

type isoMemGuest struct {
	events chan protocol.Event
	exited chan struct{}
	once   sync.Once
}

func (g *isoMemGuest) Start(protocol.Request) (<-chan protocol.Event, error) { return g.events, nil }
func (g *isoMemGuest) Exited() <-chan struct{}                               { return g.exited }
func (g *isoMemGuest) Destroy() error {
	g.once.Do(func() {
		close(g.exited)
		close(g.events)
	})
	return nil
}
