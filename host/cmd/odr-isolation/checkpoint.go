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
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/blink-new/blinkvm/host/internal/fc"
	"github.com/blink-new/blinkvm/host/internal/jail"
	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/quarantine"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

// cmdCheckpointCheck runs the daemon's own code for jailed checkpoints on a shared host, with the VMM's seccomp filters
// on, and checks every VMM with seccomp-check after each step: SharedHost.Launch, Instance.Checkpoint, Destroy keeping a
// local checkpoint, Launch with From (a wake from the domain's kept checkpoint), a checkpoint after that wake,
// CheckpointForFork and two fork children. It also plays the attacks the jail must hold against:
//   - another owner asks to wake the checkpoint (refused);
//   - the VMM replaces its jail's ckpt/ with a link to a decoy before the daemon keeps the checkpoint (the held
//     directory moves, the decoy is untouched);
//   - another owner's checkpoint is opened between a wake and that VM's next checkpoint (the lists stay the VM's own);
//   - a checkpoint fails for want of disk (nothing is kept).
//
// The VMs run an idle kernel with no guest agent. The golden is built here by booting that kernel in a jail and taking a
// full snapshot. The root must be on XFS mounted with prjquota; the host needs nft, iptables and ip.
// The check's owners, named as a shared host requires: a GitHub account id's form (no real account is meant).
const (
	ownerA = "1000011"
	ownerB = "1000012"
	ownerC = "1000013"
	ownerD = "1000014"
	ownerF = "1000016"
)

func cmdCheckpointCheck(args []string) error {
	fs := flag.NewFlagSet("checkpoint-check", flag.ExitOnError)
	vmm := fs.String("vmm", "", "the VMM binary")
	kernel := fs.String("kernel", "", "a kernel the VMM boots (one that only idles is enough)")
	root := fs.String("root", "/srv/odr-ckpt-check", "the work root, on XFS mounted with prjquota")
	memMiB := fs.Int("mem", 128, "the VM's memory, MiB")
	bootArgs := fs.String("boot-args", "console=ttyS0", "the kernel's command line (a Linux kernel with no root disk should not reboot: panic=0)")
	fs.Parse(args)
	if *vmm == "" || *kernel == "" {
		return errors.New("usage: checkpoint-check --vmm BIN --kernel FILE [--root DIR]")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	report := map[string]any{}
	check := func(step string, in *vm.Instance) error {
		time.Sleep(300 * time.Millisecond) // the vCPU threads install their filters as they start
		select {
		case <-in.Proc.Exited():
			return fmt.Errorf("%s: the VMM exited: %s", step, in.ExitReason())
		default:
		}
		bad, sum := seccompRefusalsApart(in.Proc.Cmd.Process.Pid) // ptrace needs one thread: a process of its own
		report[step] = map[string]any{"bad": bad, "summary": sum}
		fmt.Fprintln(os.Stderr, "checkpoint-check:", step, "seccomp", len(bad) == 0)
		if len(bad) > 0 {
			return fmt.Errorf("%s: %s", step, strings.Join(bad, "; "))
		}
		return nil
	}
	expect := func(step string, ok bool, detail string) error {
		report[step] = ok
		fmt.Fprintln(os.Stderr, "checkpoint-check:", step, ok)
		if !ok {
			return fmt.Errorf("%s: %s", step, detail)
		}
		return nil
	}

	// Two goldens from one boot, told apart by their zero runs: owner A's and owner B's.
	ga, gb, err := buildGoldens(ctx, *vmm, *kernel, *root, *memMiB, *bootArgs)
	if err != nil {
		return fmt.Errorf("golden: %w", err)
	}
	up, err := netslot.Uplink()
	if err != nil {
		return err
	}
	hostCfg := vm.SharedConfig{Jails: jail.Config{VMM: *vmm, Root: filepath.Join(*root, "jail")},
		Uplink: up, KeptPerDomain: 2 << 30}
	h, err := vm.NewSharedHost(hostCfg)
	if err != nil {
		return err
	}
	defer func() { h.Close() }()
	var live []*vm.Instance
	defer func() {
		for _, in := range live {
			_ = in.Destroy()
		}
	}()
	launch := func(step string, o vm.LaunchOptions) (*vm.Instance, error) {
		o.ID, o.WorkRoot, o.NoAgent = strings.ReplaceAll(step, " ", "-"), filepath.Join(*root, "work"), true
		in, err := h.Launch(ctx, o)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", step, err)
		}
		live = append(live, in)
		return in, check(step, in)
	}
	destroy := func(in *vm.Instance) error {
		for i, l := range live {
			if l == in {
				live = append(live[:i], live[i+1:]...)
			}
		}
		return in.Destroy()
	}

	a, err := launch("launch A", vm.LaunchOptions{Team: ownerA, Golden: ga, Checkpointable: true})
	if err != nil {
		return err
	}
	b, err := launch("launch B", vm.LaunchOptions{Team: ownerB, Golden: gb, Checkpointable: true})
	if err != nil {
		return err
	}
	// Every jailed VM runs with the guest's disk cap held by its VMM. A's is then taken off, as a checkpoint made before
	// that rule has none: its wake must put it back before the VM runs.
	opRuns := vm.VMMFeatures(*vmm)[vm.FeatureOpRuns]
	// The guest's cap on its cgroup: 32,000 operations as the outer bound with patch 0009, gp3's 3,000 without it.
	guestCap := "riops=3000 "
	if opRuns {
		guestCap = "riops=32000 "
	}
	if err := expect("the VMM holds the guest's disk cap on its drive", driveCapped(ctx, a, opRuns), "no rate limiter"); err != nil {
		return err
	}
	off := map[string]any{"size": 0, "one_time_burst": 0, "refill_time": 100}
	if err := a.Proc.Call(ctx, "PATCH", "/drives/rootfs", map[string]any{"drive_id": "rootfs",
		"rate_limiter": map[string]any{"bandwidth": off, "ops": off}}); err != nil {
		return err
	}
	la, err := a.Checkpoint(ctx, "ca", false)
	if err != nil {
		return fmt.Errorf("checkpoint A: %w", err)
	}
	if err := check("checkpoint A", a); err != nil {
		return err
	}
	// Every checkpoint carries its clock mark (the time just before its snapshot), root's and read-only, so neither the
	// VM nor anything in its jail can move the clock a wake applies.
	var mst unix.Stat_t
	merr := unix.Lstat(filepath.Join(la.Path(), vm.AdvanceClockFile), &mst)
	if err := expect("the checkpoint's clock mark is root's and read-only", merr == nil && mst.Uid == 0 &&
		mst.Mode&unix.S_IFMT == unix.S_IFREG && mst.Mode&0o222 == 0, fmt.Sprintf("%v uid %d mode %o", merr, mst.Uid, mst.Mode)); err != nil {
		return err
	}
	// Owner B asks for owner A's checkpoint.
	_, err = h.Launch(ctx, vm.LaunchOptions{ID: "steal", Team: ownerB, From: &la, WorkRoot: filepath.Join(*root, "work"), NoAgent: true})
	if err := expect("another owner's wake refused", err != nil, "owner B woke owner A's checkpoint"); err != nil {
		return err
	}
	// A's VMM swaps its ckpt/ for a link to a decoy before A is destroyed and its checkpoint kept.
	decoy := filepath.Join(*root, "decoy")
	if err := os.MkdirAll(filepath.Join(decoy, "ca"), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(decoy, "ca", "vmstate"), []byte("decoy"), 0o644); err != nil {
		return err
	}
	if err := os.Rename(a.Jail.HostPath("ckpt"), a.Jail.HostPath("ckpt.moved")); err != nil {
		return err
	}
	if err := os.Symlink(decoy, a.Jail.HostPath("ckpt")); err != nil {
		return err
	}
	gidA := a.Jail.GID
	if err := destroy(a); err != nil {
		return fmt.Errorf("destroy A: %w", err)
	}
	kept := keptEntries(jail.LocalDir(hostCfg.Jails, gidA), "launch-A", "ca")
	decoyState, _ := os.ReadFile(filepath.Join(decoy, "ca", "vmstate"))
	if err := expect("kept past a planted link", len(kept) == 1 && fileExists(filepath.Join(la.Path(), "vmstate")) &&
		string(decoyState) == "decoy", fmt.Sprintf("kept %d entries, decoy %q", len(kept), decoyState)); err != nil {
		return err
	}
	proj := projectOf(la.Path())
	if err := expect("kept on the domain's project", proj == jail.DomainProject(gidA, 810000),
		fmt.Sprintf("project %d", proj)); err != nil {
		return err
	}
	// A wakes from its kept checkpoint; then B's checkpoint opens a directory before A's next one.
	w, err := launch("wake A from local", vm.LaunchOptions{Team: ownerA, From: &la, Checkpointable: true})
	if err != nil {
		return err
	}
	if err := expect("a wake from a checkpoint without the disk cap gets it back before it runs", driveCapped(ctx, w, opRuns),
		"no rate limiter after the wake"); err != nil {
		return err
	}
	// The wake's raised window ends on the daemon's clock, though no command ever returns (this VM has no agent).
	time.Sleep(1300 * time.Millisecond)
	ioNow, _ := os.ReadFile(filepath.Join(w.Jail.Cgroup, "io.max"))
	windowed := vm.VMMFeatures(*vmm)[vm.FeatureDirectIO] // a window needs reads that bypass the host's read-ahead
	if err := expect("a wake's raised window ends within 1 s by itself", strings.Contains(string(ioNow), guestCap) &&
		(w.WindowRaised() > 0) == windowed && w.WindowRaised() <= 1200*time.Millisecond,
		fmt.Sprintf("io.max %q, raised %s, direct reads %v", ioNow, w.WindowRaised(), windowed)); err != nil {
		return err
	}
	lb, err := b.Checkpoint(ctx, "cb", true)
	if err != nil {
		return fmt.Errorf("checkpoint B: %w", err)
	}
	defer lb.Remove()
	lw, err := w.Checkpoint(ctx, "cw", true)
	if err != nil {
		return fmt.Errorf("checkpoint after the wake: %w", err)
	}
	defer lw.Remove()
	if err := check("checkpoint after the wake", w); err != nil {
		return err
	}
	// The pause ran raised, only once the VMM reported its vCPUs stopped, and the guest's cap was back before the VM
	// ran on.
	cwCap, _ := os.ReadFile(filepath.Join(w.Jail.Cgroup, "io.max"))
	if err := expect("a checkpoint's pause runs raised and ends at the guest's cap", lw.Steps["raised"] > 0 &&
		strings.Contains(string(cwCap), guestCap), fmt.Sprintf("raised %s, io.max %q", lw.Steps["raised"], cwCap)); err != nil {
		return err
	}
	runs, _ := os.ReadFile(filepath.Join(lw.Path(), vm.ZeroRunsFile))
	if err := expect("lists after the wake are A's own", strings.Contains(string(runs), "4000000 ") &&
		!strings.Contains(string(runs), "5000000 "), fmt.Sprintf("zero runs %q", runs)); err != nil {
		return err
	}
	// A fork of the woken VM: two children, each in its own jail.
	lf, err := w.CheckpointForFork(ctx, "cf")
	if err != nil {
		return fmt.Errorf("fork checkpoint: %w", err)
	}
	if err := check("fork checkpoint", w); err != nil {
		return err
	}
	for i := 1; i <= 2; i++ {
		if _, err := launch(fmt.Sprintf("fork child %d", i), vm.LaunchOptions{Team: ownerA, From: &lf}); err != nil {
			return err
		}
	}
	// A checkpoint that fails for want of disk leaves nothing kept.
	c, err := launch("launch C", vm.LaunchOptions{Team: ownerC, Golden: ga, Checkpointable: true,
		DiskQuota: footprint(ga) + 8<<20})
	if err != nil {
		return err
	}
	_, cerr := c.Checkpoint(ctx, "cc", false)
	gidC := c.Jail.GID
	if err := destroy(c); err != nil {
		return fmt.Errorf("destroy C: %w", err)
	}
	keptC, _ := os.ReadDir(jail.LocalDir(hostCfg.Jails, gidC))
	if err := expect("a failed checkpoint is not kept", cerr != nil && len(keptC) == 0,
		fmt.Sprintf("checkpoint error %v, %d kept", cerr, len(keptC))); err != nil {
		return err
	}
	for len(live) > 0 {
		if err := destroy(live[0]); err != nil {
			return err
		}
	}
	_ = lw.Remove()
	_ = lb.Remove()
	// A VM woken from a kept checkpoint is still running when the daemon stops: its jail holds second names for the
	// checkpoint's files. A restart must end it and wipe its jail before it looks, and serve the checkpoint.
	e, err := launch("launch E", vm.LaunchOptions{Team: ownerA, Golden: ga, Checkpointable: true})
	if err != nil {
		return err
	}
	le, err := e.Checkpoint(ctx, "ce", false)
	if err != nil {
		return fmt.Errorf("checkpoint E: %w", err)
	}
	if err := destroy(e); err != nil {
		return err
	}
	if _, err := launch("wake E, left running", vm.LaunchOptions{Team: ownerA, From: &le}); err != nil {
		return err
	}
	live = nil // left running, as a daemon that stopped leaves it
	le.Close()

	// D and F are launched before A's checkpoint goes back into its old jail below: a launch may reuse that jail's
	// slot, and building its jail would wipe what is there.
	// The daemon stops between a snapshot's raise and its restore: owner D's VM is left running with its cap at the
	// snapshot budget. A start lowers it before anything else, even one that then fails.
	d, err := launch("launch D", vm.LaunchOptions{Team: ownerD, Golden: ga, Checkpointable: true})
	if err != nil {
		return err
	}
	live = nil // left running, as a daemon that stopped leaves it
	dev, err := jail.BlockDevice(hostCfg.Jails.Root)
	if err != nil {
		return err
	}
	if err := jail.SetIOMax(d.Jail.Cgroup, dev, jail.IOLimit{RBps: 1 << 30, WBps: 1 << 30, RIOps: 50000, WIOps: 50000}); err != nil {
		return err
	}
	// Owner F's VM is left raised too, and its cap cannot be written back: its io.max is a read-only file bound over the
	// cgroup's, naming the raised cap. A start ends that VM rather than stopping. A child cgroup keeps F's from being
	// removed, so the restart cannot clean that slot and fences it, and the host starts all the same.
	f, err := launch("launch F", vm.LaunchOptions{Team: ownerF, Golden: ga, Checkpointable: true})
	if err != nil {
		return err
	}
	live = nil
	fIOMax := filepath.Join(f.Jail.Cgroup, "io.max")
	refusing := filepath.Join(*root, "io.max-refusing")
	if err := os.WriteFile(refusing, []byte(jail.IOLimit{RBps: 1 << 30, WBps: 1 << 30, RIOps: 50000, WIOps: 50000}.Line(dev)+"\n"), 0o444); err != nil {
		return err
	}
	if err := unix.Mount(refusing, fIOMax, "", unix.MS_BIND, ""); err != nil {
		return fmt.Errorf("bind a refusing io.max: %w", err)
	}
	held := filepath.Join(f.Jail.Cgroup, "held")
	if err := os.Mkdir(held, 0o755); err != nil {
		return fmt.Errorf("a child cgroup under F's: %w", err)
	}
	defer func() {
		_ = unix.Unmount(fIOMax, unix.MNT_DETACH)
		_ = os.Remove(held)
		_ = os.Remove(f.Jail.Cgroup)
	}()
	if err := unix.Mount("", fIOMax, "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY, ""); err != nil {
		return fmt.Errorf("make the bound io.max read-only: %w", err)
	}
	// The daemon restarts, in a process of its own as a real restart would be, with these on disk:
	//   - A's first checkpoint kept, but put back in its jail with only its record in place: a crash between the
	//     record and the move;
	//   - its owner's delete a crash cut short (the mark, the record and the data);
	//   - a checkpoint under a name no served checkpoint can have, with a valid record;
	//   - a directory with no record, and a domain the owner map never had.
	localA := jail.LocalDir(hostCfg.Jails, gidA)
	// The kept entry as it is named in the domain's directory (la.Path() is the handle's descriptor).
	entryA := filepath.Base(kept[0]) // kept was checked to hold one entry
	keptA := filepath.Join(localA, entryA)
	if err := os.MkdirAll(filepath.Dir(la.Dir), 0o711); err != nil { // the jail's ckpt/, wiped with its VM
		return err
	}
	if err := os.Rename(keptA, la.Dir); err != nil {
		return fmt.Errorf("put the kept checkpoint back in its jail: %w", err)
	}
	for _, d := range []string{filepath.Join(localA, "gone-x"), filepath.Join(localA, "orphan-x"), filepath.Join(localA, "vm-c.x"),
		filepath.Join(jail.LocalRoot(hostCfg.Jails), "d899999", "vm-x")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(d, "mem"), []byte("data"), 0o600); err != nil {
			return err
		}
	}
	for entry, name := range map[string][2]string{"gone-x": {"gone", "x"}, "vm-c.x": {"vm", "c.x"}} {
		rec := fmt.Sprintf(`{"gid":%d,"team":%q,"vm":%q,"name":%q,"vcpus":1,"memMiB":128}`, gidA, ownerA, name[0], name[1])
		if err := os.WriteFile(filepath.Join(localA, entry+jail.RecordSuffix), []byte(rec), 0o600); err != nil {
			return err
		}
	}
	marks := filepath.Join(jail.LocalRoot(hostCfg.Jails), jail.DeletedMarks)
	if err := os.MkdirAll(marks, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(marks, fmt.Sprintf("d%d~gone-x", gidA)), nil, 0o600); err != nil {
		return err
	}
	la.Close() // this daemon's handle; a restarted daemon has none
	h.Close()
	// A start that fails at a later step (here its network uplink) has lowered every cap first.
	failing := hostCfg
	failing.Uplink = "odr-no-such-uplink"
	if _, err := vm.NewSharedHost(failing); err == nil {
		return errors.New("a start without its uplink succeeded")
	}
	capFailed, _ := os.ReadFile(filepath.Join(d.Jail.Cgroup, "io.max"))
	if err := expect("a raised cap is lowered by a start that then fails", strings.Contains(string(capFailed), guestCap),
		fmt.Sprintf("io.max %q", capFailed)); err != nil {
		return err
	}
	var fEvents []byte
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if fEvents, _ = os.ReadFile(filepath.Join(f.Jail.Cgroup, "cgroup.events")); strings.Contains(string(fEvents), "populated 0") {
			break
		}
	}
	if err := expect("a VM whose raised cap cannot be reset is ended, and the start goes on to its next step",
		strings.Contains(string(fEvents), "populated 0"), fmt.Sprintf("cgroup.events %q", fEvents)); err != nil {
		return err
	}
	if err := jail.SetIOMax(d.Jail.Cgroup, dev, jail.IOLimit{RBps: 1 << 30, WBps: 1 << 30, RIOps: 50000, WIOps: 50000}); err != nil {
		return err
	}
	self, _ := os.Executable()
	out, err := exec.Command(self, "checkpoint-restart-check", "--vmm", *vmm, "--root", *root, "--entry", entryA,
		"--raised-cgroup", d.Jail.Cgroup, "--guest-cap", guestCap).Output()
	var after map[string]any
	if jerr := json.Unmarshal(out, &after); jerr != nil {
		return fmt.Errorf("the restarted daemon: %v %s", err, out)
	}
	for k, v := range after {
		report[k] = v
	}
	b2, _ := json.Marshal(report)
	fmt.Println(string(b2))
	if err != nil {
		return fmt.Errorf("the restarted daemon: %w", err)
	}
	return nil
}

// cmdCheckpointRestartCheck is checkpoint-check's second daemon: it starts on what the first left and checks what it
// adopts, finishes, removes and quarantines. It prints its steps as JSON and fails at the first that does not hold.
func cmdCheckpointRestartCheck(args []string) error {
	fs := flag.NewFlagSet("checkpoint-restart-check", flag.ExitOnError)
	vmm := fs.String("vmm", "", "the VMM binary")
	root := fs.String("root", "", "checkpoint-check's work root")
	entryA := fs.String("entry", "", "owner A's kept checkpoint")
	raisedCg := fs.String("raised-cgroup", "", "the cgroup of a VM the first daemon left running with its cap raised")
	guestCap := fs.String("guest-cap", "", "the guest's cap as its cgroup's io.max shows it")
	fs.Parse(args)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	report := map[string]any{}
	defer func() {
		b, _ := json.Marshal(report)
		fmt.Println(string(b))
	}()
	expect := func(step string, ok bool, detail string) error {
		report[step] = ok
		fmt.Fprintln(os.Stderr, "checkpoint-check:", step, ok)
		if !ok {
			return fmt.Errorf("%s: %s", step, detail)
		}
		return nil
	}
	up, err := netslot.Uplink()
	if err != nil {
		return err
	}
	jails := jail.Config{VMM: *vmm, Root: filepath.Join(*root, "jail")}
	h, err := vm.NewSharedHost(vm.SharedConfig{Jails: jails, Uplink: up, KeptPerDomain: 2 << 30})
	if err != nil {
		return fmt.Errorf("restart: %w", err)
	}
	defer h.Close()
	if err := expect("a slot whose cgroup cannot be removed is fenced, and the host starts", vm.FencedSlots() >= 1,
		fmt.Sprintf("%d slots fenced", vm.FencedSlots())); err != nil {
		return err
	}
	// The VM left raised is ended with the other leftovers (jail.EndLeftovers); its cap was lowered before that, first.
	capNow, cerr := os.ReadFile(filepath.Join(*raisedCg, "io.max"))
	if err := expect("a raised cap a stopped daemon left is reset at the next start, or its VM ended",
		*raisedCg != "" && (errors.Is(cerr, os.ErrNotExist) || strings.Contains(string(capNow), *guestCap)),
		fmt.Sprintf("io.max %q (%v)", capNow, cerr)); err != nil {
		return err
	}
	gidA, _ := h.Domain(ownerA)
	localA := jail.LocalDir(jails, gidA)
	var ca, ce *vm.KeptCheckpoint
	for _, k := range h.KeptFor(ownerA) {
		k := k
		switch k.Name {
		case "ca":
			ca = &k
		case "ce":
			ce = &k
		}
	}
	if err := expect("an interrupted keep is finished and adopted after a restart",
		ca != nil && len(h.KeptFor(ownerB)) == 0 && fileExists(filepath.Join(localA, *entryA)),
		fmt.Sprintf("owner A has %d, owner B %d", len(h.KeptFor(ownerA)), len(h.KeptFor(ownerB)))); err != nil {
		return err
	}
	if err := expect("a checkpoint woken by a VM a stopped daemon left running is served after the restart", ce != nil,
		fmt.Sprintf("owner A's kept: %v", h.KeptFor(ownerA))); err != nil {
		return err
	}
	_, gerr := os.Stat(filepath.Join(localA, "gone-x"))
	_, rerr := os.Stat(filepath.Join(localA, "gone-x"+jail.RecordSuffix))
	if err := expect("an owner's delete a crash cut short is finished, and its mark goes with the last copy",
		gerr != nil && rerr != nil && !jail.MarkedDeleted(jail.LocalRoot(jails), gidA, "gone-x"),
		fmt.Sprintf("data %v, record %v, marked %v", gerr, rerr, jail.MarkedDeleted(jail.LocalRoot(jails), gidA, "gone-x"))); err != nil {
		return err
	}
	items, _ := quarantine.List(jail.LocalRoot(jails))
	_, oerr := os.Stat(filepath.Join(localA, "orphan-x"))
	_, nerr := os.Stat(filepath.Join(localA, "vm-c.x"))
	if err := expect("unaccounted checkpoints and names no served checkpoint has are quarantined, not deleted",
		len(items) == 3 && oerr != nil && nerr != nil, fmt.Sprintf("%d quarantined: %v", len(items), items)); err != nil {
		return err
	}
	a := *ca
	_, err = h.Launch(ctx, vm.LaunchOptions{ID: "steal-2", Team: ownerB, From: &a.Local, WorkRoot: filepath.Join(*root, "work"), NoAgent: true})
	if err := expect("another owner's wake refused after a restart", err != nil, "owner B woke owner A's adopted checkpoint"); err != nil {
		return err
	}
	w, err := h.Launch(ctx, vm.LaunchOptions{ID: "wake-after-restart", Team: ownerA, From: &a.Local, WorkRoot: filepath.Join(*root, "work"), NoAgent: true})
	if err := expect("the owner's wake works after a restart", err == nil, fmt.Sprint(err)); err != nil {
		return err
	}
	bad, _ := seccompRefusalsApart(w.Proc.Cmd.Process.Pid)
	_ = w.Destroy()
	if err := expect("seccomp after a wake after a restart", len(bad) == 0, strings.Join(bad, "; ")); err != nil {
		return err
	}
	if err := a.Local.Remove(); err != nil {
		return err
	}
	if err := ce.Local.Remove(); err != nil {
		return err
	}
	left, _ := os.ReadDir(localA)
	if err := expect("kept bytes given back", jail.KeptBytes(gidA) == 0 && len(left) == 0 && len(h.KeptFor(ownerA)) == 0,
		fmt.Sprintf("%d bytes, %d entries left", jail.KeptBytes(gidA), len(left))); err != nil {
		return err
	}

	// The owner map becomes unreadable with two owners' checkpoints kept. The next start quarantines both, intact; a
	// third account gets an id no file on the host carries, and its jail can read nothing in the quarantine.
	sizes := map[string]int64{}
	for i, team := range []string{ownerA, ownerB} {
		g := &vm.Golden{Dir: filepath.Join(*root, fmt.Sprintf("golden-%d", i)), VCPUs: 1, MemMiB: 128}
		in, err := h.Launch(ctx, vm.LaunchOptions{ID: "lost-" + team, Team: team, Golden: g, Checkpointable: true,
			WorkRoot: filepath.Join(*root, "work"), NoAgent: true})
		if err != nil {
			return err
		}
		l, err := in.Checkpoint(ctx, "lost", false)
		if err != nil {
			return err
		}
		if err := in.Destroy(); err != nil {
			return err
		}
		sizes[team] = dirBytes(l.Path())
		l.Close()
	}
	h.Close()
	state := filepath.Join(jails.Root, "state", "domains.json")
	var seen []int
	if b, err := os.ReadFile(state); err == nil {
		var st struct{ Teams map[string]int }
		_ = json.Unmarshal(b, &st)
		for _, g := range st.Teams {
			seen = append(seen, g)
		}
	}
	if err := os.WriteFile(state, []byte("{not json"), 0o600); err != nil {
		return err
	}
	h3, err := vm.NewSharedHost(vm.SharedConfig{Jails: jails, Uplink: up, KeptPerDomain: 2 << 30})
	if err != nil {
		return fmt.Errorf("start with an unreadable map: %w", err)
	}
	defer h3.Close()
	gidC, err := h3.Domain(ownerC)
	if err != nil {
		return err
	}
	fresh := len(seen) > 0
	for _, g := range seen {
		fresh = fresh && gidC > g
	}
	if err := expect("a new account gets an id no file still carries", fresh, fmt.Sprintf("owner C got %d; ids before %v", gidC, seen)); err != nil {
		return err
	}
	qdir := filepath.Join(jail.LocalRoot(jails), ".quarantine")
	var held int64
	var readable []string
	c, err := h3.Launch(ctx, vm.LaunchOptions{ID: "owner-c", Team: ownerC, Golden: &vm.Golden{Dir: filepath.Join(*root, "golden-0"), VCPUs: 1, MemMiB: 128},
		WorkRoot: filepath.Join(*root, "work"), NoAgent: true})
	if err != nil {
		return err
	}
	defer c.Destroy()
	_ = filepath.WalkDir(qdir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if info, err := d.Info(); err == nil {
			held += info.Size()
		}
		if canRead(c.Jail.UID, c.Jail.GID, p) {
			readable = append(readable, p)
		}
		return nil
	})
	if err := expect("the quarantine is closed to another owner's jail", len(readable) == 0, fmt.Sprint(readable)); err != nil {
		return err
	}
	// Each item's own reset, not only the closed folder above it: everything in it is root's, with no group or other
	// access, whatever domain it came from.
	var open []string
	qItems, _ := os.ReadDir(qdir)
	for _, it := range qItems {
		if !it.IsDir() {
			continue
		}
		_ = filepath.WalkDir(filepath.Join(qdir, it.Name()), func(p string, d os.DirEntry, err error) error {
			var st unix.Stat_t
			if err != nil || unix.Lstat(p, &st) != nil || st.Uid != 0 || st.Gid != 0 || st.Mode&0o077 != 0 {
				open = append(open, p)
			}
			return nil
		})
	}
	if err := expect("every quarantined item is reset to root's alone", len(qItems) > 0 && len(open) == 0,
		fmt.Sprint(open)); err != nil {
		return err
	}
	lostItems, _ := filepath.Glob(filepath.Join(qdir, "*"))
	return expect("both owners' checkpoints quarantined and intact", len(h3.Kept()) == 0 && held >= sizes[ownerA]+sizes[ownerB],
		fmt.Sprintf("%d items, %d bytes held against %d+%d", len(lostItems), held, sizes[ownerA], sizes[ownerB]))
}

// keptEntries are the folders in a domain's kept folder whose record names VM vm's checkpoint name.
func keptEntries(dir, vmID, name string) []string {
	var out []string
	recs, _ := filepath.Glob(filepath.Join(dir, "*"+jail.RecordSuffix))
	for _, p := range recs {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if r, err := jail.ParseKeptRecord(b); err == nil && r.VM == vmID && r.Name == name {
			out = append(out, strings.TrimSuffix(p, jail.RecordSuffix))
		}
	}
	return out
}

// dirBytes is the size of a directory's files.
func dirBytes(dir string) int64 {
	var n int64
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if info, err := d.Info(); err == nil {
				n += info.Size()
			}
		}
		return nil
	})
	return n
}

// canRead reports whether uid:gid could open path for reading, tried on a thread of its own with those credentials.
func canRead(uid, gid int, path string) bool {
	res := make(chan bool, 1)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread ends with its changed credentials
		if _, _, e := unix.RawSyscall(unix.SYS_SETGROUPS, 0, 0, 0); e != 0 {
			res <- false
			return
		}
		if _, _, e := unix.RawSyscall(unix.SYS_SETRESGID, uintptr(gid), uintptr(gid), uintptr(gid)); e != 0 {
			res <- false
			return
		}
		if _, _, e := unix.RawSyscall(unix.SYS_SETRESUID, uintptr(uid), uintptr(uid), uintptr(uid)); e != 0 {
			res <- false
			return
		}
		f, err := os.Open(path)
		if err == nil {
			f.Close()
		}
		res <- err == nil
	}()
	return <-res
}

// driveCapped says whether the VM's VMM reports the guest's disk cap on its drives: 125 MiB/s, and 3,000 operations
// with patch 0009 (counted by runs) or no operation bucket without it (the cgroup holds that).
func driveCapped(ctx context.Context, in *vm.Instance, opRuns bool) bool {
	var cfg struct {
		Drives []struct {
			ID          string `json:"drive_id"`
			RateLimiter *struct {
				Bandwidth *struct {
					Size         int64 `json:"size"`
					OneTimeBurst int64 `json:"one_time_burst"`
				} `json:"bandwidth"`
				Ops *struct {
					Size int64 `json:"size"`
				} `json:"ops"`
			} `json:"rate_limiter"`
		} `json:"drives"`
	}
	if in.Proc.Get(ctx, "/vm/config", &cfg) != nil || len(cfg.Drives) == 0 {
		return false
	}
	for _, d := range cfg.Drives {
		l := d.RateLimiter
		if l == nil || l.Bandwidth == nil || l.Bandwidth.Size != jail.GP3.RBps/10 || l.Bandwidth.OneTimeBurst != 0 {
			return false
		}
		if opRuns && (l.Ops == nil || l.Ops.Size != jail.GP3.RIOps/10) || !opRuns && l.Ops != nil && l.Ops.Size != 0 {
			return false
		}
	}
	return true
}

// buildGoldens boots the kernel in a jail with one network interface, takes a full snapshot, and lays it out as two
// goldens that differ only in their zero-runs list.
func buildGoldens(ctx context.Context, vmmBin, kernel, root string, memMiB int, bootArgs string) (*vm.Golden, *vm.Golden, error) {
	cfg := jail.Config{Kind: jail.KindNative, VMM: vmmBin, Root: filepath.Join(root, "boot"), Cgroup: "odr-ckpt-boot", FirstUID: 970000}
	if err := jail.Setup(cfg); err != nil {
		return nil, nil, err
	}
	const tap = "odrck0"
	_ = exec.Command("ip", "link", "del", tap).Run()
	if out, err := exec.Command("ip", "tuntap", "add", "dev", tap, "mode", "tap", "user", strconv.Itoa(cfg.FirstUID)).CombinedOutput(); err != nil {
		return nil, nil, fmt.Errorf("tap: %v: %s", err, out)
	}
	defer exec.Command("ip", "link", "del", tap).Run()
	j, err := jail.Open(cfg, 0, 810999, "", nil)
	if err != nil {
		return nil, nil, err
	}
	defer j.Release()
	kb, err := os.ReadFile(kernel)
	if err != nil {
		return nil, nil, err
	}
	k := filepath.Join(root, "vmlinux")
	if err := os.WriteFile(k, kb, 0o644); err != nil {
		return nil, nil, err
	}
	if _, err := j.Place(k, "vmlinux", jail.Copy); err != nil {
		return nil, nil, err
	}
	// A drive, as every real image has one: the guest's disk cap is held on it (the kernel never reads it).
	disk := filepath.Join(root, "rootfs.ext4")
	if err := os.WriteFile(disk, make([]byte, 1<<20), 0o644); err != nil {
		return nil, nil, err
	}
	if _, err := j.Place(disk, "rootfs.ext4", jail.Copy); err != nil {
		return nil, nil, err
	}
	cmd := j.Command(os.Stderr, "--api-sock", j.VMMPath("run/api.sock"), "--level", "Warning")
	p, err := fc.StartCmd(ctx, cmd, j.Dir, j.HostPath("run/api.sock"), j.Start)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		j.Kill(cmd.Process)
		<-p.Exited()
	}()
	for _, c := range []struct {
		method, path string
		body         any
	}{
		{"PUT", "/boot-source", map[string]any{"kernel_image_path": j.VMMPath("vmlinux"), "boot_args": bootArgs}},
		{"PUT", "/machine-config", map[string]any{"vcpu_count": 1, "mem_size_mib": memMiB}},
		{"PUT", "/drives/rootfs", map[string]any{"drive_id": "rootfs", "path_on_host": "rootfs.ext4", "is_root_device": false, "is_read_only": true}},
		{"PUT", "/network-interfaces/eth0", map[string]any{"iface_id": "eth0", "host_dev_name": tap, "guest_mac": "06:00:ac:10:00:02"}},
		{"PUT", "/actions", map[string]any{"action_type": "InstanceStart"}},
	} {
		if err := p.Call(ctx, c.method, c.path, c.body); err != nil {
			return nil, nil, fmt.Errorf("boot: %s %s: %w", c.method, c.path, err)
		}
	}
	time.Sleep(300 * time.Millisecond)
	ck, err := j.NewCheckpoint("golden")
	if err != nil {
		return nil, nil, err
	}
	defer ck.Remove()
	if err := p.Pause(ctx); err != nil {
		return nil, nil, err
	}
	if err := p.Snapshot(ctx, j.VMMPath("ckpt/golden/vmstate"), j.VMMPath("ckpt/golden/mem")); err != nil {
		return nil, nil, fmt.Errorf("full snapshot: %w", err)
	}
	if err := ck.Seal("vmstate", "mem"); err != nil {
		return nil, nil, err
	}
	var goldens []*vm.Golden
	for i, runs := range []string{"4000000 100000\n", "5000000 100000\n"} {
		dir := filepath.Join(root, fmt.Sprintf("golden-%d", i))
		_ = os.RemoveAll(dir)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, nil, err
		}
		for _, n := range []string{"vmstate", "mem"} {
			b, err := os.ReadFile(filepath.Join(ck.Path(), n))
			if err != nil {
				return nil, nil, err
			}
			if err := os.WriteFile(filepath.Join(dir, n), b, 0o644); err != nil {
				return nil, nil, err
			}
		}
		if err := os.WriteFile(filepath.Join(dir, "rootfs.ext4"), make([]byte, 1<<20), 0o644); err != nil {
			return nil, nil, err
		}
		if err := os.WriteFile(filepath.Join(dir, vm.ZeroRunsFile), []byte(runs), 0o644); err != nil {
			return nil, nil, err
		}
		// A lean image has holes where its zero runs are: punch them, or every page there counts as written.
		var off, n int64
		fmt.Sscanf(runs, "%x %x", &off, &n)
		mf, err := os.OpenFile(filepath.Join(dir, "mem"), os.O_RDWR, 0)
		if err != nil {
			return nil, nil, err
		}
		err = unix.Fallocate(int(mf.Fd()), unix.FALLOC_FL_PUNCH_HOLE|unix.FALLOC_FL_KEEP_SIZE, off, n)
		mf.Close()
		if err != nil {
			return nil, nil, fmt.Errorf("punch the zero run: %w", err)
		}
		// One page read and one copied before the guest runs (patch 0001), as a template's working set.
		if err := os.WriteFile(filepath.Join(dir, vm.WorkingSetName), []byte("R 1000000\nW 1001000\n"), 0o644); err != nil {
			return nil, nil, err
		}
		goldens = append(goldens, &vm.Golden{Dir: dir, VCPUs: 1, MemMiB: memMiB})
	}
	return goldens[0], goldens[1], nil
}

func footprint(g *vm.Golden) int64 {
	_, start, _ := g.Footprint()
	return start
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// projectOf is a file's XFS quota project (0 when it cannot be read).
func projectOf(path string) uint32 {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	var x struct {
		XFlags, ExtSize, NExtents, ProjID, CowExtSize uint32
		_                                             [8]byte
	}
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, f.Fd(), 0x801c581f, uintptr(unsafe.Pointer(&x))); e != 0 {
		return 0
	}
	return x.ProjID
}
