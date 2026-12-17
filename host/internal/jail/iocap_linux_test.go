//go:build linux

package jail

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestIOLimitLinesAndTheOwnersCeiling(t *testing.T) {
	if got := GP3.Line("259:0"); got != "259:0 rbps=131072000 wbps=131072000 riops=3000 wiops=3000" {
		t.Fatalf("GP3: %s", got)
	}
	if got := (IOLimit{}).Line("8:0"); got != "8:0 rbps=max wbps=max riops=max wiops=max" {
		t.Fatalf("no limit: %s", got)
	}
	budget := IOLimit{RBps: 1 << 30, WBps: 1 << 30, RIOps: 50000, WIOps: 50000}
	// The owner's ceiling: its snapshot budget plus one guest cap per running VM.
	if got := budget.Plus(GP3, 3); got != (IOLimit{1<<30 + 3*131072000, 1<<30 + 3*131072000, 59000, 59000}) {
		t.Fatalf("ceiling for 3 VMs: %+v", got)
	}
	if got := (IOLimit{RBps: 1}).Plus(GP3, 2); got.WBps != 0 {
		t.Fatalf("an unlimited side stays unlimited: %+v", got)
	}
}

// A daemon that stops between a snapshot's raise and its restore leaves a VM's cap raised: the next daemon puts every
// VM's cap back before it resumes or serves anything.
func TestAStartingDaemonResetsEveryVMsCap(t *testing.T) {
	fs := t.TempDir()
	c := Config{CgroupFS: fs, Cgroup: "odr"}
	budget := IOLimit{RBps: 1 << 30, WBps: 1 << 30, RIOps: 50000, WIOps: 50000}
	var vms []string
	for _, p := range []string{"d810000/vm3000", "d810000/vm3001", "d810001/vm3002"} {
		d := filepath.Join(fs, "odr", p)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		// A cgroup's io.max exists already; the writes below only replace its content.
		if err := os.WriteFile(filepath.Join(d, "io.max"), nil, 0o644); err != nil {
			t.Fatal(err)
		}
		vms = append(vms, d)
	}
	// The daemon raised vm3001's cap for a checkpoint and stopped there.
	if err := SetIOMax(vms[1], "259:0", budget); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(fs, "odr", "not-a-domain", "vm1"), 0o755); err != nil {
		t.Fatal(err)
	}
	n, err := ResetVMCaps(c, "259:0", GP3)
	if err != nil || n != 3 {
		t.Fatalf("reset %d: %v", n, err)
	}
	for _, d := range vms {
		b, _ := os.ReadFile(filepath.Join(d, "io.max"))
		if string(b) != GP3.Line("259:0") {
			t.Fatalf("%s: %q", d, b)
		}
	}
	if _, err := os.Stat(filepath.Join(fs, "odr", "not-a-domain", "vm1", "io.max")); err == nil {
		t.Fatal("touched a cgroup outside the trust domains")
	}
}

// The reset names no device: it lowers each cap on the devices the cgroup's own io.max names, so it needs nothing from
// the host's configuration, and a cgroup that names none has no cap to lower.
func TestTheResetLowersACapOnTheDevicesItsCgroupNames(t *testing.T) {
	fs := t.TempDir()
	c := Config{CgroupFS: fs, Cgroup: "odr"}
	raised := IOLimit{RBps: 4 << 30, WBps: 4 << 30, RIOps: 200000, WIOps: 200000}
	mk := func(p, content string) string {
		d := filepath.Join(fs, "odr", p)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "io.max"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return d
	}
	left := mk("d810000/vm3000", raised.Line("259:0"))
	other := mk("d810001/vm3001", GP3.Line("8:16"))
	none := mk("d810001/vm3002", "")
	n, err := ResetVMCaps(c, "", GP3)
	if err != nil || n != 2 {
		t.Fatalf("reset %d: %v", n, err)
	}
	for d, want := range map[string]string{left: GP3.Line("259:0"), other: GP3.Line("8:16"), none: ""} {
		if b, _ := os.ReadFile(filepath.Join(d, "io.max")); string(b) != want {
			t.Fatalf("%s: %q, want %q", d, b, want)
		}
	}
	// Every device a cgroup names is lowered, and one named twice only once.
	two := mk("d810002/vm3003", raised.Line("259:0")+"\n"+raised.Line("8:16")+"\n")
	if got := capDevices(two, "8:16"); !reflect.DeepEqual(got, []string{"8:16", "259:0"}) {
		t.Fatalf("devices %v", got)
	}
}

// A VM whose cap cannot be reset is ended at once (cgroup.kill), never left running at a raised cap; the others are
// reset all the same, and the error names the one ended.
func TestACapThatCannotBeResetEndsItsVM(t *testing.T) {
	fs := t.TempDir()
	c := Config{CgroupFS: fs, Cgroup: "odr"}
	raised := IOLimit{RBps: 4 << 30, WBps: 4 << 30, RIOps: 200000, WIOps: 200000}
	ok := filepath.Join(fs, "odr", "d810000", "vm1")
	stuck := filepath.Join(fs, "odr", "d810000", "vm2")
	for _, d := range []string{ok, stuck} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(ok, "io.max"), []byte(raised.Line("259:0")), 0o644); err != nil {
		t.Fatal(err)
	}
	// vm2's io.max refuses the write (a folder here), as a cgroup that refuses it does.
	if err := os.Mkdir(filepath.Join(stuck, "io.max"), 0o755); err != nil {
		t.Fatal(err)
	}
	n, err := ResetVMCaps(c, "259:0", GP3)
	if n != 1 || err == nil || !strings.Contains(err.Error(), "vm2") || !strings.Contains(err.Error(), "its VM is ended") {
		t.Fatalf("reset %d: %v", n, err)
	}
	if _, kerr := os.Stat(filepath.Join(stuck, "cgroup.kill")); kerr != nil {
		t.Fatalf("the VM whose cap could not be reset was not ended: %v", kerr)
	}
	if _, kerr := os.Stat(filepath.Join(ok, "cgroup.kill")); kerr == nil {
		t.Fatal("a VM whose cap was reset was ended")
	}
	if b, _ := os.ReadFile(filepath.Join(ok, "io.max")); string(b) != GP3.Line("259:0") {
		t.Fatalf("the other VM's cap: %q", b)
	}
}

// A VM whose cap cannot be reset and whose cgroup cannot be killed either is ended through its slot's user: every
// process that runs as FirstUID plus its slot is killed, and no other.
func TestAVMWhoseCgroupCannotBeKilledIsEndedThroughItsUser(t *testing.T) {
	fs, proc := t.TempDir(), t.TempDir()
	c := Config{CgroupFS: fs, Cgroup: "odr"}
	cg := filepath.Join(fs, "odr", "d810000", "vm2")
	// io.max and cgroup.kill both refuse the write (folders here).
	for _, d := range []string{"io.max", "cgroup.kill"} {
		if err := os.MkdirAll(filepath.Join(cg, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	uid := c.withDefaults().FirstUID + 2
	for pid, u := range map[string]int{"4001": uid, "4002": uid + 1, "4003": 0} {
		if err := os.MkdirAll(filepath.Join(proc, pid), 0o755); err != nil {
			t.Fatal(err)
		}
		status := fmt.Sprintf("Name:\tx\nUid:\t%d\t%d\t%d\t%d\n", u, u, u, u)
		if err := os.WriteFile(filepath.Join(proc, pid, "status"), []byte(status), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	prevRoot, prevKill := procRoot, killPID
	var killed []int
	procRoot, killPID = proc, func(pid int) error { killed = append(killed, pid); return nil }
	defer func() { procRoot, killPID = prevRoot, prevKill }()
	n, err := ResetVMCaps(c, "259:0", GP3)
	if n != 0 || err == nil || !strings.Contains(err.Error(), "1 processes of its slot's user killed") {
		t.Fatalf("reset %d: %v", n, err)
	}
	if !reflect.DeepEqual(killed, []int{4001}) {
		t.Fatalf("killed %v, want only the slot user's process 4001", killed)
	}
}

// A freeze the kernel took but has not finished is reported as pending with the cgroup still set to freeze, so its
// caller holds it and thaws it like one that froze in time. A cgroup that cannot be told to freeze is another error.
func TestAFreezeTheKernelHasNotFinishedStillHolds(t *testing.T) {
	prev := freezeWait
	freezeWait = 50 * time.Millisecond
	defer func() { freezeWait = prev }()
	cg := t.TempDir()
	// A cgroup's control files exist already; the writes below only replace their content.
	set := func(name, content string) {
		if err := os.WriteFile(filepath.Join(cg, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	state := func() string {
		b, _ := os.ReadFile(filepath.Join(cg, "cgroup.freeze"))
		return string(b)
	}
	set("cgroup.freeze", "0")
	set("cgroup.events", "populated 1\nfrozen 0\n")
	if err := Freeze(cg); !errors.Is(err, ErrFreezePending) {
		t.Fatalf("a freeze the kernel has not finished: %v", err)
	}
	if state() != "1" {
		t.Fatalf("a pending freeze was undone: cgroup.freeze %q", state())
	}
	set("cgroup.events", "populated 1\nfrozen 1\n")
	if err := Freeze(cg); err != nil {
		t.Fatalf("a freeze the kernel reports done: %v", err)
	}
	if err := Thaw(cg); err != nil || state() != "0" {
		t.Fatalf("thaw: %v, cgroup.freeze %q", err, state())
	}
	if err := Freeze(filepath.Join(cg, "gone")); err == nil || errors.Is(err, ErrFreezePending) {
		t.Fatalf("a cgroup that is gone: %v", err)
	}
}

func TestUnsharedBytesOfAPlainFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, make([]byte, 1<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	n, ok := unsharedBytes(int(f.Fd()))
	if !ok {
		t.Skip("no extent map on this file system")
	}
	// Nothing shares a plain file's blocks: all of it counts.
	if n != 1<<20 {
		t.Fatalf("unshared %d, want %d", n, 1<<20)
	}
}
