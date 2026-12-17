//go:build linux

package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/blink-new/blinkvm/host/internal/jail"
	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/protocol"
)

// check is one line of a suite: a name, whether it passed, and what was seen.
type check struct {
	Name   string `json:"name"`
	Pass   bool   `json:"pass"`
	Detail string `json:"detail,omitempty"`
}

type suite struct {
	mode   string
	checks []check
}

func (s *suite) add(name string, pass bool, format string, a ...any) {
	s.checks = append(s.checks, check{Name: name, Pass: pass, Detail: fmt.Sprintf(format, a...)})
}

func (s *suite) report(label string) error {
	failed := 0
	for _, c := range s.checks {
		b, _ := json.Marshal(c)
		fmt.Println(string(b))
		if !c.Pass {
			failed++
		}
	}
	row, _ := json.Marshal(map[string]any{"metric": "isolation.suite_failures", "unit": "failures", "host": label,
		"mode": s.mode, "date": time.Now().UTC().Format("2006-01-02"),
		"source": "bench/isolation", "value": failed, "n": len(s.checks)})
	fmt.Println(string(row))
	if failed > 0 {
		return fmt.Errorf("%d of %d checks failed", failed, len(s.checks))
	}
	return nil
}

// cmdPair boots two clones in two jails at once and checks that neither VM process can reach the other's files,
// devices or network, that images are read-only to both, and that each jail is empty after its VMM exits.
func cmdPair(args []string) error {
	fs := flag.NewFlagSet("pair", flag.ExitOnError)
	golden := fs.String("golden", "/srv/golden/2cpu", "golden snapshot directory")
	vmm := fs.String("vmm", "/srv/bin/firecracker", "VMM binary")
	root := fs.String("root", "/srv/jail", "jail root")
	shm := fs.String("shm", "/dev/shm/odr-images", "shared-memory directory the image is copied to and bound from")
	gid := fs.Int("gid", 800000, "trust domain group")
	host := fs.String("host", "", "host label")
	sparse := fs.Bool("sparse", false, "publish the image with holes (zero regions not instantiated by the worker)")
	_ = fs.Parse(args)
	sparseImage = *sparse
	cfg := jail.Config{Kind: jail.KindNative, VMM: *vmm, Root: *root}
	if err := jail.Setup(cfg); err != nil {
		return err
	}
	domain, err := jail.EnsureDomain(cfg, *gid)
	if err != nil {
		return err
	}
	imgCg := filepath.Join(domain, "images")
	if err := os.MkdirAll(imgCg, 0o755); err != nil {
		return err
	}
	img, err := shmImage(*golden, *shm, *gid, imgCg)
	if err != nil {
		return err
	}
	up, err := netslot.Uplink()
	if err != nil {
		return err
	}
	if err := netslot.SetupHost(up); err != nil {
		return err
	}
	s := &suite{mode: "two VMs in two jails side by side, " + vmmVersion(*vmm)}
	type vm struct {
		slot   *netslot.Slot
		j      *jail.Jail
		cmd    *exec.Cmd
		exited <-chan error
	}
	vms := make([]*vm, 2)
	for i := range vms {
		idx := 150 + i
		sl, err := netslot.CreateFor(*gid, idx)
		if err != nil {
			return err
		}
		defer sl.Destroy()
		j, err := jail.Open(cfg, idx, *gid, sl.NSPath(), jail.Limits{"memory.max": strconv.Itoa(2560 << 20), "pids.max": "64"})
		if err != nil {
			return err
		}
		vms[i] = &vm{slot: sl, j: j}
	}
	// Both restore at the same time, from the same image, each in its own jail.
	type res struct {
		i      int
		exited <-chan error
		cmd    *exec.Cmd
		err    error
	}
	done := make(chan res, 2)
	for i, v := range vms {
		go func(i int, v *vm) {
			_, exited, cmd, err := cloneFrom(v.j, *golden, img, v.slot.Tap)
			done <- res{i, exited, cmd, err}
		}(i, v)
	}
	for range vms {
		r := <-done
		if r.err != nil {
			s.add(fmt.Sprintf("vm%d restores and its agent answers", r.i), false, "%v", r.err)
			continue
		}
		vms[r.i].cmd, vms[r.i].exited = r.cmd, r.exited
		s.add(fmt.Sprintf("vm%d restores and its agent answers", r.i), true, "pid %d", r.cmd.Process.Pid)
	}
	for i, v := range vms {
		if v.cmd == nil {
			continue
		}
		h, err := Inspect(v.cmd.Process.Pid)
		if err != nil {
			s.add(fmt.Sprintf("vm%d inspect", i), false, "%v", err)
			continue
		}
		checkHoldings(s, fmt.Sprintf("vm%d", i), h, v.j)
		bad, n := auditDescriptors(v.cmd.Process.Pid, v.j.Dir)
		s.add(fmt.Sprintf("vm%d holds no directory and no file outside its allow-list", i), len(bad) == 0, "%d descriptors; %v", n, bad)
		bad, sum := seccompRefusalsApart(v.cmd.Process.Pid)
		s.add(fmt.Sprintf("vm%d's seccomp filter refuses every escape call on every thread", i), len(bad) == 0, "%s; %v", sum, bad)
	}
	if vms[0].cmd != nil && vms[1].cmd != nil {
		a, b := vms[0].j, vms[1].j
		s.add("the two VMs run as different users", a.UID != b.UID, "%d and %d", a.UID, b.UID)
		// What an escaped VMM of vm0 could do with its user and group, on the host's paths.
		probe := func(name string, uid, gid int, path, mode string, want bool) {
			err := openAs(uid, gid, path, mode)
			s.add(name, (err == nil) == want, "%s %s as %d:%d: %v", mode, path, uid, gid, err)
		}
		probe("vm0 cannot read vm1's disk", a.UID, a.GID, b.HostPath("rootfs.ext4"), "r", false)
		probe("vm0 cannot write vm1's disk", a.UID, a.GID, b.HostPath("rootfs.ext4"), "w", false)
		probe("vm0 cannot connect to vm1's vsock socket", a.UID, a.GID, b.HostPath("v.sock"), "c", false)
		probe("vm0 cannot connect to vm1's API socket", a.UID, a.GID, b.HostPath("run/api.sock"), "c", false)
		probe("vm0 cannot open vm1's KVM node", a.UID, a.GID, b.HostPath("dev/kvm"), "w", false)
		mem, state := filepath.Join(img, "mem"), filepath.Join(img, "vmstate")
		probe("vm0 can read its trust domain's image", a.UID, a.GID, mem, "r", true)
		probe("vm0 cannot write the image", a.UID, a.GID, mem, "w", false)
		probe("vm0 cannot write the image's VM state", a.UID, a.GID, state, "w", false)
		probe("another trust domain's VM cannot read the image", a.UID+1000, *gid+1, mem, "r", false)
		probe("vm0 cannot reach its own jail from the host side", a.UID, a.GID, a.HostPath("mem"), "r", false)
		probe("vm0 cannot list vm1's jail", a.UID, a.GID, b.Dir, "r", false)
		// Taps: each VM's tap lives in its own namespace; vm0's user cannot attach to vm1's tap even from vm1's namespace.
		err := tapIn(a.UID, a.GID, vms[0].slot.NSPath(), vms[1].slot.Tap)
		s.add("vm0's user cannot attach to vm1's tap", err != nil, "%v", err)
		err = tapIn(b.UID, b.GID, vms[1].slot.NSPath(), "odrtx")
		s.add("vm1's user cannot create a new tap", err != nil, "%v", err)
	}
	before := memStats(jail.DomainCgroup(cfg, *gid), vms[0].j.Cgroup, vms[1].j.Cgroup, imgCg)
	for i, v := range vms {
		if v.cmd == nil {
			continue
		}
		// Read most of the guest's files (image pages) and write 256 MiB of new memory (the VM's own pages).
		ev, err := execGuest(v.j.HostPath("v.sock"), "cat /usr/bin/* /usr/lib/x86_64-linux-gnu/*.so* > /dev/null 2>&1; "+
			"head -c 268435456 /dev/zero | tail -c 1 > /dev/null; echo ok")
		s.add(fmt.Sprintf("vm%d runs a command through the jail's vsock socket", i), err == nil && strings.Contains(ev, "ok"), "%q %v", ev, err)
	}
	after := memStats(jail.DomainCgroup(cfg, *gid), vms[0].j.Cgroup, vms[1].j.Cgroup, imgCg)
	for _, m := range []struct{ name, cg string }{{"domain", jail.DomainCgroup(cfg, *gid)}, {"images", imgCg}, {"vm0", vms[0].j.Cgroup}, {"vm1", vms[1].j.Cgroup}} {
		b, _ := json.Marshal(map[string]any{"memory": m.name, "cgroup": m.cg, "after_restore": before[m.cg], "after_work": after[m.cg]})
		fmt.Println(string(b))
	}
	imgShmem := after[imgCg]["shmem"]
	s.add("image pages are charged to the image worker's cgroup", imgShmem > 1<<20, "images shmem %d MiB", imgShmem>>20)
	for i, v := range vms {
		if v.cmd == nil {
			continue
		}
		vs := after[v.j.Cgroup]
		// A VMM owns a few pages of shared memory of its own (12 KiB measured); an image page charged to a VM shows up
		// as hundreds of MiB.
		s.add(fmt.Sprintf("vm%d is charged no image page", i), vs["shmem"] < 1<<20, "vm%d shmem %d KiB, anon %d MiB", i, vs["shmem"]>>10, vs["anon"]>>20)
	}
	// The domain's namespace: no abstract unix socket of the host, no interface but its taps and its uplink.
	if vms[0].cmd != nil {
		namespaceChecks(s, "vm0", vms[0].j.UID, vms[0].j.GID, vms[0].slot.NS)
	}
	for i, v := range vms {
		if v.cmd == nil {
			continue
		}
		v.j.Kill(v.cmd.Process)
		<-v.exited
		err := v.j.Release()
		left := leftovers(v.j)
		s.add(fmt.Sprintf("vm%d's jail holds only the pooled entries after exit", i), err == nil && len(left) == 0, "release: %v; left: %v", err, left)
	}
	label := *host
	if label == "" {
		label = hostLabel()
	}
	return s.report(label)
}

// sparseImage leaves zero regions of the published image as holes.
var sparseImage bool

// shmImage copies the golden memory and state into a trust domain's image directory in shared memory, as the image
// worker would publish them: owned by root, readable by the domain's group, never writable by a VM.
func shmImage(golden, dir string, gid int, cgroup string) (string, error) {
	d := filepath.Join(dir, strconv.Itoa(gid), filepath.Base(golden))
	_ = os.RemoveAll(d) // always republish, so the image worker's cgroup is the one that instantiates every page
	cg, err := os.Open(cgroup)
	if err != nil {
		return "", err
	}
	defer cg.Close()
	// <dir> is traversable by all; <dir>/<gid> and below only by the domain's group.
	for _, p := range []struct {
		path string
		gid  int
		mode os.FileMode
	}{{dir, 0, 0o711}, {filepath.Dir(d), gid, 0o750}, {d, gid, 0o750}} {
		if err := os.MkdirAll(p.path, p.mode); err != nil {
			return "", err
		}
		if err := os.Chown(p.path, 0, p.gid); err != nil {
			return "", err
		}
		if err := os.Chmod(p.path, p.mode); err != nil {
			return "", err
		}
	}
	for _, f := range []string{"vmstate", "mem"} {
		// The worker copies the data, then fills every hole with zero pages, so no VM's first fault allocates a page
		// of the shared file (and has it charged to the VM's cgroup) when sparse is off.
		script := `cp --sparse=always "$1" "$2"`
		if !sparseImage {
			script += ` && fallocate -l "$(stat -c %s "$1")" "$2"`
		}
		cp := exec.Command("sh", "-c", script, "sh", filepath.Join(golden, f), filepath.Join(d, f))
		cp.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(cg.Fd())}
		out, err := cp.CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("publish %s: %v: %s", f, err, out)
		}
		if err := os.Chown(filepath.Join(d, f), 0, gid); err != nil {
			return "", err
		}
		if err := os.Chmod(filepath.Join(d, f), 0o440); err != nil {
			return "", err
		}
	}
	return d, nil
}

// cloneFrom is clone with the image bound read-only from shared memory instead of hard-linked.
func cloneFrom(j *jail.Jail, golden, img, tap string) (map[string]float64, <-chan error, *exec.Cmd, error) {
	return cloneWithLoad(j, golden, func() (string, string, error) {
		state, err := j.Place(filepath.Join(img, "vmstate"), "vmstate", jail.Bind)
		if err != nil {
			return "", "", err
		}
		mem, err := j.Place(filepath.Join(img, "mem"), "mem", jail.Bind)
		return state, mem, err
	}, tapOverride(tap))
}

func checkHoldings(s *suite, name string, h *Holdings, j *jail.Jail) {
	zero := "0000000000000000"
	s.add(name+" runs as its own user", len(h.UID) == 4 && h.UID[0] == j.UID && h.UID[1] == j.UID && h.UID[2] == j.UID && h.UID[3] == j.UID, "uid %v", h.UID)
	s.add(name+" runs in its trust domain's group only", len(h.GID) == 4 && h.GID[0] == j.GID && h.GID[2] == j.GID && len(h.Groups) == 0, "gid %v groups %v", h.GID, h.Groups)
	s.add(name+" holds no capability", h.Caps["CapEff"] == zero && h.Caps["CapPrm"] == zero && h.Caps["CapInh"] == zero && h.Caps["CapAmb"] == zero, "%v", h.Caps)
	s.add(name+" cannot gain privileges", h.NoNewPrivs, "NoNewPrivs=%v", h.NoNewPrivs)
	all := len(h.Seccomp) > 0
	for name, m := range h.Seccomp {
		comm, _, _ := strings.Cut(name, "/")
		all = all && (m == 2 || jail.KernelWorker(comm))
	}
	s.add(name+" has a seccomp filter on every thread", all, "%v", h.Seccomp)
	s.add(name+" is rooted in its jail", h.Root == j.Dir, "root %s", h.Root)
	// Each VMM is in its trust domain's network namespace, never the host's: abstract unix sockets are scoped by
	// network namespace, so a VMM in the host's could reach every one the host listens on.
	own := true
	for _, ns := range h.SharedNS {
		own = own && (ns == "user" || ns == "cgroup")
	}
	s.add(name+" has its own mount, network, PID, IPC and UTS namespaces", own, "shares %v with the host", h.SharedNS)
	s.add(name+" is in its own cgroup under its trust domain's", strings.HasSuffix(h.Cgroup, fmt.Sprintf("/d%d/%s", j.GID, j.ID)), "%s", h.Cgroup)
}

// openAs opens (r, w) or connects to (c) path as uid:gid in a child process, the way an escaped VMM with that identity would.
func openAs(uid, gid int, path, mode string) error {
	self, _ := os.Executable()
	cmd := exec.Command(self, "probe-open", mode, path)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: []uint32{}}}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return errors.New(strings.TrimSpace(string(out)))
	}
	return nil
}

// leftovers lists what is still in a released jail besides the entries a native slot keeps.
func leftovers(j *jail.Jail) []string {
	var out []string
	_ = filepath.Walk(j.Dir, func(p string, info os.FileInfo, err error) error {
		if err != nil || p == j.Dir {
			return nil
		}
		rel := strings.TrimPrefix(p, j.Dir+"/")
		switch rel {
		case "dev", "dev/net", "dev/kvm", "dev/net/tun", "dev/urandom", "run", "firecracker":
			return nil
		}
		if pooledVolsDir(rel, info) {
			return nil
		}
		out = append(out, rel)
		return nil
	})
	return out
}

// pooledVolsDir reports the jail's vols/ directory itself: a native slot makes it once (root-owned, 0555) and its
// release empties it, so it stays between VMs. Only the directory passes: anything under it (a volume a VM left) is
// walked and reported on its own, and a vols that is a link or a file is reported too.
func pooledVolsDir(rel string, info os.FileInfo) bool {
	return rel == "vols" && info != nil && info.IsDir()
}

// memStats reads memory.current and the anon, file and shmem lines of memory.stat for each cgroup.
func memStats(cgroups ...string) map[string]map[string]int64 {
	out := map[string]map[string]int64{}
	for _, cg := range cgroups {
		m := map[string]int64{}
		if b, err := os.ReadFile(filepath.Join(cg, "memory.current")); err == nil {
			m["current"], _ = strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
		}
		b, _ := os.ReadFile(filepath.Join(cg, "memory.stat"))
		for _, line := range strings.Split(string(b), "\n") {
			k, v, ok := strings.Cut(line, " ")
			if ok && (k == "anon" || k == "file" || k == "shmem" || k == "kernel" || k == "pagetables") {
				m[k], _ = strconv.ParseInt(v, 10, 64)
			}
		}
		out[cg] = m
	}
	return out
}

// execGuest runs one shell command in the guest through its agent and returns the output.
func execGuest(uds, command string) (string, error) {
	c, err := net.Dial("unix", uds)
	if err != nil {
		return "", err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(60 * time.Second))
	if _, err := fmt.Fprintf(c, "CONNECT %d\n", protocol.GuestPort); err != nil {
		return "", err
	}
	r := bufio.NewReader(c)
	if line, err := r.ReadString('\n'); err != nil || !strings.HasPrefix(line, "OK ") {
		return "", fmt.Errorf("vsock connect: %q %v", line, err)
	}
	if err := json.NewEncoder(c).Encode(protocol.Request{Op: "exec", Commands: []string{command}, UnixNano: time.Now().UnixNano()}); err != nil {
		return "", err
	}
	line, err := r.ReadBytes('\n')
	if err != nil {
		return "", err
	}
	var ev protocol.Event
	if err := json.Unmarshal(line, &ev); err != nil {
		return "", err
	}
	return ev.Detail, nil
}
