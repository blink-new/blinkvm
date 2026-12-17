//go:build linux

package jail

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// Device nodes a VMM needs inside its jail: KVM, the tap driver, and a random source.
var devices = []struct {
	path         string
	major, minor uint32
}{
	{"dev/kvm", 10, 232},
	{"dev/net/tun", 10, 200},
	{"dev/urandom", 1, 9},
}

// Setup prepares what every jail on the host shares: the jail root and the parent cgroup with its controllers.
func Setup(c Config) error {
	c = c.withDefaults()
	if err := os.MkdirAll(c.Root, 0o711); err != nil {
		return err
	}
	if c.Kind == KindRoot {
		return nil
	}
	parent := filepath.Join(c.CgroupFS, c.Cgroup)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return fmt.Errorf("parent cgroup: %w", err)
	}
	// The root hands controllers down only once something asks: on a host fresh from boot (the daemon starting under
	// systemd) cpu, memory, pids and io may not be on yet, and every child would then fail to enable them.
	for _, ctl := range []string{"cpu", "cpuset", "memory", "pids", "io"} {
		_ = os.WriteFile(filepath.Join(c.CgroupFS, "cgroup.subtree_control"), []byte("+"+ctl), 0)
	}
	for _, ctl := range []string{"cpu", "cpuset", "memory", "pids", "io"} {
		// A controller the host does not offer is skipped; the limits that need it then fail loudly when written.
		_ = os.WriteFile(filepath.Join(parent, "cgroup.subtree_control"), []byte("+"+ctl), 0)
	}
	return nil
}

// Open builds (or rebuilds) slot's jail for a VM of trust domain gid. netns is the slot's network namespace path, or
// "" for a slot that lives in the host's namespace.
func Open(c Config, slot, gid int, netns string, limits Limits) (*Jail, error) {
	c = c.withDefaults()
	id := ID(slot)
	j := &Jail{cfg: c, ID: id, Slot: slot, UID: c.FirstUID + slot, GID: gid, NetNS: netns, limits: limits,
		Dir: Dir(c.Root, c.VMM, id)}
	if err := os.MkdirAll(filepath.Dir(j.Dir), 0o700); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(j.Dir, 0o700); err != nil {
		return nil, err
	}
	if err := j.wipe(false); err != nil {
		return nil, err
	}
	switch c.Kind {
	case KindRoot:
		return j, os.MkdirAll(filepath.Join(j.Dir, "run"), 0o700)
	case KindJailer:
		// The jailer creates the folders and device nodes itself at every start, and refuses to run when a device
		// node is left over, so the jail stays empty between VMs.
		if c.JailerCgroup {
			if len(limits) > 0 {
				j.Cgroup = filepath.Join(c.CgroupFS, c.Cgroup, id) // the jailer's own layout: <parent>/<id>
			}
			return j, nil
		}
		return j, j.makeCgroup()
	}
	// KindNative: everything that does not change between VMs is made here, once per slot. When ReadOnlyRoot is set
	// (volume-capable VMs), the jail root and vols/ are root-owned 0555 so a compromised VMM can never rename or swap
	// vols/vol<i>; VMM-writable sockets (api.sock, v.sock) live in run/. Otherwise the legacy layout keeps root
	// VMM-writable for existing plain goldens whose vmstate names /v.sock.
	dirs := []struct {
		name  string
		owned bool
		mode  os.FileMode
	}{
		{"", !c.ReadOnlyRoot, 0o555},
		{"dev", false, 0o555},
		{"dev/net", false, 0o555},
		{"vols", false, 0o555},
		{"run", true, 0o700},
	}
	if !c.ReadOnlyRoot {
		dirs[0].mode = 0o700
		dirs[1].mode = 0o711
		dirs[2].mode = 0o711
	}
	for _, d := range dirs {
		p := filepath.Join(j.Dir, d.name)
		if err := os.MkdirAll(p, 0o711); err != nil {
			return nil, err
		}
		uid, gid := 0, 0
		mode := d.mode
		if d.owned {
			uid, gid, mode = j.UID, j.GID, 0o700
		}
		if err := os.Chown(p, uid, gid); err != nil {
			return nil, err
		}
		if err := os.Chmod(p, mode); err != nil {
			return nil, err
		}
	}
	for _, d := range devices {
		p := filepath.Join(j.Dir, d.path)
		if err := unix.Mknod(p, unix.S_IFCHR|0o600, int(unix.Mkdev(d.major, d.minor))); err != nil && !os.IsExist(err) {
			return nil, fmt.Errorf("mknod %s: %w", p, err)
		}
		if err := os.Chown(p, j.UID, j.GID); err != nil {
			return nil, err
		}
	}
	bin, err := domainBinary(c, gid)
	if err != nil {
		return nil, err
	}
	// A jail directory that hands down an XFS quota project refuses this link; no jail directory should (quotas go
	// on the VM's own files). Not every file system has projects, so a failure here is not an error.
	_ = setProject(j.Dir, 0, false)
	if err := os.Link(bin, filepath.Join(j.Dir, filepath.Base(c.VMM))); err != nil {
		return nil, fmt.Errorf("link the VMM into the jail: %w", err)
	}
	return j, j.makeCgroup()
}

// EnsureDomain creates trust domain gid's cgroup with the cpu, memory and pids controllers passed down to its
// children, and returns its path. Every child (VMs, the image worker, checkpoints) must be created after this:
// a child made before the controllers are enabled counts nothing.
func EnsureDomain(c Config, gid int) (string, error) {
	domain := DomainCgroup(c, gid)
	if err := os.MkdirAll(domain, 0o755); err != nil {
		return "", fmt.Errorf("domain cgroup: %w", err)
	}
	for _, ctl := range []string{"cpu", "memory", "pids"} {
		if err := os.WriteFile(filepath.Join(domain, "cgroup.subtree_control"), []byte("+"+ctl), 0); err != nil {
			return "", fmt.Errorf("domain cgroup %s: enable %s: %w", domain, ctl, err)
		}
	}
	_ = os.WriteFile(filepath.Join(domain, "cgroup.subtree_control"), []byte("+io"), 0) // when the host offers it
	_ = os.WriteFile(filepath.Join(domain, "cgroup.subtree_control"), []byte("+cpuset"), 0)
	return domain, nil
}

// makeCgroup creates the VM's cgroup under its trust domain's (<parent>/d<gid>/vm<slot>) and writes its limits; the
// VMM is later created inside it. The domain's own limit, and the cgroup of the worker that loads its images, are
// the daemon's: the jail only makes sure the domain cgroup exists and passes its controllers down.
func (j *Jail) makeCgroup() error {
	domain, err := EnsureDomain(j.cfg, j.GID)
	if err != nil {
		return err
	}
	j.Cgroup = filepath.Join(domain, j.ID)
	if err := os.MkdirAll(j.Cgroup, 0o755); err != nil {
		return fmt.Errorf("cgroup: %w", err)
	}
	for k, v := range j.limits {
		if err := os.WriteFile(filepath.Join(j.Cgroup, k), []byte(v), 0); err != nil {
			return fmt.Errorf("cgroup %s=%s: %w", k, v, err)
		}
	}
	return nil
}

// SetLimit records a cgroup limit key on the jail so a subsequent MoveCgroup carries the updated value (for example
// io.max written after launch).
func (j *Jail) SetLimit(k, v string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.limits == nil {
		j.limits = Limits{}
	}
	j.limits[k] = v
}

// MoveCgroup freezes the old cgroup so no concurrent fork can escape migration, creates a fresh VM cgroup under trust
// domain newGID with every configured limit enforced, moves every PID into it, verifies the old cgroup is completely
// empty before removing it, and fails closed (rolling back and thawing) on any error.
func (j *Jail) MoveCgroup(newGID int) error {
	if j.Cgroup == "" || j.cfg.JailerCgroup {
		return nil
	}
	domain, err := EnsureDomain(j.cfg, newGID)
	if err != nil {
		return err
	}
	newCG := filepath.Join(domain, j.ID)
	oldCG := j.Cgroup
	if newCG == oldCG {
		return nil
	}
	if err := os.MkdirAll(newCG, 0o755); err != nil {
		return fmt.Errorf("move cgroup mkdir: %w", err)
	}
	j.mu.Lock()
	lims := make(Limits, len(j.limits))
	for k, v := range j.limits {
		lims[k] = v
	}
	j.mu.Unlock()
	for k, v := range lims {
		if err := os.WriteFile(filepath.Join(newCG, k), []byte(v), 0); err != nil {
			_ = os.Remove(newCG)
			return fmt.Errorf("move cgroup %s=%s: %w", k, v, err)
		}
	}
	froze := false
	if _, serr := os.Stat(filepath.Join(oldCG, "cgroup.freeze")); serr == nil {
		if err := Freeze(oldCG); err != nil {
			_ = Thaw(oldCG)
			_ = os.Remove(newCG)
			return fmt.Errorf("move cgroup freeze old: %w", err)
		}
		froze = true
	}
	rollback := func(moved []string) {
		for _, m := range moved {
			_ = os.WriteFile(filepath.Join(oldCG, "cgroup.procs"), []byte(m), 0)
		}
		if froze {
			_ = Thaw(oldCG)
		}
		_ = os.Remove(newCG)
	}
	procs, err := os.ReadFile(filepath.Join(oldCG, "cgroup.procs"))
	if err != nil {
		rollback(nil)
		return fmt.Errorf("move cgroup read procs: %w", err)
	}
	var moved []string
	for _, line := range strings.Fields(string(procs)) {
		if err := os.WriteFile(filepath.Join(newCG, "cgroup.procs"), []byte(line), 0); err != nil {
			rollback(moved)
			return fmt.Errorf("move cgroup pid %s: %w", line, err)
		}
		moved = append(moved, line)
	}
	// Verify no PID remains in oldCG before removing it and switching j.Cgroup.
	if rem, rerr := os.ReadFile(filepath.Join(oldCG, "cgroup.procs")); rerr != nil || len(strings.Fields(string(rem))) > 0 {
		rollback(moved)
		if rerr != nil {
			return fmt.Errorf("move cgroup verify empty: %w", rerr)
		}
		return fmt.Errorf("move cgroup: processes remained in old cgroup %s after migration", oldCG)
	}
	if froze {
		_ = Thaw(oldCG)
	}
	if err := os.Remove(oldCG); err != nil && !errors.Is(err, os.ErrNotExist) {
		// Re-populate oldCG if removal failed unexpectedly so Destroy still targets a valid cgroup.
		for _, m := range moved {
			_ = os.WriteFile(filepath.Join(oldCG, "cgroup.procs"), []byte(m), 0)
		}
		_ = os.Remove(newCG)
		return fmt.Errorf("move cgroup remove old %s: %w", oldCG, err)
	}
	j.Cgroup = newCG
	_ = os.Remove(filepath.Dir(oldCG)) // remove empty ephemeral domain cgroup dir; harmlessly fails if non-empty
	return nil
}

// domainBinary returns the trust domain's own copy of the VMM. VMs of one domain share its pages; VMs of different
// domains never do, so the binary's pages cannot be used to watch another domain's VMM through the CPU cache.
func domainBinary(c Config, gid int) (string, error) {
	dir := filepath.Join(c.Root, "bin", strconv.Itoa(gid))
	p := filepath.Join(dir, filepath.Base(c.VMM))
	if _, err := os.Stat(p); err == nil {
		return p, nil
	}
	// One copy at a time: two launches in one domain at once (a sandbox team's create beside its ready clone) would
	// otherwise write the same temporary file, and one could rename the other's half-written copy into place.
	domainBinaryMu.Lock()
	defer domainBinaryMu.Unlock()
	if _, err := os.Stat(p); err == nil {
		return p, nil
	}
	if err := os.MkdirAll(dir, 0o711); err != nil {
		return "", err
	}
	tmp := p + ".tmp"
	if err := copyFile(c.VMM, tmp, 0o555); err != nil {
		return "", err
	}
	return p, os.Rename(tmp, p)
}

// DomainVMM is the path of the jail's trust domain's own copy of the VMM (domainBinary): the host's root-owned file
// outside the jail that the jail's link to the VMM names.
func (j *Jail) DomainVMM() string {
	c := j.Config()
	return filepath.Join(c.Root, "bin", strconv.Itoa(j.GID), filepath.Base(c.VMM))
}

// domainBinaryMu serializes making a domain's VMM copy (domainBinary); it is taken once per domain, at its first VM.
var domainBinaryMu sync.Mutex

// copyFile copies src to dst; copy_file_range makes it a reflink on XFS and Btrfs.
func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// How says how a file is placed in a jail.
type How int

const (
	// Link hard-links a read-only file (a memory image or VM state on the same file system).
	Link How = iota
	// Bind mounts a read-only file from another file system (a memory image in the shared-memory mount).
	Bind
	// Own reflinks a file and gives it to the jail's user: the VM's writable disk.
	Own
	// Device creates a block device node owned by the jail's user: the VM's disk from the store.
	Device
	// Copy reflinks a read-only file privately for this VM, owned by root and readable by the trust domain's group:
	// on a host shared by teams each VM maps its own copy of the image, so no page is shared (the copy's cached
	// pages belong to it alone, measured on XFS) and the copy is deleted with the VM.
	Copy
)

// Place makes src visible inside the jail as /name and returns the path the VMM should use for it.
func (j *Jail) Place(src, name string, how How) (string, error) {
	inside, err := cleanName(name)
	if err != nil {
		return "", err
	}
	dst := j.HostPath(inside)
	// A file in a subdirectory (/image/...) gets a root-owned directory the VMM may only pass through.
	if dir := filepath.Dir(dst); dir != j.Dir {
		if err := os.MkdirAll(dir, 0o711); err != nil {
			return "", err
		}
	}
	switch how {
	case Link:
		err = os.Link(src, dst)
	case Own:
		err = reflink(src, dst)
		if err == nil {
			err = os.Chown(dst, j.UID, j.GID)
		}
		if err == nil && j.quotaProj != 0 {
			err = setProject(dst, j.quotaProj, false) // the VM's writes count against its slot's quota
		}
	case Copy:
		err = reflink(src, dst)
		if err == nil {
			err = os.Chown(dst, 0, j.GID)
		}
		if err == nil {
			err = os.Chmod(dst, 0o440)
		}
		if err == nil && j.quotaProj != 0 {
			err = setProject(dst, j.quotaProj, false)
		}
	case Bind:
		if err = os.WriteFile(dst, nil, 0o400); err == nil {
			err = unix.Mount(src, dst, "", unix.MS_BIND, "")
			if err == nil {
				j.mu.Lock()
				j.placed = append(j.placed, placed{path: dst, mount: true})
				j.mu.Unlock()
				err = unix.Mount("", dst, "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV, "")
			}
		}
	case Device:
		var st unix.Stat_t
		if err = unix.Stat(src, &st); err == nil {
			if st.Mode&unix.S_IFMT != unix.S_IFBLK {
				return "", fmt.Errorf("%s is not a block device", src)
			}
			err = unix.Mknod(dst, unix.S_IFBLK|0o600, int(st.Rdev))
			if err == nil {
				err = os.Chown(dst, j.UID, j.GID)
			}
		}
	}
	if err != nil {
		return "", fmt.Errorf("place %s as %s: %w", src, inside, err)
	}
	if how != Bind {
		j.mu.Lock()
		j.placed = append(j.placed, placed{path: dst})
		j.mu.Unlock()
	}
	return j.VMMPath(inside), nil
}

// PlaceBytes writes a read-only file directly into the jail as /name (owned by root:<GID>, mode 0440, charged to
// the jail's quota project when set) without reflinking across filesystems.
func (j *Jail) PlaceBytes(name string, data []byte) (string, error) {
	inside, err := cleanName(name)
	if err != nil {
		return "", err
	}
	dst := j.HostPath(inside)
	if dir := filepath.Dir(dst); dir != j.Dir {
		if err := os.MkdirAll(dir, 0o711); err != nil {
			return "", err
		}
	}
	err = os.WriteFile(dst, data, 0o600)
	if err == nil {
		err = os.Chown(dst, 0, j.GID)
	}
	if err == nil {
		err = os.Chmod(dst, 0o440)
	}
	if err == nil && j.quotaProj != 0 {
		err = setProject(dst, j.quotaProj, false)
	}
	if err != nil {
		_ = os.Remove(dst)
		return "", fmt.Errorf("place bytes as %s: %w", inside, err)
	}
	j.mu.Lock()
	j.placed = append(j.placed, placed{path: dst})
	j.mu.Unlock()
	return j.VMMPath(inside), nil
}

func reflink(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer out.Close()
	return unix.IoctlFileClone(int(out.Fd()), int(in.Fd()))
}

// VMMPath is how the VMM names a path inside its jail: the path itself when jailed, the host path when not.
func (j *Jail) VMMPath(inside string) string {
	if j.cfg.Kind == KindRoot {
		return j.HostPath(inside)
	}
	return filepath.Clean("/" + inside)
}

// Command builds the VMM's process for this jail. vmmArgs name paths as VMMPath does. The process starts in the
// jail's root (relative paths in a snapshot resolve there).
func (j *Jail) Command(console io.Writer, vmmArgs ...string) *exec.Cmd {
	var cmd *exec.Cmd
	switch j.cfg.Kind {
	case KindRoot:
		args := append([]string{j.cfg.VMM}, vmmArgs...)
		if j.NetNS != "" {
			args = append([]string{"ip", "netns", "exec", filepath.Base(j.NetNS)}, args...)
		}
		cmd = exec.Command(args[0], args[1:]...)
		cmd.Dir = j.Dir
	case KindJailer:
		args := j.JailerArgs(vmmArgs...)
		cmd = exec.Command(args[0], args[1:]...)
	case KindNative:
		name := "/" + filepath.Base(j.cfg.VMM)
		cmd = &exec.Cmd{Path: name, Args: append([]string{name}, vmmArgs...), Dir: "/", Env: []string{}}
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Chroot:     j.Dir,
			Credential: &syscall.Credential{Uid: uint32(j.UID), Gid: uint32(j.GID), Groups: []uint32{}},
			Cloneflags: syscall.CLONE_NEWPID | syscall.CLONE_NEWIPC | syscall.CLONE_NEWUTS | syscall.CLONE_NEWNS,
			Setsid:     true,
		}
	}
	if console != nil {
		cmd.Stdout, cmd.Stderr = console, console
	}
	return cmd
}

// Start starts the process Command built. For a native jail it joins the slot's network namespace from a locked
// thread, so the new process is born in it, and places the process in the VM's cgroup as it is created.
func (j *Jail) Start(cmd *exec.Cmd) error {
	if j.cfg.Kind == KindRoot || (j.cfg.Kind == KindJailer && j.cfg.JailerCgroup) {
		return cmd.Start()
	}
	cg, err := os.Open(j.Cgroup)
	if err != nil {
		return err
	}
	defer cg.Close()
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.UseCgroupFD = true
	cmd.SysProcAttr.CgroupFD = int(cg.Fd())
	if j.cfg.Kind == KindJailer {
		return cmd.Start() // the jailer joins the network namespace, sets limits and drops privileges itself
	}
	if j.NetNS == "" {
		err = cmd.Start()
	} else {
		err = startInNetNS(j.NetNS, cmd)
	}
	if err != nil {
		return err
	}
	pid := cmd.Process.Pid
	_ = unix.Prlimit(pid, unix.RLIMIT_NOFILE, &unix.Rlimit{Cur: uint64(j.cfg.NoFile), Max: uint64(j.cfg.NoFile)}, nil)
	if j.cfg.FileSize > 0 {
		_ = unix.Prlimit(pid, unix.RLIMIT_FSIZE, &unix.Rlimit{Cur: uint64(j.cfg.FileSize), Max: uint64(j.cfg.FileSize)}, nil)
	}
	return nil
}

func startInNetNS(path string, cmd *exec.Cmd) error {
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		self, err := os.Open("/proc/thread-self/ns/net")
		if err != nil {
			errc <- err
			return
		}
		defer self.Close()
		ns, err := os.Open(path)
		if err != nil {
			errc <- err
			return
		}
		err = unix.Setns(int(ns.Fd()), unix.CLONE_NEWNET)
		ns.Close()
		if err != nil {
			errc <- err
			return
		}
		err = cmd.Start()
		// A thread that cannot return to the host's namespace dies with this goroutine instead of being reused.
		if unix.Setns(int(self.Fd()), unix.CLONE_NEWNET) == nil {
			runtime.UnlockOSThread()
		}
		errc <- err
	}()
	return <-errc
}

// Kill ends every process in the jail: the whole cgroup when there is one, else the given process.
func (j *Jail) Kill(p *os.Process) {
	if j.Cgroup != "" {
		if os.WriteFile(filepath.Join(j.Cgroup, "cgroup.kill"), []byte("1"), 0) == nil {
			return
		}
	}
	if p != nil {
		_ = p.Kill()
	}
}

// Release empties the jail after its VM's processes have exited, leaving what the slot's next VM reuses.
func (j *Jail) Release() error {
	j.mu.Lock()
	placedCopy := j.placed
	j.placed = nil
	j.mu.Unlock()
	for i := len(placedCopy) - 1; i >= 0; i-- {
		if placedCopy[i].mount {
			_ = unix.Unmount(placedCopy[i].path, unix.MNT_DETACH)
		}
	}
	// The VM's cgroup goes with it, so the slot's next VM starts with clean counters (memory peak, events, CPU):
	// what the meter reads per VM. It is empty once the VMM has exited; removal fails harmlessly if it is not.
	if j.Cgroup != "" && !j.cfg.JailerCgroup {
		_ = os.Remove(j.Cgroup)
	}
	return j.wipe(true)
}

// wipe removes everything a VM left in the jail; between two VMs of a native slot (pooled) it keeps the device
// nodes, run/ and the VMM. RemoveAll never follows a link, so a VM cannot point the cleanup at a file outside its jail.
func (j *Jail) wipe(pooled bool) error {
	keep := map[string]bool{}
	if j.cfg.Kind == KindNative {
		keep["dev"] = true
		if pooled {
			keep[filepath.Base(j.cfg.VMM)] = true
		}
	}
	if pooled && j.cfg.Kind != KindJailer {
		keep["run"] = true
		keep["vols"] = true
	}
	entries, err := os.ReadDir(j.Dir)
	if err != nil {
		return err
	}
	var errs []string
	// Unmount any tmpfs mounts left under j.Dir (e.g. from a daemon crash mid-golden-snapshot) using kernel mountinfo
	// and UMOUNT_NOFOLLOW so a VMM-planted symlink or renamed ckpt/ directory can never redirect Unmount outside j.Dir.
	unmountTmpfsUnder(j.Dir)
	for _, e := range entries {
		if keep[e.Name()] {
			continue
		}
		if err := os.RemoveAll(filepath.Join(j.Dir, e.Name())); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if keep["run"] {
		run, _ := os.ReadDir(filepath.Join(j.Dir, "run"))
		for _, e := range run {
			if err := os.RemoveAll(filepath.Join(j.Dir, "run", e.Name())); err != nil {
				errs = append(errs, err.Error())
			}
		}
	}
	if keep["vols"] {
		vols, _ := os.ReadDir(filepath.Join(j.Dir, "vols"))
		for _, e := range vols {
			if err := os.RemoveAll(filepath.Join(j.Dir, "vols", e.Name())); err != nil {
				errs = append(errs, err.Error())
			}
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("wipe %s: %s", j.Dir, strings.Join(errs, "; "))
	}
	return nil
}

// unmountTmpfsUnder detaches any active kernel tmpfs mount strictly beneath dir, deepest mountpoint first, using
// /proc/self/mountinfo and UMOUNT_NOFOLLOW so symlinks inside dir are never followed.
func unmountTmpfsUnder(dir string) {
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return
	}
	for _, mp := range tmpfsMountsUnder(string(b), dir) {
		_ = unix.Unmount(mp, unix.MNT_DETACH|unix.UMOUNT_NOFOLLOW)
	}
}

// tmpfsMountsUnder parses /proc/self/mountinfo content and returns all tmpfs mountpoints strictly beneath dir,
// ordered longest (deepest) first.
func tmpfsMountsUnder(mountinfo, dir string) []string {
	prefix := filepath.Clean(dir)
	if prefix == "" || prefix == "/" {
		return nil
	}
	prefix += "/"
	var mounts []string
	for _, line := range strings.Split(mountinfo, "\n") {
		if line == "" {
			continue
		}
		sep := strings.Index(line, " - ")
		if sep < 0 {
			continue
		}
		pre := strings.Fields(line[:sep])
		post := strings.Fields(line[sep+3:])
		if len(pre) < 5 || len(post) < 1 || post[0] != "tmpfs" {
			continue
		}
		mp := unescapeMountinfoPath(pre[4])
		if strings.HasPrefix(mp, prefix) && len(mp) > len(prefix) {
			mounts = append(mounts, mp)
		}
	}
	// Deepest mountpoints first.
	for i := 0; i < len(mounts); i++ {
		for j := i + 1; j < len(mounts); j++ {
			if len(mounts[j]) > len(mounts[i]) {
				mounts[i], mounts[j] = mounts[j], mounts[i]
			}
		}
	}
	return mounts
}

func unescapeMountinfoPath(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
