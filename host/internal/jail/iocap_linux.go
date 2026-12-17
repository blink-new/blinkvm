//go:build linux

package jail

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Disk caps on a shared host (issue 519). Each VM's cgroup has its guest's cap (GP3). While a VM's vCPUs are stopped
// for a checkpoint or a wake, its own VMM's snapshot I/O may run at the owner's snapshot budget instead; the guest never
// runs with a raised cap. Above every VM of an owner, the owner's domain cgroup holds a kernel ceiling: the snapshot
// budget plus one guest cap for each running VM of that owner, so the owner's VMs together can never take more.

// IOLimit is one device's io.max values; 0 is no limit ("max").
type IOLimit struct {
	RBps, WBps, RIOps, WIOps int64
}

// GP3 is a gp3 volume's rate: what a job's own machine gets, and each VM's cap.
var GP3 = IOLimit{RBps: 131072000, WBps: 131072000, RIOps: 3000, WIOps: 3000}

// Line is the io.max line for device dev ("major:minor").
func (l IOLimit) Line(dev string) string {
	v := func(n int64) string {
		if n <= 0 {
			return "max"
		}
		return strconv.FormatInt(n, 10)
	}
	return fmt.Sprintf("%s rbps=%s wbps=%s riops=%s wiops=%s", dev, v(l.RBps), v(l.WBps), v(l.RIOps), v(l.WIOps))
}

// Plus adds n times o to l; a side with no limit stays unlimited.
func (l IOLimit) Plus(o IOLimit, n int) IOLimit {
	add := func(a, b int64) int64 {
		if a <= 0 || b <= 0 {
			return 0
		}
		return a + int64(n)*b
	}
	return IOLimit{add(l.RBps, o.RBps), add(l.WBps, o.WBps), add(l.RIOps, o.RIOps), add(l.WIOps, o.WIOps)}
}

// SetIOMax writes a cgroup's io.max for device dev.
func SetIOMax(cgroup, dev string, l IOLimit) error {
	return os.WriteFile(filepath.Join(cgroup, "io.max"), []byte(l.Line(dev)), 0)
}

// SetMemoryMax writes a cgroup's memory.max in bytes.
func SetMemoryMax(cgroup string, bytes int64) error {
	return os.WriteFile(filepath.Join(cgroup, "memory.max"), []byte(strconv.FormatInt(bytes, 10)), 0)
}

// capDevices are the devices a VM cgroup's io.max names (its "major:minor" lines), and dev if given: a cap is lowered
// wherever one was set, whatever disk the host's configuration names.
func capDevices(cgroup, dev string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(d string) {
		if d != "" && !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	add(dev)
	b, _ := os.ReadFile(filepath.Join(cgroup, "io.max"))
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) > 0 && strings.Contains(f[0], ":") {
			add(f[0])
		}
	}
	return out
}

// DomainIOMax sets trust domain gid's ceiling over all its VMs.
func DomainIOMax(c Config, gid int, dev string, l IOLimit) error {
	domain, err := EnsureDomain(c, gid)
	if err != nil {
		return err
	}
	return SetIOMax(domain, dev, l)
}

// ResetVMCaps writes the guest's cap into every VM cgroup under every trust domain: what a starting daemon does before
// it resumes or serves anything, so a cap a crash left raised (between a raise and its restore) does not outlive the
// pause it was for. A VM whose cap cannot be written is ended at once (cgroup.kill), so it never runs on at a raised cap;
// the error names it, and one whose kill failed too, for the caller to log. A start goes on: it ends every VM a previous
// daemon left next, and fences a slot it cannot clean (EndLeftovers). It returns how many caps it reset.
func ResetVMCaps(c Config, dev string, guest IOLimit) (int, error) {
	c = c.withDefaults()
	parent := filepath.Join(c.CgroupFS, c.Cgroup)
	domains, err := os.ReadDir(parent)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	n := 0
	var errs []string
	for _, d := range domains {
		if !d.IsDir() || !strings.HasPrefix(d.Name(), "d") {
			continue
		}
		vms, err := os.ReadDir(filepath.Join(parent, d.Name()))
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		for _, v := range vms {
			if !v.IsDir() || !strings.HasPrefix(v.Name(), "vm") {
				continue
			}
			cg := filepath.Join(parent, d.Name(), v.Name())
			var failed error
			for _, dv := range capDevices(cg, dev) {
				if err := SetIOMax(cg, dv, guest); err != nil {
					failed = err
					continue
				}
				n++
			}
			if failed == nil {
				continue
			}
			if err := os.WriteFile(filepath.Join(cg, "cgroup.kill"), []byte("1"), 0); err != nil {
				// Without its cgroup, the VM is ended through its slot's user: every process that runs as it.
				n, kerr := killSlotUser(c, v.Name())
				errs = append(errs, fmt.Sprintf("%s: %v, and its cgroup could not be killed (%v): %d processes of its slot's user killed (%v)",
					cg, failed, err, n, kerr))
			} else {
				errs = append(errs, fmt.Sprintf("%s: %v: its VM is ended", cg, failed))
			}
		}
	}
	if len(errs) > 0 {
		return n, fmt.Errorf("reset disk caps: %s", strings.Join(errs, "; "))
	}
	return n, nil
}

// procRoot is where the host's processes are listed; tests replace it, and killPID.
var (
	procRoot = "/proc"
	killPID  = func(pid int) error { return unix.Kill(pid, unix.SIGKILL) }
)

// killSlotUser kills every process that runs as jail id's user (FirstUID plus its slot), found through procRoot: what
// ends a VM whose cgroup cannot be told to. It returns how many it killed. An id that names no slot kills nothing.
func killSlotUser(c Config, id string) (int, error) {
	slot, err := strconv.Atoi(strings.TrimPrefix(id, "vm"))
	if err != nil || "vm"+strconv.Itoa(slot) != id {
		return 0, fmt.Errorf("%s names no slot", id)
	}
	uid := strconv.Itoa(c.FirstUID + slot)
	ents, err := os.ReadDir(procRoot)
	if err != nil {
		return 0, err
	}
	n := 0
	var errs []error
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 1 {
			continue
		}
		b, err := os.ReadFile(filepath.Join(procRoot, e.Name(), "status"))
		if err != nil {
			continue // gone already
		}
		for _, line := range strings.Split(string(b), "\n") {
			// Uid: real, effective, saved, filesystem: any of them makes it the slot's.
			if f := strings.Fields(line); len(f) == 5 && f[0] == "Uid:" && (f[1] == uid || f[2] == uid || f[3] == uid || f[4] == uid) {
				if err := killPID(pid); err != nil && !errors.Is(err, unix.ESRCH) {
					errs = append(errs, err)
				} else {
					n++
				}
				break
			}
		}
	}
	return n, errors.Join(errs...)
}

// ErrFreezePending is a freeze the kernel took but had not finished within Freeze's wait. The cgroup stays set to
// freeze and each of its tasks stops as soon as it can, so it is held like one that froze in time, and needs its Thaw.
var ErrFreezePending = errors.New("the cgroup had not finished freezing after the wait (the kernel holds it and stops each task as it can)")

// freezeWait is how long Freeze waits for the kernel to report a cgroup frozen; tests shorten it.
var freezeWait = 2 * time.Second

// Freeze stops every process in a cgroup through the kernel (cgroup.freeze), needing nothing from them, and waits up to
// 2 s for the kernel to report it frozen. ErrFreezePending is a freeze that holds but is not finished; any other error
// is a cgroup that was never told to freeze.
func Freeze(cgroup string) error {
	if err := os.WriteFile(filepath.Join(cgroup, "cgroup.freeze"), []byte("1"), 0); err != nil {
		return err
	}
	for deadline := time.Now().Add(freezeWait); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if b, err := os.ReadFile(filepath.Join(cgroup, "cgroup.events")); err == nil && strings.Contains(string(b), "frozen 1") {
			return nil
		}
	}
	return ErrFreezePending
}

// Thaw lets a frozen cgroup's processes run again.
func Thaw(cgroup string) error {
	return os.WriteFile(filepath.Join(cgroup, "cgroup.freeze"), []byte("0"), 0)
}
