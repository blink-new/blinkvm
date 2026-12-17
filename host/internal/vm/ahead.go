package vm

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"

	"github.com/blink-new/blinkvm/host/internal/fc"
	"github.com/blink-new/blinkvm/host/internal/netslot"
)

// A VMM started ahead of the request (architecture 4.1, VMM change 5): started in a network slot before any clone needs
// it, it has made its KVM VM and vCPUs already (engine/vmm patch 0006, ODR_PRECREATE_VCPUS), so a restore in that
// slot skips the VMM's start and the vCPUs' creation (on bare metal 1.6 ms and 2.2 ms). A stock VMM ignores the
// variable and only saves the start.

// prepopulateName is the clone's list for the engine's VMM to pre-populate at load: a link to the image's working set,
// or empty for none. The VMM reads the path it was started with (ODR_PREPOPULATE) only at the load, so a VMM started
// ahead learns at the restore whether to pre-populate.
const prepopulateName = "prepopulate.list"

func prepopulateEnv(dir string) string {
	return "ODR_PREPOPULATE=" + filepath.Join(dir, prepopulateName)
}

// writePrepopulateList points the clone's list at the image's working set, or leaves it empty.
func writePrepopulateList(dir, goldenDir string, on bool) error {
	p := filepath.Join(dir, prepopulateName)
	_ = os.Remove(p)
	ws := filepath.Join(goldenDir, WorkingSetName)
	if on && fileExists(ws) {
		return os.Symlink(ws, p)
	}
	return os.WriteFile(p, nil, 0o644)
}

// VMMAhead is a VMM waiting for its clone.
type VMMAhead struct {
	Dir   string
	Proc  *fc.Process
	VCPUs int
	Slot  *netslot.Slot
	// Log keeps the VMM's last error lines, which the clone's ExitReason reports.
	Log *vmmLog
}

var aheadSeq atomic.Uint64

// StartAhead starts a VMM in slot's namespace, in a new directory under workRoot, that makes a VM with vcpus vCPUs
// before its API answers.
func StartAhead(ctx context.Context, workRoot string, slot *netslot.Slot, vcpus int) (*VMMAhead, error) {
	if slot == nil || vcpus < 1 {
		return nil, errors.New("a VMM started ahead needs a slot and a vCPU count")
	}
	dir := filepath.Join(workRoot, fmt.Sprintf("ahead-%d-%d", os.Getpid(), aheadSeq.Add(1)))
	log := &vmmLog{}
	p, err := fc.Start(ctx, fc.StartOptions{Dir: dir, NetNS: slot.NS, Console: log,
		Env: []string{fmt.Sprintf("ODR_PRECREATE_VCPUS=%d", vcpus), prepopulateEnv(dir)}})
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	return &VMMAhead{Dir: dir, Proc: p, VCPUs: vcpus, Slot: slot, Log: log}, nil
}

// Discard stops a VMM that will not be used.
func (a *VMMAhead) Discard() {
	a.Proc.Kill()
	<-a.Proc.Exited()
	_ = discard(a.Dir)
}

// Alive says whether the VMM is still waiting (it has not exited).
func (a *VMMAhead) Alive() bool {
	select {
	case <-a.Proc.Exited():
		return false
	default:
		return true
	}
}

// HostIsNested reports whether this host is itself a VM, failing closed (returning true) whenever bare metal cannot
// be confirmed cleanly across architectures. On x86 it inspects /proc/cpuinfo flags alongside /sys/hypervisor and DMI;
// on arm64 (where /proc/cpuinfo omits a hypervisor flag) it requires explicit bare-metal DMI evidence.
func HostIsNested() bool {
	return hostIsNested(runtime.GOARCH, os.ReadFile, os.Stat)
}

var virtualDMIProducts = []string{
	"kvm", "qemu", "vmware", "virtualbox", "virtual machine", "bochs",
	"xen", "hvm domu", "google compute engine", "openstack", "bhyve", "parallels", "droplet",
}

var virtualDMIVendors = []string{
	"qemu", "vmware", "innotek", "parallels", "xen", "bochs", "bhyve", "kubevirt", "digitalocean", "google",
}

func containsAnyFold(s string, needles []string) bool {
	lower := strings.ToLower(strings.TrimSpace(s))
	for _, n := range needles {
		if strings.Contains(lower, n) {
			return true
		}
	}
	return false
}

func isMetalProduct(product string) bool {
	lower := strings.ToLower(strings.TrimSpace(product))
	if lower == "" || containsAnyFold(lower, virtualDMIProducts) {
		return false
	}
	if idx := strings.Index(lower, ".metal"); idx > 0 {
		rest := lower[idx+len(".metal"):]
		if rest == "" || rest[0] == '-' || rest[0] == '.' || rest[0] == ' ' {
			return true
		}
	}
	return strings.Contains(lower, "bare metal") || strings.Contains(lower, "bare-metal")
}

func hostIsNested(arch string, readFile func(string) ([]byte, error), stat func(string) (os.FileInfo, error)) bool {
	if _, err := stat("/sys/hypervisor"); err == nil || !errors.Is(err, os.ErrNotExist) {
		return true
	}
	if _, err := stat("/sys/firmware/devicetree/base/hypervisor/compatible"); err == nil || !errors.Is(err, os.ErrNotExist) {
		return true
	}
	cpuinfo, err := readFile("/proc/cpuinfo")
	if err != nil {
		return true
	}
	var product string
	if b, err := readFile("/sys/devices/virtual/dmi/id/product_name"); err == nil {
		product = strings.TrimSpace(string(b))
		if containsAnyFold(product, virtualDMIProducts) {
			return true
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return true
	}
	var vendor string
	if b, err := readFile("/sys/devices/virtual/dmi/id/sys_vendor"); err == nil {
		vendor = strings.TrimSpace(string(b))
		if containsAnyFold(vendor, virtualDMIVendors) {
			return true
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return true
	}
	switch arch {
	case "amd64", "386":
		sawFlags := false
		for _, line := range strings.Split(string(cpuinfo), "\n") {
			key, val, ok := strings.Cut(line, ":")
			if !ok || strings.TrimSpace(key) != "flags" {
				continue
			}
			sawFlags = true
			for _, f := range strings.Fields(val) {
				if f == "hypervisor" {
					return true
				}
			}
		}
		if !sawFlags {
			return true
		}
		if strings.EqualFold(vendor, "Amazon EC2") && !isMetalProduct(product) {
			return true
		}
		return false
	case "arm64":
		return !isMetalProduct(product)
	default:
		return true
	}
}
