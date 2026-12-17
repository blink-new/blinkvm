package main

import (
	"fmt"
	"log"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/blink-new/blinkvm/host/internal/jail"
	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/pool"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

// sharedIsolation prepares a host shared by teams to launch every VM through vm.SharedHost (architecture section
// 4.8). It fails closed: vm.NewSharedHost refuses a host with same-page merging on, without core scheduling or
// without jails, and the data disk must carry prjquota for the VMs' disk quotas. Call it once the golden snapshots are
// written, so the disk budget starts from what they leave free.
func sharedIsolation(c ServeConfig) (*pool.SharedIsolation, error) {
	// Each VM's disk quota is an XFS project quota: without prjquota on the data disk no VM could be held to one.
	opts, err := exec.Command("findmnt", "-n", "-o", "OPTIONS", "--target", c.Work).Output()
	if err != nil {
		return nil, fmt.Errorf("data disk mount: %w", err)
	}
	if !strings.Contains(string(opts), "prjquota") {
		return nil, fmt.Errorf("%s is mounted without prjquota (%s): no VM could be held to its disk quota", c.Work,
			strings.TrimSpace(string(opts)))
	}
	vmm, err := exec.LookPath("firecracker")
	if err != nil {
		return nil, err
	}
	up, err := netslot.Uplink()
	if err != nil {
		return nil, err
	}
	var preSt unix.Statfs_t
	var fsTotalBytes int64
	if err := unix.Statfs(c.Work, &preSt); err == nil {
		fsTotalBytes = int64(preSt.Blocks) * int64(preSt.Bsize)
	}
	keptPerDomain := keptPerDomainBytes(c.SandboxAPI, fsTotalBytes)
	// The jails go on the goldens' file system: each VM's disk and image copies are reflinks of them.
	host, err := vm.NewSharedHost(vm.SharedConfig{Jails: jail.Config{VMM: vmm, Root: filepath.Join(c.Work, "jail")}, Uplink: up,
		Trusted: c.Trusted.vm(), ReservedCPUs: c.ReservedCPUs, KeptPerDomain: keptPerDomain, CIDiskVMs: c.CIDiskVMs})
	if err != nil {
		return nil, err
	}
	var st unix.Statfs_t
	if err := unix.Statfs(c.Work, &st); err != nil {
		host.Close()
		return nil, err
	}
	baseKept := jail.TotalKeptBytes()
	disk := pool.NewDiskBudget(int64(st.Bavail) * int64(st.Bsize))
	disk.WithKeptDelta(func() int64 { return jail.TotalKeptBytes() - baseKept })
	disk.MeasureWith(func() (int64, error) {
		var st unix.Statfs_t
		if err := unix.Statfs(c.Work, &st); err != nil {
			return 0, err
		}
		return int64(st.Bavail) * int64(st.Bsize), nil
	})
	log.Printf("shared host: every VM launched jailed for its team; %d GiB of disk quota to hand out; keptPerDomain %d GiB",
		disk.Left()>>30, keptPerDomain>>30)
	return &pool.SharedIsolation{Host: host, Sizes: c.Sizes, Disk: disk}, nil
}

// TrustedConfig is the host's own list of the accounts whose pools it runs (our own). Each is its own trust domain.
type TrustedConfig struct {
	// Accounts are GitHub account ids.
	Accounts []string `json:"accounts"`
	// Egress is "open" (every port; the slot policy's refusals still hold) or "hosted" (the hosted list).
	Egress string `json:"egress"`
}

func (t *TrustedConfig) check() error {
	if len(t.Accounts) == 0 {
		return fmt.Errorf("no accounts")
	}
	for _, a := range t.Accounts {
		if strings.Trim(a, "0123456789") != "" || strings.HasPrefix(a, "0") {
			return fmt.Errorf("account %q is not a GitHub account id", a)
		}
	}
	switch t.Egress {
	case "", "hosted", "open":
	default:
		return fmt.Errorf("egress %q is neither open nor hosted", t.Egress)
	}
	return nil
}

func (t *TrustedConfig) egress() string {
	if t.Egress == "" {
		return "hosted"
	}
	return t.Egress
}

func (t *TrustedConfig) accounts() []string {
	if t == nil {
		return nil
	}
	return t.Accounts
}

func (t *TrustedConfig) pool() *pool.Trusted {
	if t == nil {
		return nil
	}
	return &pool.Trusted{Accounts: t.Accounts, Egress: t.egress()}
}

func (t *TrustedConfig) vm() *vm.TrustedDomain {
	if t == nil {
		return nil
	}
	return &vm.TrustedDomain{Teams: t.Accounts, AllPorts: t.egress() == "open"}
}
