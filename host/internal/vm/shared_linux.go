//go:build linux

package vm

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/blink-new/blinkvm/host/internal/fc"
	"github.com/blink-new/blinkvm/host/internal/jail"
	vmnet "github.com/blink-new/blinkvm/host/internal/net"
	"github.com/blink-new/blinkvm/host/internal/netslot"
)

// SharedHost launches VMs on a host shared by teams (architecture section 4.8): one call per VM, which maps the team
// to a trust domain, builds the VM's slot in the team's network namespace, and restores the VM jailed under the
// team's cgroup with a private image copy, the team's core-scheduling cookie, the team's outbound ports, a disk cap at
// a gp3 volume's level, a disk quota and a memory limit at the VM's size. Destroying the VM gives its slot back.
type SharedHost struct {
	cfg          SharedConfig
	cookies      *jail.CoreCookies
	mu           sync.Mutex
	teams        map[string]int // team name to trust domain (group id), kept in StateDir across restarts
	closeOnce    sync.Once
	names        map[int]string
	owners       map[int]slotOwner // slot to the VM that holds it and its team (account id), for the connection log
	jobCPUs      string            // the CPUs VMs run on (every CPU but ReservedCPUs)
	kept         []KeptCheckpoint  // adopted at start
	next0        int               // the lowest trust domain id never handed out (domainsState.Next)
	ops          restartOps        // a restart's calls that need root (nil: rootOps; tests set their own)
	ioDev        string            // the jails' disk, for the caps
	running      map[int]int       // running VMs per trust domain, for its disk ceiling
	teamVCPUs    map[int]int       // active (unpaused) VM vCPUs per trust domain, for its cpu.weight
	cgroupCap    jail.IOLimit      // the guest's cap as its cgroup holds it (OuterOps operations with patch 0009)
	driveLimit   fc.DriveLimit     // the guest's cap as its VMM holds it
	budgets      *RaiseBudgets     // raised time per VM id (a sandbox keeps its id across wakes) and per owner
	stuck        map[string]bool   // VMs whose cap is still raised after their window (RaisedPastWindow)
	free         []int             // slot numbers given back
	next         int
	fenced       map[int]string // slots whose jails a restart could not clean, never handed out (fenceLeftovers)
	fencedSince  time.Time      // when the slots still fenced were fenced (zero while none is)
	tmpfsSnapMiB int            // MiB currently reserved by in-flight golden tmpfs checkpoints
	ownCaps      int            // VMs holding their own disk cap now (LaunchOptions.GuestIO), at most CIDiskVMs
	probeActive  atomic.Bool    // bounds background working-set probes to at most one host-wide
	stop         chan struct{}  // closed by Close
}

// SharedConfig is a shared host's settings; zero values take the defaults noted.
// MaxCIDiskVMs is the most VMs one host lets hold their own disk cap at once (SharedConfig.CIDiskVMs): two at 40,000
// operations and 400 MiB a second can take 74% of an m8id.4xlarge's random writes and all of its sequential writes.
const MaxCIDiskVMs = 2

// DefaultKeptPerDomain is the fallback per-domain kept-checkpoint disk quota (32 GiB) when SharedConfig.KeptPerDomain
// is unset; odr-hostd scales KeptPerDomain to host disk (isolation.go).
const DefaultKeptPerDomain int64 = 32 << 30

// EphemFirstGID is the base ephemeral GID assigned to unclaimed public ready clones (EphemFirstGID + slot). Disjoint
// from FirstTeam (810000..826383) and FirstUID (900000..916383) and never written to domains.json, so every unclaimed
// VM gets its own GID, its own hard-linked VMM binary inode, its own cgroup, and its own core-scheduling cookie.
const EphemFirstGID = 950000

type SharedConfig struct {
	// Jails is the host's jail configuration; Kind is forced to jail.KindNative.
	Jails jail.Config
	// Uplink is the host's default-route interface; Egress adds more (a benchmark peer).
	Uplink string
	Egress []string
	// Ports are every team's outbound ports (default vmnet.HostedPorts).
	Ports []vmnet.Port
	// MemHeadroomMiB is what a VM's cgroup may hold beyond its guest memory at most (memory.max): the VMM and its own
	// page cache (1024). The controller books each VM at its size plus this.
	MemHeadroomMiB int
	// MemHighMiB puts memory.high at guest memory plus this (384): past it the kernel reclaims the VM's host page cache
	// and slows its writer, so a VM writing many GiB with its guest memory full is throttled, never killed at
	// memory.max. Negative: no memory.high.
	MemHighMiB int
	// DirectIO is each VM's ODR_DIRECT_IO, for a VMM with engine/vmm patch 0007 (Isolation.DirectIO): "writes" by
	// default on x86-64 (writes bypass the host's page cache; reads keep its read-ahead, which a clone's first reads
	// need) and off by default on arm64 until its seccomp check covers it; "1" for reads too, "off" for neither.
	DirectIO string
	// DirectIOStats has every VMM count its direct and buffered requests (Isolation.DirectIOStats; tests only).
	DirectIOStats bool
	// DiskHeadroom is what a VM may write beyond its disk and image copies (2 GiB). Needs /srv mounted with prjquota.
	DiskHeadroom int64
	// PIDs caps the processes and threads of a VM's own cgroup: the VMM's threads (64).
	PIDs int
	// CPUWeight is the cgroup v2 cpu.weight per vCPU (100): each VM gets vcpus * CPUWeight, and each team's cgroup gets
	// the sum of its active VMs' vCPUs times CPUWeight (clamped to [1, 10000]), so a busy sandbox's share scales with
	// its vCPUs regardless of how many VMs its team runs.
	CPUWeight int
	// DirtyBytes caps the host's dirty page cache until VM disks use direct I/O (jail.DefaultDirtyBytes).
	DirtyBytes int64
	// FirstSlot numbers the shared host's slots, clear of the pool's and the sandbox API's (3000).
	FirstSlot int
	// FirstTeam is the first trust domain's group id (810000).
	FirstTeam int
	// Trusted lists our own accounts. Each still has a trust domain of its own, keyed by its account id, like every
	// team; trust only lets their pools refill ahead (the pool's business) and, with AllPorts, opens their egress.
	Trusted *TrustedDomain
	// ReservedCPUs (a cpulist, such as "0,4": both threads of core 0) are kept free of VMs, for the daemon: no VM
	// runs there, so the daemon's wake-ups find a free CPU while every job CPU is busy. The daemon itself is not
	// pinned. Empty: VMs use every CPU.
	ReservedCPUs string
	// CPUHeadroomPct is what a VM's cpu.max allows beyond its vCPUs, for the VMM's own threads (10).
	CPUHeadroomPct int
	// StateDir keeps what must outlive the daemon: the map of teams to trust domains (<Jails.Root>/state).
	StateDir string
	// KeptPerDomain caps what one trust domain may hold in checkpoints kept after their VMs end (32 GiB). Admission
	// decides how much of the disk that is; this is the hard limit behind it.
	KeptPerDomain int64
	// SnapshotIO is an owner's snapshot budget: what one VM's own checkpoint and wake I/O may use while raised (4 GiB/s
	// and 200,000 operations a second each way, above a local NVMe disk's speed, so the owner's ceiling is what bounds
	// it). Measured on an m8id.2xlarge (issue 519): the pause 183 ms and the wake 114 ms against 125 ms and 46 ms
	// unjailed, and another owner's 4 KiB reads unchanged (p99 0.33 ms with 4 VMs checkpointing and waking, 0.35 ms
	// idle); at 1 GiB/s the pause was 317 ms. The owner's ceiling is this plus one guest cap (GP3) for each of its
	// running VMs.
	SnapshotIO jail.IOLimit
	// RaisePerHour is the raised time each VM (each sandbox, across its wakes) may spend in any rolling hour (60 s);
	// RaisePerOwnerHour is the same for all of one owner's VMs together (300 s, about 8% of the hour); RaisedAtOnce is
	// how many VMs may run raised at once on the host, across all owners (2). Past any of them, checkpoints and wakes
	// run under the guest's cap, never refused (snapshotio_linux.go).
	RaisePerHour      time.Duration
	RaisePerOwnerHour time.Duration
	RaisedAtOnce      int
	// GuestIO is each VM's own disk cap, gp3's: 125 MiB/s and 3,000 operations a second, reads and writes together
	// in the VMM. A VMM with engine patch 0009 holds it all, counting an operation per started 256 KiB of a run of
	// back-to-back requests as gp3 does, and the VM's cgroup keeps its bytes with OuterOps operations (32,000) as the
	// kernel's bound for a guest that escaped into its VMM. A VMM without it holds the bytes only, and the cgroup
	// holds GuestIO whole, as before issue 547: a stock VMM counts every 4 KiB request as an operation, which would
	// hold a sequential stream to 12 MiB/s.
	GuestIO jail.IOLimit
	// CIDiskVMs is how many VMs may hold a disk cap of their own at once (LaunchOptions.GuestIO), the host's budget
	// for raised caps on its one data disk (1): a VM past it keeps the guest's cap. An m8id.4xlarge's instance store
	// measured 269,497 random 4 KiB reads and 134,251 writes a second and 1,912 and 910 MB/s sequential (Dec 15); one
	// VM at 40,000 operations and 400 MiB a second (its cgroup bound a quarter above) takes at most 37% of its random
	// writes and 58% of its sequential writes, and two would leave the sandboxes on it too little. At most
	// MaxCIDiskVMs; more is held there.
	CIDiskVMs int
	OuterOps  int64
	// OuterBps is the cgroup's byte limit with patch 0009 each way (0: GuestIO's): the host writes more than the guest
	// asks on a first write (issue 547), so the kernel's bound may sit above the product's cap.
	OuterBps int64
	// WakeWindow is how long after a wake the VM's cgroup stays raised at SnapshotIO before io.max returns to
	// GuestIO (1 s); Pause and Destroy still close it immediately. Negative: no window, cap is back before resume.
	WakeWindow time.Duration
	// WakeRaiseWait is how long a wake waits for a transient per-owner or host raise slot to free before falling back
	// to capped pre-population (150 ms); negative: do not wait.
	WakeRaiseWait time.Duration
	// CreateBurstWindow is how long a newly created private-copy team-template VM may page in its golden memory at
	// SnapshotIO (under RaiseBudget and with DirectIO="1" keeping guest block I/O at DriveLimit) before io.max returns
	// to GuestIO (2 s); negative: disable create burst windows.
	CreateBurstWindow time.Duration
}

// sharedDefaults fills in a shared host's defaults.
func sharedDefaults(c SharedConfig) SharedConfig {
	c.Jails.Kind = jail.KindNative
	if c.Ports == nil {
		c.Ports = vmnet.HostedPorts
	}
	if c.MemHeadroomMiB == 0 {
		c.MemHeadroomMiB = 1024
	}
	if c.MemHighMiB == 0 {
		c.MemHighMiB = 384
	}
	if c.DiskHeadroom == 0 {
		c.DiskHeadroom = 2 << 30
	}
	if c.PIDs == 0 {
		c.PIDs = 64
	}
	if c.CPUWeight == 0 {
		c.CPUWeight = 100
	}
	if c.DirtyBytes == 0 {
		c.DirtyBytes = jail.DefaultDirtyBytes
	}
	if c.FirstSlot == 0 {
		c.FirstSlot = 3000
	}
	if c.FirstTeam == 0 {
		c.FirstTeam = 810000
	}
	if c.CPUHeadroomPct == 0 {
		c.CPUHeadroomPct = 10
	}
	if c.KeptPerDomain == 0 {
		c.KeptPerDomain = DefaultKeptPerDomain
	}
	if c.SnapshotIO == (jail.IOLimit{}) {
		c.SnapshotIO = jail.IOLimit{RBps: 4 << 30, WBps: 4 << 30, RIOps: 200000, WIOps: 200000}
	}
	if c.RaisePerHour == 0 {
		c.RaisePerHour = time.Minute
	}
	if c.RaisePerOwnerHour == 0 {
		c.RaisePerOwnerHour = 5 * time.Minute
	}
	if c.RaisedAtOnce == 0 {
		c.RaisedAtOnce = 2
	}
	if c.GuestIO == (jail.IOLimit{}) {
		c.GuestIO = jail.GP3
	}
	if c.OuterOps == 0 {
		c.OuterOps = 32000
	}
	if c.CIDiskVMs <= 0 {
		c.CIDiskVMs = 1
	}
	c.CIDiskVMs = min(c.CIDiskVMs, MaxCIDiskVMs)
	if c.WakeWindow == 0 {
		c.WakeWindow = time.Second
	}
	if c.WakeRaiseWait == 0 {
		c.WakeRaiseWait = 150 * time.Millisecond
	}
	if c.CreateBurstWindow == 0 {
		c.CreateBurstWindow = 2 * time.Second
	}
	if c.StateDir == "" {
		c.StateDir = filepath.Join(c.Jails.Root, "state")
	}
	return c
}

// guestCaps are the guest's cap as its cgroup holds it and as its VMM does (SharedConfig.GuestIO).
func guestCaps(c SharedConfig) (jail.IOLimit, fc.DriveLimit) {
	cg, drive := c.GuestIO, fc.DriveLimit{Bps: c.GuestIO.RBps}
	if VMMFeatures(c.Jails.VMM)[FeatureOpRuns] {
		cg.RIOps, cg.WIOps = c.OuterOps, c.OuterOps
		if c.OuterBps > 0 {
			cg.RBps, cg.WBps = c.OuterBps, c.OuterBps
		}
		drive.IOps = c.GuestIO.RIOps
	}
	return cg, drive
}

// ownGuestCaps are a VM's own cap (LaunchOptions.GuestIO) as its cgroup holds it and as its VMM does. The VMM holds the
// cap itself, reads and writes together, as for the host's guest cap; the cgroup's bound sits a quarter above it per
// direction (io.max bounds reads and writes each, never their sum) and never below the host's outer bound: room for the
// host's own writes beyond the guest's on a first write (issue 547), so the VMM's cap binds and the kernel's bound,
// which counts every request the disk sees, stays close to it. The bound is a backstop for a guest that escaped into
// its VMM: alone it would let that VM read and write 500 MiB/s each at once, for a 400 MiB/s cap. Splitting it (about
// 250 MiB/s each way) would hold a VM that only reads, as a checkout or a cache restore does, under its own cap.
func ownGuestCaps(c SharedConfig, guest jail.IOLimit) (jail.IOLimit, fc.DriveLimit) {
	outerOps := max(c.OuterOps, guest.RIOps+guest.RIOps/4)
	outerBps := max(c.OuterBps, c.GuestIO.RBps, guest.RBps+guest.RBps/4)
	return jail.IOLimit{RBps: outerBps, WBps: outerBps, RIOps: outerOps, WIOps: outerOps},
		fc.DriveLimit{Bps: guest.RBps, IOps: guest.RIOps}
}

// ownCapRefusal says why a VM on this host may not have a cap of its own (LaunchOptions.GuestIO), or "" when it may:
// the jails' disk must not be an EBS volume (every VM on the host shares its rate), and the VMM must count operations as a
// cloud volume does (patch 0009, without which the cgroup alone would hold the cap) and send aligned I/O around the
// host's page cache (patch 0007, without which the host's read-ahead could multiply the VM's reads).
func (h *SharedHost) ownCapRefusal(dev string) string {
	if NoDriveLimit {
		return "the VMM holds no disk cap (benchmark)"
	}
	if blockDeviceIsEBS(dev) {
		return "the jails' disk is an EBS volume"
	}
	features := VMMFeatures(h.cfg.Jails.VMM)
	if !features[FeatureOpRuns] {
		return "the VMM does not count operations as a cloud volume does (patch 0009)"
	}
	if !features[FeatureDirectIO] {
		return "the VMM has no direct I/O (patch 0007)"
	}
	return ""
}

// takeOwnCap counts one VM more holding its own disk cap, when the host's budget (CIDiskVMs) has room.
func (h *SharedHost) takeOwnCap() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.ownCaps >= h.cfg.CIDiskVMs {
		return false
	}
	h.ownCaps++
	return true
}

// giveOwnCap gives back one VM's place in the host's budget for own disk caps.
func (h *SharedHost) giveOwnCap() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.ownCaps = max(h.ownCaps-1, 0)
}

// blockDeviceIsEBS is jail.BlockDeviceIsEBS; tests replace it.
var blockDeviceIsEBS = jail.BlockDeviceIsEBS

// ResetCaps gives every VM cgroup under the jails' cgroup parent the guest's cap again, on every device its io.max
// names: the first thing a starting daemon does, and what the daemon's unit runs whenever it stops (odr-hostd
// reset-caps). It needs no configuration but the VMM's path (for the guest's cap) and the cgroup parent, both with
// the shared host's defaults; a host with no VM cgroups has nothing to lower.
// A CI VM that held its own cap (LaunchOptions.GuestIO) runs on at the guest's cap after such a restart: slower, never
// less safe.
func ResetCaps(c SharedConfig) (int, error) {
	c = sharedDefaults(c)
	cg, _ := guestCaps(c)
	return jail.ResetVMCaps(c.Jails, "", cg)
}

// raiseBudgetsFile keeps the raised-time counts in StateDir, beside the domain map.
const raiseBudgetsFile = "raise-budgets.json"

// WindowDirectReads has a windowed wake's VMM read its drives with direct I/O, so the host's read-ahead cannot add to
// the guest's capped reads while its cgroup is raised. Benchmarks turn it off to show the read-ahead it closes.
var WindowDirectReads = true

// NoDriveLimit leaves the VMM without the guest's cap on its drives, the cgroup alone holding it, as before issue 519's
// window: benchmarks only, to measure what the VMM's limiter changes.
var NoDriveLimit = false

// TrustedDomain lists the accounts a host trusts (our own).
type TrustedDomain struct {
	// Teams are their account ids.
	Teams []string
	// AllPorts opens every outbound port to their VMs (the slot policy's refusals still hold).
	AllPorts bool
}

// NewSharedHost prepares the host: it refuses to run with same-page merging on, caps the dirty page cache, prepares
// the jails and the network domains, and starts core scheduling.
func NewSharedHost(c SharedConfig) (*SharedHost, error) {
	c = sharedDefaults(c)
	if c.Trusted != nil {
		for _, id := range c.Trusted.Teams {
			if !isDecimal(id) {
				return nil, fmt.Errorf("trusted team %q is not an account id", id)
			}
		}
	}
	switch c.DirectIO {
	case "":
		// Only where the patched VMM's seccomp check has covered the direct I/O paths: x86-64 in CI. arm64 hosts run
		// buffered until a run on an arm64 host checks them; "writes" or "1" still turns it on explicitly.
		if runtime.GOARCH == "amd64" {
			c.DirectIO = "writes"
		}
	case "off":
		c.DirectIO = ""
	}
	// A raised cap never outlives a daemon: before any step that can fail, every VM a previous daemon left gets the
	// guest's cap again (the unit does the same whenever the daemon stops: odr-hostd reset-caps).
	// A VM whose cap cannot be reset is ended there and then, and the start goes on: the leftovers are ended below,
	// and a slot that cannot be cleaned is fenced, never the host (adoptKept).
	if n, err := ResetCaps(c); err != nil {
		log.Printf("level=error event=disk_cap_not_reset err=%q: the start goes on", err)
	} else if n > 0 {
		log.Printf("shared host: reset the disk cap of %d VMs a previous daemon left", n)
	}
	if err := jail.CheckNoSamePageMerging(); err != nil {
		return nil, err
	}
	if err := jail.HostDirtyLimit(c.DirtyBytes); err != nil {
		return nil, fmt.Errorf("dirty page cap: %w", err)
	}
	if err := jail.Setup(c.Jails); err != nil {
		return nil, err
	}
	if err := netslot.SetupHostWith(c.Uplink, netslot.Options{Egress: c.Egress}); err != nil {
		return nil, err
	}
	h := &SharedHost{cfg: c, teams: map[string]int{}, names: map[int]string{}, owners: map[int]slotOwner{}, next: c.FirstSlot,
		running: map[int]int{}, teamVCPUs: map[int]int{}, stuck: map[string]bool{}, stop: make(chan struct{})}
	h.cgroupCap, h.driveLimit = guestCaps(c)
	budgets, err := LoadRaiseBudgets(filepath.Join(c.StateDir, raiseBudgetsFile), c.RaisedAtOnce)
	if err != nil {
		return nil, err
	}
	h.budgets = budgets
	dev, err := jail.BlockDevice(c.Jails.Root)
	if err != nil {
		return nil, fmt.Errorf("the jails' disk, for the caps: %w", err)
	}
	h.ioDev = dev
	if c.ReservedCPUs != "" {
		jobs, err := jail.CPUsWithout(c.ReservedCPUs)
		if err != nil {
			return nil, err
		}
		h.jobCPUs = jobs
	}
	// Trust domains keep their numbers across restarts, so checkpoints kept before one keep their owners.
	if _, err := h.startDomains(); err != nil {
		return nil, err
	}
	// Rule 4: on a host with sibling threads, one core-scheduling cookie per team, or no host; on one without, none is
	// needed (jail.CoreSchedulingFor).
	cc, why, err := jail.CoreSchedulingFor(c.Jails)
	if err != nil {
		return nil, err
	}
	log.Printf("shared host: %s", why)
	h.cookies = cc
	return h, nil
}

// Team returns a team's trust domain (its group id), assigning one the first time; 0 if a new domain could not be
// recorded (Domain says why). Launch uses Domain and refuses a VM whose domain is not recorded.
func (h *SharedHost) Team(name string) int {
	gid, _ := h.Domain(name)
	return gid
}

// egressOpen says whether a team's VMs get every outbound port: a trusted team on a host whose trusted config opens
// them. Every team is its own trust domain either way.
func (h *SharedHost) egressOpen(team string) bool {
	return h.cfg.Trusted != nil && h.isTrusted(team) && h.cfg.Trusted.AllPorts
}

func (h *SharedHost) isTrusted(team string) bool {
	for _, id := range h.cfg.Trusted.Teams {
		if id == team {
			return true
		}
	}
	return false
}

// Trusted says whether team is on the trusted list (our own accounts).
func (h *SharedHost) Trusted(team string) bool {
	return h.cfg.Trusted != nil && h.isTrusted(team)
}

// slotOwner is the VM that holds a slot and the team it runs for.
type slotOwner struct{ team, vm string }

// Owner is the team (account id) and VM that hold slot ("" if none), so a connection record names its owner and VM,
// not only its domain.
func (h *SharedHost) Owner(slot int) (team, vmID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	o := h.owners[slot]
	return o.team, o.vm
}

func isDecimal(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// SetOwnerVM updates the VM identifier logged for slot (used when a pre-warmed per-team ready clone is handed off to a
// sandbox under its assigned ID).
func (h *SharedHost) SetOwnerVM(slot int, vmID string) {
	if vmID == "" {
		return
	}
	h.mu.Lock()
	if o, ok := h.owners[slot]; ok {
		o.vm = vmID
		h.owners[slot] = o
	}
	h.mu.Unlock()
}

// SandboxDomainPrefix namespaces sandbox trust domains in SharedHost apart from GitHub runner account ids so a
// numeric sandbox team id can never share a gid, network namespace, cgroup, core-scheduling cookie, kept directory,
// Trusted bypass, or connection-log identity with a CI runner account.
const SandboxDomainPrefix = "sbx:"

// SandboxDomain returns the SharedHost domain key for a sandbox team (IsSandboxTeam).
func SandboxDomain(team string) string { return SandboxDomainPrefix + team }

// IsDomainKey reports whether s is a valid SharedHost trust-domain key: a plain numeric GitHub account id for a CI
// runner, or SandboxDomainPrefix followed by a sandbox team's name (IsSandboxTeam). The prefix keeps every sandbox team
// apart from every CI owner, so a team named "12345" never shares a domain with GitHub account 12345.
func IsDomainKey(s string) bool {
	if team, ok := strings.CutPrefix(s, SandboxDomainPrefix); ok {
		return IsSandboxTeam(team)
	}
	return IsAccountID(s)
}

// IsSandboxTeam says whether s names a sandbox team as the controller does (SANDBOX_TEAMS): 1 to 40 of a-z, 0-9 and
// -, starting with a letter or digit. The controller never renames a team and the hosted service's team ids are random
// and never reused, so the name keys a trust domain as immutably as an account id keys a CI owner's.
func IsSandboxTeam(s string) bool {
	if len(s) == 0 || len(s) > 40 || s[0] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// IsAccountID says whether s is a GitHub account id written plainly: digits only, no sign, no leading zero, above 0.
func IsAccountID(s string) bool {
	n, err := strconv.ParseUint(s, 10, 63)
	return err == nil && n > 0 && strconv.FormatUint(n, 10) == s
}

// TeamName is the team a trust domain belongs to ("" if none), for the connection log.
func (h *SharedHost) TeamName(gid int) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.names[gid]
}

func (h *SharedHost) slot() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	for n := len(h.free); n > 0; n = len(h.free) {
		s := h.free[n-1]
		h.free = h.free[:n-1]
		if h.fenced[s] == "" {
			return s
		}
	}
	for h.fenced[h.next] != "" {
		h.next++
	}
	h.next++
	return h.next - 1
}

func (h *SharedHost) giveBack(s int) {
	h.mu.Lock()
	h.free = append(h.free, s)
	h.mu.Unlock()
}

// LaunchOptions say which VM to launch for a team.
type LaunchOptions struct {
	ID       string
	Team     string
	Golden   *Golden
	WorkRoot string
	// Paused restores without resuming (a VM handed over later with Activate).
	Paused bool
	// MemMiB is the VM's size's memory, for its memory limit (0: the golden's).
	MemMiB int
	// VCPUs is the VM's size's vCPUs, for its CPU limit (0: the golden's).
	VCPUs int
	// DiskQuota is the bytes the VM's jail may hold, as its pool admitted it (0: what the golden's copies hold to begin
	// with plus DiskHeadroom, enough to start but not to fill the VM's disk, plus room for a checkpoint when the VM can
	// be checkpointed: its memory size and its disk's size, which a checkpoint's reflinks are charged again). That room
	// holds one checkpoint in the jail at a time: remove a checkpoint (Local.Remove), or destroy its VM so it is kept
	// on the domain's quota, before the VM takes another.
	DiskQuota int64
	// Checkpointable loads the VM with dirty-page tracking, so it can be checkpointed (vm.Checkpoint), and forked
	// (CheckpointForFork or CheckpointForFanout, then a Launch with From for each child). With From, leaving
	// Checkpointable false wakes a non-checkpointable VM (one-level fan-out).
	Checkpointable bool
	// Volumes binds persistent EBS block devices into vols/vol0..vol3 before LoadSnapshot.
	Volumes []VolumeBinding
	// GuestIO, when set, is this VM's own disk cap in place of the host's (SharedConfig.GuestIO): a CI job VM's, from its
	// start order (pool DiskCapRuntime). It applies to a fresh restore only (no From, no create burst), where the jails'
	// disk is not an EBS volume, whose rate every VM on the host shares, and where the VMM counts operations as a cloud
	// volume does (patch 0009) and has direct I/O (patch 0007). Such a VM's aligned reads and writes then bypass the
	// host's page cache (DirectIO "1"), so the host's read-ahead cannot multiply its reads past its cgroup's bound and
	// nothing is cached on its behalf. Anywhere else the VM keeps the host's cap.
	GuestIO jail.IOLimit
	// From wakes the VM from a checkpoint instead of the golden (which is then ignored): a local sandbox's, or a running
	// parent's for a fork child. The checkpoint must come from a VM of the same trust domain; the VM gets its own slot,
	// jail and cgroup as any other.
	From *Local
	// CopyImage reflinks the checkpoint's memory and VM state privately into the VM's jail, charged to the VM's own
	// project and deleted with it, never hard-linked from From: a sandbox restored from a kept checkpoint, which may be
	// deleted while the sandbox lives, so no file of the sandbox keeps the domain's kept quota charged after it.
	CopyImage bool
	// ExpectedParent, when non-empty with From, requires the checkpoint to have been created by the VM with this ID
	// (refusing checkpoints taken from another VM even inside the same trust domain).
	ExpectedParent string
	// Closed registers the VM's slot in its trust domain network namespace's @closed nftables set at birth
	// (via netslot.CreateForClosed), so zero packets pass until Instance.Open is called.
	Closed bool
	// NoAgent restores without connecting to a guest agent (RestoreOptions.NoAgent): checks with an idle kernel only.
	NoAgent bool
	// LinkGolden requests hard-linking a single-team golden's immutable image files (mem, vmstate, zero-runs.list,
	// working-set.list) into the jail so VMs of the same trust domain share read-only host page cache. Default OFF;
	// only set for teams that explicitly opt in with a single-tenant declaration. Launch verifies 0:<domainGID> 0440
	// ownership, zero-runs.list, VMM zero-runs support, and same-filesystem placement before linking and fails closed
	// to jail.Copy otherwise. Never set for platform or first-create goldens.
	LinkGolden bool
	// CreateBurst exempts a private-copy golden's initial memory page-in from GuestIO (125 MiB/s) via a short
	// SnapshotIO burst window (CreateBurstWindow, with DirectIO="1" keeping guest block I/O at DriveLimit and charged
	// to RaiseBudget + domain ceiling), plus in-cgroup FADV_WILLNEED readahead on fresh misses. Zero shared frames.
	CreateBurst bool
	// DeferCreateBurst stores CreateBurstWindow on the paused clone without arming it for the refill Activate/Pause
	// cycle; WarmReadyMem calls ArmCreateBurst after Pause so the burst fires on the user's create claim Resume.
	DeferCreateBurst bool
	// NoPrepopulate disables VMM working-set pre-population on a golden restore (e.g. fresh-create misses that want
	// minimal create latency while relying on CreateBurst or shared hot host page cache).
	NoPrepopulate bool
	// WakeWindow overrides SharedConfig.WakeWindow for this wake when positive (0 uses the host default; ignored when
	// the host disabled wake windows via a negative SharedConfig.WakeWindow). Negative disables this VM's wake window.
	WakeWindow time.Duration
	// KeepWakeWindowUntilTimer keeps a wake's raised SnapshotIO window open until its timer expires (or Pause/Destroy)
	// instead of closing early when EndWakeWindow is called after the first command. Strictly opt-in for workloads
	// (e.g. Pixel computer) whose post-wake exec is immediately followed by heavy preview/VNC page-in.
	KeepWakeWindowUntilTimer bool
	// OnRelease, when set on LaunchUnclaimed, runs inside the VM's release callback strictly after its VMM exits
	// (<-Gone), so callers can tie disk-quota release to VMM exit even when RestorePaused fails mid-load.
	OnRelease func()
}

// validateWakeSource enforces trust-domain ownership and optional parent-VM binding on a jailed wake checkpoint.
func validateWakeSource(l Local, team string, gid int, expectedParent string) error {
	if l.held == nil || l.held.GID != gid {
		return fmt.Errorf("team %s cannot wake a checkpoint of another trust domain", team)
	}
	if expectedParent != "" && l.parentID != expectedParent {
		return fmt.Errorf("team %s checkpoint belongs to VM %q, not requesting parent %q", team, l.parentID, expectedParent)
	}
	return nil
}

// Launch restores one VM for a team with every rule of a shared host applied. Destroy gives its slot back.
func (h *SharedHost) Launch(ctx context.Context, o LaunchOptions) (*Instance, error) {
	// The team is the trust domain's key and is written into each checkpoint the VM keeps, which a restart serves only
	// to that team: for a CI owner it must be a GitHub account id, which GitHub never renames or hands to another
	// account (a login can be both); for a sandbox team, the controller's team name under SandboxDomainPrefix, which the
	// controller never renames. Checked here, so no caller's string can weaken it.
	if !IsDomainKey(o.Team) {
		return nil, fmt.Errorf("a shared host launches a VM only for a team named by its GitHub account id (or %s<team> for sandboxes), not %q", SandboxDomainPrefix, o.Team)
	}
	// Rule 4: a host that found no sibling threads at start checks that none came online since.
	if h.cookies == nil {
		if err := jail.SiblingThreadsStillOff(); err != nil {
			return nil, err
		}
	}
	open := h.egressOpen(o.Team)
	gid, err := h.Domain(o.Team)
	if err != nil {
		return nil, err
	}
	golden := o.Golden
	if o.From != nil {
		// A checkpoint wakes only in the trust domain its handle records (the daemon wrote it, not the caller): never
		// another team's, and when ExpectedParent is set, never another VM's even inside the same trust domain.
		if err := validateWakeSource(*o.From, o.Team, gid, o.ExpectedParent); err != nil {
			return nil, err
		}
		// The sizing below reads the checkpoint through a descriptor of the launch's own, so a parent destroyed
		// meanwhile cannot make it read another directory.
		f, dir, err := o.From.held.Dup()
		if err != nil {
			return nil, err
		}
		defer f.Close()
		golden = &Golden{Dir: dir, VCPUs: o.From.VCPUs, MemMiB: o.From.MemMiB}
	}
	if golden == nil {
		return nil, fmt.Errorf("launch needs a golden or a checkpoint (From)")
	}
	vcpus := o.VCPUs
	if vcpus <= 0 {
		vcpus = golden.VCPUs
	}
	if vcpus <= 0 {
		vcpus = 1
	}
	if err := h.ensureTeamWeight(gid); err != nil {
		return nil, err
	}
	idx := h.slot()
	var slot *netslot.Slot
	if o.Closed {
		slot, err = netslot.CreateForClosed(gid, idx)
	} else {
		slot, err = netslot.CreateFor(gid, idx)
	}
	if err != nil {
		h.giveBack(idx)
		return nil, err
	}
	h.mu.Lock()
	h.owners[idx] = slotOwner{team: o.Team, vm: o.ID}
	h.mu.Unlock()
	release := func() {
		slot.Destroy()
		h.mu.Lock()
		delete(h.owners, idx)
		h.mu.Unlock()
		h.giveBack(idx)
	}
	mem := o.MemMiB
	if mem <= 0 {
		mem = golden.MemMiB
	}
	quota := o.DiskQuota
	if quota <= 0 {
		_, start, err := golden.Footprint()
		if err != nil {
			release()
			return nil, err
		}
		quota = start + h.cfg.DiskHeadroom
		if o.Checkpointable {
			st, err := os.Stat(filepath.Join(golden.Dir, rootfsName))
			if err != nil {
				release()
				return nil, err
			}
			quota += int64(mem)<<20 + st.Size()
		}
	}
	limits := jail.Limits{
		"memory.max":      strconv.FormatInt(int64(mem+h.cfg.MemHeadroomMiB)<<20, 10),
		"memory.swap.max": "0",
		"pids.max":        strconv.Itoa(h.cfg.PIDs),
	}
	if h.cfg.MemHighMiB > 0 {
		limits["memory.high"] = strconv.FormatInt(int64(mem+h.cfg.MemHighMiB)<<20, 10)
	}
	// Weight each VM by its vCPUs, and cap its cpu.max at its vCPUs plus VMM headroom so no sandbox exceeds its size.
	limits["cpu.weight"] = strconv.Itoa(vmCPUWeight(h.cfg.CPUWeight, vcpus))
	limits["cpu.max"] = fmt.Sprintf("%d 100000", vcpus*1000*(100+h.cfg.CPUHeadroomPct))
	if h.jobCPUs != "" {
		// VMs never run on the reserved CPUs, so the daemon (not pinned) always finds them free when it wakes, and its
		// launch work spreads over every CPU: a burst of launches does not queue on one core.
		limits["cpuset.cpus"] = h.jobCPUs
	}
	// On a shared host a rule that cannot be applied refuses the VM: without its device the disk cap is lost.
	dev, err := jail.BlockDevice(golden.Dir)
	if err != nil {
		release()
		return nil, fmt.Errorf("the disk cap for team %s: %w", o.Team, err)
	}
	// The VM's own cap (LaunchOptions.GuestIO) where it may have one, else the host's.
	cgroupCap, driveLimit, ownCap := h.cgroupCap, h.driveLimit, false
	if o.GuestIO != (jail.IOLimit{}) && o.From == nil && !o.CreateBurst {
		if why := h.ownCapRefusal(dev); why != "" {
			log.Printf("level=warn event=own_disk_cap_refused vm=%s team=%s err=%q: the VM keeps the host's cap", o.ID, o.Team, why)
		} else if !h.takeOwnCap() {
			log.Printf("level=warn event=own_disk_cap_refused vm=%s team=%s err=%q: the VM keeps the host's cap", o.ID, o.Team,
				fmt.Sprintf("%d VMs already hold their own disk cap, the host's budget (CIDiskVMs)", h.cfg.CIDiskVMs))
		} else {
			cgroupCap, driveLimit = ownGuestCaps(h.cfg, o.GuestIO)
			ownCap = true
			// The budget comes back when the VM's slot does: on any failure below, and at its Destroy.
			prev := release
			release = func() {
				prev()
				h.giveOwnCap()
			}
			log.Printf("event=own_disk_cap vm=%s team=%s io_max=%q drive_ops=%d drive_bps=%d", o.ID, o.Team,
				cgroupCap.Line(dev), driveLimit.IOps, driveLimit.Bps)
		}
	}
	// The disk cap goes on once the guest agent answers (below), not while the VM restores: a restore reads its private
	// image copy cold (about 30 MB for the CI golden), and at a gp3 volume's rate that alone took 220 ms of a 230 ms
	// launch. Until the agent answers only the golden's own processes run; a job's code starts after its registration.
	ioMax := cgroupCap.Line(dev)
	// Keyed by the owner as well as the VM id, so two owners' VMs of one id never share a budget.
	owner := "owner:" + strconv.Itoa(gid)
	budget := &RaiseBudget{VM: owner + "/vm:" + o.ID, Owner: owner, PerVM: h.cfg.RaisePerHour,
		PerOwner: h.cfg.RaisePerOwnerHour, Window: time.Hour, all: h.budgets}
	directIO := h.cfg.DirectIO
	if ownCap {
		directIO = "1" // ownCapRefusal checked the VMM has direct I/O
	}
	raised := false
	var raisedAt time.Time
	createBurstWin := time.Duration(0)
	wakeWin := h.cfg.WakeWindow
	if wakeWin > 0 {
		if o.WakeWindow > 0 {
			wakeWin = o.WakeWindow
		} else if o.WakeWindow < 0 {
			wakeWin = 0
		}
	}
	if o.From != nil {
		// A wake runs its first command in a raised window (snapshotio_linux.go): its VMM pages the guest's memory in
		// lazily at the owner's snapshot budget, and the guest itself stays at its cap in its VMM. A window needs reads
		// that bypass the host's read-ahead (patch 0007); without one, or past a budget, the wake loads under the
		// guest's cap and its VMM pre-populates the working set instead.
		limits["io.max"] = h.cgroupCap.Line(dev)
		direct := !WindowDirectReads || (h.cfg.DirectIO != "" && VMMFeatures(h.cfg.Jails.VMM)[FeatureDirectIO])
		if wakeWin > 0 && direct {
			if ok, at := budget.takeWaitFor(ctx, h.cfg.WakeRaiseWait, wakeWin); ok {
				raisedAt = at
				limits["io.max"], raised = h.cfg.SnapshotIO.Line(dev), true
				if WindowDirectReads {
					directIO = "1"
				}
			} else if err := ctx.Err(); err != nil {
				release()
				return nil, err
			}
		}
	}
	willLink := o.From == nil && o.LinkGolden && !o.CopyImage && canLinkSharedGolden(golden.Dir, h.cfg.Jails.Root, gid, h.cfg.Jails.VMM)
	if o.From == nil && o.CreateBurst && !willLink {
		direct := !WindowDirectReads || (h.cfg.DirectIO != "" && VMMFeatures(h.cfg.Jails.VMM)[FeatureDirectIO])
		if h.cfg.CreateBurstWindow > 0 && direct {
			if WindowDirectReads {
				directIO = "1"
			}
			if o.Paused {
				// Arm burst on the paused clone so RaiseBudget is only acquired when Resume actually starts it.
				createBurstWin = h.cfg.CreateBurstWindow
			} else if ok, at := budget.takeWaitFor(ctx, h.cfg.WakeRaiseWait, h.cfg.CreateBurstWindow); ok {
				raisedAt = at
				limits["io.max"], raised = h.cfg.SnapshotIO.Line(dev), true
				createBurstWin = h.cfg.CreateBurstWindow
			} else if err := ctx.Err(); err != nil {
				release()
				return nil, err
			}
		}
	}
	iso := &Isolation{Jails: h.cfg.Jails, Team: gid, TeamName: o.Team, Limits: limits, PrivateImage: true, Cores: h.cookies,
		Ports: h.cfg.Ports, AllPorts: open, DomainOpen: open, DiskQuota: quota, DirectIO: directIO, DirectIOStats: h.cfg.DirectIOStats,
		KeptProject: jail.DomainProject(gid, h.cfg.FirstTeam), KeptQuota: h.cfg.KeptPerDomain,
		OnRaisedPast: h.raisedPast, IODev: dev, GuestIO: cgroupCap, SnapshotIO: h.cfg.SnapshotIO, Raise: budget, Metrics: BlockMetrics,
		onKept: func(team, vmID, name, key string, gen int64, l Local) {
			h.registerKept(KeptCheckpoint{Team: team, VM: vmID, Name: name, Key: key, Gen: gen, Local: l})
		}}
	if !NoDriveLimit {
		iso.DriveLimit = driveLimit
	}
	ro := RestoreOptions{ID: o.ID, Golden: o.Golden, WorkRoot: o.WorkRoot, Slot: slot, Isolation: iso,
		Checkpointable: o.Checkpointable, noCheckpoint: o.From != nil && !o.Checkpointable, NoAgent: o.NoAgent,
		copyImage: o.CopyImage, NoPrepopulate: o.NoPrepopulate, linkImage: willLink,
		createBurst: o.From == nil && o.CreateBurst && !willLink, Volumes: o.Volumes}
	// handed: the raise belongs to the VM, whose Destroy counts it; until then a failure here gives it back.
	handed := false
	unraise := func() {
		if raised && !handed {
			budget.give(raisedAt, time.Since(raisedAt))
		}
	}
	if raised {
		// Raised wakes pre-populate their bounded working set inside LoadSnapshot via KVM_PRE_FAULT_MEMORY
		// (placeBoundedWakeWorkingSet: 2 GiB MemAvailable guard; resident pages + full 32 MiB on local NVMe, or
		// resident pages + 4 MiB cold cap on EBS gp3 to avoid #1343's gp3 regression) so vCPUs wake with hot kernel,
		// vsock, and blink-guest EPT entries mapped instead of stalling 400-780 ms in Activate. Unpaused create-burst
		// launches still page in lazily (NoPrepopulate = true).
		winDur := wakeWin
		keepTimer := false
		if o.From == nil && createBurstWin > 0 {
			winDur = createBurstWin
			keepTimer = true
			ro.NoPrepopulate = true
		} else if o.From != nil {
			keepTimer = o.KeepWakeWindowUntilTimer
			ro.wakePrepopulateEBS = jail.BlockDeviceIsEBS(dev)
			ro.wakeRaised = true
		}
		ro.beforeResume = func(in *Instance) error {
			in.raisedAt = raisedAt
			in.winOpen, handed = true, true // counted from the raise; openWindow starts its clock at the resume
			in.winKeepUntilTimer = keepTimer
			if o.Paused {
				in.pendingWindow = winDur
			}
			return nil
		}
		ro.afterResume = func(in *Instance) { in.openWindow(winDur) }
	}
	if o.Closed && !slot.Net().Closed() {
		release()
		unraise()
		return nil, fmt.Errorf("slot was not created in the closed set")
	}
	// The owner's ceiling over all its VMs: its snapshot budget plus one guest cap per running VM.
	if err := h.ceiling(gid, dev, +1); err != nil {
		h.leave(gid, dev)
		release()
		unraise()
		return nil, fmt.Errorf("the disk ceiling for team %s: %w", o.Team, err)
	}
	prevRelease := release
	release = func() {
		prevRelease()
		h.leave(gid, dev)
	}
	if !o.Paused {
		if err := h.adjustTeamVCPUs(gid, +vcpus); err != nil {
			release()
			unraise()
			return nil, fmt.Errorf("the cpu weight for team %s: %w", o.Team, err)
		}
	}
	var failOnce sync.Once
	ro.onRelease = func() {
		failOnce.Do(func() {
			if !o.Paused {
				_ = h.adjustTeamVCPUs(gid, -vcpus)
			}
			release()
			unraise()
		})
	}
	var in *Instance
	if o.From != nil {
		if o.Paused {
			in, err = WakePaused(ctx, *o.From, ro)
		} else {
			in, err = Wake(ctx, *o.From, ro)
		}
	} else if o.Paused {
		in, err = RestorePaused(ctx, ro)
	} else {
		in, err = Restore(ctx, ro)
	}
	if err != nil {
		// Restore/RestorePaused/Wake/WakePaused invoke ro.onRelease either inline (if startup failed cleanly) or
		// strictly after <-se.Exited / <-gone (if Firecracker lingered after SIGKILL), so the slot is never reused
		// while a delayed j.Release() is still pending.
		return nil, err
	}
	if ownCap {
		in.OwnDiskCap = o.GuestIO
	}
	in.weightMu.Lock()
	in.activeWeight = !o.Paused
	in.onCPUWeight = func(active bool) error {
		if active {
			return h.adjustTeamVCPUs(gid, +vcpus)
		}
		return h.adjustTeamVCPUs(gid, -vcpus)
	}
	in.weightMu.Unlock()
	in.release = func() {
		in.clearActiveWeight()
		release()
	}
	if o.From == nil && o.Paused && createBurstWin > 0 {
		in.winMu.Lock()
		in.createBurstDur = createBurstWin
		if !o.DeferCreateBurst {
			in.createBurst = createBurstWin
		}
		in.winMu.Unlock()
	}
	if o.From != nil || raised {
		return in, nil // its cgroup had the guest's cap from the start, or has it back when its window ends
	}
	if err := os.WriteFile(filepath.Join(in.Jail.Cgroup, "io.max"), []byte(ioMax), 0); err != nil {
		return nil, in.destroyFailed(fmt.Errorf("the disk cap for team %s: %w", o.Team, err))
	}
	return in, nil
}

// LaunchUnclaimed restores one paused public ready clone inside a per-slot ephemeral isolation domain (unique UID,
// unique ephemGID = EphemFirstGID+slot, dedicated VMM binary inode, dedicated closed netns odrs<slot> in SlotCIDR
// 10.202.0.0/16 with DenyAllPorts, unique SMT core cookie, and private XFS reflink memory/disk). Zero customer data,
// env, secrets, or outbound packets exist in the clone. Call BindTeam synchronously before Resume to claim it once.
func (h *SharedHost) LaunchUnclaimed(ctx context.Context, o LaunchOptions) (*Instance, error) {
	handedOnRelease := false
	defer func() {
		if !handedOnRelease && o.OnRelease != nil {
			o.OnRelease()
		}
	}()
	if o.From != nil {
		return nil, fmt.Errorf("unclaimed public ready clones restore only from public goldens, never checkpoints")
	}
	if o.LinkGolden {
		return nil, fmt.Errorf("unclaimed public ready clones must use private images (LinkGolden=false)")
	}
	if o.Golden == nil {
		return nil, fmt.Errorf("launch unclaimed needs a public golden")
	}
	if h.cookies == nil {
		if err := jail.SiblingThreadsStillOff(); err != nil {
			return nil, err
		}
	}
	vcpus := o.VCPUs
	if vcpus <= 0 {
		vcpus = o.Golden.VCPUs
	}
	if vcpus <= 0 {
		vcpus = 1
	}
	mem := o.MemMiB
	if mem <= 0 {
		mem = o.Golden.MemMiB
	}
	idx := h.slot()
	ephemGID := EphemFirstGID + idx
	slot, err := netslot.CreateSlotClosed(ephemGID, idx)
	if err != nil {
		h.giveBack(idx)
		return nil, err
	}
	var releaseOnce sync.Once
	ephemCGDir := jail.DomainCgroup(h.cfg.Jails, ephemGID)
	release := func() {
		releaseOnce.Do(func() {
			derr := slot.DestroyErr()
			h.mu.Lock()
			delete(h.owners, idx)
			h.mu.Unlock()
			if derr != nil {
				// Fail closed: retire slot idx instead of returning it if host conntrack flush failed.
				log.Printf("level=error event=ephemeral_slot_retired slot=%d err=%q", idx, derr)
			} else {
				h.giveBack(idx)
			}
			if ephemCGDir != "" {
				_ = os.Remove(ephemCGDir)
			}
			if o.OnRelease != nil {
				o.OnRelease()
			}
		})
	}
	handedOnRelease = true
	if !slot.Net().Closed() {
		release()
		return nil, fmt.Errorf("unclaimed slot %d was not created closed", idx)
	}
	quota := o.DiskQuota
	if quota <= 0 {
		_, start, err := o.Golden.Footprint()
		if err != nil {
			release()
			return nil, err
		}
		quota = start + h.cfg.DiskHeadroom
		if o.Checkpointable {
			st, err := os.Stat(filepath.Join(o.Golden.Dir, rootfsName))
			if err != nil {
				release()
				return nil, err
			}
			quota += int64(mem)<<20 + st.Size()
		}
	}
	dev, err := jail.BlockDevice(o.Golden.Dir)
	if err != nil {
		release()
		return nil, fmt.Errorf("the disk cap for unclaimed slot %d: %w", idx, err)
	}
	ioMax := h.cgroupCap.Line(dev)
	limits := jail.Limits{
		"memory.max":      strconv.FormatInt(int64(mem+h.cfg.MemHeadroomMiB)<<20, 10),
		"memory.swap.max": "0",
		"pids.max":        strconv.Itoa(h.cfg.PIDs),
		"cpu.weight":      strconv.Itoa(vmCPUWeight(h.cfg.CPUWeight, vcpus)),
		"cpu.max":         fmt.Sprintf("%d 100000", vcpus*1000*(100+h.cfg.CPUHeadroomPct)),
		"io.max":          ioMax,
	}
	if h.cfg.MemHighMiB > 0 {
		limits["memory.high"] = strconv.FormatInt(int64(mem+h.cfg.MemHighMiB)<<20, 10)
	}
	if h.jobCPUs != "" {
		limits["cpuset.cpus"] = h.jobCPUs
	}
	iso := &Isolation{
		Jails: h.cfg.Jails, Team: ephemGID, Unclaimed: true, Limits: limits, PrivateImage: true,
		Cores: h.cookies, Ports: h.cfg.Ports, DiskQuota: quota, DirectIO: h.cfg.DirectIO,
		DirectIOStats: h.cfg.DirectIOStats, KeptQuota: h.cfg.KeptPerDomain,
		OnRaisedPast: h.raisedPast, IODev: dev, GuestIO: h.cgroupCap, SnapshotIO: h.cfg.SnapshotIO,
		Metrics: BlockMetrics,
		onKept: func(team, vmID, name, key string, gen int64, l Local) {
			h.registerKept(KeptCheckpoint{Team: team, VM: vmID, Name: name, Key: key, Gen: gen, Local: l})
		},
	}
	if !NoDriveLimit {
		iso.DriveLimit = h.driveLimit
	}
	ro := RestoreOptions{
		ID: o.ID, Golden: o.Golden, WorkRoot: o.WorkRoot, Slot: slot, Isolation: iso,
		Checkpointable: o.Checkpointable, NoAgent: o.NoAgent, copyImage: o.CopyImage,
		NoPrepopulate: o.NoPrepopulate, onRelease: release,
	}
	in, err := RestorePaused(ctx, ro)
	if err != nil {
		// Restore runs ro.onRelease either inline (if start failed before launching a VMM) or inside Destroy
		// strictly after <-Gone (if LoadSnapshot failed with a lingering VMM). Never call release() here early.
		return nil, err
	}
	return in, nil
}

// ErrAlreadyClaimed is returned when a second concurrent or repeated caller attempts to bind an unclaimed public ready clone.
var ErrAlreadyClaimed = errors.New("public ready clone was already claimed")

// BindTeam irrevesibly binds an unclaimed paused public ready clone to teamDomain (e.g. "sbx:<team>") and finalID
// before Resume. Fails closed if already claimed or destroyed, guaranteeing a clone can never be claimed twice.
// Moves the VMM PID atomically into team's domain cgroup, applies team's SMT core cookie, sets team's port policy
// (keeping the slot closed until the caller applies NetNone/AllowVPC/IPRules and calls Release), charges team's disk
// ceiling and CPU weight, and sets KeepGID/KeptProject so all future checkpoints seal strictly inside team's domain.
func (h *SharedHost) BindTeam(in *Instance, teamDomain, finalID string) error {
	if !IsDomainKey(teamDomain) {
		return fmt.Errorf("bind team requires a valid trust domain key, not %q", teamDomain)
	}
	if in == nil || finalID == "" {
		return fmt.Errorf("bind team requires a live instance and non-empty finalID")
	}
	// Atomic one-way claim gate: even if any step below fails, claimed stays true so this clone can only be destroyed.
	// Do not read in.ID outside in.ckMu here because the winning goroutine updates in.ID under in.ckMu.
	if !in.claimed.CompareAndSwap(false, true) {
		return ErrAlreadyClaimed
	}
	in.ckMu.Lock()
	defer in.ckMu.Unlock()
	if in.destroyed {
		return ErrDestroyed
	}
	if in.iso == nil || !in.iso.Unclaimed || in.Jail == nil || in.Slot == nil || in.Slot.Net() == nil ||
		in.Proc == nil || in.Proc.Cmd == nil || in.Proc.Cmd.Process == nil {
		return fmt.Errorf("clone %s is not a bindable unclaimed public ready clone", in.ID)
	}
	if h.cookies == nil {
		if err := jail.SiblingThreadsStillOff(); err != nil {
			return err
		}
	}
	teamGID, err := h.Domain(teamDomain)
	if err != nil {
		return err
	}
	if err := h.ensureTeamWeight(teamGID); err != nil {
		return err
	}
	dev := in.iso.IODev
	in.Jail.SetLimit("io.max", h.cgroupCap.Line(dev))
	if err := in.Jail.MoveCgroup(teamGID); err != nil {
		return fmt.Errorf("bind team %s cgroup: %w", teamDomain, err)
	}
	if h.cookies != nil {
		if err := h.cookies.Apply(teamGID, in.Proc.Cmd.Process.Pid); err != nil {
			return fmt.Errorf("bind team %s core cookie: %w", teamDomain, err)
		}
	}
	if err := netslot.FlushSlotConntrack(in.Slot.Index); err != nil {
		return fmt.Errorf("bind team %s flush conntrack: %w", teamDomain, err)
	}
	open := h.egressOpen(teamDomain)
	s := in.Slot.Net()
	var perr error
	switch {
	case open:
		perr = s.AllowAllPorts()
	case len(h.cfg.Ports) > 0:
		perr = s.Assign(h.cfg.Ports)
	default:
		perr = fmt.Errorf("no outbound ports configured for team %s", teamDomain)
	}
	if perr != nil {
		return fmt.Errorf("bind team %s ports: %w", teamDomain, perr)
	}
	if err := h.ceiling(teamGID, dev, +1); err != nil {
		h.leave(teamGID, dev)
		return fmt.Errorf("bind team %s disk ceiling: %w", teamDomain, err)
	}
	owner := "owner:" + strconv.Itoa(teamGID)
	budget := &RaiseBudget{
		VM: owner + "/vm:" + finalID, Owner: owner,
		PerVM: h.cfg.RaisePerHour, PerOwner: h.cfg.RaisePerOwnerHour, Window: time.Hour, all: h.budgets,
	}
	in.ID = finalID
	in.iso.Team = teamGID
	in.iso.TeamName = teamDomain
	in.iso.KeepGID = teamGID
	in.iso.KeptProject = jail.DomainProject(teamGID, h.cfg.FirstTeam)
	in.iso.AllPorts = open
	in.iso.DomainOpen = open
	in.iso.Raise = budget
	in.iso.Unclaimed = false

	h.mu.Lock()
	h.owners[in.Slot.Index] = slotOwner{team: teamDomain, vm: finalID}
	h.mu.Unlock()
	in.Slot.SetOwner(teamGID, teamDomain, finalID)

	vcpus := in.vcpus
	if vcpus <= 0 {
		vcpus = 1
	}
	in.weightMu.Lock()
	in.activeWeight = false // still paused until caller calls Resume
	in.onCPUWeight = func(active bool) error {
		if active {
			return h.adjustTeamVCPUs(teamGID, +vcpus)
		}
		return h.adjustTeamVCPUs(teamGID, -vcpus)
	}
	in.weightMu.Unlock()

	prevRelease := in.release
	in.release = func() {
		in.clearActiveWeight()
		if prevRelease != nil {
			prevRelease()
		}
		h.leave(teamGID, dev)
	}
	return nil
}

// leave counts one VM of trust domain gid gone and lowers the domain's ceiling to match.
func (h *SharedHost) leave(gid int, dev string) {
	_ = h.ceiling(gid, dev, -1)
}

// ceiling counts one VM of trust domain gid more or fewer (delta) and writes the domain's ceiling for that count, both
// under the lock that counts its VMs, so two launches or ends at once never leave a stale ceiling.
func (h *SharedHost) ceiling(gid int, dev string, delta int) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.running[gid] = max(h.running[gid]+delta, 0)
	return domainIOMax(h.cfg.Jails, gid, dev, h.cfg.SnapshotIO.Plus(h.cgroupCap, h.running[gid]))
}

// domainIOMax writes a domain's ceiling (jail.DomainIOMax); tests replace it.
var domainIOMax = jail.DomainIOMax

const (
	minCPUWeight = 1
	maxCPUWeight = 10000
)

// vmCPUWeight returns the cgroup v2 cpu.weight for one VM of vcpus vCPUs (clamped to [1, 10000]).
func vmCPUWeight(unit, vcpus int) int {
	if unit <= 0 {
		unit = 100
	}
	if vcpus <= 0 {
		vcpus = 1
	}
	return min(max(vcpus*unit, minCPUWeight), maxCPUWeight)
}

// teamCPUWeightValue returns the cgroup v2 cpu.weight for a team running totalVCPUs active vCPUs (at least one unit).
func teamCPUWeightValue(unit, totalVCPUs int) int {
	if unit <= 0 {
		unit = 100
	}
	if totalVCPUs <= 0 {
		totalVCPUs = 1
	}
	return min(max(totalVCPUs*unit, minCPUWeight), maxCPUWeight)
}

// domainCPUWeight writes a domain's cpu.weight (jail.TeamLimits); tests replace it.
var domainCPUWeight = func(c jail.Config, gid, weight int) error {
	return jail.TeamLimits(c, gid, jail.Limits{"cpu.weight": strconv.Itoa(weight)})
}

// ensureTeamWeight ensures trust domain gid's cgroup exists with its current active-vCPU weight.
func (h *SharedHost) ensureTeamWeight(gid int) error {
	return h.adjustTeamVCPUs(gid, 0)
}

// adjustTeamVCPUs updates trust domain gid's active vCPU total by delta and writes its cpu.weight under h.mu so
// concurrent launches, pauses, resumes and destroys never leave a stale team weight.
func (h *SharedHost) adjustTeamVCPUs(gid, delta int) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.teamVCPUs == nil {
		h.teamVCPUs = map[int]int{}
	}
	prev := h.teamVCPUs[gid]
	next := max(prev+delta, 0)
	h.teamVCPUs[gid] = next
	if err := domainCPUWeight(h.cfg.Jails, gid, teamCPUWeightValue(h.cfg.CPUWeight, next)); err != nil {
		if delta > 0 {
			h.teamVCPUs[gid] = prev
		}
		return err
	}
	return nil
}

// raisedPast records a VM whose window's cap could not be put back (raised), and its end.
func (h *SharedHost) raisedPast(vm string, raised bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if raised {
		h.stuck[vm] = true
	} else {
		delete(h.stuck, vm)
	}
}

// RaisedPastWindow are the VMs whose disk cap is still raised after their window ended, because putting it back
// failed: the host's state reports them until it succeeds (snapshotio_linux.go).
func (h *SharedHost) RaisedPastWindow() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]string, 0, len(h.stuck))
	for vm := range h.stuck {
		out = append(out, vm)
	}
	sort.Strings(out)
	return out
}

// Connections streams every team's new outbound connections; TeamName turns a record's Team into the team.
func (h *SharedHost) Connections() <-chan netslot.Conn { return netslot.Connections() }

// Close ends the core-scheduling keepers and flushes pending raise-budget writes; a second call does nothing.
func (h *SharedHost) Close() {
	h.closeOnce.Do(func() {
		if h.stop != nil {
			close(h.stop)
		}
		if h.cookies != nil {
			h.cookies.Close()
		}
		h.budgets.flush()
	})
}
