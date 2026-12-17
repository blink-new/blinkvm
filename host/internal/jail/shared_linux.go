//go:build linux

package jail

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// What a host shared by teams adds to the jail (architecture section 4.8, the nine rules): a private copy of each
// image file per VM, one core-scheduling cookie per team, same-page merging off, and per-VM statistics.

// CheckNoSamePageMerging refuses to run a host where the kernel may merge identical pages across processes: merged
// pages would be shared between teams.
func CheckNoSamePageMerging() error {
	b, err := os.ReadFile("/sys/kernel/mm/ksm/run")
	if os.IsNotExist(err) {
		return nil // built without it
	}
	if err != nil {
		return err
	}
	if v := strings.TrimSpace(string(b)); v != "0" {
		return fmt.Errorf("same-page merging is on (/sys/kernel/mm/ksm/run = %s): pages could be shared between teams", v)
	}
	return nil
}

// CoreCookies gives every team one core-scheduling cookie, so two teams never run on the two threads of one core at
// the same time. Each team's cookie is held by a small keeper process in the team's cgroup; a VMM takes the cookie of
// its team as soon as it starts, before it creates its vCPU threads, which inherit it.
type CoreCookies struct {
	cfg     Config
	mu      sync.Mutex
	keepers map[int]*os.Process
}

// Core scheduling (linux/prctl.h, linux/pid.h).
const (
	prSchedCore          = 62
	prSchedCoreGet       = 0
	prSchedCoreCreate    = 1
	prSchedCoreShareTo   = 2
	prSchedCoreShareFrom = 3
	pidtypePID           = 0
	pidtypeTGID          = 1
)

// NewCoreCookies checks that the kernel supports core scheduling.
func NewCoreCookies(c Config) (*CoreCookies, error) {
	var cookie uint64
	if _, _, e := unix.Syscall6(unix.SYS_PRCTL, prSchedCore, prSchedCoreGet, 0, pidtypePID,
		uintptr(unsafe.Pointer(&cookie)), 0); e != 0 {
		return nil, fmt.Errorf("core scheduling is not available: %w", e)
	}
	return &CoreCookies{cfg: c.withDefaults(), keepers: map[int]*os.Process{}}, nil
}

// CoreSchedulingFor gives a shared host the core scheduling it needs. On a host with sibling threads (SMT) it is
// required: it returns the teams' cookies, or an error when the kernel cannot give them, and no setting turns that off.
// On a host with no sibling threads (Graviton, where every vCPU is a whole core) two trust domains can never share a
// core, so it returns nil cookies. A host whose topology cannot be read counts as having sibling threads. why says
// which it was, for the daemon's log.
func CoreSchedulingFor(c Config) (cookies *CoreCookies, why string, err error) {
	return coreSchedulingFor("/sys", func() (*CoreCookies, error) { return NewCoreCookies(c) })
}

func coreSchedulingFor(sysfs string, cookies func() (*CoreCookies, error)) (*CoreCookies, string, error) {
	smt, why, err := siblingThreads(sysfs)
	if err != nil {
		smt, why = true, fmt.Sprintf("the host's CPU topology could not be read (%v), so it counts as having sibling threads", err)
	}
	if !smt {
		return nil, why + ": core scheduling is not needed", nil
	}
	cc, err := cookies()
	if err != nil {
		return nil, "", fmt.Errorf("%s, and two trust domains must never share a core: %w", why, err)
	}
	return cc, why + ": one core-scheduling cookie per team", nil
}

func (c *CoreCookies) keeper(team int) (*os.Process, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p, ok := c.keepers[team]; ok && p.Signal(syscall.Signal(0)) == nil {
		return p, nil
	}
	domain, err := EnsureDomain(c.cfg, team)
	if err != nil {
		return nil, err
	}
	cg := filepath.Join(domain, "cookie")
	if err := os.MkdirAll(cg, 0o755); err != nil {
		return nil, err
	}
	fd, err := os.Open(cg)
	if err != nil {
		return nil, err
	}
	defer fd.Close()
	cmd := exec.Command("/bin/sleep", "infinity")
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: int(fd.Fd()),
		Credential: &syscall.Credential{Uid: 65534, Gid: 65534, Groups: []uint32{}}, Setsid: true}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("cookie keeper: %w", err)
	}
	if err := unix.Prctl(prSchedCore, prSchedCoreCreate, uintptr(cmd.Process.Pid), pidtypeTGID, 0); err != nil {
		_ = cmd.Process.Kill()
		return nil, fmt.Errorf("create cookie for team %d: %w", team, err)
	}
	go func() { _ = cmd.Wait() }()
	c.keepers[team] = cmd.Process
	return cmd.Process, nil
}

// Apply gives process pid (every thread it has and will have) its team's cookie.
func (c *CoreCookies) Apply(team, pid int) error {
	k, err := c.keeper(team)
	if err != nil {
		return err
	}
	errc := make(chan error, 1)
	go func() {
		// The thread takes the team's cookie, passes it on, and then dies with this goroutine instead of carrying
		// the cookie back into the daemon's pool of threads.
		runtime.LockOSThread()
		if err := unix.Prctl(prSchedCore, prSchedCoreShareFrom, uintptr(k.Pid), pidtypePID, 0); err != nil {
			errc <- fmt.Errorf("take team %d's cookie: %w", team, err)
			return
		}
		if err := unix.Prctl(prSchedCore, prSchedCoreShareTo, uintptr(pid), pidtypeTGID, 0); err != nil {
			errc <- fmt.Errorf("give team %d's cookie to %d: %w", team, pid, err)
			return
		}
		errc <- nil
	}()
	return <-errc
}

// Close ends every keeper.
func (c *CoreCookies) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, p := range c.keepers {
		_ = p.Kill()
	}
	c.keepers = map[int]*os.Process{}
}

// Stats are one VM's counters from its cgroup: what the host reports per VM, so the controller's checks (mining,
// metering) read the VM and not the host.
type Stats struct {
	CPUUsageUsec  int64 `json:"cpu_usage_usec"`
	CPUUserUsec   int64 `json:"cpu_user_usec"`
	CPUSystemUsec int64 `json:"cpu_system_usec"`
	ThrottledUsec int64 `json:"cpu_throttled_usec"`
	MemoryBytes   int64 `json:"memory_bytes"`
	MemoryPeak    int64 `json:"memory_peak_bytes"`
	IORead        int64 `json:"io_read_bytes"`
	IOWritten     int64 `json:"io_written_bytes"`
}

// Stats reads the VM's cgroup.
func (j *Jail) Stats() (Stats, error) {
	var s Stats
	if j.Cgroup == "" {
		return s, fmt.Errorf("jail %s has no cgroup", j.ID)
	}
	kv := func(file string, f func(k string, v int64)) {
		b, _ := os.ReadFile(filepath.Join(j.Cgroup, file))
		for _, line := range strings.Split(string(b), "\n") {
			fs := strings.Fields(line)
			if len(fs) == 2 {
				v, _ := strconv.ParseInt(fs[1], 10, 64)
				f(fs[0], v)
			}
		}
	}
	kv("cpu.stat", func(k string, v int64) {
		switch k {
		case "usage_usec":
			s.CPUUsageUsec = v
		case "user_usec":
			s.CPUUserUsec = v
		case "system_usec":
			s.CPUSystemUsec = v
		case "throttled_usec":
			s.ThrottledUsec = v
		}
	})
	one := func(file string) int64 {
		b, _ := os.ReadFile(filepath.Join(j.Cgroup, file))
		v, _ := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
		return v
	}
	s.MemoryBytes, s.MemoryPeak = one("memory.current"), one("memory.peak")
	b, _ := os.ReadFile(filepath.Join(j.Cgroup, "io.stat"))
	for _, f := range strings.Fields(string(b)) {
		if v, ok := strings.CutPrefix(f, "rbytes="); ok {
			n, _ := strconv.ParseInt(v, 10, 64)
			s.IORead += n
		}
		if v, ok := strings.CutPrefix(f, "wbytes="); ok {
			n, _ := strconv.ParseInt(v, 10, 64)
			s.IOWritten += n
		}
	}
	return s, nil
}

// BlockDevice is "major:minor" of the block device holding path, for an io.max limit on the VM's disk.
func BlockDevice(path string) (string, error) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return "", err
	}
	return resolveBlockDevice("/sys/dev/block", unix.Major(st.Dev), unix.Minor(st.Dev)), nil
}

func resolveBlockDevice(sysBlockRoot string, maj, min uint32) string {
	// A partition's limits go on the whole disk it belongs to. Only a partition steps up: a whole disk's parent is
	// its controller (an NVMe controller is a character device), which io.max refuses.
	sys := filepath.Join(sysBlockRoot, fmt.Sprintf("%d:%d", maj, min))
	if _, err := os.Stat(filepath.Join(sys, "partition")); err == nil {
		if real, err := filepath.EvalSymlinks(sys); err == nil {
			if b, err := os.ReadFile(filepath.Join(filepath.Dir(real), "dev")); err == nil {
				if dev := strings.TrimSpace(string(b)); dev != "" {
					return dev
				}
			}
		}
	}
	return fmt.Sprintf("%d:%d", maj, min)
}

// BlockDeviceIsEBS reports whether the "major:minor" whole-disk block device returned by BlockDevice should use
// conservative EBS wake cold-page caps. Only devices explicitly identified in sysfs as EC2 local NVMe instance storage
// ("instance storage") return false; EBS volumes and unrecognized devices (loop, device-mapper, md RAID, virtio, or
// unreadable sysfs) return true so conservative cold-page caps apply by default.
func BlockDeviceIsEBS(dev string) bool {
	return blockDeviceIsEBS("/sys/dev/block", dev)
}

func blockDeviceIsEBS(sysBlockRoot, dev string) bool {
	if dev == "" {
		return true
	}
	modelPath := filepath.Join(sysBlockRoot, dev, "device", "model")
	b, err := os.ReadFile(modelPath)
	if err != nil {
		return true
	}
	return !strings.Contains(strings.ToLower(strings.TrimSpace(string(b))), "instance storage")
}

// CgroupCPUUsageUsec reads usage_usec from a cgroup v2 directory's cpu.stat.
func CgroupCPUUsageUsec(cgroupDir string) (int64, error) {
	b, err := os.ReadFile(filepath.Join(cgroupDir, "cpu.stat"))
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(b), "\n") {
		fs := strings.Fields(line)
		if len(fs) == 2 && fs[0] == "usage_usec" {
			return strconv.ParseInt(fs[1], 10, 64)
		}
	}
	return 0, fmt.Errorf("usage_usec not found in %s/cpu.stat", cgroupDir)
}

// TeamLimits writes a team's own cgroup values (cpu.weight, memory.max, pids.max): what the controller admitted.
func TeamLimits(c Config, team int, limits Limits) error {
	domain, err := EnsureDomain(c, team)
	if err != nil {
		return err
	}
	for k, v := range limits {
		if err := os.WriteFile(filepath.Join(domain, k), []byte(v), 0); err != nil {
			return fmt.Errorf("team %d %s=%s: %w", team, k, v, err)
		}
	}
	return nil
}

// DiskQuota caps what one VM may hold on an XFS file system mounted with prjquota: its disk and its image copies.
// The slot is the quota project. The project is set on those files themselves (Place does it), never inherited by
// the jail directory: XFS refuses a hard link (the domain's VMM binary) into a directory that hands down a different
// project. The limit is written once per slot and value.
func (j *Jail) DiskQuota(bytes int64) error {
	proj := uint32(100000 + j.Slot)
	// A jail directory left with an inherited project by an older daemon is cleared, so links into it work.
	if err := setProject(j.Dir, 0, false); err != nil {
		return fmt.Errorf("clear the jail's project: %w", err)
	}
	if err := projectLimit(j.Dir, proj, bytes); err != nil {
		return err
	}
	j.quotaProj = proj
	return nil
}

// RaiseDiskQuota moves the VM's disk cap (DiskQuota) to bytes: a jailed sandbox's cap grows with what its disk holds,
// as the host's disk budget gives it room (sbx sharedDisk).
func (j *Jail) RaiseDiskQuota(bytes int64) error {
	if j.quotaProj == 0 {
		return errors.New("the jail has no disk quota to raise")
	}
	return projectLimit(j.Dir, j.quotaProj, bytes)
}

// QuotaUsed is what XFS counts against the VM's quota project now, in bytes.
// Calls Linux quotactl(Q_XGETQUOTA, PRJQUOTA) directly when the backing block device is known, avoiding xfs_quota
// subprocess spawns on every checkpoint, and falls back to xfs_quota if quotactl is unavailable on the mount.
func (j *Jail) QuotaUsed() (int64, error) {
	if j.quotaProj == 0 {
		return 0, errors.New("the jail has no disk quota")
	}
	info, err := mountInfoOf(j.Dir)
	if err != nil {
		return 0, err
	}
	if info.source != "" {
		used, qerr := quotaGetUsedFn(info.source, j.quotaProj)
		if qerr == nil {
			return used, nil
		}
		if !quotaShouldFallback(qerr) {
			return 0, fmt.Errorf("quotactl Q_XGETQUOTA proj %d on %s: %w", j.quotaProj, info.source, qerr)
		}
	}
	c := []string{"xfs_quota", "-x", "-c", fmt.Sprintf("quota -p -N -b %d", j.quotaProj), info.target}
	out, err := exec.Command(c[0], c[1:]...).Output()
	if err != nil {
		return 0, fmt.Errorf("%s: %w", strings.Join(c, " "), err)
	}
	return parseQuotaUsed(string(out))
}

// parseQuotaUsed reads the used KiB of xfs_quota's `quota -N -b` line (device, used, soft, hard, ...) in bytes; no line
// is nothing used.
func parseQuotaUsed(out string) (int64, error) {
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		kib, err := strconv.ParseInt(f[1], 10, 64)
		if err != nil {
			return 0, fmt.Errorf("xfs_quota: %q is not a block count", f[1])
		}
		return kib << 10, nil
	}
	return 0, nil
}

// Linux XFS quotactl ABI (<sys/quota.h>, <linux/dqblk_xfs.h>).
const (
	xfsPrjQuota      = 2
	xfsQXGetQuota    = 0x5803
	xfsQXSetQLim     = 0x5804
	qcmdGetProjQuota = (xfsQXGetQuota << 8) | xfsPrjQuota
	qcmdSetProjLimit = (xfsQXSetQLim << 8) | xfsPrjQuota
	fsDquotVersion   = 1
	fsProjQuota      = 0x2
	fsDQBHard        = 0x8
)

// fsDiskQuota matches Linux struct fs_disk_quota (112 bytes; block counts in 512-byte Basic Blocks).
type fsDiskQuota struct {
	Version      int8
	Flags        int8
	FieldMask    uint16
	ID           uint32
	BlkHardLimit uint64
	BlkSoftLimit uint64
	InoHardLimit uint64
	InoSoftLimit uint64
	BCount       uint64
	ICount       uint64
	ITimer       int32
	BTimer       int32
	IWarns       uint16
	BWarns       uint16
	ITimerHi     int8
	BTimerHi     int8
	RTBTimerHi   int8
	Padding2     int8
	RTBHardLimit uint64
	RTBSoftLimit uint64
	RTBCount     uint64
	RTBTimer     int32
	RTBWarns     uint16
	Padding3     int16
	Padding4     [8]byte
}

func bytesToXFSBlocks(bytes int64) uint64 {
	if bytes <= 0 {
		return 0
	}
	return (uint64(bytes) + 511) >> 9
}

func quotactlSetLimit(source string, proj uint32, bytes int64) error {
	srcPtr, err := unix.BytePtrFromString(source)
	if err != nil {
		return err
	}
	q := fsDiskQuota{
		Version:      fsDquotVersion,
		Flags:        fsProjQuota,
		FieldMask:    fsDQBHard,
		ID:           proj,
		BlkHardLimit: bytesToXFSBlocks(bytes),
	}
	if _, _, e := unix.Syscall6(unix.SYS_QUOTACTL, qcmdSetProjLimit, uintptr(unsafe.Pointer(srcPtr)), uintptr(proj), uintptr(unsafe.Pointer(&q)), 0, 0); e != 0 {
		return e
	}
	return nil
}

func quotactlGetUsed(source string, proj uint32) (int64, error) {
	srcPtr, err := unix.BytePtrFromString(source)
	if err != nil {
		return 0, err
	}
	var q fsDiskQuota
	if _, _, e := unix.Syscall6(unix.SYS_QUOTACTL, qcmdGetProjQuota, uintptr(unsafe.Pointer(srcPtr)), uintptr(proj), uintptr(unsafe.Pointer(&q)), 0, 0); e != 0 {
		if e == unix.ENOENT || e == unix.ESRCH {
			return 0, nil
		}
		return 0, e
	}
	return int64(q.BCount) << 9, nil
}

func quotaShouldFallback(err error) bool {
	return errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.ENOTBLK) || errors.Is(err, unix.ENODEV)
}

type projQuotaState struct {
	mu       sync.Mutex
	setBytes int64
	hasSet   bool
}

var (
	projSlotsMu      sync.Mutex
	projSlots        = map[uint32]*projQuotaState{}
	quotaSetLimitFn  = quotactlSetLimit
	quotaGetUsedFn   = quotactlGetUsed
	xfsQuotaSetCLIFn = xfsQuotaSetCLI
)

func projQuotaSlot(proj uint32) *projQuotaState {
	projSlotsMu.Lock()
	s := projSlots[proj]
	if s == nil {
		s = &projQuotaState{}
		projSlots[proj] = s
	}
	projSlotsMu.Unlock()
	return s
}

func xfsQuotaSetCLI(target string, proj uint32, bytes int64) error {
	c := []string{"xfs_quota", "-x", "-c", fmt.Sprintf("limit -p bhard=%d %d", bytes, proj), target}
	if out, err := exec.Command(c[0], c[1:]...).CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %v: %s", strings.Join(c, " "), err, out)
	}
	return nil
}

// projectLimit writes project proj's hard limit on the file system that holds path, once per project and value,
// serialized per project ID (never globally across VM slots) and using direct quotactl without forking xfs_quota.
func projectLimit(path string, proj uint32, bytes int64) error {
	info, err := mountInfoOf(path)
	if err != nil {
		return err
	}
	slot := projQuotaSlot(proj)
	slot.mu.Lock()
	defer slot.mu.Unlock()
	if slot.hasSet && slot.setBytes == bytes {
		return nil
	}
	if info.source != "" {
		qerr := quotaSetLimitFn(info.source, proj, bytes)
		if qerr == nil {
			slot.setBytes, slot.hasSet = bytes, true
			return nil
		}
		if !quotaShouldFallback(qerr) {
			return fmt.Errorf("quotactl Q_XSETQLIM proj %d bhard=%d on %s: %w", proj, bytes, info.source, qerr)
		}
	}
	if err := xfsQuotaSetCLIFn(info.target, proj, bytes); err != nil {
		return err
	}
	slot.setBytes, slot.hasSet = bytes, true
	return nil
}

// fsxattr is struct fsxattr (linux/fs.h), for FS_IOC_FSGETXATTR and FS_IOC_FSSETXATTR.
type fsxattr struct {
	XFlags     uint32
	ExtSize    uint32
	NExtents   uint32
	ProjID     uint32
	CowExtSize uint32
	_          [8]byte
}

const (
	fsIocFSGetXattr    = 0x801c581f
	fsIocFSSetXattr    = 0x401c5820
	fsXFlagProjInherit = 0x00000200
)

// setProject sets a file's (or directory's) XFS quota project, with or without handing it down to new files.
func setProject(path string, proj uint32, inherit bool) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return setProjectFd(f.Fd(), proj, inherit)
}

// setProjectFd is setProject on an open file or directory.
func setProjectFd(fd uintptr, proj uint32, inherit bool) error {
	var x fsxattr
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, fd, fsIocFSGetXattr, uintptr(unsafe.Pointer(&x))); e != 0 {
		return e
	}
	x.ProjID = proj
	if inherit {
		x.XFlags |= fsXFlagProjInherit
	} else {
		x.XFlags &^= fsXFlagProjInherit
	}
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, fd, fsIocFSSetXattr, uintptr(unsafe.Pointer(&x))); e != 0 {
		return e
	}
	return nil
}

type mountInfo struct {
	target string
	source string
}

var (
	mountMu         sync.Mutex
	mountCache      = map[uint64]mountInfo{}
	findMountInfoFn = findMountInfo
)

func mountInfoOf(path string) (mountInfo, error) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err == nil {
		dev := uint64(st.Dev)
		mountMu.Lock()
		if info, ok := mountCache[dev]; ok {
			mountMu.Unlock()
			return info, nil
		}
		mountMu.Unlock()
		info, err := findMountInfoFn(path)
		if err != nil {
			return mountInfo{}, err
		}
		mountMu.Lock()
		mountCache[dev] = info
		mountMu.Unlock()
		return info, nil
	}
	return findMountInfoFn(path)
}

func mountOf(path string) (string, error) {
	info, err := mountInfoOf(path)
	if err != nil {
		return "", err
	}
	return info.target, nil
}

func findMountInfo(path string) (mountInfo, error) {
	tgtOut, err := exec.Command("findmnt", "-n", "-o", "TARGET", "--target", path).Output()
	if err != nil {
		return mountInfo{}, err
	}
	srcOut, _ := exec.Command("findmnt", "-n", "-o", "SOURCE", "--target", path).Output()
	src := strings.TrimSpace(string(srcOut))
	if i := strings.IndexByte(src, '['); i >= 0 {
		src = src[:i]
	}
	// Only pass src to direct quotactl when it names an existing block device; otherwise leave source empty so
	// projectLimit and QuotaUsed fall back to xfs_quota without confusing a missing device path (e.g. /dev/root)
	// with a project that has no dquot yet.
	if src != "" {
		var st unix.Stat_t
		if unix.Stat(src, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFBLK {
			src = ""
		}
	}
	return mountInfo{target: strings.TrimSpace(string(tgtOut)), source: src}, nil
}

// CoreCookie reads a process's core-scheduling cookie (0: none).
func CoreCookie(pid int) (uint64, error) {
	var cookie uint64
	if _, _, e := unix.Syscall6(unix.SYS_PRCTL, prSchedCore, prSchedCoreGet, uintptr(pid), pidtypePID,
		uintptr(unsafe.Pointer(&cookie)), 0); e != 0 {
		return 0, e
	}
	return cookie, nil
}

// DefaultDirtyBytes is the host-wide cap on dirty page cache a host shared by teams runs with. A VM's disk writes go
// through the host's page cache (the VMM opens its disk buffered), and each cgroup's share of the dirty limit scales
// from the host's; with the kernel's default (20% of memory) a VM writing hard filled its own memory limit with dirty
// pages faster than they could be written and was killed by its own cgroup (measured in bench/isolation's stress
// test). With this cap the writer is throttled instead.
const DefaultDirtyBytes = 256 << 20

// HostDirtyLimit sets the host's dirty page cache cap (and a background flush at a quarter of it).
func HostDirtyLimit(bytes int64) error {
	if err := os.WriteFile("/proc/sys/vm/dirty_bytes", []byte(strconv.FormatInt(bytes, 10)), 0); err != nil {
		return err
	}
	return os.WriteFile("/proc/sys/vm/dirty_background_bytes", []byte(strconv.FormatInt(bytes/4, 10)), 0)
}

// GP3Parity is an io.max value for the block device dev ("major:minor") that gives a VM at least what a job's own
// machine gets from its gp3 volume: 125 MB/s and 3,000 operations a second each way. A job must not write slower on a
// shared host than on its own machine.
func GP3Parity(dev string) string { return GP3.Line(dev) }
