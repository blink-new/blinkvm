// Package meter reads what every running VM on a host uses and turns it into usage records (architecture 4.10).
//
// Once a second it reads, for each running VM: the VM's own cgroup (CPU time, anonymous memory, file cache, kernel
// memory, disk bytes), the trust domain's image cgroup (memory shared by the VMs that map the image, divided among
// them), and the VM's tap device (bytes in and out). It also reads the host's memory pressure and available memory. A
// paused VM is skipped and costs nothing to meter.
//
// It gives back two things: the latest reading of each VM, for the daemon's own checks (admission by measured memory,
// CPU per VM), and usage records in the controller's format (src/usage/record.ts), one per VM per interval plus one for
// the host, numbered by (host boot, sequence) so the controller can count each exactly once.
//
// The meter only reads. It never creates a cgroup or touches a VM; the daemon tells it which VMs exist through Source.
package meter

import (
	"bufio"
	"bytes"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// VM is what the meter needs to know about one VM, from the package that runs it.
type VM struct {
	ID   string
	Team string
	// Kind is "ci", "sandbox" or "gpu".
	Kind string
	// Cgroup is the VM's own leaf cgroup: absolute (jail.Jail.Cgroup) or relative to the cgroup root. Never a domain
	// cgroup, which also holds other VMs.
	Cgroup string
	// PID is the VMM's process, read from /proc when the VM has no cgroup of its own (an unjailed VM).
	PID int
	// ImageCgroup is the leaf cgroup of the worker that owns the shared memory image this VM maps, if any; its memory is
	// divided among the running VMs that name it.
	ImageCgroup string
	// Tap is the VM's tap device on the host, if it has one.
	Tap    string
	VCPUs  int
	MemMiB int
	Paused bool
}

// Source lists the VMs on the host. The pool and sandbox managers each implement it.
type Source interface {
	VMs() []VM
}

// Host describes the host the meter runs on, for the host record.
type Host struct {
	ID string
	// Boot identifies this boot of the host; with a record's sequence number it is the record's identity.
	Boot        string
	Type        string
	Market      string // "spot" or "on-demand"
	UsableVCPUs int
}

// Reading is what one VM used over the last sample.
type Reading struct {
	At time.Time
	// CPUShare is the CPU the VM used over the last sample, as a share of its vCPUs.
	CPUShare float64
	// CPUSeconds is the VM's CPU time since it started.
	CPUSeconds float64
	// CPUUsedMs and VCPUAllocatedMs are cumulative metered CPU time and allocated vCPU time across the VM's observed
	// running samples (never reset by Flush), with each sample's CPU delta clamped to its allocated vCPU interval.
	CPUUsedMs       float64
	VCPUAllocatedMs float64
	// AnonBytes is memory only this VM owns; FileBytes is page cache charged to it (reclaimable, never billed as owned);
	// KernelBytes is kernel memory it causes (page tables, kernel stacks, slab); SharedBytes is its part of the image.
	AnonBytes, FileBytes, KernelBytes, SharedBytes int64
	// DiskReadBytes and DiskWrittenBytes are cumulative.
	DiskReadBytes, DiskWrittenBytes int64
	// NetOutBytes is what the guest sent (received on the host side of its tap), NetInBytes what it received; both
	// cumulative.
	NetOutBytes, NetInBytes int64
	// MemHighEvents counts the times the VM's cgroup was throttled at memory.high, and OOMKills the processes the
	// kernel killed for its memory.max; both cumulative, from memory.events (jailed VMs only). A rising MemHighEvents
	// means a job is being slowed by its memory limit.
	MemHighEvents, OOMKills int64
}

// HostReading is the host's memory state at the last sample.
type HostReading struct {
	At             time.Time
	MemAvailable   int64
	PressureSome10 float64 // share of the last 10 s in which some task waited on memory
	PressureFull10 float64 // share of the last 10 s in which every task waited on memory
}

// Record is one usage record, in the controller's format (src/usage/record.ts). It carries quantities only: the
// controller prices a host from its own launch record, so a host never sets what a team is billed.
type Record struct {
	VM                string  `json:"vm"`
	Team              string  `json:"team"`
	Kind              string  `json:"kind"`
	StartMs           int64   `json:"start_ms"`
	EndMs             int64   `json:"end_ms"`
	VCPUAllocatedMs   float64 `json:"vcpu_allocated_ms"`
	CPUUsedMs         float64 `json:"cpu_used_ms"`
	MemoryOwnedGiBMs  float64 `json:"memory_owned_gib_ms"`
	MemorySharedGiBMs float64 `json:"memory_shared_gib_ms"`
	MemoryKernelGiBMs float64 `json:"memory_kernel_gib_ms"`
	// DiskWrittenGiBMs stays 0 until the store reports the blocks a VM's disk owns.
	DiskWrittenGiBMs float64 `json:"disk_written_gib_ms"`
	NetworkBytes     int64   `json:"network_bytes"`
	GPUMs            float64 `json:"gpu_ms"`
	HostType         string  `json:"host_type"`
	Market           string  `json:"market"`
	HostBoot         string  `json:"host_boot"`
	Seq              int64   `json:"seq"`
}

const (
	gib = float64(1 << 30)
	// cpuWindowBucketMs and cpuWindowSlots cap each VM's in-memory rolling CPU history at 5 minutes (60 x 5 s).
	cpuWindowBucketMs = 5_000
	cpuWindowSlots    = 60
)

type cpuTotal struct {
	cpuMs  float64
	vcpuMs float64
}

type cpuBucket struct {
	key    int64
	start  time.Time
	end    time.Time
	cpuMs  float64
	vcpuMs float64
}

// cpuWindow keeps a fixed-capacity ring of contiguous CPU usage buckets for one running VM.
type cpuWindow struct {
	slots [cpuWindowSlots]cpuBucket
	count int
	next  int
}

func (w *cpuWindow) add(start, end time.Time, cpuMs, vcpuMs float64) {
	if !end.After(start) || vcpuMs <= 0 {
		return
	}
	ms := end.UnixMilli() - 1
	key := ms / cpuWindowBucketMs
	if ms < 0 && ms%cpuWindowBucketMs != 0 {
		key--
	}
	if w.count > 0 {
		last := &w.slots[(w.next+cpuWindowSlots-1)%cpuWindowSlots]
		if last.key == key && last.end.Equal(start) {
			last.end = end
			last.cpuMs += cpuMs
			last.vcpuMs += vcpuMs
			return
		}
	}
	w.slots[w.next] = cpuBucket{key: key, start: start, end: end, cpuMs: cpuMs, vcpuMs: vcpuMs}
	w.next = (w.next + 1) % cpuWindowSlots
	if w.count < cpuWindowSlots {
		w.count++
	}
}

func (w *cpuWindow) average(window time.Duration) (percent float64, elapsed time.Duration, ok bool) {
	if w == nil || w.count == 0 || window <= 0 {
		return 0, 0, false
	}
	latest := w.slots[(w.next+cpuWindowSlots-1)%cpuWindowSlots]
	cutoff := latest.end.Add(-window)
	prevStart := latest.end
	var cpuMs, vcpuMs, elapsedNs float64
	for i := 0; i < w.count; i++ {
		b := w.slots[(w.next+cpuWindowSlots-1-i)%cpuWindowSlots]
		if b.end.After(prevStart) || !b.end.After(cutoff) {
			break
		}
		span := b.end.Sub(b.start)
		if span <= 0 {
			continue
		}
		prevStart = b.start
		frac := 1.0
		if b.start.Before(cutoff) {
			frac = float64(b.end.Sub(cutoff)) / float64(span)
		}
		cpuMs += b.cpuMs * frac
		vcpuMs += b.vcpuMs * frac
		elapsedNs += float64(span) * frac
	}
	if vcpuMs <= 0 {
		return 0, 0, false
	}
	return min(100, max(0, cpuMs/vcpuMs*100)), time.Duration(math.Round(elapsedNs)), true
}

// counters are a VM's raw cumulative counters at one sample.
type counters struct {
	at                 time.Time
	cpuUsec            int64
	anon, file, kernel int64
	shared             int64
	rbytes, wbytes     int64
	netOut, netIn      int64
	// netOK: netOut and netIn are a baseline traffic can be counted from. A tap read that fails keeps the last good
	// counters (Sample); without one, the next good read is only a baseline, so no failed read ever makes a later one
	// count the tap's history.
	netOK             bool
	memHigh, oomKills int64
	ok                bool
}

// pending accumulates one VM's use since its last record.
type pending struct {
	vm                      VM
	start, end              time.Time
	vcpuMs, cpuMs           float64
	ownedGiBMs, sharedGiBMs float64
	kernelGiBMs             float64
	netBytes                int64
}

// Meter reads the counters. Its zero value is not usable; use New.
type Meter struct {
	src  Source
	host Host
	// Roots are the cgroup v2 mount, /sys/class/net and /proc; tests point them at a fake tree.
	CgroupRoot, NetRoot, ProcRoot string

	mu       sync.Mutex
	last     map[string]counters
	latest   map[string]Reading
	totals   map[string]cpuTotal
	windows  map[string]*cpuWindow
	hostRead HostReading
	pend     map[string]*pending
	hostPend *pending
	seq      int64
}

// New returns a meter for the VMs src lists on host.
func New(src Source, host Host) *Meter {
	return &Meter{
		src: src, host: host,
		CgroupRoot: "/sys/fs/cgroup", NetRoot: "/sys/class/net", ProcRoot: "/proc",
		last: map[string]counters{}, latest: map[string]Reading{},
		totals: map[string]cpuTotal{}, windows: map[string]*cpuWindow{},
		pend: map[string]*pending{},
	}
}

// Sample reads every running VM's counters once and adds what each used since the last sample to its next record.
func (m *Meter) Sample(now time.Time) {
	vms := m.src.VMs()
	// Image memory is divided among the running VMs that map it.
	mapping := map[string]int{}
	for _, vm := range vms {
		if vm.ImageCgroup != "" && !vm.Paused {
			mapping[vm.ImageCgroup]++
		}
	}
	imageMem := map[string]int64{}
	for cg := range mapping {
		imageMem[cg] = readInt(filepath.Join(m.cgroupDir(cg), "memory.current"))
	}
	host := m.readHost(now)

	m.mu.Lock()
	defer m.mu.Unlock()
	m.hostRead = host
	seen := map[string]bool{}
	tables := map[string]netTable{}
	for _, vm := range vms {
		seen[vm.ID] = true
		if vm.Paused {
			// A paused VM uses no CPU; its memory is metered again when it runs. Restart its interval on resume.
			delete(m.last, vm.ID)
			continue
		}
		c := m.read(vm, now, tables)
		if !c.ok {
			continue
		}
		if n := mapping[vm.ImageCgroup]; n > 0 {
			c.shared = imageMem[vm.ImageCgroup] / int64(n)
		}
		prev, had := m.last[vm.ID]
		if vm.Tap != "" && !c.netOK && had && prev.netOK {
			c.netOut, c.netIn, c.netOK = prev.netOut, prev.netIn, true
		}
		m.last[vm.ID] = c
		r := Reading{
			At: now, CPUSeconds: float64(c.cpuUsec) / 1e6,
			AnonBytes: c.anon, FileBytes: c.file, KernelBytes: c.kernel, SharedBytes: c.shared,
			DiskReadBytes: c.rbytes, DiskWrittenBytes: c.wbytes, NetOutBytes: c.netOut, NetInBytes: c.netIn,
			MemHighEvents: c.memHigh, OOMKills: c.oomKills,
		}
		if had {
			dt := c.at.Sub(prev.at)
			if dt > 0 && vm.VCPUs > 0 {
				r.CPUShare = float64(c.cpuUsec-prev.cpuUsec) / 1e6 / dt.Seconds() / float64(vm.VCPUs)
				vcpuMs := float64(vm.VCPUs) * dt.Seconds() * 1000
				cpuMs := min(vcpuMs, max(0, float64(c.cpuUsec-prev.cpuUsec)/1000))
				tot := m.totals[vm.ID]
				tot.cpuMs += cpuMs
				tot.vcpuMs += vcpuMs
				m.totals[vm.ID] = tot
				w := m.windows[vm.ID]
				if w == nil {
					w = &cpuWindow{}
					m.windows[vm.ID] = w
				}
				w.add(prev.at, c.at, cpuMs, vcpuMs)
			}
			m.accumulate(vm, prev, c)
		}
		if tot, ok := m.totals[vm.ID]; ok {
			r.CPUUsedMs = tot.cpuMs
			r.VCPUAllocatedMs = tot.vcpuMs
		}
		m.latest[vm.ID] = r
	}
	for id := range m.last {
		if !seen[id] {
			delete(m.last, id)
		}
	}
	for id := range m.latest {
		if !seen[id] {
			delete(m.latest, id)
		}
	}
	for id := range m.totals {
		if !seen[id] {
			delete(m.totals, id)
		}
	}
	for id := range m.windows {
		if !seen[id] {
			delete(m.windows, id)
		}
	}
	m.accumulateHost(now)
}

func (m *Meter) accumulate(vm VM, prev, c counters) {
	dtMs := float64(c.at.Sub(prev.at).Milliseconds())
	if dtMs <= 0 {
		return
	}
	p := m.pend[vm.ID]
	if p == nil {
		p = &pending{vm: vm, start: prev.at}
		m.pend[vm.ID] = p
	}
	p.vm = vm
	p.end = c.at
	p.vcpuMs += float64(vm.VCPUs) * dtMs
	p.cpuMs += max(0, float64(c.cpuUsec-prev.cpuUsec)/1000)
	// Memory is integrated over the interval from the two samples' average.
	p.ownedGiBMs += float64(prev.anon+c.anon) / 2 / gib * dtMs
	p.sharedGiBMs += float64(prev.shared+c.shared) / 2 / gib * dtMs
	p.kernelGiBMs += float64(prev.kernel+c.kernel) / 2 / gib * dtMs
	if prev.netOK && c.netOK {
		p.netBytes += max(0, c.netOut-prev.netOut) + max(0, c.netIn-prev.netIn)
	}
}

func (m *Meter) accumulateHost(now time.Time) {
	if m.hostPend == nil {
		m.hostPend = &pending{start: now, end: now}
		return
	}
	dtMs := float64(now.Sub(m.hostPend.end).Milliseconds())
	if dtMs <= 0 {
		return
	}
	m.hostPend.end = now
	m.hostPend.vcpuMs += float64(m.host.UsableVCPUs) * dtMs
}

// Flush returns one record per VM that ran since the last flush, plus one for the host, and starts new intervals.
func (m *Meter) Flush() []Record {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Record
	base := func(id, team, kind string, start, end time.Time) Record {
		m.seq++
		return Record{
			VM: id, Team: team, Kind: kind, StartMs: start.UnixMilli(), EndMs: end.UnixMilli(),
			HostType: m.host.Type, Market: m.host.Market, HostBoot: m.host.Boot, Seq: m.seq,
		}
	}
	for id, p := range m.pend {
		r := base(id, p.vm.Team, p.vm.Kind, p.start, p.end)
		r.VCPUAllocatedMs, r.CPUUsedMs = p.vcpuMs, min(p.cpuMs, p.vcpuMs*1.05)
		r.MemoryOwnedGiBMs, r.MemorySharedGiBMs, r.MemoryKernelGiBMs = p.ownedGiBMs, p.sharedGiBMs, p.kernelGiBMs
		r.NetworkBytes = p.netBytes
		out = append(out, r)
		delete(m.pend, id)
	}
	if h := m.hostPend; h != nil && h.end.After(h.start) {
		r := base(m.host.ID, "", "host", h.start, h.end)
		r.VCPUAllocatedMs = h.vcpuMs
		out = append(out, r)
		m.hostPend = &pending{start: h.end, end: h.end}
	}
	return out
}

// Latest is the last reading of one VM, and false when the VM is not running or has not been read yet.
func (m *Meter) Latest(id string) (Reading, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.latest[id]
	return r, ok
}

// CPUWindow returns one VM's average CPU utilization (0 to 100, relative to its vCPUs) and the metered duration covered
// within the trailing window (capped by the meter's 5-minute ring capacity). Returns false until at least one running
// interval has been sampled.
func (m *Meter) CPUWindow(id string, window time.Duration) (percent float64, elapsed time.Duration, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.windows[id].average(window)
}

// CPUStats returns one VM's cumulative metered CPU ms, allocated vCPU ms and rolling CPU utilization percentage (0 to
// 100) over the trailing window from a single locked snapshot. Returns false when the VM is not running or has no
// metered vCPU time yet.
func (m *Meter) CPUStats(id string, window time.Duration) (cpuUsedMs, vcpuAllocatedMs, cpuPercent float64, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, exists := m.latest[id]
	if !exists || r.VCPUAllocatedMs <= 0 {
		return 0, 0, 0, false
	}
	pct, _, hasWindow := m.windows[id].average(window)
	if !hasWindow {
		pct = min(100, max(0, r.CPUShare*100))
	}
	return r.CPUUsedMs, r.VCPUAllocatedMs, pct, true
}

// HostState is the host's memory state at the last sample.
func (m *Meter) HostState() HostReading {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.hostRead
}

// Run samples every interval and hands records to sink every flushEvery, until stop is closed.
func (m *Meter) Run(stop <-chan struct{}, interval, flushEvery time.Duration, sink func([]Record)) {
	t := time.NewTicker(interval)
	defer t.Stop()
	lastFlush := time.Now()
	for {
		select {
		case <-stop:
			if recs := m.Flush(); len(recs) > 0 {
				sink(recs)
			}
			return
		case now := <-t.C:
			m.Sample(now)
			if now.Sub(lastFlush) >= flushEvery {
				lastFlush = now
				if recs := m.Flush(); len(recs) > 0 {
					sink(recs)
				}
			}
		}
	}
}

// cgroupDir is a cgroup's directory: an absolute path as it is, a relative one under the cgroup root.
func (m *Meter) cgroupDir(cg string) string {
	if filepath.IsAbs(cg) {
		return cg
	}
	return filepath.Join(m.CgroupRoot, cg)
}

// read takes one VM's counters from its cgroup, or from its VMM's process when it has none, and from its tap. tables
// holds the network namespaces' interface tables already read this sample.
func (m *Meter) read(vm VM, now time.Time, tables map[string]netTable) counters {
	var c counters
	switch {
	case vm.Cgroup != "":
		c = m.readCgroup(m.cgroupDir(vm.Cgroup), now)
	case vm.PID > 0:
		c = m.readProc(vm.PID, now)
	}
	if !c.ok {
		return c
	}
	if vm.Tap != "" {
		// The host side of a tap receives what the guest sends.
		c.netOut, c.netIn, c.netOK = m.tapBytes(vm, tables)
	}
	return c
}

// tapBytes reads a VM's tap counters: the bytes the host side received and sent. A tap lives in its slot's network
// namespace (host/internal/netslot), a team's own or the host's, and the host's /sys/class/net shows only the host's:
// a team's tap is missing there, and read from it as 0 bytes. So the counters come from the interface table
// (/proc/<pid>/net/dev) of a process in the VM's namespace (its VMM starts in it: host/internal/jail), and from
// NetRoot only when no such process lists the tap. ok is false when neither could be read whole.
func (m *Meter) tapBytes(vm VM, tables map[string]netTable) (rx, tx int64, ok bool) {
	for _, pid := range m.vmPIDs(vm) {
		if v, found := m.netTableOf(pid, tables)[vm.Tap]; found {
			return v[0], v[1], true
		}
	}
	stats := filepath.Join(m.NetRoot, vm.Tap, "statistics")
	rx, okRx := readIntOK(filepath.Join(stats, "rx_bytes"))
	tx, okTx := readIntOK(filepath.Join(stats, "tx_bytes"))
	return rx, tx, okRx && okTx
}

// netTable is one network namespace's interfaces: received and sent bytes by name.
type netTable map[string][2]int64

// netTableOf reads the interface table of pid's network namespace once a sample: every VM of a team shares one
// namespace, and reading its table again for each of them would cost a sample its interval on a full host.
func (m *Meter) netTableOf(pid int, tables map[string]netTable) netTable {
	dir := filepath.Join(m.ProcRoot, strconv.Itoa(pid))
	key := "pid:" + strconv.Itoa(pid)
	if ns, err := os.Readlink(filepath.Join(dir, "ns", "net")); err == nil {
		key = ns
	}
	if t, ok := tables[key]; ok {
		return t
	}
	t := netDevTable(filepath.Join(dir, "net", "dev"))
	if t != nil {
		tables[key] = t
	}
	return t
}

// vmPIDs lists processes in the VM's network namespace: its VMM, then the first process in its cgroup (where the
// VMM runs). The VMM's own PID goes first: a cgroup reused by a newer VM would name that VM's process.
func (m *Meter) vmPIDs(vm VM) []int {
	var out []int
	if vm.PID > 0 {
		out = append(out, vm.PID)
	}
	if vm.Cgroup != "" {
		if b, err := os.ReadFile(filepath.Join(m.cgroupDir(vm.Cgroup), "cgroup.procs")); err == nil {
			for _, f := range strings.Fields(string(b)) {
				if pid, err := strconv.Atoi(f); err == nil && pid > 0 && pid != vm.PID {
					out = append(out, pid)
					break
				}
			}
		}
	}
	return out
}

// netDevTable parses a /proc/<pid>/net/dev table ("name: rx_bytes rx_packets ... (8 receive fields) tx_bytes ..."),
// or returns nil when it cannot be read.
func netDevTable(path string) netTable {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	t := netTable{}
	for len(b) > 0 {
		line := b
		if i := bytes.IndexByte(b, '\n'); i >= 0 {
			line, b = b[:i], b[i+1:]
		} else {
			b = nil
		}
		colon := bytes.IndexByte(line, ':')
		if colon < 0 {
			continue
		}
		f := bytes.Fields(line[colon+1:])
		if len(f) < 9 {
			continue
		}
		rx, err1 := strconv.ParseInt(string(f[0]), 10, 64)
		tx, err2 := strconv.ParseInt(string(f[8]), 10, 64)
		if err1 == nil && err2 == nil {
			t[string(bytes.TrimSpace(line[:colon]))] = [2]int64{rx, tx}
		}
	}
	return t
}

// netDev reads one interface's received and sent bytes from a /proc/<pid>/net/dev table.
func netDev(path, iface string) (rx, tx int64, ok bool) {
	v, ok := netDevTable(path)[iface]
	return v[0], v[1], ok
}

func (m *Meter) readCgroup(dir string, now time.Time) counters {
	cpu, ok := keyed(filepath.Join(dir, "cpu.stat"))
	if !ok {
		return counters{}
	}
	mem, _ := keyed(filepath.Join(dir, "memory.stat"))
	c := counters{
		at: now, ok: true, cpuUsec: cpu["usage_usec"],
		anon: mem["anon"], file: mem["file"],
		kernel: mem["kernel_stack"] + mem["pagetables"] + mem["sec_pagetables"] + mem["slab"],
	}
	if k, ok := mem["kernel"]; ok {
		// Kernels from 5.18 report all kernel memory in one counter.
		c.kernel = k
	}
	c.rbytes, c.wbytes = ioBytes(filepath.Join(dir, "io.stat"))
	if ev, ok := keyed(filepath.Join(dir, "memory.events")); ok {
		c.memHigh, c.oomKills = ev["high"], ev["oom_kill"]
	}
	return c
}

// userHZ is the unit of the CPU times in /proc/<pid>/stat, fixed at 100 on Linux.
const userHZ = 100

// readProc reads an unjailed VMM: its CPU time from /proc/<pid>/stat, its anonymous and file-backed resident memory
// and page tables from /proc/<pid>/status, and its disk bytes from /proc/<pid>/io.
func (m *Meter) readProc(pid int, now time.Time) counters {
	dir := filepath.Join(m.ProcRoot, strconv.Itoa(pid))
	b, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return counters{}
	}
	// The command name may hold spaces; fields after its closing parenthesis start at the state (field 3).
	f := strings.Fields(string(b[bytes.LastIndexByte(b, ')')+1:]))
	if len(f) < 13 {
		return counters{}
	}
	utime, _ := strconv.ParseInt(f[11], 10, 64)
	stime, _ := strconv.ParseInt(f[12], 10, 64)
	c := counters{at: now, ok: true, cpuUsec: (utime + stime) * (1_000_000 / userHZ)}
	if st, ok := keyedColon(filepath.Join(dir, "status")); ok {
		c.anon = st["RssAnon"] * 1024
		c.file = (st["RssFile"] + st["RssShmem"]) * 1024
		c.kernel = st["VmPTE"] * 1024
	}
	if io, ok := keyedColon(filepath.Join(dir, "io")); ok {
		c.rbytes, c.wbytes = io["read_bytes"], io["write_bytes"]
	}
	return c
}

func (m *Meter) readHost(now time.Time) HostReading {
	h := HostReading{At: now}
	if info, ok := keyedColon(filepath.Join(m.ProcRoot, "meminfo")); ok {
		h.MemAvailable = info["MemAvailable"] * 1024
	}
	if b, err := os.ReadFile(filepath.Join(m.ProcRoot, "pressure", "memory")); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) < 2 || !strings.HasPrefix(f[1], "avg10=") {
				continue
			}
			v, _ := strconv.ParseFloat(strings.TrimPrefix(f[1], "avg10="), 64)
			switch f[0] {
			case "some":
				h.PressureSome10 = v / 100
			case "full":
				h.PressureFull10 = v / 100
			}
		}
	}
	return h
}

// readIntOK reads one integer file, and whether it held one.
func readIntOK(path string) (int64, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	v, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	return v, err == nil
}

func readInt(path string) int64 {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	v, _ := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	return v
}

// keyed reads a "key value" file such as cpu.stat or memory.stat.
func keyed(path string) (map[string]int64, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	out := map[string]int64{}
	s := bufio.NewScanner(bytes.NewReader(b))
	for s.Scan() {
		k, v, ok := strings.Cut(s.Text(), " ")
		if !ok {
			continue
		}
		if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
			out[k] = n
		}
	}
	return out, true
}

// keyedColon reads a "Key:   value kB" file such as /proc/meminfo, in its own units.
func keyedColon(path string) (map[string]int64, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	out := map[string]int64{}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		f := strings.Fields(v)
		if len(f) == 0 {
			continue
		}
		if n, err := strconv.ParseInt(f[0], 10, 64); err == nil {
			out[k] = n
		}
	}
	return out, true
}

// ioBytes sums read and written bytes over every device in an io.stat file.
func ioBytes(path string) (r, w int64) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		for _, f := range fields[1:] {
			k, v, ok := strings.Cut(f, "=")
			if !ok {
				continue
			}
			n, _ := strconv.ParseInt(v, 10, 64)
			switch k {
			case "rbytes":
				r += n
			case "wbytes":
				w += n
			}
		}
	}
	return r, w
}
