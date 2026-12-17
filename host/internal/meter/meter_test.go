package meter

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type fakeSource []VM

func (f fakeSource) VMs() []VM { return f }

// tree is a fake cgroup, net and proc layout under one temporary directory.
type tree struct{ root string }

func newTree(t testing.TB) *tree {
	t.Helper()
	tr := &tree{root: t.TempDir()}
	tr.write(t, "proc/meminfo", "MemTotal:       32000000 kB\nMemAvailable:   20000000 kB\n")
	tr.write(t, "proc/pressure/memory", "some avg10=1.50 avg60=0.00 avg300=0.00 total=1\nfull avg10=0.25 avg60=0.00 avg300=0.00 total=1\n")
	return tr
}

func (tr *tree) write(t testing.TB, rel, body string) {
	t.Helper()
	p := filepath.Join(tr.root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// vm writes one VM's cgroup files and tap counters.
func (tr *tree) vm(t testing.TB, cg, tap string, cpuUsec, anon, file, kernel, rx, tx int64) {
	tr.write(t, "cgroup/"+cg+"/cpu.stat", fmt.Sprintf("usage_usec %d\nuser_usec 0\nsystem_usec 0\n", cpuUsec))
	tr.write(t, "cgroup/"+cg+"/memory.stat", fmt.Sprintf("anon %d\nfile %d\nkernel %d\nsock 0\n", anon, file, kernel))
	tr.write(t, "cgroup/"+cg+"/io.stat", "259:0 rbytes=4096 wbytes=8192 rios=1 wios=2 dbytes=0 dios=0\n")
	tr.write(t, "cgroup/"+cg+"/memory.events", "low 0\nhigh 3\nmax 0\noom 0\noom_kill 1\noom_group_kill 0\n")
	if tap != "" {
		tr.write(t, "net/"+tap+"/statistics/rx_bytes", fmt.Sprint(rx))
		tr.write(t, "net/"+tap+"/statistics/tx_bytes", fmt.Sprint(tx))
	}
}

func (tr *tree) meter(src Source) *Meter {
	m := New(src, Host{ID: "host-1", Boot: "boot-1", Type: "c8i.4xlarge", Market: "spot", UsableVCPUs: 14})
	m.CgroupRoot, m.NetRoot, m.ProcRoot = filepath.Join(tr.root, "cgroup"), filepath.Join(tr.root, "net"), filepath.Join(tr.root, "proc")
	return m
}

const mib = 1 << 20

func TestReadingsAndRecords(t *testing.T) {
	tr := newTree(t)
	src := fakeSource{
		{ID: "a", Team: "t1", Kind: "sandbox", Cgroup: "odr/t1/a", ImageCgroup: "odr/t1/images", Tap: "tap-a", VCPUs: 4, MemMiB: 8192},
		{ID: "b", Team: "t1", Kind: "ci", Cgroup: "odr/t1/b", ImageCgroup: "odr/t1/images", Tap: "tap-b", VCPUs: 2, MemMiB: 4096},
		{ID: "p", Team: "t2", Kind: "sandbox", Cgroup: "odr/t2/p", VCPUs: 4, MemMiB: 8192, Paused: true},
	}
	tr.write(t, "cgroup/odr/t1/images/memory.current", fmt.Sprint(200*mib))
	tr.vm(t, "odr/t1/a", "tap-a", 1_000_000, 100*mib, 50*mib, 10*mib, 1000, 500)
	tr.vm(t, "odr/t1/b", "tap-b", 0, 300*mib, 0, 20*mib, 0, 0)
	tr.vm(t, "odr/t2/p", "", 0, 900*mib, 0, 0, 0, 0)
	m := tr.meter(src)

	t0 := time.Unix(1_800_000_000, 0)
	m.Sample(t0)
	// One second later: a used 2 of its 4 vCPUs, its anonymous memory grew, and its guest sent 10,000 bytes.
	tr.vm(t, "odr/t1/a", "tap-a", 3_000_000, 300*mib, 50*mib, 10*mib, 11_000, 1500)
	tr.vm(t, "odr/t1/b", "tap-b", 1_000_000, 300*mib, 0, 20*mib, 0, 0)
	m.Sample(t0.Add(time.Second))

	a, ok := m.Latest("a")
	if !ok || a.CPUShare != 0.5 || a.AnonBytes != 300*mib || a.FileBytes != 50*mib || a.SharedBytes != 100*mib {
		t.Fatalf("reading of a: %+v", a)
	}
	if a.NetOutBytes != 11_000 || a.DiskWrittenBytes != 8192 || a.MemHighEvents != 3 || a.OOMKills != 1 {
		t.Fatalf("counters of a: %+v", a)
	}
	if b, _ := m.Latest("b"); b.CPUShare != 0.5 {
		t.Fatalf("b used 1 of 2 vCPUs: %+v", b)
	}
	if _, ok := m.Latest("p"); ok {
		t.Fatal("a paused VM has no reading")
	}
	if h := m.HostState(); h.MemAvailable != 20_000_000*1024 || h.PressureSome10 != 0.015 || h.PressureFull10 != 0.0025 {
		t.Fatalf("host: %+v", h)
	}

	recs := m.Flush()
	byVM := map[string]Record{}
	for _, r := range recs {
		byVM[r.VM] = r
	}
	if len(recs) != 3 {
		t.Fatalf("want records for a, b and the host, got %d: %+v", len(recs), recs)
	}
	ra := byVM["a"]
	if ra.VCPUAllocatedMs != 4000 || ra.CPUUsedMs != 2000 || ra.NetworkBytes != 11_000 {
		t.Fatalf("record of a: %+v", ra)
	}
	// Owned memory is the average of the two samples (100 and 300 MiB) over 1 s; the image's 200 MiB is split in two.
	if got, want := ra.MemoryOwnedGiBMs, 200.0/1024*1000; abs(got-want) > 1e-9 {
		t.Fatalf("owned %v, want %v", got, want)
	}
	if got, want := ra.MemorySharedGiBMs, 100.0/1024*1000; abs(got-want) > 1e-9 {
		t.Fatalf("shared %v, want %v", got, want)
	}
	if ra.Team != "t1" || ra.Kind != "sandbox" || ra.HostBoot != "boot-1" || ra.Market != "spot" {
		t.Fatalf("record identity: %+v", ra)
	}
	h := byVM["host-1"]
	if h.Kind != "host" || h.Team != "" || h.VCPUAllocatedMs != 14_000 {
		t.Fatalf("host record: %+v", h)
	}
	seqs := map[int64]bool{}
	for _, r := range recs {
		seqs[r.Seq] = true
	}
	if len(seqs) != 3 {
		t.Fatalf("every record has its own sequence number: %+v", recs)
	}
	// Nothing ran since the flush: no VM records, and the host's interval starts again.
	if again := m.Flush(); len(again) != 0 {
		t.Fatalf("a second flush with no samples gives nothing: %+v", again)
	}
}

func TestPauseAndGoneVMs(t *testing.T) {
	tr := newTree(t)
	vm := VM{ID: "a", Team: "t", Kind: "sandbox", Cgroup: "odr/t/a", VCPUs: 1}
	tr.vm(t, "odr/t/a", "", 0, mib, 0, 0, 0, 0)
	src := fakeSource{vm}
	m := tr.meter(src)
	t0 := time.Unix(1_800_000_000, 0)
	m.Sample(t0)
	tr.vm(t, "odr/t/a", "", 500_000, mib, 0, 0, 0, 0)
	m.Sample(t0.Add(time.Second))
	// Paused for 10 s: CPU time while paused is not counted, and the record covers only running time.
	m.src = fakeSource{{ID: "a", Team: "t", Kind: "sandbox", Cgroup: "odr/t/a", VCPUs: 1, Paused: true}}
	m.Sample(t0.Add(2 * time.Second))
	m.src = src
	tr.vm(t, "odr/t/a", "", 600_000, mib, 0, 0, 0, 0)
	m.Sample(t0.Add(12 * time.Second))
	tr.vm(t, "odr/t/a", "", 700_000, mib, 0, 0, 0, 0)
	m.Sample(t0.Add(13 * time.Second))
	var ra Record
	for _, r := range m.Flush() {
		if r.VM == "a" {
			ra = r
		}
	}
	if ra.VCPUAllocatedMs != 2000 || ra.CPUUsedMs != 600 {
		t.Fatalf("two running seconds, 0.5 + 0.1 CPU-seconds: %+v", ra)
	}
	// A VM that is gone has no reading.
	m.src = fakeSource{}
	m.Sample(t0.Add(14 * time.Second))
	if _, ok := m.Latest("a"); ok {
		t.Fatal("a destroyed VM keeps no reading")
	}
}

func abs(x float64) float64 {
	if x < 0 {
		return -x
	}
	return x
}

// BenchmarkSample measures what metering costs per running VM per sample, the number behind the 0.1%-of-a-core target:
// ns/op divided by the VM count is the CPU time per VM per second at a 1 s interval.
func BenchmarkSample(b *testing.B) {
	for _, n := range []int{10, 100, 1000} {
		b.Run(fmt.Sprintf("%dvms", n), func(b *testing.B) {
			tr := newTree(b)
			var src fakeSource
			for i := 0; i < n; i++ {
				cg := fmt.Sprintf("odr/t/vm%d", i)
				tap := fmt.Sprintf("tap%d", i)
				tr.vm(b, cg, tap, int64(i), mib, mib, mib, 0, 0)
				src = append(src, VM{ID: cg, Team: "t", Kind: "sandbox", Cgroup: cg, Tap: tap, VCPUs: 1})
			}
			m := tr.meter(src)
			now := time.Unix(1_800_000_000, 0)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				now = now.Add(time.Second)
				m.Sample(now)
				if i%10 == 9 {
					m.Flush()
				}
			}
			b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/float64(n), "ns/vm")
		})
	}
}

func TestAbsoluteCgroupAndUnjailedProcess(t *testing.T) {
	tr := newTree(t)
	abs := filepath.Join(tr.root, "cgroup", "odr", "d7", "vm3")
	tr.vm(t, "odr/d7/vm3", "", 0, 10*mib, 0, 0, 0, 0)
	// An unjailed VMM: CPU in clock ticks (100 a second), memory in kB.
	tr.write(t, "proc/4242/stat", "4242 (fire cracker) S 1 1 1 0 -1 0 0 0 0 0 100 50 0 0 20 0 5 0 1 0 0\n")
	tr.write(t, "proc/4242/status", "Name:\tfirecracker\nRssAnon:\t  2048 kB\nRssFile:\t   512 kB\nRssShmem:\t     0 kB\nVmPTE:\t      64 kB\n")
	tr.write(t, "proc/4242/io", "rchar: 1\nwchar: 1\nread_bytes: 4096\nwrite_bytes: 8192\n")
	m := tr.meter(fakeSource{
		{ID: "jailed", Team: "t", Kind: "ci", Cgroup: abs, VCPUs: 2},
		{ID: "unjailed", Team: "t", Kind: "sandbox", PID: 4242, VCPUs: 1},
	})
	t0 := time.Unix(1_800_000_000, 0)
	m.Sample(t0)
	tr.vm(t, "odr/d7/vm3", "", 1_000_000, 10*mib, 0, 0, 0, 0)
	tr.write(t, "proc/4242/stat", "4242 (fire cracker) S 1 1 1 0 -1 0 0 0 0 0 150 100 0 0 20 0 5 0 1 0 0\n")
	m.Sample(t0.Add(time.Second))
	if r, ok := m.Latest("jailed"); !ok || r.CPUShare != 0.5 || r.AnonBytes != 10*mib {
		t.Fatalf("an absolute cgroup path is read as it is: %+v", r)
	}
	r, ok := m.Latest("unjailed")
	if !ok || r.CPUShare != 1 || r.AnonBytes != 2*mib || r.FileBytes != 512*1024 || r.KernelBytes != 64*1024 {
		t.Fatalf("an unjailed VMM is read from /proc: %+v", r)
	}
	if r.DiskWrittenBytes != 8192 || r.CPUSeconds != 2.5 {
		t.Fatalf("its disk bytes and CPU time: %+v", r)
	}
}

func TestCumulativeAndRollingCPUWindow(t *testing.T) {
	tr := newTree(t)
	src := fakeSource{{ID: "vm1", Team: "10", Kind: "ci", Cgroup: "odr/10/vm1", VCPUs: 2}}
	var cpuUsec int64
	tr.vm(t, "odr/10/vm1", "", cpuUsec, mib, 0, 0, 0, 0)
	m := tr.meter(src)
	t0 := time.Unix(1_800_000_000, 0)
	m.Sample(t0)

	if _, _, ok := m.CPUWindow("vm1", time.Minute); ok {
		t.Fatal("CPUWindow must report false before a delta sample exists")
	}
	// 30 s pinning both vCPUs (100%, with slight accounting overshoot clamped to 100%).
	for i := 1; i <= 30; i++ {
		cpuUsec += 2_100_000
		tr.vm(t, "odr/10/vm1", "", cpuUsec, mib, 0, 0, 0, 0)
		m.Sample(t0.Add(time.Duration(i) * time.Second))
	}
	// Flushing billing records must not reset cumulative totals or the rolling CPU window.
	_ = m.Flush()
	// 30 s using 1 of 2 vCPUs (50%).
	for i := 31; i <= 60; i++ {
		cpuUsec += 1_000_000
		tr.vm(t, "odr/10/vm1", "", cpuUsec, mib, 0, 0, 0, 0)
		m.Sample(t0.Add(time.Duration(i) * time.Second))
	}

	r, ok := m.Latest("vm1")
	if !ok {
		t.Fatal("expected reading for vm1")
	}
	if abs(r.VCPUAllocatedMs-120_000) > 1e-6 || abs(r.CPUUsedMs-90_000) > 1e-6 {
		t.Fatalf("cumulative totals = (cpu=%.1f, vcpu=%.1f), want (90000, 120000)", r.CPUUsedMs, r.VCPUAllocatedMs)
	}
	pct60, elapsed60, ok := m.CPUWindow("vm1", 60*time.Second)
	if !ok || abs(pct60-75) > 1e-6 || elapsed60 != 60*time.Second {
		t.Fatalf("60s window = (%.3f%%, %v, %v), want (75%%, 1m0s, true)", pct60, elapsed60, ok)
	}
	pct30, elapsed30, ok := m.CPUWindow("vm1", 30*time.Second)
	if !ok || abs(pct30-50) > 1e-6 || elapsed30 != 30*time.Second {
		t.Fatalf("30s window = (%.3f%%, %v, %v), want (50%%, 30s, true)", pct30, elapsed30, ok)
	}

	// Running past the 5-minute ring capacity keeps slot count fixed and drops older intervals.
	for i := 61; i <= 420; i++ {
		cpuUsec += 2_000_000
		tr.vm(t, "odr/10/vm1", "", cpuUsec, mib, 0, 0, 0, 0)
		m.Sample(t0.Add(time.Duration(i) * time.Second))
	}
	if got := m.windows["vm1"].count; got != cpuWindowSlots {
		t.Fatalf("ring count = %d, want capped at %d", got, cpuWindowSlots)
	}
	pctFull, elapsedFull, ok := m.CPUWindow("vm1", 10*time.Minute)
	if !ok || abs(pctFull-100) > 1e-6 || elapsedFull != 5*time.Minute {
		t.Fatalf("capped window = (%.3f%%, %v, %v), want (100%%, 5m0s, true)", pctFull, elapsedFull, ok)
	}

	// Pause followed by resume preserves cumulative counters monotonically on the first resumed sample.
	beforePause, _ := m.Latest("vm1")
	m.src = fakeSource{{ID: "vm1", Team: "10", Kind: "ci", Cgroup: "odr/10/vm1", VCPUs: 2, Paused: true}}
	m.Sample(t0.Add(421 * time.Second))
	m.src = src
	m.Sample(t0.Add(430 * time.Second))
	afterResume, _ := m.Latest("vm1")
	if afterResume.CPUUsedMs != beforePause.CPUUsedMs || afterResume.VCPUAllocatedMs != beforePause.VCPUAllocatedMs {
		t.Fatalf("resume reset cumulative counters: got %+v, want cpu=%v vcpu=%v", afterResume, beforePause.CPUUsedMs, beforePause.VCPUAllocatedMs)
	}

	// Removing a VM while paused still clears its tracked totals and window entries.
	m.src = fakeSource{{ID: "vm1", Team: "10", Kind: "ci", Cgroup: "odr/10/vm1", VCPUs: 2, Paused: true}}
	m.Sample(t0.Add(431 * time.Second))
	m.src = fakeSource{}
	m.Sample(t0.Add(432 * time.Second))
	if _, _, ok := m.CPUWindow("vm1", time.Minute); ok {
		t.Fatal("removed VM must not retain rolling CPU window")
	}
	if len(m.totals) != 0 || len(m.windows) != 0 || len(m.latest) != 0 {
		t.Fatalf("leaked entries after VM removal: totals=%d windows=%d latest=%d", len(m.totals), len(m.windows), len(m.latest))
	}
}

func TestCPUWindowConcurrentAccess(t *testing.T) {
	tr := newTree(t)
	tr.vm(t, "odr/10/vm1", "", 1_000_000, mib, 0, 0, 0, 0)
	m := tr.meter(fakeSource{{ID: "vm1", Team: "10", Kind: "ci", Cgroup: "odr/10/vm1", VCPUs: 2}})
	t0 := time.Unix(1_800_000_000, 0)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			m.Sample(t0.Add(time.Duration(i) * time.Second))
			if i%10 == 0 {
				_ = m.Flush()
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			_, _ = m.Latest("vm1")
			_, _, _ = m.CPUWindow("vm1", time.Minute)
			_, _, _, _ = m.CPUStats("vm1", time.Minute)
		}
	}()
	wg.Wait()
}

func TestCPUStatsAtomicAndBackwardWallClockJump(t *testing.T) {
	tr := newTree(t)
	src := fakeSource{{ID: "vm1", Team: "10", Kind: "ci", Cgroup: "odr/10/vm1", VCPUs: 2}}
	var cpuUsec int64
	tr.vm(t, "odr/10/vm1", "", cpuUsec, mib, 0, 0, 0, 0)
	m := tr.meter(src)
	// Wall-only timestamps (no monotonic reading) exercise NTP backward steps.
	t0 := time.Unix(1_800_000_000, 0)
	m.Sample(t0)
	if _, _, _, ok := m.CPUStats("vm1", time.Minute); ok {
		t.Fatal("CPUStats must return false before cumulative vCPU time is positive")
	}

	// 10 s at 100% CPU across 2 vCPUs.
	cpuUsec += 20_000_000
	tr.vm(t, "odr/10/vm1", "", cpuUsec, mib, 0, 0, 0, 0)
	m.Sample(t0.Add(10 * time.Second))
	used, alloc, pct, ok := m.CPUStats("vm1", time.Minute)
	if !ok || abs(used-20_000) > 1e-6 || abs(alloc-20_000) > 1e-6 || abs(pct-100) > 1e-6 {
		t.Fatalf("CPUStats = (%.1f, %.1f, %.2f%%, %v), want (20000, 20000, 100%%, true)", used, alloc, pct, ok)
	}

	// Large backward wall-only step (-120 s): subsequent 5 s at 50% must not blend the pre-jump 100% bucket.
	tBack := t0.Add(-110 * time.Second)
	m.Sample(tBack)
	cpuUsec += 5_000_000
	tr.vm(t, "odr/10/vm1", "", cpuUsec, mib, 0, 0, 0, 0)
	m.Sample(tBack.Add(5 * time.Second))
	pctAfterJump, elapsedAfterJump, ok := m.CPUWindow("vm1", time.Minute)
	if !ok || abs(pctAfterJump-50) > 1e-6 || elapsedAfterJump != 5*time.Second {
		t.Fatalf("after large backward jump: (%.2f%%, %v, %v), want (50%%, 5s, true)", pctAfterJump, elapsedAfterJump, ok)
	}

	// Small backward wall-only step (-3 s, overlapping previous bucket): must not overlap or blend earlier buckets.
	tSmallBack := tBack.Add(2 * time.Second)
	m.Sample(tSmallBack)
	cpuUsec += 500_000 // 25% of 2 vCPUs over 1 s
	tr.vm(t, "odr/10/vm1", "", cpuUsec, mib, 0, 0, 0, 0)
	m.Sample(tSmallBack.Add(time.Second))
	pctSmall, elapsedSmall, ok := m.CPUWindow("vm1", time.Minute)
	if !ok || abs(pctSmall-25) > 1e-6 || elapsedSmall != time.Second {
		t.Fatalf("after small backward jump: (%.2f%%, %v, %v), want (25%%, 1s, true)", pctSmall, elapsedSmall, ok)
	}
}

// netDevText is a /proc/<pid>/net/dev with one tap besides loopback.
func netDevText(tap string, rx, tx int64) string {
	return "Inter-|   Receive                                                |  Transmit\n" +
		" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n" +
		"    lo:       0       0    0    0    0     0          0         0        0       0    0    0    0     0       0          0\n" +
		fmt.Sprintf("%6s: %d 12 0 0 0 0 0 0 %d 9 0 0 0 0 0 0\n", tap, rx, tx)
}

// A sandbox's tap lives in its team's network namespace, which the host's /sys/class/net does not show: its traffic is
// read from the namespace through a process in the VM's cgroup, or through the VMM when the VM has no cgroup.
func TestTapInATeamNamespaceIsReadThroughTheVMsProcess(t *testing.T) {
	tr := newTree(t)
	src := fakeSource{
		{ID: "a", Team: "t1", Kind: "sandbox", Cgroup: "odr/t1/a", Tap: "odrt3", VCPUs: 2, MemMiB: 2048},
		{ID: "u", Team: "t1", Kind: "sandbox", PID: 5151, Tap: "odrt4", VCPUs: 2, MemMiB: 2048},
	}
	tr.vm(t, "odr/t1/a", "", 1_000_000, 100*mib, 0, 0, 0, 0)
	tr.write(t, "cgroup/odr/t1/a/cgroup.procs", "4242\n")
	tr.write(t, "proc/4242/net/dev", netDevText("odrt3", 1_000, 500))
	tr.write(t, "proc/5151/stat", "5151 (firecracker) S 1 1 1 0 -1 0 0 0 0 0 100 50 0 0 20 0 1 0 1 1 1")
	tr.write(t, "proc/5151/status", "RssAnon:\t1024 kB\n")
	tr.write(t, "proc/5151/net/dev", netDevText("odrt4", 70, 30))
	m := tr.meter(src)

	t0 := time.Unix(1_800_000_000, 0)
	m.Sample(t0)
	// The guest of a sent 40,000 bytes and received 2,000; the guest of u sent 930 and received 70.
	tr.vm(t, "odr/t1/a", "", 2_000_000, 100*mib, 0, 0, 0, 0)
	tr.write(t, "proc/4242/net/dev", netDevText("odrt3", 41_000, 2_500))
	tr.write(t, "proc/5151/stat", "5151 (firecracker) S 1 1 1 0 -1 0 0 0 0 0 200 50 0 0 20 0 1 0 1 1 1")
	tr.write(t, "proc/5151/net/dev", netDevText("odrt4", 1_000, 100))
	m.Sample(t0.Add(time.Second))

	if a, _ := m.Latest("a"); a.NetOutBytes != 41_000 || a.NetInBytes != 2_500 {
		t.Fatalf("a's tap counters: %+v", a)
	}
	byVM := map[string]Record{}
	for _, r := range m.Flush() {
		byVM[r.VM] = r
	}
	if got := byVM["a"].NetworkBytes; got != 42_000 {
		t.Fatalf("a's network bytes: %v, want 42000", got)
	}
	if got := byVM["u"].NetworkBytes; got != 1_000 {
		t.Fatalf("u's network bytes: %v, want 1000", got)
	}
}

func TestNetDevFindsOnlyTheNamedInterface(t *testing.T) {
	tr := newTree(t)
	tr.write(t, "dev", netDevText("odrt12", 7, 9))
	if _, _, ok := netDev(filepath.Join(tr.root, "dev"), "odrt1"); ok {
		t.Fatal("odrt1 is not odrt12")
	}
	if rx, tx, ok := netDev(filepath.Join(tr.root, "dev"), "odrt12"); !ok || rx != 7 || tx != 9 {
		t.Fatalf("odrt12: %d %d %v", rx, tx, ok)
	}
	if _, _, ok := netDev(filepath.Join(tr.root, "missing"), "odrt12"); ok {
		t.Fatal("a missing table has no counters")
	}
}

// A sample whose tap cannot be read keeps the last counters: the next one that can counts only what is new, never the
// tap's whole history again.
func TestAnUnreadableTapKeepsItsLastCounters(t *testing.T) {
	tr := newTree(t)
	src := fakeSource{{ID: "a", Team: "t1", Kind: "sandbox", Cgroup: "odr/t1/a", Tap: "odrt3", VCPUs: 2, MemMiB: 2048}}
	tr.vm(t, "odr/t1/a", "", 1_000_000, 100*mib, 0, 0, 0, 0)
	tr.write(t, "cgroup/odr/t1/a/cgroup.procs", "4242\n")
	tr.write(t, "proc/4242/net/dev", netDevText("odrt3", 1_000_000, 0))
	m := tr.meter(src)
	t0 := time.Unix(1_800_000_000, 0)
	m.Sample(t0)
	tr.write(t, "cgroup/odr/t1/a/cgroup.procs", "")
	m.Sample(t0.Add(time.Second))
	tr.write(t, "cgroup/odr/t1/a/cgroup.procs", "4242\n")
	tr.write(t, "proc/4242/net/dev", netDevText("odrt3", 1_000_500, 0))
	m.Sample(t0.Add(2 * time.Second))
	for _, r := range m.Flush() {
		if r.VM == "a" && r.NetworkBytes != 500 {
			t.Fatalf("a's network bytes: %v, want 500", r.NetworkBytes)
		}
	}
}

// A tap whose first read fails is never counted from 0: the next good read is only a baseline, so a reused tap's
// history is never billed to the VM on it.
func TestAFailedFirstReadOnlySetsTheBaseline(t *testing.T) {
	tr := newTree(t)
	src := fakeSource{{ID: "a", Team: "t1", Kind: "sandbox", Cgroup: "odr/t1/a", Tap: "odrt3", VCPUs: 2, MemMiB: 2048}}
	tr.vm(t, "odr/t1/a", "", 1_000_000, 100*mib, 0, 0, 0, 0)
	tr.write(t, "cgroup/odr/t1/a/cgroup.procs", "")
	m := tr.meter(src)
	t0 := time.Unix(1_800_000_000, 0)
	m.Sample(t0)
	tr.write(t, "cgroup/odr/t1/a/cgroup.procs", "4242\n")
	tr.write(t, "proc/4242/net/dev", netDevText("odrt3", 1_000_000_000, 0))
	m.Sample(t0.Add(time.Second))
	tr.write(t, "proc/4242/net/dev", netDevText("odrt3", 1_000_000_500, 0))
	m.Sample(t0.Add(2 * time.Second))
	for _, r := range m.Flush() {
		if r.VM == "a" && r.NetworkBytes != 500 {
			t.Fatalf("a's network bytes: %v, want 500", r.NetworkBytes)
		}
	}
}

// Every VM of a team shares its namespace: its interface table is read once a sample, and serves a VM whose own
// process lists no table this time.
func TestOneNamespaceTableServesEveryVMInIt(t *testing.T) {
	tr := newTree(t)
	src := fakeSource{
		{ID: "a", Team: "t1", Kind: "sandbox", PID: 4242, Tap: "odrt3", VCPUs: 2, MemMiB: 2048},
		{ID: "b", Team: "t1", Kind: "sandbox", PID: 4343, Tap: "odrt4", VCPUs: 2, MemMiB: 2048},
	}
	for _, pid := range []string{"4242", "4343"} {
		tr.write(t, "proc/"+pid+"/stat", pid+" (firecracker) S 1 1 1 0 -1 0 0 0 0 0 100 50 0 0 20 0 1 0 1 1 1")
		tr.write(t, "proc/"+pid+"/status", "RssAnon:\t1024 kB\n")
		if err := os.MkdirAll(filepath.Join(tr.root, "proc", pid, "ns"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("net:[4026532900]", filepath.Join(tr.root, "proc", pid, "ns", "net")); err != nil {
			t.Fatal(err)
		}
	}
	table := func(a, b int64) string {
		return netDevText("odrt3", a, 0) + fmt.Sprintf("odrt4: %d 1 0 0 0 0 0 0 0 1 0 0 0 0 0 0\n", b)
	}
	tr.write(t, "proc/4242/net/dev", table(100, 1_000))
	m := tr.meter(src)
	t0 := time.Unix(1_800_000_000, 0)
	m.Sample(t0)
	tr.write(t, "proc/4242/net/dev", table(300, 1_700))
	m.Sample(t0.Add(time.Second))
	got := map[string]float64{}
	for _, r := range m.Flush() {
		got[r.VM] = float64(r.NetworkBytes)
	}
	if got["a"] != 200 || got["b"] != 700 {
		t.Fatalf("network bytes: %v, want a 200 and b 700", got)
	}
}

// The VMM's own PID goes before its cgroup's: a cgroup a newer VM reuses names that VM's process, and its tap.
func TestTheVMMsOwnNamespaceComesFirst(t *testing.T) {
	tr := newTree(t)
	src := fakeSource{{ID: "a", Team: "t1", Kind: "sandbox", Cgroup: "odr/t1/a", PID: 4242, Tap: "odrt3", VCPUs: 2, MemMiB: 2048}}
	tr.vm(t, "odr/t1/a", "", 1_000_000, 100*mib, 0, 0, 0, 0)
	tr.write(t, "cgroup/odr/t1/a/cgroup.procs", "9999\n")
	tr.write(t, "proc/9999/net/dev", netDevText("odrt3", 50_000, 0))
	tr.write(t, "proc/4242/net/dev", netDevText("odrt3", 10, 0))
	m := tr.meter(src)
	t0 := time.Unix(1_800_000_000, 0)
	m.Sample(t0)
	tr.write(t, "proc/9999/net/dev", netDevText("odrt3", 99_000, 0))
	tr.write(t, "proc/4242/net/dev", netDevText("odrt3", 30, 0))
	m.Sample(t0.Add(time.Second))
	for _, r := range m.Flush() {
		if r.VM == "a" && r.NetworkBytes != 20 {
			t.Fatalf("a's network bytes: %v, want 20", r.NetworkBytes)
		}
	}
}

// A sysfs tap with one counter missing is not read: it would count from 0 on the next sample.
func TestASysfsTapNeedsBothCounters(t *testing.T) {
	tr := newTree(t)
	tr.write(t, "net/odrt5/statistics/rx_bytes", "77")
	m := tr.meter(fakeSource{})
	if _, _, ok := m.tapBytes(VM{Tap: "odrt5"}, map[string]netTable{}); ok {
		t.Fatal("a tap with no tx_bytes has no counters")
	}
	tr.write(t, "net/odrt5/statistics/tx_bytes", "88")
	if rx, tx, ok := m.tapBytes(VM{Tap: "odrt5"}, map[string]netTable{}); !ok || rx != 77 || tx != 88 {
		t.Fatalf("sysfs tap: %d %d %v", rx, tx, ok)
	}
}
