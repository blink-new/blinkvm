package stored

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
)

const (
	// DefaultWakeIOBps and DefaultWakeIOOps bound background blink-store uploads while a
	// foreground StateLocal wake + first command is actively running (~300-600 ms, capped at 1 s).
	// When no wake is active (idle host or steady state), io.max is set to "max" so uploads
	// remain fully work-conserving and use 100% of available disk bandwidth.
	DefaultWakeIOBps int64 = 4 << 20
	DefaultWakeIOOps int   = 32
)

// backgroundUploadCommands are the blink-store subcommands that perform background checkpoint
// compression, hashing, and S3 upload. Foreground recovery/control commands (delta-pull,
// head-get, head-put) stay unthrottled.
var backgroundUploadCommands = map[string]bool{
	"delta-checkpoint":       true,
	"delta-digest":           true,
	"delta-attach-signature": true,
	"delta-push":             true,
}

// UploadThrottle isolates background blink-store upload processes in a dedicated cgroup v2
// directory (sibling to the VM parent cgroup so active-vCPU accounting is unaffected).
//
// Limits are work-conserving:
//   - Always-on (when not flushing): cpu.idle=1 (SCHED_IDLE, uses 100% of idle CPUs and yields
//     immediately to any runnable VM vCPU), cpu.weight=1, io.weight=1, io.prio.class=idle.
//   - Idle / no active wake: io.max is "max" (100% of disk bandwidth).
//   - Active foreground wake (BeginWake -> end): io.max temporarily drops to WakeIOBps / WakeIOOps
//     so background uploads never queue behind or stall foreground wake page faults or fsyncs on
//     NVMe devices with the "none" scheduler, then restores "max" immediately when the wake ends.
//   - Urgent durability flush (BeginFlush -> end, e.g. Spot reclaim): lifts all CPU and I/O limits.
type UploadThrottle struct {
	CgroupDir string
	IODev     string
	WakeIOBps int64
	WakeIOOps int

	writeFile func(path, data string) error

	mu          sync.Mutex
	activeWakes int
	flushing    int
}

// NewUploadThrottle creates or configures cgroupDir with work-conserving background limits for
// blink-store uploads on ioDev ("major:minor"). Returns nil, err if cgroupDir cannot be prepared.
func NewUploadThrottle(cgroupDir, ioDev string) (*UploadThrottle, error) {
	if cgroupDir == "" {
		return nil, fmt.Errorf("empty upload throttle cgroup directory")
	}
	enableParentControllers(cgroupDir)
	if err := os.MkdirAll(cgroupDir, 0o755); err != nil {
		return nil, fmt.Errorf("create upload throttle cgroup %s: %w", cgroupDir, err)
	}
	if err := verifyCgroupDir(cgroupDir); err != nil {
		return nil, fmt.Errorf("upload throttle cgroup %s: %w", cgroupDir, err)
	}
	u := &UploadThrottle{
		CgroupDir: cgroupDir,
		IODev:     ioDev,
		WakeIOBps: DefaultWakeIOBps,
		WakeIOOps: DefaultWakeIOOps,
	}
	u.applyIdleLocked(false)
	return u, nil
}

func (u *UploadThrottle) write(name, val string) error {
	path := filepath.Join(u.CgroupDir, name)
	if u.writeFile != nil {
		return u.writeFile(path, val)
	}
	return os.WriteFile(path, []byte(val), 0)
}

func (u *UploadThrottle) wakeBps() int64 {
	if u.WakeIOBps > 0 {
		return u.WakeIOBps
	}
	return DefaultWakeIOBps
}

func (u *UploadThrottle) wakeOps() int {
	if u.WakeIOOps > 0 {
		return u.WakeIOOps
	}
	return DefaultWakeIOOps
}

func (u *UploadThrottle) ioMaxUnlimited() string {
	return fmt.Sprintf("%s rbps=max wbps=max riops=max wiops=max", u.IODev)
}

func (u *UploadThrottle) ioMaxWake() string {
	bps := u.wakeBps()
	ops := u.wakeOps()
	return fmt.Sprintf("%s rbps=%d wbps=%d riops=%d wiops=%d", u.IODev, bps, bps, ops, ops)
}

func (u *UploadThrottle) applyIdleLocked(wakeActive bool) {
	// Work-conserving CPU and I/O priority: 100% throughput when idle, yields immediately under contention.
	_ = u.write("cpu.idle", "1")
	_ = u.write("cpu.weight", "1")
	_ = u.write("io.weight", "1")
	_ = u.write("io.prio.class", "idle")
	if u.IODev != "" {
		limit := u.ioMaxUnlimited()
		if wakeActive {
			limit = u.ioMaxWake()
		}
		if err := u.write("io.max", limit); err != nil {
			log.Printf("stored: upload throttle set io.max: %v", err)
		}
	}
}

func (u *UploadThrottle) applyFlushLocked() {
	_ = u.write("cpu.idle", "0")
	_ = u.write("cpu.weight", "100")
	_ = u.write("io.weight", "100")
	_ = u.write("io.prio.class", "no-change")
	if u.IODev != "" {
		if err := u.write("io.max", u.ioMaxUnlimited()); err != nil {
			log.Printf("stored: upload throttle lift io.max for flush: %v", err)
		}
	}
}

// BeginWake marks a foreground sandbox wake active and temporarily lowers upload io.max while
// any wake is in flight (unless a Spot/drain flush is active). The returned function is idempotent.
func (u *UploadThrottle) BeginWake() func() {
	if u == nil {
		return func() {}
	}
	u.mu.Lock()
	u.activeWakes++
	if u.activeWakes == 1 && u.flushing == 0 && u.IODev != "" {
		if err := u.write("io.max", u.ioMaxWake()); err != nil {
			log.Printf("stored: upload throttle wake io.max: %v", err)
		}
	}
	u.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			u.mu.Lock()
			if u.activeWakes > 0 {
				u.activeWakes--
			}
			if u.activeWakes == 0 && u.flushing == 0 && u.IODev != "" {
				if err := u.write("io.max", u.ioMaxUnlimited()); err != nil {
					log.Printf("stored: upload throttle restore io.max: %v", err)
				}
			}
			u.mu.Unlock()
		})
	}
}

// BeginFlush lifts all CPU and I/O limits for urgent Spot-interruption or drain checkpoint flushes.
// The returned function is idempotent and restores work-conserving limits once no flush remains active.
func (u *UploadThrottle) BeginFlush() func() {
	if u == nil {
		return func() {}
	}
	u.mu.Lock()
	u.flushing++
	if u.flushing == 1 {
		u.applyFlushLocked()
	}
	u.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			u.mu.Lock()
			if u.flushing > 0 {
				u.flushing--
			}
			if u.flushing == 0 {
				u.applyIdleLocked(u.activeWakes > 0)
			}
			u.mu.Unlock()
		})
	}
}
