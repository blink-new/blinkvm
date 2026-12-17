// Package fc starts Firecracker processes and drives them over their API socket.
package fc

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"time"
)

// Process is one running Firecracker VMM.
type Process struct {
	Dir    string // working directory: relative resource paths (disk, vsock) resolve here
	Socket string // API socket path
	Cmd    *exec.Cmd
	client *http.Client
	exited chan struct{}
	err    error
}

// StartOptions says how to launch the VMM.
type StartOptions struct {
	Binary  string    // firecracker binary
	Dir     string    // working directory, created if missing
	NetNS   string    // network namespace to run in ("" for the host's)
	Console io.Writer // the guest's serial console; nil discards it
	Nice    int
	Env     []string // extra environment for the VMM (the engine's patches read theirs from it)
}

// Start launches Firecracker and waits until its API socket answers.
func Start(ctx context.Context, o StartOptions) (*Process, error) {
	if err := os.MkdirAll(o.Dir, 0o750); err != nil {
		return nil, err
	}
	sock := filepath.Join(o.Dir, "api.sock")
	_ = os.Remove(sock)
	bin := o.Binary
	if bin == "" {
		bin = "firecracker"
	}
	args := []string{bin, "--api-sock", sock, "--level", "Warning"}
	if o.NetNS != "" {
		args = append([]string{"ip", "netns", "exec", o.NetNS}, args...)
	}
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Dir = o.Dir
	if len(o.Env) > 0 {
		cmd.Env = append(os.Environ(), o.Env...)
	}
	if o.Console != nil {
		cmd.Stdout, cmd.Stderr = o.Console, o.Console
	}
	cmd.Stdin = nil
	return StartCmd(ctx, cmd, o.Dir, sock, nil)
}

// StartOOMScore is every VMM's kill preference (oom_score_adj) as it starts: the highest, so a runner VM, which
// keeps it, is the kernel's first choice. A job it ends re-runs on a machine of its own, uncharged; a sandbox would
// lose a customer's state. The sandbox manager lowers a sandbox's VM from here: ready clones 900, warm sandboxes 600,
// active ones 300; the daemon keeps -900, last of all.
const StartOOMScore = 1000

// setStartOOM gives a new VMM StartOOMScore instead of the daemon's own, which it would otherwise inherit.
func setStartOOM(pid int) {
	_ = os.WriteFile(fmt.Sprintf("/proc/%d/oom_score_adj", pid), []byte(strconv.Itoa(StartOOMScore)), 0)
}

// StartCmd starts a VMM from a command built elsewhere (a jailed VMM: jail.Jail.Command) and waits until its API
// socket, at sock on the host, answers. start starts the command (jail.Jail.Start); nil uses cmd.Start.
func StartCmd(ctx context.Context, cmd *exec.Cmd, dir, sock string, start func(*exec.Cmd) error) (*Process, error) {
	if start == nil {
		start = (*exec.Cmd).Start
	}
	if err := start(cmd); err != nil {
		return nil, fmt.Errorf("start firecracker: %w", err)
	}
	setStartOOM(cmd.Process.Pid)
	p := &Process{Dir: dir, Socket: sock, Cmd: cmd, exited: make(chan struct{})}
	p.client = &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		},
		MaxIdleConns: 2,
	}}
	go func() { p.err = cmd.Wait(); close(p.exited) }()
	deadline := time.Now().Add(5 * time.Second)
	wait := 100 * time.Microsecond
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		if c, err := net.Dial("unix", sock); err == nil {
			_ = c.Close()
			return p, nil
		}
		select {
		case <-p.exited:
			return nil, fmt.Errorf("firecracker exited before its API was up: %v", p.err)
		case <-ctx.Done():
			return nil, killStart(p, ctx.Err())
		default:
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			return nil, killStart(p, fmt.Errorf("firecracker API socket did not come up"))
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(min(wait, rem))
		select {
		case <-p.exited:
			return nil, fmt.Errorf("firecracker exited before its API was up: %v", p.err)
		case <-ctx.Done():
			return nil, killStart(p, ctx.Err())
		case <-timer.C:
		}
		wait = min(wait*2, time.Millisecond)
	}
}

// StartError wraps a startup cancellation or timeout where Firecracker had not yet exited after SIGKILL;
// callers MUST wait on Exited before releasing the VM's jail, network slot, or disk reservation.
type StartError struct {
	Err    error
	Exited <-chan struct{}
}

func (e *StartError) Error() string { return e.Err.Error() }
func (e *StartError) Unwrap() error { return e.Err }

func killStart(p *Process, err error) error {
	p.Kill()
	select {
	case <-p.exited:
		return err
	case <-time.After(200 * time.Millisecond):
		return &StartError{Err: err, Exited: p.exited}
	}
}

// Exited is closed when the VMM process ends (the guest powered off or it was killed).
func (p *Process) Exited() <-chan struct{} { return p.exited }

// ExitErr is how the VMM process ended once Exited is closed (nil: exit code 0, or still running).
func (p *Process) ExitErr() error {
	select {
	case <-p.exited:
		return p.err
	default:
		return nil
	}
}

// Kill ends the VMM at once.
func (p *Process) Kill() {
	if p.Cmd.Process != nil {
		_ = p.Cmd.Process.Kill()
	}
}

// Call sends one API request; a non-2xx answer is an error carrying Firecracker's fault message.
func (p *Process) Call(ctx context.Context, method, path string, body any) error {
	return p.call(ctx, method, path, body, nil)
}

// Get reads path's answer into out.
func (p *Process) Get(ctx context.Context, path string, out any) error {
	return p.call(ctx, "GET", path, nil, out)
}

func (p *Process) call(ctx context.Context, method, path string, body, out any) error {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://localhost"+path, r)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	res, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer res.Body.Close()
	msg, _ := io.ReadAll(res.Body)
	if res.StatusCode/100 != 2 {
		return fmt.Errorf("%s %s: %d %s", method, path, res.StatusCode, bytes.TrimSpace(msg))
	}
	if out != nil {
		if err := json.Unmarshal(msg, out); err != nil {
			return fmt.Errorf("%s %s: %w", method, path, err)
		}
	}
	return nil
}

// DriveLimit is the guest's disk cap held by the VMM itself, on each of its drives: Bps bytes and IOps operations a
// second, reads and writes counted together (IOps 0: bytes only). A VMM with engine patch 0009 counts an operation per
// started 256 KiB of a run of back-to-back requests, as a cloud volume does; a stock one, per request. Each bucket holds a tenth of a second's worth and has no one-time burst.
// The tenth is the VMM's: a request that finds a bucket empty waits a fixed 100 ms, so a smaller bucket would lower the
// rate itself, and a larger one would let more through at once.
type DriveLimit struct{ Bps, IOps int64 }

// bucket is a rate-limiter bucket as the VMM's API writes and reads it.
type bucket struct {
	Size         int64 `json:"size"`
	OneTimeBurst int64 `json:"one_time_burst"`
	RefillTime   int64 `json:"refill_time"`
}

type rateLimiter struct {
	Bandwidth *bucket `json:"bandwidth"`
	Ops       *bucket `json:"ops"`
}

func (l DriveLimit) limiter() rateLimiter {
	return rateLimiter{Bandwidth: &bucket{Size: l.Bps / 10, RefillTime: 100}, Ops: &bucket{Size: l.IOps / 10, RefillTime: 100}}
}

// holds says whether a drive's limiter, as the VMM reports it, is l. An operation limit of 0 is no operation bucket,
// which the VMM reports as none or as an empty one.
func (l DriveLimit) holds(r *rateLimiter) bool {
	want := l.limiter()
	if r == nil || r.Bandwidth == nil || *r.Bandwidth != *want.Bandwidth {
		return false
	}
	if l.IOps == 0 {
		return r.Ops == nil || r.Ops.Size == 0
	}
	return r.Ops != nil && *r.Ops == *want.Ops
}

// EnsureDriveLimit gives every drive of the VM the limiter l and confirms it by reading the VMM's running
// configuration back: a snapshot carries its drives' limiters, so a VM restored from one made without them has none.
// A drive whose limiter cannot be confirmed is an error, and the caller must not resume the VM.
func (p *Process) EnsureDriveLimit(ctx context.Context, l DriveLimit) error {
	type drive struct {
		ID          string       `json:"drive_id"`
		RateLimiter *rateLimiter `json:"rate_limiter"`
	}
	var cfg struct {
		Drives []drive `json:"drives"`
	}
	read := func() error { return p.Get(ctx, "/vm/config", &cfg) }
	if err := read(); err != nil {
		return err
	}
	set := false
	for _, d := range cfg.Drives {
		if l.holds(d.RateLimiter) {
			continue
		}
		if err := p.Call(ctx, "PATCH", "/drives/"+d.ID, map[string]any{"drive_id": d.ID, "rate_limiter": l.limiter()}); err != nil {
			return err
		}
		set = true
	}
	if !set {
		return nil
	}
	cfg.Drives = nil
	if err := read(); err != nil {
		return err
	}
	for _, d := range cfg.Drives {
		if !l.holds(d.RateLimiter) {
			return fmt.Errorf("drive %s: the VMM does not report the disk cap it was given", d.ID)
		}
	}
	return nil
}

// ExtraDrive is an additional non-root virtio-blk drive configured during golden boot (such as persistent volume
// slots vol0..vol3). Persistent volume drives MUST set CacheType: "Writeback" so Firecracker advertises
// VIRTIO_BLK_F_FLUSH to Linux and guest fsync() flushes to the backing EBS volume.
type ExtraDrive struct {
	ID         string
	PathOnHost string
	ReadOnly   bool
	CacheType  string
	IOEngine   string
}

// DriveExpectation describes one expected drive entry when verifying /vm/config before resuming vCPUs.
type DriveExpectation struct {
	ID         string
	PathOnHost string
	CacheType  string
}

// PatchDrive updates the backing path of an existing virtio-blk drive while the VM is paused.
func (p *Process) PatchDrive(ctx context.Context, driveID, pathOnHost string) error {
	return p.Call(ctx, "PATCH", "/drives/"+driveID, map[string]any{
		"drive_id":     driveID,
		"path_on_host": pathOnHost,
	})
}

// VerifyDrives reads GET /vm/config directly (never using cached confirmation), verifies that every expected drive is
// present with the exact expected PathOnHost and CacheType, applies limit if non-zero and differing, and re-reads
// GET /vm/config to confirm every drive holds the expected configuration and limiter before vCPUs resume.
func (p *Process) VerifyDrives(ctx context.Context, expected []DriveExpectation, limit DriveLimit) error {
	type drive struct {
		ID          string       `json:"drive_id"`
		PathOnHost  string       `json:"path_on_host"`
		CacheType   string       `json:"cache_type"`
		RateLimiter *rateLimiter `json:"rate_limiter"`
	}
	var cfg struct {
		Drives []drive `json:"drives"`
	}
	read := func() (map[string]drive, error) {
		cfg.Drives = nil
		if err := p.Get(ctx, "/vm/config", &cfg); err != nil {
			return nil, err
		}
		byID := make(map[string]drive, len(cfg.Drives))
		for _, d := range cfg.Drives {
			if _, dup := byID[d.ID]; dup {
				return nil, fmt.Errorf("drive %s: duplicate drive_id reported by VMM config", d.ID)
			}
			byID[d.ID] = d
		}
		return byID, nil
	}
	byID, err := read()
	if err != nil {
		return err
	}
	expectedSet := make(map[string]bool, len(expected)+1)
	expectedSet["rootfs"] = true
	for _, want := range expected {
		expectedSet[want.ID] = true
	}
	checkMeta := func(m map[string]drive) error {
		for id := range m {
			if !expectedSet[id] {
				return fmt.Errorf("drive %s: unexpected drive in VMM config", id)
			}
		}
		for _, want := range expected {
			got, ok := m[want.ID]
			if !ok {
				return fmt.Errorf("drive %s: missing from VMM config", want.ID)
			}
			if want.PathOnHost != "" && got.PathOnHost != want.PathOnHost {
				return fmt.Errorf("drive %s: path_on_host=%q, want %q", want.ID, got.PathOnHost, want.PathOnHost)
			}
			if want.CacheType != "" && got.CacheType != want.CacheType {
				return fmt.Errorf("drive %s: cache_type=%q, want %q", want.ID, got.CacheType, want.CacheType)
			}
		}
		return nil
	}
	if err := checkMeta(byID); err != nil {
		return err
	}
	if limit == (DriveLimit{}) {
		return nil
	}
	patched := false
	for _, d := range cfg.Drives {
		if limit.holds(d.RateLimiter) {
			continue
		}
		if err := p.Call(ctx, "PATCH", "/drives/"+d.ID, map[string]any{"drive_id": d.ID, "rate_limiter": limit.limiter()}); err != nil {
			return err
		}
		patched = true
	}
	if patched {
		byID, err = read()
		if err != nil {
			return err
		}
		if err := checkMeta(byID); err != nil {
			return err
		}
	}
	for _, d := range byID {
		if !limit.holds(d.RateLimiter) {
			return fmt.Errorf("drive %s: the VMM does not report the disk cap it was given", d.ID)
		}
	}
	return nil
}

// BootConfig is everything a cold boot needs.
type BootConfig struct {
	KernelPath   string
	BootArgs     string
	RootfsPath   string // relative to Dir, so clones resolve their own copy
	VCPUs        int
	MemMiB       int
	HotplugMiB   int    // virtio-mem region; 0 disables it
	TapName      string // inside the VM's network namespace
	GuestMAC     string
	VsockUDS     string // relative to Dir
	VsockCID     int
	BlockIOAsync bool
	// FreePageReporting adds a balloon device that takes back the pages the guest frees (it never inflates).
	FreePageReporting bool
	// ExtraDrives adds non-root virtio-blk drives (e.g. persistent volume slots vol0..vol3).
	ExtraDrives []ExtraDrive
}

// Boot configures a fresh VM and starts it.
func (p *Process) Boot(ctx context.Context, c BootConfig) error {
	steps := []struct {
		method, path string
		body         any
	}{
		{"PUT", "/boot-source", map[string]any{"kernel_image_path": c.KernelPath, "boot_args": c.BootArgs}},
		{"PUT", "/machine-config", map[string]any{"vcpu_count": c.VCPUs, "mem_size_mib": c.MemMiB, "smt": false}},
		{"PUT", "/drives/rootfs", func() map[string]any {
			d := map[string]any{"drive_id": "rootfs", "path_on_host": c.RootfsPath, "is_root_device": true, "is_read_only": false}
			if c.BlockIOAsync {
				d["io_engine"] = "Async"
			}
			return d
		}()},
		{"PUT", "/network-interfaces/eth0", map[string]any{"iface_id": "eth0", "host_dev_name": c.TapName, "guest_mac": c.GuestMAC}},
		{"PUT", "/vsock", map[string]any{"guest_cid": c.VsockCID, "uds_path": c.VsockUDS}},
		{"PUT", "/entropy", map[string]any{}},
	}
	for _, ed := range c.ExtraDrives {
		body := map[string]any{
			"drive_id":       ed.ID,
			"path_on_host":   ed.PathOnHost,
			"is_root_device": false,
			"is_read_only":   ed.ReadOnly,
		}
		if ed.CacheType != "" {
			body["cache_type"] = ed.CacheType
		}
		if ed.IOEngine != "" {
			body["io_engine"] = ed.IOEngine
		}
		steps = append(steps, struct {
			method, path string
			body         any
		}{"PUT", "/drives/" + ed.ID, body})
	}
	if c.FreePageReporting {
		steps = append(steps, struct {
			method, path string
			body         any
		}{"PUT", "/balloon", map[string]any{"amount_mib": 0, "deflate_on_oom": true, "stats_polling_interval_s": 0, "free_page_reporting": true}})
	}
	if c.HotplugMiB > 0 {
		steps = append(steps, struct {
			method, path string
			body         any
		}{"PUT", "/hotplug/memory", map[string]any{"total_size_mib": c.HotplugMiB}})
	}
	for _, s := range steps {
		if err := p.Call(ctx, s.method, s.path, s.body); err != nil {
			return err
		}
	}
	return p.Call(ctx, "PUT", "/actions", map[string]any{"action_type": "InstanceStart"})
}

// Attach is a Process for a VMM already serving its API at socket, started by someone else (a test's fake VMM): its
// calls work, and it never reports an exit.
func Attach(socket string) *Process {
	return &Process{Socket: socket, client: &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
	}}}
}

// Pause stops the vCPUs.
func (p *Process) Pause(ctx context.Context) error {
	return p.Call(ctx, "PATCH", "/vm", map[string]any{"state": "Paused"})
}

// Resume restarts the vCPUs.
// PauseFreezingClock pauses the VM with its guest's clock standing still until the next resume, for a VMM with engine
// patch 0010 (vm.FeaturePauseFreezeClock); a VMM without it refuses the field, so callers check the feature first.
func (p *Process) PauseFreezingClock(ctx context.Context) error {
	return p.Call(ctx, "PATCH", "/vm", map[string]any{"state": "Paused", "odr_freeze_clock": true})
}

func (p *Process) Resume(ctx context.Context) error {
	return p.Call(ctx, "PATCH", "/vm", map[string]any{"state": "Resumed"})
}

// Snapshot writes a full snapshot of a paused VM.
func (p *Process) Snapshot(ctx context.Context, statePath, memPath string) error {
	return p.SnapshotWith(ctx, SnapshotOptions{StatePath: statePath, MemPath: memPath})
}

// SnapshotOptions says how to snapshot a paused VM.
type SnapshotOptions struct {
	StatePath string
	MemPath   string
	// Diff writes only the pages dirtied since the VM was restored (it must have been loaded with TrackDirtyPages);
	// the memory file is then a sparse layer over the snapshot it was restored from.
	Diff bool
}

// SnapshotWith writes a full or diff snapshot of a paused VM.
func (p *Process) SnapshotWith(ctx context.Context, o SnapshotOptions) error {
	kind := "Full"
	if o.Diff {
		kind = "Diff"
	}
	return p.Call(ctx, "PUT", "/snapshot/create", map[string]any{
		"snapshot_type": kind, "snapshot_path": o.StatePath, "mem_file_path": o.MemPath,
	})
}

// LoadOptions says how to restore a clone.
type LoadOptions struct {
	StatePath string
	MemPath   string
	Resume    bool
	// ClockRealtime advances the guest's wall clock to now at restore (kvm-clock, host Linux 5.16+). x86-64 only:
	// Firecracker refuses the load on arm64, where the guest agent sets the clock after the restore.
	ClockRealtime bool
	// HugePages is "", "None" or "Transparent".
	HugePages string
	// TrackDirtyPages lets a later snapshot of this VM be a diff (only the pages it wrote since this restore).
	TrackDirtyPages bool
	// Taps gives an interface (by its id, "eth0") a different tap than the snapshot recorded: every network slot
	// has a tap of its own name.
	Taps map[string]string
}

// Load restores a snapshot into this (unconfigured) VMM.
func (p *Process) Load(ctx context.Context, o LoadOptions) error {
	body := map[string]any{
		"snapshot_path": o.StatePath,
		"mem_backend":   map[string]any{"backend_path": o.MemPath, "backend_type": "File"},
		"resume_vm":     o.Resume,
	}
	if o.ClockRealtime && runtime.GOARCH == "amd64" {
		body["clock_realtime"] = true
	}
	if o.HugePages != "" {
		body["huge_pages"] = o.HugePages
	}
	if o.TrackDirtyPages {
		body["track_dirty_pages"] = true
	}
	if len(o.Taps) > 0 {
		var over []map[string]string
		for iface, tap := range o.Taps {
			over = append(over, map[string]string{"iface_id": iface, "host_dev_name": tap})
		}
		body["network_overrides"] = over
	}
	return p.Call(ctx, "PUT", "/snapshot/load", body)
}

// SetHotplugMemory asks the guest to plug (or unplug) virtio-mem memory up to sizeMiB.
func (p *Process) SetHotplugMemory(ctx context.Context, sizeMiB int) error {
	return p.Call(ctx, "PATCH", "/hotplug/memory", map[string]any{"requested_size_mib": sizeMiB})
}
