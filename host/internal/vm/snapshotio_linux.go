//go:build linux

package vm

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"sync"
	"time"

	"github.com/blink-new/blinkvm/host/internal/durable"
	"github.com/blink-new/blinkvm/host/internal/fc"
	"github.com/blink-new/blinkvm/host/internal/jail"
)

// A jailed VM's snapshot I/O (issue 519). The guest's disk cap counted its own VMM's checkpoint writes and the page
// faults of a wake, which made a checkpoint's pause 3.6 s and a wake 1.6 s. The rules (issue 519):
//
//   - The guest's own disk I/O is capped always, by the VMM itself: every drive has a rate limiter of the guest's cap,
//     125 MiB/s and 3,000 requests a second, reads and writes counted together, with no burst (fc.DriveLimit). The
//     daemon reads it back through the VMM's API before every resume and sets it when it differs (a checkpoint made
//     before this rule wakes without one); a VM whose limiter is not confirmed is not resumed. Outside raised time the
//     VM's cgroup io.max (the same cap, each way) is the kernel's bound as well.
//   - The VM's cgroup io.max is raised to the owner's snapshot budget in two places only: while its vCPUs are stopped
//     for a checkpoint (pause, raise, write, flush, restore, resume: a cap that cannot be restored keeps the VM
//     paused), and in a window after a wake, which ends when the first command returns or after WakeWindow (1 s) on
//     the daemon's clock, whatever the guest does. In the window what runs faster is the VMM's page-in of the guest's
//     memory; it is bounded by the window's length, not by the memory size, because a guest can push its own pages
//     out of the host's cache and fault them in again.
//   - The host's read-ahead cannot multiply the guest's capped reads in a window: a windowed wake's VMM reads its
//     drives with direct I/O (ODR_DIRECT_IO=1, engine/vmm patch 0007), so the disk reads what the guest asked for.
//   - The daemon bounds raised time by counting its own raises (RaiseBudgets): raised seconds in any rolling hour, 60 s
//     per VM and 300 s per owner, at most 2 raised at once on the host and at most 1 per owner. Past any of them,
//     checkpoints and wakes run under the guest's cap, slower but never refused. No guest action is counted, and the
//     daemon decides every raise. A raise is charged 1 s when it starts (saved asynchronously beside the caller so hot
//     wakes do not block on fsync) and its real length when it ends; a raise starts only while the budgets have time
//     left, so one raise can overrun them by its own length (a window's 1 s, or a checkpoint's pause). The counts are
//     kept in StateDir, beside the domain map, so a restart does not refill them. The owner's domain cgroup holds a ceiling of its snapshot budget plus one guest
//     cap per running VM; on local NVMe that is above the device's speed, so the limits on raises at once, not the
//     ceiling, are what keep other owners' disk latency (measured in issue 547).
//   - A raised cap never outlives the daemon: lowering every VM's cap (ResetCaps) is the first thing a starting
//     daemon does, before any step that can fail, and the daemon's unit runs it again whenever the daemon stops
//     (odr-hostd reset-caps). A window's or a checkpoint's cap that cannot be put back, a host fault, never ends the
//     sandbox: its cgroup is frozen and the cap retried every second, the host's state names the VM
//     (RaisedPastWindow), and it keeps its raised place; only a VMM that stops answering altogether is ended, with its
//     owner told why (lowerLater).

// RaiseBudgets counts the raised time of every VM and owner on the host, and the raises running at once.
type RaiseBudgets struct {
	mu          sync.Mutex
	path        string // "": counted in memory only
	spans       map[string][]raiseSpan
	running     int
	owners      map[string]int // raises running, per owner: at most one each
	most        int            // raises at once on the host; 0 for no limit
	freed       chan struct{}  // closed and cleared under mu whenever a raise slot frees
	saveMu      sync.Mutex
	saveDirty   bool
	saveRunning bool
	saveDone    chan struct{} // closed when the current background save loop finishes (created under mu)
}

// provisional is what a raise is charged when it starts, until it ends: a window's longest.
const provisional = time.Second

type raiseSpan struct {
	At time.Time     `json:"at"`
	D  time.Duration `json:"d"`
	VM string        `json:"vm,omitempty"` // whose raise, so two that start together stay two
}

// keepFor is how long a span counts: the longest window any budget uses.
const keepFor = time.Hour

// LoadRaiseBudgets reads the counts kept at path ("" keeps them in memory only), allowing most raises at once.
func LoadRaiseBudgets(path string, most int) (*RaiseBudgets, error) {
	a := &RaiseBudgets{path: path, spans: map[string][]raiseSpan{}, owners: map[string]int{}, most: most}
	if path == "" {
		return a, nil
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return a, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &a.spans); err != nil {
		// Unreadable counts never refill a budget silently: every key starts spent for the next hour.
		log.Printf("raise budgets %s unreadable (%v): every budget counts as spent for an hour", path, err)
		a.spans = map[string][]raiseSpan{"*": {{At: time.Now(), D: keepFor}}}
	}
	return a, nil
}

// used is key's raised time in the window ending at now. Caller holds a.mu.
func (a *RaiseBudgets) used(key string, now time.Time, window time.Duration) time.Duration {
	from := now.Add(-window)
	var n time.Duration
	for _, k := range []string{key, "*"} {
		for _, s := range a.spans[k] {
			start, end := s.At, s.At.Add(s.D)
			if start.Before(from) {
				start = from
			}
			if end.After(start) {
				n += end.Sub(start)
			}
		}
	}
	return n
}

// save writes the counts, dropping spans older than keepFor; it runs beside the caller, never in a pause.
func (a *RaiseBudgets) save() {
	if a.path == "" {
		return
	}
	a.saveMu.Lock()
	defer a.saveMu.Unlock()
	a.mu.Lock()
	cut := time.Now().Add(-keepFor)
	for k, ss := range a.spans {
		kept := ss[:0]
		for _, s := range ss {
			if s.At.Add(s.D).After(cut) {
				kept = append(kept, s)
			}
		}
		if len(kept) == 0 {
			delete(a.spans, k)
		} else {
			a.spans[k] = kept
		}
	}
	b, err := json.Marshal(a.spans)
	a.mu.Unlock()
	if err == nil {
		err = durable.ReplaceSynced(a.path, b)
	}
	if err != nil {
		log.Printf("raise budgets: %v", err)
	}
}

// RaiseBudget is one VM's claim on raised time: its own key and its owner's, with their limits per Window.
type RaiseBudget struct {
	VM, Owner       string
	PerVM, PerOwner time.Duration
	Window          time.Duration
	all             *RaiseBudgets
}

// tryTakeLocked claims a raise slot at now under a.mu, charging at least provisional (or charge when an opt-in
// extended window is longer). It reports whether the slot was claimed and, when not, whether the refusal was purely a
// transient concurrency cap (another in-flight raise on the host or same owner) rather than an exhausted hourly budget.
func (b *RaiseBudget) tryTakeLocked(now time.Time, charge time.Duration) (claimed, busy bool) {
	a := b.all
	if a.used(b.VM, now, b.Window) >= b.PerVM || (b.Owner != "" && a.used(b.Owner, now, b.Window) >= b.PerOwner) {
		return false, false
	}
	if (a.most > 0 && a.running >= a.most) || (b.Owner != "" && a.owners[b.Owner] >= 1) {
		return false, true
	}
	if charge < provisional {
		charge = provisional
	}
	a.running++
	a.owners[b.Owner]++
	a.charge(b, raiseSpan{At: now, D: charge, VM: b.VM})
	return true, false
}

// signalFreedLocked wakes any takeWait callers waiting for a raise slot. Caller holds a.mu.
func (a *RaiseBudgets) signalFreedLocked() {
	if a.freed != nil {
		close(a.freed)
		a.freed = nil
	}
}

// take starts a raise if the budgets allow it. The raise is charged provisional at once and persisted asynchronously
// beside the caller (saveSoonLocked) so hot wake/checkpoint paths never block on durable.ReplaceSynced fsyncs.
func (b *RaiseBudget) take(now time.Time) bool {
	return b.takeFor(now, provisional)
}

func (b *RaiseBudget) takeFor(now time.Time, charge time.Duration) bool {
	if b == nil || b.all == nil {
		return true
	}
	a := b.all
	a.mu.Lock()
	claimed, _ := b.tryTakeLocked(now, charge)
	if claimed {
		a.saveSoonLocked()
	}
	a.mu.Unlock()
	return claimed
}

// takeWait starts a raise, waiting up to wait when blocked only by an in-flight raise (host or per-owner concurrency
// limit) while hourly budgets still have room. Returns (true, at) with the exact timestamp charged so give(at, d)
// replaces the provisional span cleanly instead of double-charging.
func (b *RaiseBudget) takeWait(ctx context.Context, wait time.Duration) (bool, time.Time) {
	return b.takeWaitFor(ctx, wait, provisional)
}

func (b *RaiseBudget) takeWaitFor(ctx context.Context, wait, charge time.Duration) (bool, time.Time) {
	if ctx.Err() != nil {
		return false, time.Time{}
	}
	now := time.Now()
	if b == nil || b.all == nil {
		return true, now
	}
	if wait <= 0 {
		if b.takeFor(now, charge) {
			return true, now
		}
		return false, time.Time{}
	}
	a := b.all
	deadline := now.Add(wait)
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		if ctx.Err() != nil {
			return false, time.Time{}
		}
		now = time.Now()
		a.mu.Lock()
		claimed, busy := b.tryTakeLocked(now, charge)
		if claimed {
			a.saveSoonLocked()
			a.mu.Unlock()
			return true, now
		}
		if !busy {
			a.mu.Unlock()
			return false, time.Time{}
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			a.mu.Unlock()
			return false, time.Time{}
		}
		if a.freed == nil {
			a.freed = make(chan struct{})
		}
		ch := a.freed
		a.mu.Unlock()
		if timer == nil {
			timer = time.NewTimer(rem)
		} else {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(rem)
		}
		select {
		case <-ch:
		case <-timer.C:
			if ctx.Err() != nil {
				return false, time.Time{}
			}
			now = time.Now()
			a.mu.Lock()
			claimed, _ = b.tryTakeLocked(now, charge)
			if claimed {
				a.saveSoonLocked()
			}
			a.mu.Unlock()
			if claimed {
				return true, now
			}
			return false, time.Time{}
		case <-ctx.Done():
			return false, time.Time{}
		}
	}
}

// give ends a raise that started at at and lasted d: its provisional charge becomes d and its slot is freed.
func (b *RaiseBudget) give(at time.Time, d time.Duration) {
	if b == nil || b.all == nil {
		return
	}
	a := b.all
	a.mu.Lock()
	a.running = max(a.running-1, 0)
	if a.owners[b.Owner]--; a.owners[b.Owner] <= 0 {
		delete(a.owners, b.Owner)
	}
	a.charge(b, raiseSpan{At: at, D: d, VM: b.VM})
	a.signalFreedLocked()
	a.saveSoonLocked()
	a.mu.Unlock()
}

// giveAndHold records a finished raise's duration d while keeping its concurrency slot held atomically until
// lowerLater finishes lowering a stuck cgroup cap, so takeWait waiters never slip into a gap.
func (b *RaiseBudget) giveAndHold(at time.Time, d time.Duration) {
	if b == nil || b.all == nil {
		return
	}
	a := b.all
	a.mu.Lock()
	a.charge(b, raiseSpan{At: at, D: d, VM: b.VM})
	a.saveSoonLocked()
	a.mu.Unlock()
}

// charge sets the span of the raise that started at s.At, for the VM and its owner, adding it if it is new. a.mu is
// held.
func (a *RaiseBudgets) charge(b *RaiseBudget, s raiseSpan) {
	for _, k := range []string{b.VM, b.Owner} {
		if k == "" {
			continue
		}
		ss := a.spans[k]
		found := false
		for i := range ss {
			if ss[i].At.Equal(s.At) && ss[i].VM == s.VM {
				ss[i].D, found = s.D, true
			}
		}
		if !found {
			ss = append(ss, s)
		}
		a.spans[k] = ss
	}
}

// saveSoonLocked marks the counts dirty and ensures one background writer loop is running. Caller holds a.mu.
// Concurrent updates coalesce so bursts of wakes do not stack duplicate fsyncs; flush waits until the current loop
// has durably written every update committed before flush was called.
func (a *RaiseBudgets) saveSoonLocked() {
	if a.path == "" {
		return
	}
	a.saveDirty = true
	if a.saveRunning {
		return
	}
	a.saveRunning = true
	done := make(chan struct{})
	a.saveDone = done
	go func() {
		defer close(done)
		for {
			a.mu.Lock()
			if !a.saveDirty {
				a.saveRunning = false
				a.saveDone = nil
				a.mu.Unlock()
				return
			}
			a.saveDirty = false
			a.mu.Unlock()
			a.save()
		}
	}()
}

// flush waits until every update made before flush is durably synced to disk. Safe to call concurrently with take/give.
func (a *RaiseBudgets) flush() {
	if a == nil {
		return
	}
	for {
		a.mu.Lock()
		ch := a.saveDone
		if ch == nil {
			a.mu.Unlock()
			return
		}
		a.mu.Unlock()
		<-ch
	}
}

// hold keeps a raise's place counted after it was given back, while its cap could not be put back; unhold ends that
// and charges the held time (from at, d long) to the VM and its owner, as raised time.
func (b *RaiseBudget) hold() {
	if b == nil || b.all == nil {
		return
	}
	b.all.mu.Lock()
	b.all.running++
	b.all.owners[b.Owner]++
	b.all.mu.Unlock()
}

func (b *RaiseBudget) unhold(at time.Time, d time.Duration) {
	if b == nil || b.all == nil {
		return
	}
	a := b.all
	a.mu.Lock()
	a.running = max(a.running-1, 0)
	if a.owners[b.Owner]--; a.owners[b.Owner] <= 0 {
		delete(a.owners, b.Owner)
	}
	a.charge(b, raiseSpan{At: at, D: d, VM: b.VM})
	a.signalFreedLocked()
	a.saveSoonLocked()
	a.mu.Unlock()
}

// tryRaise starts a raise if the budgets allow it and set (the cap's write) succeeds; a write that fails gives the
// raise back at once, so its place and its owner's are free again.
func (b *RaiseBudget) tryRaise(now time.Time, set func() error) bool {
	return b.tryRaiseFor(now, provisional, set)
}

func (b *RaiseBudget) tryRaiseFor(now time.Time, charge time.Duration, set func() error) bool {
	if !b.takeFor(now, charge) {
		return false
	}
	if set() != nil {
		b.give(now, 0)
		return false
	}
	return true
}

// ErrCapNotRestored is a VM whose disk cap could not be put back after raised time: it stays paused.
var ErrCapNotRestored = errors.New("the VM's disk cap could not be restored after its snapshot I/O; it stays paused")

// raiseIO raises the VM's disk cap to its owner's snapshot budget, if it is jailed with caps and its budgets allow it.
// The caller has stopped its vCPUs. It reports whether it did.
func (in *Instance) raiseIO() bool {
	iso := in.iso
	if iso == nil || iso.IODev == "" || in.Jail == nil || in.Jail.Cgroup == "" {
		return false
	}
	// Only while the vCPUs are stopped, as the VMM itself reports it: a raise never runs beside the guest.
	if state, err := vmmState(in); err != nil || state != "Paused" {
		log.Printf("vm %s: no raise while its VMM reports %q (%v)", in.ID, state, err)
		return false
	}
	now := time.Now()
	if !iso.Raise.tryRaise(now, func() error { return jail.SetIOMax(in.Jail.Cgroup, iso.IODev, iso.SnapshotIO) }) {
		return false
	}
	in.raisedAt = now
	return true
}

// vmmState is the VM's state as its VMM reports it ("Paused", "Running"); tests replace it.
var vmmState = func(in *Instance) (string, error) {
	var info struct {
		State string `json:"state"`
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err := in.Proc.Get(ctx, "/", &info)
	return info.State, err
}

// restoreIO puts the guest's cap back and counts the raised time. On failure the VM is marked so it is never resumed,
// and its raise slot stays held atomically until lowerLater finishes lowering the cap.
func (in *Instance) restoreIO() (time.Duration, error) {
	iso := in.iso
	err := jail.SetIOMax(in.Jail.Cgroup, iso.IODev, iso.GuestIO)
	d := time.Since(in.raisedAt)
	if err != nil {
		in.capStuck.Store(true)
		in.slotHeld.Store(true)
		iso.Raise.giveAndHold(in.raisedAt, d)
		return d, errors.Join(ErrCapNotRestored, err)
	}
	iso.Raise.give(in.raisedAt, d)
	return d, nil
}

// ensureDriveLimit confirms the VMM holds the guest's disk cap on every drive, setting it where it differs. Once
// confirmed for an Instance's DriveLimit (e.g. during ready-clone refill or initial activate), subsequent resumes on
// the same VMM process skip the redundant GET /vm/config round trip because only the daemon's API socket can modify
// drive rate limiters.
func (in *Instance) ensureDriveLimit(ctx context.Context) error {
	if in.iso == nil || in.iso.DriveLimit == (fc.DriveLimit{}) {
		return nil
	}
	want := in.iso.DriveLimit
	in.driveLimitMu.Lock()
	confirmed := in.driveLimitConfirmed == want
	in.driveLimitMu.Unlock()
	if confirmed {
		return nil
	}
	if err := in.Proc.EnsureDriveLimit(ctx, want); err != nil {
		return errors.Join(ErrDriveLimit, err)
	}
	in.driveLimitMu.Lock()
	in.driveLimitConfirmed = want
	in.driveLimitMu.Unlock()
	return nil
}

// ErrDriveLimit is a VM whose drives' rate limiter could not be confirmed: it is not resumed.
var ErrDriveLimit = errors.New("the VMM's disk cap could not be confirmed; the VM is not resumed")

// ArmCreateBurst arms a ready-pool clone's deferred SnapshotIO create-burst window right after refill Pause so the
// user's claim Resume (not the refill Activate) receives the full burst window. No-op if CreateBurst was not configured.
func (in *Instance) ArmCreateBurst() {
	if in == nil {
		return
	}
	in.winMu.Lock()
	if in.createBurstDur > 0 && !in.winOpen {
		in.createBurst = in.createBurstDur
		in.createBurstDur = 0
	}
	in.winMu.Unlock()
}

// startCreateBurst raises io.max to SnapshotIO for a short burst window on a newly resumed team-template clone whose
// private reflinked image/base.mem has not yet faulted its full service heap. Runs only while the VM is paused (just
// before Proc.Resume), requires DirectIO="1" when WindowDirectReads is set so guest block I/O remains capped by
// DriveLimit, and is strictly bounded by the owner's RaiseBudget and domain ceiling.
func (in *Instance) startCreateBurst() {
	iso := in.iso
	if iso == nil || iso.IODev == "" || iso.Raise == nil || in.Jail == nil || in.Jail.Cgroup == "" {
		return
	}
	if WindowDirectReads && iso.DirectIO != "1" {
		return
	}
	in.winMu.Lock()
	d := in.createBurst
	in.createBurst = 0
	alreadyOpen := in.winOpen
	in.winMu.Unlock()
	if d <= 0 || alreadyOpen {
		return
	}
	now := time.Now()
	if !iso.Raise.tryRaiseFor(now, d, func() error { return jail.SetIOMax(in.Jail.Cgroup, iso.IODev, iso.SnapshotIO) }) {
		return
	}
	in.winMu.Lock()
	in.raisedAt = now
	in.winOpen = true
	in.winKeepUntilTimer = true
	in.pendingWindow = d
	in.winMu.Unlock()
}

// resumeVM resumes the VM's vCPUs once its drives' cap is confirmed and its cgroup cap is not stuck raised.
func (in *Instance) resumeVM(ctx context.Context) error {
	if in.capStuck.Load() {
		return ErrCapNotRestored
	}
	if err := in.ensureDriveLimit(ctx); err != nil {
		return err
	}
	if len(in.boundVolumes) > 0 {
		if err := in.VerifyVolumesBeforeResume(ctx); err != nil {
			return err
		}
	}
	in.startCreateBurst()
	if err := in.Proc.Resume(ctx); err != nil {
		in.endWindow(false)
		return err
	}
	in.setActiveWeight(true)
	in.winMu.Lock()
	d := in.pendingWindow
	in.pendingWindow = 0
	if d > 0 && in.winOpen {
		if in.winTimer != nil {
			in.winTimer.Stop()
		}
		in.winTimer = time.AfterFunc(d, func() { in.endWindow(false) })
	}
	in.winMu.Unlock()
	return nil
}

// openWindow arms the timer for an already-open wake window (beforeResume set winOpen = true); if endWindow already
// closed it, openWindow is a no-op so winOpen never flips back to true and give() is never called twice.
func (in *Instance) openWindow(d time.Duration) {
	in.winMu.Lock()
	defer in.winMu.Unlock()
	if !in.winOpen {
		return
	}
	if in.winTimer != nil {
		in.winTimer.Stop()
	}
	in.winTimer = time.AfterFunc(d, func() { in.endWindow(false) })
}

// stopWindowTimer cancels any armed wake/create window timer without releasing RaiseBudget yet (Destroy holds the
// raised budget slot until <-Gone closes in settle()).
func (in *Instance) stopWindowTimer() {
	in.winMu.Lock()
	in.pendingWindow = 0
	if in.winTimer != nil {
		in.winTimer.Stop()
		in.winTimer = nil
	}
	in.winMu.Unlock()
}

// endWindow ends a wake's raised window, if one is open: the guest's cap goes back on its cgroup. gone is a VM being
// destroyed, whose cgroup goes with it: its raised time is counted, and nothing is written. A cap that cannot be put
// back pauses the VM: its own disk I/O is still capped by its VMM, but its page-ins are not.
func (in *Instance) endWindow(gone bool) {
	in.endWindowWithRun(gone, true)
}

// endWindowPaused closes any open window while the VM is intentionally paused (Pause), so a fallback lowerLater never
// resumes the paused VM after lowering the cap.
func (in *Instance) endWindowPaused() {
	in.endWindowWithRun(false, false)
}

func (in *Instance) endWindowWithRun(gone, runAfterLower bool) {
	in.winMu.Lock()
	defer in.winMu.Unlock()
	in.pendingWindow = 0
	if !in.winOpen {
		return
	}
	in.winOpen = false
	if in.winTimer != nil {
		in.winTimer.Stop()
		in.winTimer = nil
	}
	if gone {
		in.iso.Raise.give(in.raisedAt, time.Since(in.raisedAt))
		return
	}
	d, err := in.restoreIO()
	in.windowRaised.Store(int64(d))
	if err != nil {
		in.lowerLater(err, runAfterLower)
	}
}

// lowerLater deals with a cap that could not be put back after a window or a checkpoint, a host fault: the sandbox
// is never ended for it. The VM's cgroup is frozen (the kernel's own pause, which needs nothing from the VMM and holds
// one a guest broke into as well); only if the freeze fails is the VM paused through its VMM, and then a VMM that
// stops answering altogether (30 s) is ended, as it is already lost, with its exit reason saying why. The cap is
// tried again every second; meanwhile the host's state names the VM (RaisedPastWindow) and it keeps its raised place,
// so the host runs no more raised VMs beside it. The held time is charged to its budgets. Once the cap is the guest's,
// the VM is thawed, and resumed if run (a window's VM) and nothing paused, resumed or checkpointed it since, under the
// checkpoint lock, so a guest never runs between a checkpoint's memory snapshot and its disk clone.
func (in *Instance) lowerLater(cause error, run bool) {
	log.Printf("level=error event=vm_cap_raised_past_window vm=%s err=%q", in.ID, cause)
	if in.iso.OnRaisedPast != nil {
		in.iso.OnRaisedPast(in.ID, true)
	}
	if !in.slotHeld.Swap(false) {
		in.iso.Raise.hold()
	}
	held := time.Now()
	gen := in.runGen.Load()
	call := func(f func(context.Context) error) error {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		return f(ctx)
	}
	// A freeze the kernel took but has not finished still holds the cgroup, and is thawed like any other; only a
	// cgroup that could not be told to freeze falls back to its VMM's pause.
	ferr := jail.Freeze(in.Jail.Cgroup)
	frozen := ferr == nil || errors.Is(ferr, jail.ErrFreezePending)
	paused := false
	if !frozen {
		paused = call(in.Proc.Pause) == nil
	}
	log.Printf("level=error event=vm_held_for_raised_cap vm=%s frozen=%v paused=%v freeze=%v", in.ID, frozen, paused, ferr)
	go func() {
		silent := 0
		for {
			if _, err := os.Stat(in.Jail.Cgroup); err != nil || jail.SetIOMax(in.Jail.Cgroup, in.iso.IODev, in.iso.GuestIO) == nil {
				break
			}
			if !frozen {
				if !paused {
					paused = call(in.Proc.Pause) == nil
				}
				select {
				case <-in.Proc.Exited():
					in.lost.Store("its VMM ended while its disk cap stayed raised (the host could not lower it)")
				default:
				}
				if in.lost.Load() != nil {
					break
				}
				var info struct {
					State string `json:"state"`
				}
				if call(func(ctx context.Context) error { return in.Proc.Get(ctx, "/", &info) }) != nil {
					silent++
				} else {
					silent = 0
				}
				if silent >= 30 {
					in.lost.Store("its VMM stopped answering while its disk cap stayed raised (the host could not lower it)")
					log.Printf("level=error event=vm_lost_vmm_silent vm=%s", in.ID)
					go func() { _ = in.Destroy() }()
					break
				}
			}
			time.Sleep(time.Second)
		}
		in.iso.Raise.unhold(held, time.Since(held))
		in.ckMu.Lock()
		if frozen {
			_ = jail.Thaw(in.Jail.Cgroup)
		}
		in.capStuck.Store(false)
		// The check and the resume are one step against Pause, Resume and Activate (runMu): a pause cannot land
		// between them and be undone.
		in.runMu.Lock()
		if run && paused && !in.destroyed && in.lost.Load() == nil && in.runGen.Load() == gen {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = in.resumeVM(ctx)
			cancel()
		}
		in.runMu.Unlock()
		in.ckMu.Unlock()
		if in.iso.OnRaisedPast != nil {
			in.iso.OnRaisedPast(in.ID, false)
		}
		log.Printf("level=warn event=vm_cap_lowered_late vm=%s lost=%v", in.ID, in.lost.Load() != nil)
	}()
}

// EndWakeWindow closes an open wake raise window once the sandbox's first command or data-plane call finishes.
// Create-burst windows and opt-in extended wake windows (winKeepUntilTimer) ignore early command completion so a fast
// initial probe or page request does not cut off the burst before immediately following bundle/VNC traffic; the timer
// (or Pause/Destroy) closes it.
func (in *Instance) EndWakeWindow() {
	in.winMu.Lock()
	keep := in.winKeepUntilTimer
	in.winMu.Unlock()
	if keep {
		return
	}
	in.endWindow(false)
}

// WindowRaised is how long the cap stayed raised after this VM's wake (0 while open or when it had none).
func (in *Instance) WindowRaised() time.Duration { return time.Duration(in.windowRaised.Load()) }
