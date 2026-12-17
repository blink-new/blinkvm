package sbx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/blink-new/blinkvm/host/internal/capacity"
	"github.com/blink-new/blinkvm/host/internal/guestmux"
	"github.com/blink-new/blinkvm/host/internal/jail"
	"github.com/blink-new/blinkvm/host/internal/quarantine"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

// Always-on sandboxes (architecture section 4.13): a sandbox whose template runs the data-plane agent is paused
// while it is idle and woken by the next call, inbound port connection or workload timer, so an idle sandbox costs
// its memory (warm) or its disk (local) and no CPU.
//
//	active  the VM runs
//	warm    its vCPUs are stopped and its memory stays on the host; a call resumes it in about a millisecond
//	local   a checkpoint on the host's disk and no VMM; a call wakes it from there (vm.Wake)
//
// A sandbox goes warm when the guest reports it idle (sys.idle: no data on its streams, no inbound connection, CPU
// under its threshold, no stay-awake hold in /run/blink/awake), no API call is in flight or arrived in the last
// idleSeconds, and no API stay-awake hold is open. It goes local after LocalAfter warm. It wakes on any API call to
// it (ports and previews are calls too), and at the workload's next timer less the time to wake. A sandbox paused
// through the API, or by its lease, stays paused: idling never wakes it.

// States a sandbox reports.
const (
	StateActive      = "active"
	StateWarm        = "warm"
	StateLocal       = "local"
	StatePaused      = "paused"
	StateInterrupted = "interrupted"
)

// ErrInterrupted refuses normal calls on a sandbox whose host received a Spot interruption notice.
var ErrInterrupted = errors.New("sandbox is interrupted")

// ErrKeptQuotaExceeded reports that a jailed host's per-domain kept-checkpoint quota (EDQUOT) is full; the VM remains
// checkpointable and retries once space is freed by eviction or deletes.
var ErrKeptQuotaExceeded = errors.New("kept checkpoint domain quota exceeded")

// isKeptQuotaErr reports whether err is a transient domain kept-checkpoint quota failure (EDQUOT).
func isKeptQuotaErr(err error) bool {
	return errors.Is(err, ErrKeptQuotaExceeded) || errors.Is(err, syscall.EDQUOT)
}

// DefaultIdle is how long a sandbox stays active after its last call, when its create does not say.
const DefaultIdle = 30 * time.Second

// DefaultLocalAfter is how long a sandbox stays warm before it goes local under load or when headroom extension is
// disabled, a host setting (localAfterSeconds). 30 s is the baseline value from issue 132.
const DefaultLocalAfter = 30 * time.Second

// DefaultLocalAfterHeadroom is how long a paused or warm sandbox stays in RAM while the host has comfortable memory
// and slot headroom (matching DefaultPausedRoomFor = 10 min). Under memory/slot pressure or low physical RAM, the host
// immediately reverts to LocalAfter (30 s) and demotes oldest-warm sandboxes first.
const DefaultLocalAfterHeadroom = 10 * time.Minute

// PausedCheckpointer is implemented by clones that can write a durable checkpoint of an already-paused VM while
// keeping the paused VMM alive in RAM (so S3 durability runs at LocalAfter even when headroom keeps the VM warm).
type PausedCheckpointer interface {
	CheckpointPaused(ctx context.Context, record []byte) error
}

// Localizer is a clone that can leave its VM for a checkpoint on the host's disk and come back from it.
type Localizer interface {
	// ToLocal checkpoints the paused VM to disk with record (the manager's file, recordName) beside it, and ends its
	// VMM only once both are in place: an error leaves the VM as it was.
	ToLocal(ctx context.Context, record []byte) error
	// FromLocal wakes the VM from its checkpoint, running, with its agents reachable.
	FromLocal(ctx context.Context) error
	// LocalDir is the checkpoint's directory while the clone is local.
	LocalDir() string
}

// Woke says what a call had to do first: the state it found ("" when active) and how long bringing it back took.
type Woke struct {
	From  string
	Took  time.Duration
	Steps map[string]time.Duration
}

// Header is the woke report for a call's answer (X-Sandbox-Woke), e.g. "local; 41.2 ms".
func (w Woke) Header() string {
	if w.From == "" {
		return ""
	}
	return w.From + "; " + strconv.FormatFloat(float64(w.Took.Microseconds())/1000, 'f', 1, 64) + " ms"
}

// ServerTiming formats Woke.Steps as HTTP Server-Timing metrics (e.g. "host_from_local;dur=32.4, host_activate;dur=8.1").
func (w Woke) ServerTiming() string {
	if len(w.Steps) == 0 {
		return ""
	}
	keys := make([]string, 0, len(w.Steps))
	for k := range w.Steps {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, "host_"+k+";dur="+strconv.FormatFloat(float64(w.Steps[k].Microseconds())/1000, 'f', 1, 64))
	}
	return strings.Join(parts, ", ")
}

type wakeTimingSource interface {
	WakeTimings() map[string]time.Duration
}

type activateMuxTimingSource interface {
	ActivateMuxDur() time.Duration
}

// idleState is a sandbox's always-on bookkeeping, under the sandbox's lock.
type idleState struct {
	state      string        // StateActive, StateWarm or StateLocal
	idleAfter  time.Duration // 0: never idles
	lastCall   time.Time
	inflight   int
	awakeUntil time.Time
	guestIdle  bool
	// shortTimers: the guest's last idle report said a workload timer is due sooner than idleFloor, which it does not
	// report; such a sandbox stays active, since a paused or local one would miss the timer.
	shortTimers bool
	nextTimer   time.Time // the workload's next timer, zero when none is due
	warmSince   time.Time
	watching    bool
	watchGen    int
	// silent says why nothing reports the guest idle (its agent did not answer, stopped, or sends no idle reports);
	// "" once a report arrives. The sandbox stays active meanwhile, so its state reason names the cause (issue 510).
	silent    string
	watchStop context.CancelFunc
	// localRetry is when a failed move to local may be tried again, and localBackoff the wait after the next failure.
	// localFailed stays true after a failed move until a move succeeds; localKeptQuota marks an active EDQUOT wait.
	localRetry     time.Time
	localBackoff   time.Duration
	localFailed    bool
	localKeptQuota bool
	// cpuAt and cpuTime are the last sample of the VM's CPU time, for the host's own check before a pause.
	cpuAt   time.Time
	cpuTime time.Duration
	// wakeRetry is when a failed timer wake may be tried again, and wakeBackoff the wait after the next failure.
	wakeRetry time.Time
	// storeRetry is when a local checkpoint the store did not take (idleStoreLocal) may be offered again, and
	// storeBackoff the wait after the next refusal.
	storeRetry   time.Time
	storeBackoff time.Duration
	// wakePending is the checkpoint directory of a wake left pending (ErrWakeUncertain): its record stays aside until
	// the VMM ends (then it is rolled back) or a restart; "" otherwise.
	wakePending string
	// wakeRetryGen is the manager's freed generation when a warm timer resume was refused (Manager.freedGen).
	wakeRetryGen uint64
	wakeBackoff  time.Duration
	// reclaimRetry is when an idle pause whose sys.reclaim timed out or failed transport may try again, and
	// reclaimBackoff the wait after the next failure (exponential backoff so a wedged reclaim never spins the 250 ms
	// idle loop or stacks duplicate sys.reclaim calls in single-threaded blink-guest, issue #2008).
	reclaimRetry   time.Time
	reclaimBackoff time.Duration
	// rescanAt is when the host last asked the guest to look at its timers again (a new subscription).
	rescanAt time.Time
	// ch is the VM's exit channel the kill watch waits on; a new VM (a wake) gets a new watch.
	ch <-chan struct{}
	// queued holds a bit (idleAction.bit) for each slow step an idle tick queued that has not finished yet
	// (idle_work.go): the next ticks leave the sandbox alone until it has, but for a timer wake that goes ahead of a
	// queued move. armedFor is the workload timer whose wake is armed to start at its own time.
	queued   uint8
	armedFor time.Time
}

// wakeAborter is a clone that can end a VM a wake loaded but never ran, staying local.
type wakeAborter interface {
	AbortWake()
}

// localCapable is a clone that can say it may no longer go local (after a failed move left it warm for good).
type localCapable interface {
	CanGoLocal() bool
}

// WakeGate is a runtime that holds a slot freed for a wake for that wake: while a gate is open, it starts no VMM ahead
// in a free slot.
type WakeGate interface {
	BeginWake() (end func())
}

// rescanEvery is how often the host asks the guest again while its last report cannot be acted on: a timer under the
// floor (shortTimers), or a reported timer that has passed. The agent scans its timers only when it goes idle.
const rescanEvery = 5 * time.Second

// CPUClock is a clone that reports its VM's CPU time so far, all its vCPUs together.
type CPUClock interface {
	CPUTime() (time.Duration, bool)
}

// idleCPUShare is the share of its vCPUs a VM may use and still count as idle (the guest's own cpuPercent, 2%).
const idleCPUShare = 0.02

// cpuBusy says whether the VM used more than idleCPUShare of its vCPUs over the last second or more. The guest
// checks CPU only until it reports idle, and polls nothing afterwards, so the host checks the VM's own counters
// before it pauses it. The first sample, and one older than 5 s, starts a new window: busy until it is a second long.
func (m *Manager) cpuBusy(s *sandbox, now time.Time) bool {
	c, ok := s.clone.(CPUClock)
	if !ok {
		return false
	}
	t, ok := c.CPUTime()
	if !ok {
		return false
	}
	i := &s.idle
	window := now.Sub(i.cpuAt)
	if i.cpuAt.IsZero() || window > 5*time.Second || window <= 0 {
		i.cpuAt, i.cpuTime = now, t
		return true
	}
	if window < time.Second {
		return true
	}
	vcpus := max(m.sizeOf(s.template).VCPUs, 1)
	share := float64(t-i.cpuTime) / (float64(window) * float64(vcpus))
	i.cpuAt, i.cpuTime = now, t
	return share > idleCPUShare
}

// nearTimer is the most a workload timer can be away and still keep a sandbox active (issue 377 item 2b: timers of
// 1 to 30 s): a pause and a reclaim just before it fires cost more than they save. A farther timer lets the sandbox
// pause, and the timer wakes it.
const nearTimer = 30 * time.Second

// idleFloor is the shortest workload timer the guest reports (sys.idle floorMs). A shorter one keeps the sandbox
// active.
const idleFloor = time.Second

// Backoff of a failed timer wake: the first retry after wakeBackoffMin, doubling up to wakeBackoffMax.
const (
	wakeBackoffMin = 5 * time.Second
	wakeBackoffMax = 5 * time.Minute
)

// Backoff of a failed move to local: the first retry after localBackoffMin, doubling up to localBackoffMax.
const (
	localBackoffMin = 30 * time.Second
	localBackoffMax = 10 * time.Minute
)

// Backoff of an idle pause aborted by a slow or disconnected reclaim: the first retry after reclaimBackoffMin,
// doubling up to reclaimBackoffMax.
const (
	reclaimBackoffMin = 10 * time.Second
	reclaimBackoffMax = 5 * time.Minute
)

// wakeWindowCloser is implemented by clones whose woken VM holds a raised I/O window until the first call finishes.
// Returning an instance-bound closer ensures delayed cleanup from an earlier call never closes a newer VM epoch's window.
type wakeWindowCloser interface {
	WakeWindowCloser() func()
}

// wakeThrottleWindow caps how long a sandbox's StateLocal wake holds the background upload throttle open
// waiting for the first command to finish (matches vm.SharedConfig.WakeWindow).
const wakeThrottleWindow = time.Second

// pixelComputerWakeWindow is the opt-in extended SnapshotIO wake window for Pixel computer sandboxes
// (blink-computer-*), kept open until the timer (or Pause/Destroy) so a fast initial exec does not drop io.max
// before immediately following preview/VNC/bundle traffic finishes faulting in guest pages.
const pixelComputerWakeWindow = 2 * time.Second

// isPixelComputerTemplate reports whether template names a Pixel computer template (e.g. blink-computer-spike-v4,
// blink-computer-spike-v4~4c4096m, or team/<id>/blink-computer-spike-v4).
func isPixelComputerTemplate(template string) bool {
	if template == "" {
		return false
	}
	base := template
	if parsed, _, ok := ParseShapedTemplate(base); ok {
		base = parsed
	}
	if i := strings.LastIndex(base, "/"); i >= 0 {
		base = base[i+1:]
	}
	return strings.HasPrefix(base, "blink-computer-")
}

// extendedWakeBoostSetter is implemented by clones that opt into the extended hold-until-timer wake window.
type extendedWakeBoostSetter interface {
	SetExtendedWakeBoost(bool)
}

func (s *sandbox) usesExtendedWakeBoost() bool {
	return s.extendedWakeBoost || isPixelComputerTemplate(s.template)
}

func wakeThrottleWindowFor(s *sandbox) time.Duration {
	if s.usesExtendedWakeBoost() {
		return pixelComputerWakeWindow
	}
	return wakeThrottleWindow
}

func (s *sandbox) takeWakeThrottleLocked() func() {
	if s.wakeThrottleTimer != nil {
		s.wakeThrottleTimer.Stop()
		s.wakeThrottleTimer = nil
	}
	end := s.wakeThrottleEnd
	s.wakeThrottleEnd = nil
	s.wakeThrottleGen++
	return end
}

func (s *sandbox) setWakeThrottleLocked(end func(), window time.Duration) func() {
	prev := s.takeWakeThrottleLocked()
	if end == nil {
		return prev
	}
	s.wakeThrottleEnd = end
	gen := s.wakeThrottleGen
	s.wakeThrottleTimer = time.AfterFunc(window, func() { s.endWakeThrottleIfGen(gen) })
	return prev
}

func (s *sandbox) endWakeThrottleIfGen(gen uint64) {
	s.mu.Lock()
	if s.wakeThrottleGen != gen {
		s.mu.Unlock()
		return
	}
	end := s.takeWakeThrottleLocked()
	s.mu.Unlock()
	if end != nil {
		end()
	}
}

// WakeWindowCloser returns a callback that closes id's current VM instance's wake window when no other calls remain
// in flight on this sandbox (or nil when unsupported).
func (m *Manager) WakeWindowCloser(o Owner, id string) func() {
	s, err := m.get(o, id)
	if err != nil {
		return nil
	}
	s.mu.Lock()
	var closer func()
	if c, ok := s.clone.(wakeWindowCloser); ok {
		closer = c.WakeWindowCloser()
	}
	throttleGen := s.wakeThrottleGen
	hasThrottle := s.wakeThrottleEnd != nil
	s.mu.Unlock()
	if closer == nil && !hasThrottle {
		return nil
	}
	return func() {
		var endThrottle func()
		s.mu.Lock()
		onlyMe := s.idle.inflight <= 1
		if onlyMe && !s.usesExtendedWakeBoost() && hasThrottle && s.wakeThrottleGen == throttleGen {
			endThrottle = s.takeWakeThrottleLocked()
		}
		s.mu.Unlock()
		if onlyMe && closer != nil {
			closer()
		}
		if endThrottle != nil {
			endThrottle()
		}
	}
}

// Use readies a sandbox for one call: it resumes a warm sandbox and wakes a local one, then holds it active until
// done is called. A sandbox paused through the API or by its lease answers ErrPaused or ErrLeaseExpired.
func (m *Manager) Use(ctx context.Context, o Owner, id string) (done func(), woke Woke, err error) {
	s, err := m.get(o, id)
	if err != nil {
		return nil, Woke{}, err
	}
	// The state machine moves a sandbox only under its lock, so a call that arrives while it goes warm or local
	// waits here and then wakes it: no call is lost in a transition.
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gone {
		return nil, Woke{}, m.goneErr()
	}
	if s.idle.wakePending != "" {
		return nil, Woke{}, ErrWakePending
	}
	if s.interrupted {
		return nil, Woke{}, ErrInterrupted
	}
	if _, err := m.leaseCheck(ctx, s); err != nil {
		return nil, Woke{}, err
	}
	if s.paused {
		return nil, Woke{}, ErrPaused
	}
	if m.sandboxHasVolumesLocked(s) && (s.idle.state == StateWarm || s.idle.state == StateLocal) {
		return nil, Woke{}, fmt.Errorf("%w: volume-backed sandbox requires Global single-use resumeAuth", ErrResumeGenerationMismatch)
	}
	s.movableMem.Store(0)
	if woke, err = m.activate(ctx, s, "call"); err != nil {
		m.syncMovable(s)
		return nil, Woke{}, err
	}
	s.idle.inflight++
	s.idle.lastCall = m.clock()
	m.syncMovable(s)
	var closer func()
	if c, ok := s.clone.(wakeWindowCloser); ok {
		closer = c.WakeWindowCloser()
	}
	throttleGen := s.wakeThrottleGen
	hasThrottle := s.wakeThrottleEnd != nil
	once := false
	return func() {
		var closeNow, endThrottle func()
		s.mu.Lock()
		if !once {
			once = true
			s.idle.inflight--
			s.idle.lastCall = m.clock()
			m.syncMovable(s)
			if s.idle.inflight == 0 {
				closeNow = closer
				if !s.usesExtendedWakeBoost() && hasThrottle && s.wakeThrottleGen == throttleGen {
					endThrottle = s.takeWakeThrottleLocked()
				}
			}
		}
		s.mu.Unlock()
		if closeNow != nil {
			closeNow()
		}
		if endThrottle != nil {
			endThrottle()
		}
	}, woke, nil
}

// activate brings a warm or local sandbox back to active; the caller holds s.mu.
func (m *Manager) activate(ctx context.Context, s *sandbox, why string) (Woke, error) {
	return m.activateWithAuth(ctx, s, why, nil)
}

// activateWithAuth brings a warm or local sandbox back to active; volume-backed sandboxes require Global single-use
// ResumeAuth validated before admission/binding and committed immediately before vCPU execution. Caller holds s.mu.
func (m *Manager) activateWithAuth(ctx context.Context, s *sandbox, why string, auth *ResumeAuth) (Woke, error) {
	from := s.idle.state
	// Once a stop has begun nothing wakes: a call that passed its lookup just before, or a timer wake from an idle
	// step already running, would spend the stop's budget on a VM the stop then moves again.
	if from != StateActive && from != "" {
		m.mu.Lock()
		stopping := m.stopping
		m.mu.Unlock()
		if stopping {
			return Woke{}, ErrStopping
		}
	}
	hasVols := m.sandboxHasVolumesLocked(s)
	if hasVols && (from == StateWarm || from == StateLocal) {
		if m.volumes == nil {
			return Woke{}, errors.New("volumes_disabled")
		}
		if auth == nil {
			return Woke{}, fmt.Errorf("%w: volume-backed sandbox requires Global single-use resumeAuth", ErrResumeGenerationMismatch)
		}
		if err := m.volumes.ValidateResumeAuth(s.id, *auth, s.volumes); err != nil {
			return Woke{}, err
		}
	}
	t0 := time.Now()
	steps := map[string]time.Duration{}
	switch from {
	case StateWarm:
		if err := m.checkTeam(s.owner.Team); err != nil {
			return Woke{}, err
		}
		// A resume is an admission: what the sandbox counts below its full memory and disk is reserved before the VM
		// runs (memhold.go, diskguard.go). A timer resume runs on the idle loop, which also answers the kernel's
		// memory pressure: it never waits.
		tAdmit := time.Now()
		if err := m.admitResume(ctx, s, why != "timer"); err != nil {
			return Woke{}, err
		}
		steps["admit"] = time.Since(tAdmit)
		tProxy := time.Now()
		if err := m.bindSecretProxyForWakeLocked(s); err != nil {
			return Woke{}, err
		}
		if err := m.applyNetPolicyLocked(s); err != nil {
			return Woke{}, err
		}
		steps["proxy"] = time.Since(tProxy)
		if hasVols {
			if err := m.volumes.CommitResumeAuth(s.id, *auth, s.volumes); err != nil {
				return Woke{}, err
			}
		}
		tRes := time.Now()
		vmRan(s) // before its vCPUs may run: a resume whose answer is lost may have run them
		if err := s.clone.Resume(ctx); err != nil {
			if hasVols {
				// ResumeAuth was already committed and contentGen advanced: terminate VMM and mark interrupted.
				m.interruptVolumeSandboxLocked(s, "post_commit_warm_resume_failed: "+err.Error(), err)
				return Woke{}, err
			}
			if errors.Is(err, ErrRunsUnconnected) {
				s.idle.state = StateActive // it runs; its next pause and resume reconnect its agent
				setOOM(s.clone, oomActive)
			} else if errors.Is(err, ErrRanPausedAgain) {
				m.pauseDisk(s)
			}
			return Woke{}, err
		}
		if hasVols {
			vc, ok := s.clone.(volumeClone)
			if !ok {
				m.interruptVolumeSandboxLocked(s, "warm_resume_clone_missing_volume_controller", nil)
				return Woke{}, errors.New("clone does not support microvm volume thaw")
			}
			if terr := ThawSandboxVolumes(ctx, m.volumes, s.id, vc); terr != nil {
				m.interruptVolumeSandboxLocked(s, "post_warm_resume_thaw_failed: "+terr.Error(), terr)
				return Woke{}, fmt.Errorf("post-resume volume thaw failed: %w", terr)
			}
			s.volumes = m.volumes.CheckpointMetaForSandbox(s.id)
		}
		steps["resume"] = time.Since(tRes)
		steps["clock"] = m.resumeGuestClock(ctx, s.clone, s.id, m.commandPause(s))
		// The guest reports only changes, and it may still believe itself idle (a file read wakes no process): a new
		// subscription starts its report afresh, so the sandbox can go warm again.
		s.idle.watching = false
		m.ensurePendingCALocked(ctx, s)
	case StateLocal:
		if err := m.checkTeam(s.owner.Team); err != nil {
			return Woke{}, err
		}
		if err := m.checkCloneTeam(s.clone, s.owner.Team); err != nil {
			return Woke{}, err
		}
		l, ok := s.clone.(Localizer)
		if !ok {
			return Woke{}, ErrNoDataPlane
		}
		// A slot a dropped ready clone frees goes to this wake, not to a VMM started ahead.
		if g, ok := m.rt.(WakeGate); ok {
			end := g.BeginWake()
			defer end()
		}
		endUploadThrottle := m.beginWakeThrottle()
		handedUploadThrottle := false
		defer func() {
			if !handedUploadThrottle && endUploadThrottle != nil {
				endUploadThrottle()
			}
		}()
		// A woken sandbox holds a VM again: it needs its memory, and it counts toward Max. A ready clone is stock the
		// host can remake: one gives its place up before a wake is refused.
		tRes := time.Now()
		if err := m.reserve(ctx, s.owner.Team, s.template, s, s.imageDiskMiB); err != nil {
			return Woke{}, err
		}
		steps["reserve"] = time.Since(tRes)
		s.vmDropped = false
		// The VM is loaded paused, its process named (wakeName), the record moved aside and flushed, and only then does
		// the VM run; the record is retired (a tombstone) once it has run. A daemon that stops before the VM runs still
		// finds the record and serves the checkpoint, still the newest state; one that stops during the wake rolls it
		// back when the VM is gone (Recover). A wake whose VM never ran puts the record back and ends the VM.
		dir := l.LocalDir()
		rec, aside := filepath.Join(dir, recordName), filepath.Join(dir, wakingName)
		unreserve := func() {
			// Still local: its room is kept for its next wake before its VM's is given back (no create takes it).
			m.mu.Lock()
			m.holdLocalLocked(s)
			m.mu.Unlock()
			m.dropVM(s)
		}
		if w, ok := s.clone.(extendedWakeBoostSetter); ok {
			w.SetExtendedWakeBoost(s.usesExtendedWakeBoost())
		}
		if hasVols {
			if vc, ok := s.clone.(volumeClone); ok {
				vc.SetCheckpointVolumeMeta(s.volumes)
			}
		}
		tFrom := time.Now()
		err := l.FromLocal(ctx)
		if errors.Is(err, ErrFull) && m.dropReady() {
			err = l.FromLocal(ctx) // the ready clone's slot is free now
		}
		if err != nil {
			if hasVols && m.volumes != nil {
				if gerr := vm.VolumeGateErrOf(err); gerr != nil {
					for _, lk := range m.volumes.LocksForSandbox(s.id) {
						if qerr := m.volumes.QuarantineVolume(lk.VolumeID, "wake_restore_gate_failed: "+gerr.Error()); qerr != nil {
							log.Printf("error: sandbox %s: quarantine volume %s after failed wake gate: %v", s.id, lk.VolumeID, qerr)
						}
					}
				} else if errors.Is(err, jail.ErrDeviceIdentityMismatch) {
					for _, lk := range m.volumes.LocksForSandbox(s.id) {
						if qerr := m.volumes.QuarantineVolume(lk.VolumeID, "wake_device_identity_mismatch: "+err.Error()); qerr != nil {
							log.Printf("error: sandbox %s: quarantine volume %s after identity mismatch: %v", s.id, lk.VolumeID, qerr)
						}
					}
				}
			}
			unreserve()
			return Woke{}, err
		}
		steps["from_local"] = time.Since(tFrom)
		if src, ok := s.clone.(wakeTimingSource); ok {
			for k, v := range src.WakeTimings() {
				steps["vm_"+k] = v
			}
		}
		s.vmEpoch++
		abort := func() {
			s.vmEpoch++
			// Unbind slot mapping and DNS filter strictly before AbortWake releases the slot back to the pool.
			m.unbindSecretProxy(s.id)
			_ = os.Remove(filepath.Join(dir, wakeName))
			_ = syncDir(dir)
			if a, ok := s.clone.(wakeAborter); ok {
				a.AbortWake()
			}
			if hasVols && m.volumes != nil {
				if vc, ok := s.clone.(volumeClone); ok {
					if gerr := vc.StopAndVerifyVolumeGate(); gerr != nil {
						for _, lk := range m.volumes.LocksForSandbox(s.id) {
							if qerr := m.volumes.QuarantineVolume(lk.VolumeID, "abort_wake_gate_failed: "+gerr.Error()); qerr != nil {
								log.Printf("error: sandbox %s: quarantine volume %s after abort wake gate failure: %v", s.id, lk.VolumeID, qerr)
							}
						}
					}
				}
			}
			unreserve()
		}
		// Bind the woken slot's IP and install nftables proxy/strict/DNS rules while the VM is still paused so guest
		// execution never observes an unproxied window.
		tProxy := time.Now()
		if err := m.bindSecretProxyForWakeLocked(s); err != nil {
			abort()
			return Woke{}, err
		}
		// The sandbox's network policy goes on the woken VM's slot before the VM runs (netpolicy.go).
		if err := m.applyNetPolicyLocked(s); err != nil {
			abort()
			return Woke{}, err
		}
		steps["proxy"] = time.Since(tProxy)
		tSync := time.Now()
		// writeWakeUnsynced flushes wake.json's own file data/inode before renaming sandbox.json -> sandbox.json.waking
		// in the same directory; the single syncDir(dir) right after commits both directory entries in strict journal
		// order before Activate runs the VM.
		if err := writeWakeUnsynced(dir, s.clone); err != nil {
			abort()
			return Woke{}, err
		}
		if err := os.Rename(rec, aside); err != nil && !errors.Is(err, os.ErrNotExist) {
			abort()
			return Woke{}, err
		}
		if err := syncDir(dir); err != nil {
			_ = os.Rename(aside, rec)
			abort()
			return Woke{}, err
		}
		steps["wake_sync"] = time.Since(tSync)
		retire := func() {
			// The VM has run: the checkpoint is behind it, served again only by a rollback when the VM ends.
			if err := os.Rename(aside, filepath.Join(dir, retiredName)); err != nil {
				log.Printf("sandbox %s: retiring its local record: %v", s.id, err)
			}
			_ = syncDir(dir)
		}
		if hasVols {
			if err := m.volumes.CommitResumeAuth(s.id, *auth, s.volumes); err != nil {
				_ = os.Rename(aside, rec)
				_ = syncDir(dir)
				abort()
				return Woke{}, err
			}
		}
		activated := false
		tAct := time.Now()
		vmRan(s) // before its vCPUs may run: an activation whose answer is lost may have run them
		actErr := s.clone.Activate(ctx)
		if ranOnThisVMM(actErr) && m.o.CheckpointVMM != "" {
			// Its VM runs on this daemon's VMM now, whichever wrote the checkpoint it woke from: its next checkpoint
			// is this VMM's, and is stamped so.
			s.checkpointVMM = m.o.CheckpointVMM
		}
		if err := actErr; err != nil {
			if hasVols {
				// ResumeAuth was already committed and contentGen advanced: never roll back to a stale memory checkpoint
				// or leave the sandbox partially resumed; retire the checkpoint and interrupt while keeping ownership.
				retire()
				m.interruptVolumeSandboxLocked(s, "post_commit_local_activate_failed: "+err.Error(), err)
				return Woke{}, err
			}
			switch {
			case errors.Is(err, ErrRanPausedAgain):
				// It ran while already bound to the proxy, so its checkpoint is behind it: keep the slot binding and
				// nftables rules active while warm so the next resume remains fail-closed.
				retire()
				s.idle.state = StateWarm
				setOOM(s.clone, oomWarm)
				m.pauseDisk(s)
				m.syncMovable(s)
				m.watchVM(s)
				return Woke{}, err
			case errors.Is(err, ErrRunsUnconnected):
				retire()
				log.Printf("sandbox %s: woken, but %v", s.id, err)
			case errors.Is(err, ErrWakeUncertain):
				// Its resume failed and its VMM would not stop: fence egress strictly and detach the proxy slot
				// binding so the lingering VM can neither bypass the proxy nor trigger secret injection.
				m.fenceUncertainWakeSecretProxyLocked(s)
				s.idle.wakePending = dir
				s.idle.state = StateActive
				m.watchVM(s)
				log.Printf("error: sandbox %s: %v; its checkpoint stays, and it is rolled back when the VMM ends", s.id, err)
				return Woke{}, err
			default:
				// Nothing shows the VM ran (its resume failed and its VMM is gone): the checkpoint is its state again.
				_ = os.Rename(aside, rec)
				_ = syncDir(dir)
				abort()
				m.noteRollback(s, dir, causeWake)
				return Woke{}, err
			}
		} else {
			activated = true
		}
		steps["activate"] = time.Since(tAct)
		if am, ok := s.clone.(activateMuxTimingSource); ok {
			if d := am.ActivateMuxDur(); d > 0 {
				steps["act_mux"] = d
			}
		}
		s.idle.watching = false // the guest's idle stream ended with the VM; watch again
		if activated {
			// Overlap checkpoint metadata retirement (host XFS rename + syncDir) with the guest clock RPC over the
			// already-open data-plane mux; neither touches sandbox state guarded by s.mu.
			var retireDur, clockDur time.Duration
			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				tr := time.Now()
				retire()
				retireDur = time.Since(tr)
			}()
			tc := time.Now()
			m.setGuestClock(ctx, s)
			clockDur = time.Since(tc)
			wg.Wait()
			steps["retire"] = retireDur
			steps["clock"] = clockDur
			m.ensurePendingCALocked(ctx, s)
		} else {
			tc := time.Now()
			m.setGuestClock(ctx, s)
			steps["clock"] = time.Since(tc)
		}
		if hasVols {
			vc, ok := s.clone.(volumeClone)
			if !ok {
				m.interruptVolumeSandboxLocked(s, "local_wake_clone_missing_volume_controller", nil)
				return Woke{}, errors.New("clone does not support microvm volume thaw")
			}
			if terr := ThawSandboxVolumes(ctx, m.volumes, s.id, vc); terr != nil {
				m.interruptVolumeSandboxLocked(s, "post_local_wake_thaw_failed: "+terr.Error(), terr)
				return Woke{}, fmt.Errorf("post-resume volume thaw failed: %w", terr)
			}
			s.volumes = m.volumes.CheckpointMetaForSandbox(s.id)
		}
		m.watchVM(s)
		if endUploadThrottle != nil {
			prev := s.setWakeThrottleLocked(endUploadThrottle, wakeThrottleWindowFor(s))
			handedUploadThrottle = true
			if prev != nil {
				prev()
			}
		}
	default:
		return Woke{}, nil
	}
	took := time.Since(t0)
	m.note(s, from, why, took)
	m.wakes.Add(1)
	s.idle.state = StateActive
	s.idle.warmSince = time.Time{}
	s.warmSinceUnix.Store(0)
	s.pausedCheckpointed = false
	s.idle.wakeRetry, s.idle.wakeBackoff = time.Time{}, 0 // a timer wake that failed before waits no longer
	s.idle.reclaimRetry, s.idle.reclaimBackoff = time.Time{}, 0
	s.idle.guestIdle = false
	s.idle.shortTimers = false
	s.idle.nextTimer = time.Time{}
	setOOM(s.clone, oomActive)
	m.syncMovable(s)
	m.watch(s)
	m.ranAgain(s)
	if s.orphanTerms {
		s.orphanTerms = false
		m.gmu.Lock()
		fs := append([]func(string){}, m.orphans...)
		m.gmu.Unlock()
		for _, f := range fs {
			go f(s.id)
		}
	}
	return Woke{From: from, Took: took, Steps: steps}, nil
}

// dropReady ends one ready clone, giving its place and its slot back; false when there is none.
func (m *Manager) dropReady() bool { return m.dropReadyFor(start{kind: startWake}) }

// dropReadyFor ends one ready clone the start may end (forEachDroppableReadyLocked: prefers other templates/teams
// first, and only drops a spare clone beyond 1 from the team and template a startReady create is about to pop); false
// when there is none.
func (m *Manager) dropReadyFor(s start) bool {
	own := teamTemplate{team: s.team, template: s.t}
	m.mu.Lock()
	protected := own
	if s.kind == startReady && len(m.teamReady[own]) == 0 && s.team != "" && m.canClaimPublicReadyLocked(s.t) {
		protected = teamTemplate{team: "", template: s.t}
	}
	var c Clone
	var droppedTemplate string
	for t, list := range m.ready {
		if n := len(list); n > 0 && !(s.kind == startReady && t == s.t) {
			c = list[n-1]
			m.ready[t] = list[:n-1]
			droppedTemplate = t
			break
		}
	}
	// Evict shared unclaimed public ready clones (team == "") first before displacing any team's own ready clone.
	// When startReady is claiming from public stock (protected), still evict spare public clones (> 1) before touching
	// any team's own ready clones (matching forEachDroppableReadyLocked).
	if c == nil {
		for k, list := range m.teamReady {
			if k.team != "" {
				continue
			}
			n := len(list)
			if s.kind == startReady && k == protected {
				if n <= 1 {
					continue
				}
			}
			if n > 0 {
				c = list[n-1]
				if n == 1 {
					delete(m.teamReady, k)
				} else {
					m.teamReady[k] = list[:n-1]
				}
				droppedTemplate = k.template
				break
			}
		}
	}
	if c == nil {
		for k, list := range m.teamReady {
			if k.team == "" || (s.kind == startReady && k == protected) {
				continue
			}
			if n := len(list); n > 0 {
				c = list[n-1]
				if n == 1 {
					delete(m.teamReady, k)
				} else {
					m.teamReady[k] = list[:n-1]
				}
				droppedTemplate = k.template
				break
			}
		}
	}
	// If no other template's ready clone exists, a startReady create may still drop a spare clone (> 1) of its own
	// template so burst pools never self-starve with ErrDiskFull.
	if c == nil && s.kind == startReady {
		if list := m.ready[s.t]; len(list) > 1 {
			n := len(list)
			c = list[n-1]
			m.ready[s.t] = list[:n-1]
			droppedTemplate = s.t
		} else if list := m.teamReady[protected]; len(list) > 1 {
			n := len(list)
			c = list[n-1]
			m.teamReady[protected] = list[:n-1]
			droppedTemplate = protected.template
		}
	}
	if c == nil {
		m.mu.Unlock()
		return false
	}
	// Room on its way while it is destroyed: a create meanwhile waits for it rather than being refused.
	v := m.beginDropLocked(c, droppedTemplate)
	m.mu.Unlock()
	_ = c.Destroy() // returns its slot and exits VMM before capacity and budget are returned
	m.mu.Lock()
	rel := m.uncountDropLocked(v)
	m.mu.Unlock()
	m.releaseBudget(rel)
	m.mu.Lock()
	m.endDropLocked(v)
	m.mu.Unlock()
	return true
}

// The guest can see an expired timer before the host connects on wake. Let it
// wait for the wake clock RPC. Old guests and agents that fail to answer can
// still be paused. Never wait for a stalled connection beyond the small budget.
func prepareCommandPause(ctx context.Context, c Clone) {
	dp, ok := c.(DataPlane)
	if !ok {
		return
	}
	if a, ok := c.(agentTracker); ok && !a.HadAgent() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	mc, err := dp.Mux(ctx)
	if err != nil || mc == nil || !mc.HasFeature("exec.pause") {
		return
	}
	st, err := mc.OpenContext(ctx, "sys.info", map[string]any{"pauseDeadlines": true}, nil, false)
	if err == nil {
		defer st.Abort()
		_, _ = st.Result(ctx)
	}
}

// An idle VM can be paused by its owner while it is already asleep. Its
// checkpoint carries the owner's pause time across a move to another host.
func (m *Manager) commandPause(s *sandbox) time.Duration {
	if at := pausedAtOf(s); !at.IsZero() {
		return max(0, m.clock().Sub(at))
	}
	return 0
}

// setGuestClock sets a sandbox's guest clock to the host's (syncGuestClock) after a wake: from local it resumes where
// the checkpoint left it, behind real time by as long as the sandbox was local.
func (m *Manager) setGuestClock(ctx context.Context, s *sandbox) {
	m.syncGuestClockOK(ctx, s.clone, s.id, m.commandPause(s))
}

// syncGuestClock sets a running clone's wall clock to the host's, through its data-plane agent (sys.time), before the
// clone is handed to a caller. Every VM restored from a snapshot wakes with the snapshot's wall clock: a clone of a
// template's image reads the time its golden was taken (2,052 s behind on production, issue 1103), since the VMM's
// realtime restore moves kvm-clock while the guest keeps time with its TSC. A clone that was paused in memory keeps
// time and takes resumeGuestClock instead, which never moves a correct clock. The monotonic clocks never move. A
// clone without a data plane is left alone: its commands go to the control agent, which sets the clock from the stamp
// each one carries. A failure is logged, never fatal. Returns the call's time.
func (m *Manager) syncGuestClock(ctx context.Context, c Clone, id string) time.Duration {
	d, _ := m.syncGuestClockOK(ctx, c, id, 0)
	return d
}

// syncGuestClockOK is syncGuestClock that also reports whether the clock sync succeeded (or no DataPlane exists).
func (m *Manager) syncGuestClockOK(ctx context.Context, c Clone, id string, paused time.Duration) (time.Duration, bool) {
	dp, ok := c.(DataPlane)
	if !ok {
		return 0, true
	}
	t0 := time.Now()
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	mc, err := dp.Mux(cctx)
	if err == nil && mc != nil {
		_, err = mc.Unary(cctx, "sys.time", map[string]any{"unixNano": time.Now().UnixNano(), "pausedNs": paused.Nanoseconds()})
	}
	if err != nil && !errors.Is(err, ErrNoDataPlane) {
		m.clockFailed.Add(1)
		log.Printf("sandbox %s: guest clock: %v", id, err)
		return time.Since(t0), false
	}
	return time.Since(t0), err == nil
}

// clockBehindToStep is how far behind the host's a resumed guest's clock must read before a resume steps it.
const clockBehindToStep = 500 * time.Millisecond

// resumeGuestClock is syncGuestClock for a VM paused in memory, which kept time while it was paused: it reads the
// guest's clock first (sys.info) and steps it forward only when it reads more than clockBehindToStep behind the host's
// (a sandbox created before hosts set clocks, or a clock that drifted). A clock that reads right, or ahead, is never
// sent a stamp, so a stamp that reaches the guest late (its agent busy past the host's timeout) can never move a
// correct clock back (issue 1149). The guest's reading is compared with the host's time when the call was sent, so an
// agent that answers late makes the clock look ahead, never behind. Costs one round trip, two when it steps.
func (m *Manager) resumeGuestClock(ctx context.Context, c Clone, id string, paused time.Duration) time.Duration {
	dp, ok := c.(DataPlane)
	if !ok {
		return 0
	}
	t0 := time.Now()
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	mc, err := dp.Mux(cctx)
	if err == nil && mc != nil {
		err = stepIfBehind(cctx, mc, paused)
	}
	if err != nil && !errors.Is(err, ErrNoDataPlane) {
		m.clockFailed.Add(1)
		log.Printf("sandbox %s: guest clock after a resume: %v", id, err)
	}
	return time.Since(t0)
}

// frozenClockTolerance is how far a frozen clone's wall clock may read from the host's once its claim set it, and
// frozenClockReadMax is the longest round trip a read back may take to count: together they bound the error at 500 ms.
const (
	frozenClockTolerance = 300 * time.Millisecond
	frozenClockReadMax   = 200 * time.Millisecond
)

// setFrozenGuestClock sets the wall clock of a clone whose clock stood still in the ready pool (engine VMM patch 0010),
// which reads behind by its wait there, then reads it back: the claim hands the clone out only when the guest's reading
// falls within frozenClockTolerance of the host's time during that read. A stamp that reached the guest late fails the
// read back, and the claim tries once more. Reports whether the clock was set and checked.
func (m *Manager) setFrozenGuestClock(ctx context.Context, c Clone, id string) (time.Duration, bool) {
	dp, ok := c.(DataPlane)
	if !ok {
		return 0, true
	}
	t0 := time.Now()
	for attempt := 0; attempt < 2; attempt++ {
		cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		mc, err := dp.Mux(cctx)
		if err == nil && mc != nil {
			err = stampAndCheckClock(cctx, mc)
		}
		cancel()
		if err == nil || errors.Is(err, ErrNoDataPlane) {
			return time.Since(t0), true
		}
		m.clockFailed.Add(1)
		log.Printf("sandbox %s: guest clock after its wait in the ready pool: %v", id, err)
	}
	return time.Since(t0), false
}

// stampAndCheckClock sends the guest the host's time, then reads the guest's clock: it passes when the read answers
// within frozenClockReadMax and reads within frozenClockTolerance of the host's time between its send and its answer
// (at most 500 ms off). A slow read, a guest that reports no clock, or one that reads off fails, and the claim retries.
func stampAndCheckClock(ctx context.Context, mc *guestmux.Client) error {
	if _, err := mc.Unary(ctx, "sys.time", map[string]any{"unixNano": time.Now().UnixNano()}); err != nil {
		return err
	}
	sent := time.Now()
	info, err := mc.Unary(ctx, "sys.info", map[string]any{})
	if err != nil {
		return err
	}
	answered := time.Now()
	if took := answered.Sub(sent); took > frozenClockReadMax {
		return fmt.Errorf("the guest took %v to read its clock", took)
	}
	g, ok := info["unixNano"].(float64)
	if !ok || g <= 0 {
		return errors.New("the guest reports no clock")
	}
	guest := time.Unix(0, int64(g))
	if guest.Before(sent.Add(-frozenClockTolerance)) || guest.After(answered.Add(frozenClockTolerance)) {
		return fmt.Errorf("the guest's clock reads %v against the host's %v after the stamp", guest.UTC(), sent.UTC())
	}
	return nil
}

// stepIfBehind reads the guest's clock and sends it the host's time only when it reads more than clockBehindToStep
// behind. An agent whose sys.info reports no clock is left as it is. An agent that took longer than clockBehindToStep
// to answer is busy: a stamp could reach it late, so its clock is left for the next resume.
func stepIfBehind(ctx context.Context, mc *guestmux.Client, paused time.Duration) error {
	sent := time.Now()
	info, err := mc.Unary(ctx, "sys.info", map[string]any{"pausedNs": paused.Nanoseconds()})
	if err != nil {
		return err
	}
	took := time.Since(sent)
	g, ok := info["unixNano"].(float64)
	if !ok || g <= 0 || took > clockBehindToStep {
		return nil
	}
	if sent.Sub(time.Unix(0, int64(g))) <= clockBehindToStep {
		return nil
	}
	sctx, cancel := context.WithTimeout(ctx, clockBehindToStep)
	defer cancel()
	_, err = mc.Unary(sctx, "sys.time", map[string]any{"unixNano": time.Now().UnixNano()})
	return err
}

func (m *Manager) note(s *sandbox, from, why string, took time.Duration) {
	log.Printf("sandbox %s: woke from %s on %s in %.1f ms", s.id, from, why, float64(took.Microseconds())/1000)
}

// SetIdle sets how long a sandbox stays active after its last call (0: never idles).
func (m *Manager) SetIdle(o Owner, id string, d time.Duration) error {
	s, err := m.get(o, id)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.idle.idleAfter = d
	m.saveRecord(s)
	return nil
}

// Awake holds a sandbox active for d (0 releases the hold). A warm or local sandbox is woken first.
func (m *Manager) Awake(ctx context.Context, o Owner, id string, d time.Duration) (time.Time, error) {
	if d <= 0 {
		// Releasing a hold needs no VM: clear it where the sandbox is.
		s, err := m.get(o, id)
		if err != nil {
			return time.Time{}, err
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.gone {
			return time.Time{}, m.goneErr()
		}
		s.idle.awakeUntil = time.Time{}
		return time.Time{}, nil
	}
	done, _, err := m.Use(ctx, o, id)
	if err != nil {
		return time.Time{}, err
	}
	defer done()
	s, err := m.get(o, id)
	if err != nil {
		return time.Time{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.idle.awakeUntil = time.Time{}
	if d > 0 {
		s.idle.awakeUntil = m.clock().Add(d)
	}
	return s.idle.awakeUntil, nil
}

// stateOf is what the API reports; the caller holds s.mu.
func stateOf(s *sandbox) string {
	if s.interrupted {
		return StateInterrupted
	}
	if s.paused {
		return StatePaused
	}
	if s.idle.state == "" {
		return StateActive
	}
	return s.idle.state
}

// stateReasonOf says why a sandbox is in its state, in the owner's words (GET /sandboxes/{id}); the caller holds s.mu.
func stateReasonOf(s *sandbox, now time.Time) string {
	switch {
	case s.interrupted:
		if s.interruptedReason != "" {
			return "interrupted: " + s.interruptedReason
		}
		return "interrupted: host received a Spot interruption notice; recover with POST /v1/sandboxes/{id}/recover"
	case s.idle.wakePending != "":
		return "waking: its last wake did not finish; calls answer wake_pending until its VM ends"
	case s.paused && s.leasePaused:
		return "paused: the controller stopped renewing its lease; it resumes when the lease is back"
	case s.paused:
		return "paused through the API: only POST /resume wakes it"
	case s.idle.state == StateLocal:
		return "idle: its memory and disk are saved on the host; the next call wakes it"
	case s.idle.state == StateWarm:
		return "idle: its VM is paused in memory; the next call wakes it"
	case s.idle.idleAfter <= 0:
		return "running: it never idles (its idle time is 0)"
	case s.idle.inflight > 0:
		return fmt.Sprintf("running: %d call(s) in progress", s.idle.inflight)
	case now.Before(s.idle.awakeUntil):
		return "running: held awake until " + s.idle.awakeUntil.UTC().Format(time.RFC3339)
	case s.idle.shortTimers:
		return "running: a timer in the sandbox is due sooner than it could pause and wake for"
	case s.idle.silent != "":
		return "running: nothing reports it idle, so it stays active: " + s.idle.silent
	case !s.idle.guestIdle:
		return "running: the guest reports work in progress"
	}
	return "running: idle since its last call; it pauses once its idle time has passed"
}

// watch subscribes to the guest's idle reports once per VM; the caller holds s.mu.
func (m *Manager) watch(s *sandbox) {
	// A sandbox that never idles is watched too: the guest's reports carry its workload's next timer, which its record
	// keeps, so a sandbox a daemon restart moved to disk wakes at that timer instead of waiting for a call.
	if s.idle.watching {
		return
	}
	dp, ok := s.clone.(DataPlane)
	if !ok {
		return
	}
	if s.idle.watchStop != nil {
		s.idle.watchStop() // the guest replaces its watch with the new one
	}
	s.idle.watching = true
	s.idle.watchGen++
	gen := s.idle.watchGen
	ctx, cancel := context.WithCancel(context.Background())
	s.idle.watchStop = cancel
	go func() {
		defer cancel()
		mc, err := dp.Mux(ctx)
		if err != nil {
			m.unwatch(s, gen, "its data-plane agent did not answer ("+err.Error()+")")
			return
		}
		st, err := mc.Open("sys.idle", map[string]any{"floorMs": idleFloor.Milliseconds()}, nil, false)
		if err != nil {
			m.unwatch(s, gen, "its data-plane agent did not take the idle subscription ("+err.Error()+")")
			return
		}
		defer st.Abort()
		if _, err := st.Reply(ctx); err != nil {
			var e *guestmux.Error
			if errors.As(err, &e) && e.Code == "unknown_op" {
				// An agent without idle reports: the sandbox never goes idle by itself; asking again won't help.
				m.silence(s, gen, "its data-plane agent sends no idle reports (unknown_op: an older guest image)")
				return
			}
			m.unwatch(s, gen, "its data-plane agent refused the idle subscription ("+err.Error()+")")
			return
		}
		var line []byte
		for {
			c, err := st.Next(ctx)
			if err != nil {
				why := "its data-plane agent stopped sending idle reports"
				if err != io.EOF {
					log.Printf("sandbox %s: idle reports ended: %v", s.id, err)
					why += " (" + err.Error() + ")"
				}
				m.unwatch(s, gen, why)
				return
			}
			line = append(line, c.Data...)
			for {
				i := strings.IndexByte(string(line), '\n')
				if i < 0 {
					break
				}
				m.idleEvent(s, gen, line[:i])
				line = line[i+1:]
			}
		}
	}()
}

// unwatch ends one subscription, saying why nothing reports the guest now; a newer one (after a wake) is left alone.
func (m *Manager) unwatch(s *sandbox, gen int, why string) {
	s.mu.Lock()
	if s.idle.watchGen == gen {
		s.idle.watching = false
		s.idle.guestIdle = false
		s.idle.silent = why
	}
	s.mu.Unlock()
}

// silence records why subscription gen will never report, while it stays the sandbox's subscription.
func (m *Manager) silence(s *sandbox, gen int, why string) {
	s.mu.Lock()
	if s.idle.watchGen == gen {
		s.idle.guestIdle = false
		s.idle.silent = why
	}
	s.mu.Unlock()
}

// idleEvent applies one sys.idle report of subscription gen; a report of an older subscription is ignored.
func (m *Manager) idleEvent(s *sandbox, gen int, b []byte) {
	var ev struct {
		Type              string `json:"type"`
		NextTimerIn       *int64 `json:"nextTimerIn"`
		NextTimerUnixNano *int64 `json:"nextTimerUnixNano"`
		ShortTimers       bool   `json:"shortTimers"`
	}
	if json.Unmarshal(b, &ev) != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if gen != s.idle.watchGen {
		return
	}
	s.idle.silent = ""
	switch ev.Type {
	case "idle":
		s.idle.guestIdle = true
		s.idle.shortTimers = ev.ShortTimers
		s.idle.nextTimer = time.Time{}
		// The timer is placed on the host's clock from its distance (nextTimerIn): the guest's own clock may lag.
		switch {
		case ev.NextTimerIn != nil:
			s.idle.nextTimer = m.clock().Add(time.Duration(*ev.NextTimerIn))
		case ev.NextTimerUnixNano != nil:
			s.idle.nextTimer = time.Unix(0, *ev.NextTimerUnixNano)
		}
		if !s.idle.nextTimer.IsZero() {
			log.Printf("sandbox %s: guest idle, next workload timer in %s, shorter ones %v", s.id, s.idle.nextTimer.Sub(m.clock()).Round(time.Millisecond), ev.ShortTimers)
		} else {
			log.Printf("sandbox %s: guest idle, no workload timer, shorter ones %v", s.id, ev.ShortTimers)
		}
	case "active":
		s.idle.guestIdle = false
		s.idle.reclaimRetry, s.idle.reclaimBackoff = time.Time{}, 0
		log.Printf("sandbox %s: guest active", s.id)
	}
}

// Wake estimates: how long before a workload timer the host starts resuming or waking, so the timer fires on time.
const (
	resumeLead = 50 * time.Millisecond
	wakeLead   = 500 * time.Millisecond
)

// idleLoop applies the always-on policy every tick.
func (m *Manager) idleLoop(ctx context.Context, tick time.Duration) {
	m.idleTickEvery.Store(int64(tick))
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.o.Pressure:
			// The kernel reports memory pressure: free memory now, before it would kill anything. The relief runs
			// beside the loop, one at a time and never beside a move of the ticks' (idleWork.moving), so its moves
			// never hold back the next tick's timer wakes and never free more than the pressure asks.
			if m.relieving.CompareAndSwap(false, true) {
				go func() {
					defer m.relieving.Store(false)
					m.idleWork.moving.Lock()
					defer m.idleWork.moving.Unlock()
					m.relieve(ctx)
				}()
			}
		case <-t.C:
			m.idleTick(ctx)
		}
	}
}

// hasWarmHeadroom reports whether the host has comfortable memory and VM-slot headroom to keep paused/warm sandboxes
// resident in RAM up to LocalAfterHeadroom instead of demoting them to local NVMe at LocalAfter (30 s). Returns false
// when headroom extension is disabled or when no host memory measurement is configured (preserving deterministic
// LocalAfter behavior in unit tests without memory limits).
// warmMemoryPressure reports whether any configured host memory or capacity watermark is crossed so idle-warm
// sandboxes should spill to local NVMe (without uploading to S3) until headroom returns. Returns false when no
// memory or capacity bounds are configured.
func (m *Manager) warmMemoryPressure() bool {
	if m.o.MemCapMiB <= 0 && m.o.MemAvailableMiB == nil && m.o.Budget == nil {
		return false
	}
	m.mu.Lock()
	memUsed := m.memUsed + m.heldMem()
	count := m.count
	m.mu.Unlock()
	if m.o.MemCapMiB > 0 && memUsed >= m.o.MemCapMiB*60/100 {
		return true
	}
	if m.o.Max > 0 && count >= m.o.Max*70/100 {
		return true
	}
	if m.o.Budget != nil {
		bc := m.o.Budget.Cap()
		usedSbx := m.o.Budget.Used(capacity.ClassSandbox)
		usedCI := m.o.Budget.Used(capacity.ClassCI)
		totalMem := usedSbx.MemMiB + usedCI.MemMiB
		totalVCPUs := usedSbx.VCPUs + usedCI.VCPUs
		if bc.MemMiB > 0 && totalMem >= bc.MemMiB*60/100 {
			return true
		}
		if bc.VCPUs > 0 && totalVCPUs >= bc.VCPUs*70/100 {
			return true
		}
	}
	if m.o.MemAvailableMiB != nil {
		avail := m.o.MemAvailableMiB()
		floor := max(m.o.MemReserveMiB*2, 4096)
		if avail < floor {
			return true
		}
	}
	return false
}

func (m *Manager) hasWarmHeadroom() bool {
	if m.o.LocalAfter <= 0 || m.o.LocalAfterHeadroom <= m.o.LocalAfter {
		return false
	}
	if m.o.MemCapMiB <= 0 && m.o.MemAvailableMiB == nil && m.o.Budget == nil {
		return false
	}
	return !m.warmMemoryPressure()
}

// checkpointPausedLocked writes a durable checkpoint of an API-paused sandbox while keeping its paused VMM alive in
// RAM, then notifies the store so S3 durability runs at LocalAfter even when headroom keeps the sandbox warm in RAM.
// The caller holds s.mu.
func (m *Manager) checkpointPausedLocked(ctx context.Context, s *sandbox, now time.Time) error {
	err := m.writePausedCheckpointLocked(ctx, s, now)
	if err == nil {
		m.noteCheckpointed(s)
	}
	return err
}

// writePausedCheckpointLocked is checkpointPausedLocked without telling the store; the caller holds s.mu.
func (m *Manager) writePausedCheckpointLocked(ctx context.Context, s *sandbox, now time.Time) error {
	pc, ok := s.clone.(PausedCheckpointer)
	if !ok {
		return ErrNoDataPlane
	}
	rec, published := m.checkpointRecord(s, now)
	// The checkpoint and its flushes run with the sandbox's lock released (sandboxlock.go), as a move's do.
	err := unlockedIO(s, opCheckpointPaused, func() error { return pc.CheckpointPaused(ctx, rec) })
	published(err == nil)
	if err == nil {
		s.checkpointed.Store(true)
		s.pausedCheckpointed = true
	}
	return err
}

// idleOrder is every live sandbox, oldest-warm first (running ones last, by ID): crossing the headroom watermark
// demotes the oldest paused boxes first, until headroom is restored.
func (m *Manager) idleOrder() []*sandbox {
	m.mu.Lock()
	all := make([]*sandbox, 0, len(m.live))
	for _, s := range m.live {
		all = append(all, s)
	}
	m.mu.Unlock()
	sort.Slice(all, func(i, j int) bool {
		wi, wj := all[i].warmSinceUnix.Load(), all[j].warmSinceUnix.Load()
		if wi == 0 && wj == 0 {
			return all[i].id < all[j].id
		}
		if wi == 0 {
			return false
		}
		if wj == 0 {
			return true
		}
		if wi != wj {
			return wi < wj
		}
		return all[i].id < all[j].id
	})
	return all
}

// safeStep is step with a panic logged instead of ending the daemon.
func (m *Manager) safeStep(ctx context.Context, s *sandbox, now time.Time, low bool, localAfter time.Duration) (act idleAction) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("sandbox %s: idle step: %v", s.id, r)
			act = idleNone
		}
	}()
	return m.step(ctx, s, now, low, localAfter)
}

// warmReclaimArgs is what a warm pause asks of the guest: sync, then hand back the free 2 MiB blocks it already has
// (free-page reporting at the kernel's order 9). Its page cache, dentries and inodes stay, and its memory is not
// compacted: dropping them made the first call after every idle period re-read the app's working set from disk
// (design audit #2, Dec 15 2026; #1948 measured 321 ms on one path), while a warm sandbox's RAM is held anyway. A
// host short of memory moves warm sandboxes to local disk, which frees all of it.
var warmReclaimArgs = map[string]any{"dropCaches": "none", "compact": false, "reportOrder": 9, "pauseDeadlines": true}

// reclaimTimeout bounds how long idlePause waits for the guest's sys.reclaim RPC before aborting this tick's pause.
const reclaimTimeout = 2 * time.Second

// reclaimVia asks the guest of sandbox id to give back what it does not use before a warm pause (sys.reclaim with
// warmReclaimArgs). It fails closed on timeouts, cancellations, and transport/connection errors so idlePause aborts
// instead of freezing single-threaded blink-guest mid-syscall (issue #2008). Only a sandbox without a data plane
// (ErrNoDataPlane / nil mux) or a guest-originated error reply (e.g. unknown_op from an older agent, proving the guest
// answered from its event loop) proceeds to pause. It needs no lock: the data plane's mux serves calls side by side.
func (m *Manager) reclaimVia(ctx context.Context, id string, dp DataPlane) error {
	rctx, cancel := context.WithTimeout(ctx, reclaimTimeout)
	defer cancel()
	mc, err := dp.Mux(rctx)
	if err != nil {
		if errors.Is(err, ErrNoDataPlane) {
			return nil
		}
		return err
	}
	if mc == nil {
		return nil
	}
	// Use OpenContext so rctx bounds any in-progress reconnect wait as well as the RPC reply.
	st, err := mc.OpenContext(rctx, "sys.reclaim", warmReclaimArgs, nil, false)
	if err != nil {
		return err
	}
	defer st.Abort()
	res, err := st.Result(rctx)
	if err == nil {
		log.Printf("sandbox %s: reclaimed before warm: %v", id, res)
		return nil
	}
	var ge *guestmux.Error
	if rctx.Err() == nil && mc.Err() == nil && errors.As(err, &ge) &&
		ge.Code != "timeout" && ge.Code != "connection_lost" && ge.Code != "cancelled" {
		return nil
	}
	return err
}

// nearVMLimit reports that the VMs this manager holds (running, warm and ready, but not local) are within 10% of
// the host's VM vCPU limit: on a nested host, paused VMs count toward it, so warm sandboxes then go local at once.
func (m *Manager) nearVMLimit() bool {
	if m.o.VMVCPULimit <= 0 {
		return false
	}
	m.mu.Lock()
	all := make([]*sandbox, 0, len(m.live))
	for _, s := range m.live {
		all = append(all, s)
	}
	n := 0
	m.forEachReadyLocked(func(t string, count int) {
		n += count * m.sizeOf(t).VCPUs
	})
	m.forEachFillingLocked(func(t string, count int) {
		n += count * m.sizeOf(t).VCPUs
	})
	if m.o.Budget != nil {
		n += m.o.Budget.Used(capacity.ClassCI).VCPUs
	}
	m.mu.Unlock()
	for _, s := range all {
		// A sandbox whose lock is held (a call, or a resume waiting for memory) is counted as in memory, without
		// waiting for it.
		if !s.mu.TryLock() {
			n += m.sizeOf(s.template).VCPUs
			continue
		}
		if s.idle.state != StateLocal {
			n += m.sizeOf(s.template).VCPUs
		}
		s.mu.Unlock()
	}
	return n*10 >= m.o.VMVCPULimit*9
}

// RunningCheckpointer is a clone that can write its state while it keeps running. With the sandbox's record, the
// checkpoint is one of record (its record retired, since the VM runs past it): the newest whole state a restart or a
// VM's death goes back to. It returns an error when the checkpoint could not be kept as one of record.
type RunningCheckpointer interface {
	CheckpointRunning(ctx context.Context, record []byte) error
}

// runningPromoter is a clone whose newest checkpoint of record may be one it wrote while running: once its VM has
// ended, PromoteRunning makes that checkpoint the one it holds, superseding the one it woke from.
type runningPromoter interface {
	PromoteRunning() error
}

// Checkpoint writes an active sandbox's state to the host's disk while it keeps running. Calls in flight carry on
// across the snapshot's vsock reset.
func (m *Manager) Checkpoint(ctx context.Context, o Owner, id string) (time.Duration, error) {
	s, err := m.get(o, id)
	if err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gone {
		return 0, m.goneErr()
	}
	if s.idle.wakePending != "" {
		return 0, ErrWakePending
	}
	if s.interrupted {
		return 0, ErrInterrupted
	}
	if s.paused || (s.idle.state != StateActive && s.idle.state != "") {
		return 0, ErrPaused
	}
	if m.sandboxHasVolumesLocked(s) {
		return 0, fmt.Errorf("%w: running checkpoints are unsupported for volume-backed sandboxes", ErrVolumeOperationUnsupported)
	}
	c, ok := s.clone.(RunningCheckpointer)
	if !ok {
		return 0, ErrNoDataPlane
	}
	t0 := time.Now()
	now := m.clock()
	// The generation and checkpoint revision never go back, even when the checkpoint fails: one that fails late (its
	// agent did not reconnect) is durable already, and the next must never share its generation or revision (issue 495).
	s.gen, s.checkpointN = m.nextGen(s), now.UnixNano()
	prevAt := s.lastCheckpointAt
	s.checkpointRev++
	s.lastCheckpointAttempt = now
	s.lastCheckpointAt = now
	if err = c.CheckpointRunning(ctx, recordOf(s)); err == nil {
		m.noteCheckpointed(s)
		s.checkpointed.Store(true)
	} else {
		s.lastCheckpointAt = prevAt
	}
	return time.Since(t0), err
}

// ErrWakeUncertain: a woken VM's resume failed and its VMM could not be stopped, so whether it ran is not known; the
// sandbox keeps its checkpoint, rolled back when the VMM ends (watchVM) or at the next start (Recover).
var ErrWakeUncertain = errors.New("the woken VM's resume failed and its VMM could not be stopped")

// ErrWakePending answers calls on a sandbox whose wake is left pending (ErrWakeUncertain) until its VMM ends or the
// host restarts: whether it ran is not known, so neither its VM nor its checkpoint serves a call.
var ErrWakePending = errors.New("wake_pending: this sandbox's last wake did not finish; try again shortly")

// killWait is how long a failed resume waits for its killed VMM's exit (afterResumeError).
var killWait = 5 * time.Second

// afterResumeError says what a failed resume of a VM loaded paused means. Nothing shows the VM ran (its agent never
// answered), so the VMM is killed: once its exit is seen, the plain cause (the wake puts its record back); when it is
// not, ErrWakeUncertain (the record stays aside for watchVM or a restart). Never "it ran".
func afterResumeError(cause error, exited <-chan struct{}, kill func() error) error {
	if exited == nil {
		return fmt.Errorf("%w: %w", ErrWakeUncertain, cause)
	}
	select {
	case <-exited:
		return cause
	default:
	}
	_ = kill()
	select {
	case <-exited:
		return cause
	case <-time.After(killWait):
		return fmt.Errorf("%w: %w", ErrWakeUncertain, cause)
	}
}

// noteRollback records, in the sandbox's events and its record, that a wake was undone and it is back at its
// checkpoint; the caller holds s.mu and the sandbox is local.
func (m *Manager) noteRollback(s *sandbox, dir, cause string) {
	at := checkpointTime(dir)
	s.addEvent(rollbackEvent(at, m.clock(), cause))
	m.saveRecord(s)
	m.gmu.Lock()
	hooks := append([]func(string, time.Time){}, m.rolled...)
	m.gmu.Unlock()
	for _, f := range hooks {
		f(s.id, at)
	}
}

// Why a sandbox went back to its checkpoint, the start of its rolled_back event.
const (
	causeWake        = "A wake did not finish"
	causeVMEnded     = "Its VM ended"
	causeStop        = "The host's daemon stopped before the sandbox could move to local"
	causeDaemonEnded = "Its VM ended with the host's daemon"
	causeStopWake    = "The host's daemon stopped during a wake"
)

// rollbackEvent is the event a sandbox gets when it goes back to its checkpoint of at, losing what ran after it.
func rollbackEvent(at, now time.Time, cause string) Event {
	return Event{At: now.UTC(), Type: "rolled_back", Message: fmt.Sprintf("%s: the sandbox is back at its checkpoint "+
		"of %s, and anything it did after that is lost.", cause, at.UTC().Format(time.RFC3339))}
}

// rollbackToCheckpoint puts a sandbox whose VM ended back at its checkpoint (one it woke from, or a pending wake's):
// the loaded VM's slot and memory are released, its record comes back beside the checkpoint with a rolled_back event,
// and the sandbox is local again; the caller holds s.mu.
func (m *Manager) rollbackToCheckpoint(s *sandbox, cause, why string) {
	s.idle.wakePending = ""
	if m.sandboxHasVolumesLocked(s) {
		// Volume-backed sandboxes must never roll back to an older memory checkpoint against live EBS blocks.
		m.interruptVolumeSandboxLocked(s, cause+": "+why, nil)
		log.Printf("sandbox %s: %s; marked interrupted instead of rolling back volume-backed memory", s.id, why)
		return
	}
	// The newest checkpoint of record may be one its owner wrote while the VM ran: it becomes the one it holds.
	if p, ok := s.clone.(runningPromoter); ok {
		if err := p.PromoteRunning(); err != nil {
			log.Printf("error: sandbox %s: its newest checkpoint could not take its place: %v; a restart handles it", s.id, err)
		}
	}
	dir := checkpointDirOf(s)
	// Unbind strictly before AbortWake destroys the VM and releases its slot, and force CA re-install on the next wake
	// because the rolled-back checkpoint may predate the ephemeral CA write.
	s.vmEpoch++
	s.caInstalled = false
	m.unbindSecretProxy(s.id)
	if a, ok := s.clone.(wakeAborter); ok {
		a.AbortWake()
	}
	s.idle.state = StateLocal
	// Its room is kept before its VM's is given back, so no create woken by the release takes it.
	m.mu.Lock()
	m.holdLocalLocked(s)
	m.mu.Unlock()
	m.dropVM(s)
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		// A move set the checkpoint aside (<dir>.old) and could not put it back (both renames failed): it goes back
		// now, as a restart's finishMoves would put it back.
		if r, ok := readAnyRecord(dir + ".old"); ok && r.ID == s.id && os.Rename(dir+".old", dir) == nil {
			_ = syncDir(filepath.Dir(dir))
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, recordName)); err != nil {
		put := false
		for _, aside := range []string{wakingName, retiredName} {
			if os.Rename(filepath.Join(dir, aside), filepath.Join(dir, recordName)) == nil {
				put = true
				break
			}
		}
		if !put {
			// Left as it is: a restart finds it, and rolls it back or quarantines it.
			log.Printf("error: sandbox %s: %s, and its record could not be put back; a restart handles it", s.id, why)
			return
		}
		_ = syncDir(dir)
	}
	_ = os.Remove(filepath.Join(dir, wakeName))
	_ = syncDir(dir)
	if rec, err := readRecord(dir); err == nil {
		s.gen, s.checkpointN = rec.Gen, rec.CheckpointN // what it is back at
	}
	m.noteRollback(s, dir, cause)
	log.Printf("sandbox %s: %s; it is local again at its checkpoint", s.id, why)
}

// Activate and Resume errors that say the VM ran, so its checkpoint is behind it.
var (
	// ErrRanPausedAgain: the VM ran, its agent did not answer, and it is paused again; its next resume reconnects.
	ErrRanPausedAgain = errors.New("the VM ran but its agent did not answer; it is paused again")
	// ErrRunsUnconnected: the VM runs, its agent did not answer, and it could not be paused again.
	ErrRunsUnconnected = errors.New("the VM runs but its agent did not answer, and it could not be paused")
)

// exitWait is how long a failed resume waits to see its VMM's exit: the process is reaped by another goroutine, so
// its exit shows a moment after the API call that found it dead.
var exitWait = time.Second

// afterRunError says what a failed resume or agent connection means for a VM that may have run:
//   - its VMM is gone (seen within exitWait, before or after a pause is tried): the plain cause, so a wake puts its
//     record back and the sandbox is local again, as when the daemon stops during a wake;
//   - it is paused again: ErrRanPausedAgain (warm, its checkpoint retired);
//   - it cannot be paused and its VMM lives: ErrRunsUnconnected (active).
func afterRunError(cause error, exited <-chan struct{}, pause func() error) error {
	gone := func() bool {
		select {
		case <-exited:
			return true
		case <-time.After(exitWait):
			return false
		}
	}
	if exited != nil && gone() {
		return cause
	}
	if err := pause(); err != nil {
		if exited != nil && gone() {
			return cause
		}
		return fmt.Errorf("%w: %v (pause: %v)", ErrRunsUnconnected, cause, err)
	}
	return fmt.Errorf("%w: %v", ErrRanPausedAgain, cause)
}

// recordName is the file in a local sandbox's checkpoint directory that says whose it is, so a daemon that
// restarts can serve it again (Recover).
const recordName = "sandbox.json"

// Files beside a checkpoint that tell a restart what it is (Recover).
const (
	// wakingName is the record moved aside while a wake runs its VM: the VM decides (rolled back when it is gone).
	wakingName = recordName + ".waking"
	// retiredName is the record of a checkpoint a VM ran past (it woke from it, or wrote it while running): still the
	// sandbox's newest whole state until a newer one supersedes it, which a VM's death or a restart goes back to.
	retiredName = recordName + ".retired"
	// wakeName names a waking VM's process, so a restart can tell whether it outlived the daemon (vmmState).
	wakeName = "wake.json"
)

// ranOnThisVMM says a local wake's outcome leaves its sandbox's VM run by this daemon's VMM: a wake that ran, even
// one that then failed to connect or to stop, but not one rolled back with its VMM gone.
func ranOnThisVMM(err error) bool {
	return err == nil || errors.Is(err, ErrRanPausedAgain) || errors.Is(err, ErrRunsUnconnected) || errors.Is(err, ErrWakeUncertain)
}

type localRecord struct {
	ID             string    `json:"id"`
	Team           string    `json:"team"`
	Session        string    `json:"session"`
	CreatedByToken string    `json:"createdByToken,omitempty"`
	ForkedFrom     string    `json:"forkedFrom,omitempty"`
	Template       string    `json:"template"`
	ImageDiskMiB   int       `json:"imageDiskMiB,omitempty"`
	CheckpointBase string    `json:"checkpointBase,omitempty"`
	CheckpointVMM  string    `json:"checkpointVMM,omitempty"`
	Created        time.Time `json:"created"`
	Expires        time.Time `json:"expires,omitempty"`
	IdleAfter      int64     `json:"idleAfterMs"`
	Paused         bool      `json:"paused"`
	// PausedAt is when its owner paused it (the paused retention counts from it, issue 1132).
	PausedAt   time.Time `json:"pausedAt,omitempty"`
	NextTimerN int64     `json:"nextTimerUnixNano,omitempty"`
	Events     []Event   `json:"events,omitempty"`
	// Gen counts the sandbox's moves to local, and CheckpointN is when this one was written (Unix ns): what the
	// checkpoint says about itself decides which of two is newer, never a file's time.
	Gen         int64 `json:"gen,omitempty"`
	CheckpointN int64 `json:"checkpointUnixNano,omitempty"`
	// Epoch is the sandbox's fence number: it only grows, with each wake on another host (store.go, issue 70).
	Epoch int64 `json:"epoch,omitempty"`
	// Periodic checkpoint and recovery metadata (issue 118), persisted across restarts and cross-host recovery.
	CheckpointSeconds *int  `json:"checkpointSeconds,omitempty"`
	AutoRecover       bool  `json:"autoRecover,omitempty"`
	LastCheckpointN   int64 `json:"lastCheckpointUnixNano,omitempty"`
	CheckpointRev     int64 `json:"checkpointRev,omitempty"`
	// LifeRev is the sandbox's lifecycle revision when the record was written: a restore starts above it, so a host
	// whose clock stepped back across a restart still orders its next changes after the ones before.
	LifeRev           int64  `json:"lifeRev,omitempty"`
	Interrupted       bool   `json:"interrupted,omitempty"`
	InterruptedAtN    int64  `json:"interruptedAtUnixNano,omitempty"`
	InterruptedReason string `json:"interruptedReason,omitempty"`
	// SecretPolicyRequired enforces fail-closed activation across restarts and cross-host recovery (issue 118).
	SecretPolicyRequired bool `json:"secretPolicyRequired,omitempty"`
	// Workdir and PauseOnTimeout are the create's workdir and onTimeout "pause".
	Workdir        string `json:"workdir,omitempty"`
	PauseOnTimeout bool   `json:"pauseOnTimeout,omitempty"`
	// TTLSeconds is the length of its latest lifetime, which a resume of a pause-on-timeout sandbox gives it again.
	TTLSeconds int64 `json:"ttlSeconds,omitempty"`
	// Env is the sandbox's default environment without the values that came from `secrets` (those stay in RAM).
	Env map[string]string `json:"env,omitempty"`
	// HadSecrets is sandbox.hadSecrets: its memory may hold a value from `secrets`.
	HadSecrets bool `json:"hadSecrets,omitempty"`
	// NetNone and AllowVPC are the sandbox's network policy: no network at all, or the private ranges opened.
	NetNone  bool `json:"netNone,omitempty"`
	AllowVPC bool `json:"allowVpc,omitempty"`
	// AllowPublicTraffic mirrors sandbox.allowPublicTraffic across host restarts and cross-host recovery.
	AllowPublicTraffic bool `json:"allowPublicTraffic,omitempty"`
	// ExtendedWakeBoost mirrors sandbox.extendedWakeBoost across host restarts and cross-host recovery.
	ExtendedWakeBoost bool `json:"extendedWakeBoost,omitempty"`
	// IPRules are the sandbox's IP rules (issue 968).
	IPRules *IPRules `json:"ipRules,omitempty"`
	// VCPUs and MemMiB are the shape the sandbox's VM was made with: a checkpoint restores only into it
	// (checkpointShapeFits). Absent in records written before they were kept.
	VCPUs  int `json:"vcpus,omitempty"`
	MemMiB int `json:"memMiB,omitempty"`
	// HadAgent records that this sandbox's guest answered blink-guest (data-plane mux) so RecoverFor/Recover can take
	// the fast blink-guest-only Activate path without dual-dialing legacy odr-guest or waiting the 50 ms grace timer.
	HadAgent bool `json:"hadAgent,omitempty"`
	// Volumes records the authoritative microVM persistent EBS volume metadata bound to this sandbox.
	Volumes []vm.CheckpointVolumeMeta `json:"volumes,omitempty"`
}

// agentTracker is implemented by clones that remember whether their guest answered the data-plane agent (blink-guest).
type agentTracker interface {
	HadAgent() bool
}

// pausedAtOf is when its owner paused a sandbox, for its record (zero unless its owner paused it).
func pausedAtOf(s *sandbox) time.Time {
	if !userPaused(s) {
		return time.Time{}
	}
	return s.pausedAt
}

// recordOf is a local sandbox's record (recordName); the caller holds s.mu.
func recordOf(s *sandbox) []byte {
	var hadAgent bool
	if at, ok := s.clone.(agentTracker); ok {
		hadAgent = at.HadAgent()
	}
	pausedRec := s.paused && !s.leasePaused
	if len(s.volumes) > 0 && s.paused {
		// Volume-backed sandboxes (including lease-paused ones) are frozen and always wake via Global ResumeAuth.
		pausedRec = true
	}
	rec := localRecord{
		ID: s.id, Team: s.owner.Team, Session: s.owner.Session, CreatedByToken: s.createdByToken, ForkedFrom: s.forkedFrom,
		Template: s.template, ImageDiskMiB: s.imageDiskMiB, CheckpointBase: s.checkpointBase, CheckpointVMM: s.checkpointVMM, Created: s.created, Expires: s.expires, IdleAfter: s.idle.idleAfter.Milliseconds(),
		Paused: pausedRec, PausedAt: pausedAtOf(s), Events: s.events, Gen: s.gen, CheckpointN: s.checkpointN, Epoch: s.epoch.Load(),
		AutoRecover: s.autoRecover, CheckpointRev: s.checkpointRev, LifeRev: s.lifeRev,
		Interrupted: s.interrupted, InterruptedReason: s.interruptedReason,
		SecretPolicyRequired: s.secretPolicyRequired,
		Workdir:              s.workdir, PauseOnTimeout: s.pauseOnTimeout, TTLSeconds: int64(s.ttl / time.Second),
		Env: plainEnv(s), HadSecrets: s.hadSecrets, NetNone: s.netNone, AllowVPC: s.allowVPC, AllowPublicTraffic: s.allowPublicTraffic, ExtendedWakeBoost: s.extendedWakeBoost, IPRules: ipRulesRec(s.ipRules),
		VCPUs: s.shape.VCPUs, MemMiB: s.shape.MemMiB, HadAgent: hadAgent,
		Volumes: append([]vm.CheckpointVolumeMeta(nil), s.volumes...),
	}
	if s.checkpointDisabled {
		zero := 0
		rec.CheckpointSeconds = &zero
	} else if s.checkpointInterval > 0 {
		cpSec := checkpointSecondsOf(s)
		rec.CheckpointSeconds = &cpSec
	}
	if !s.lastCheckpointAt.IsZero() {
		rec.LastCheckpointN = s.lastCheckpointAt.UnixNano()
	}
	if !s.interruptedAt.IsZero() {
		rec.InterruptedAtN = s.interruptedAt.UnixNano()
	}
	if !s.idle.nextTimer.IsZero() {
		rec.NextTimerN = s.idle.nextTimer.UnixNano()
	}
	b, _ := json.Marshal(rec)
	return b
}

// saveRecord rewrites a local sandbox's record after a change to what it holds (its lifetime, idle time or pause),
// so a daemon that restarts serves it with the change; the caller holds s.mu. A sandbox that is not local has none.
func (m *Manager) saveRecord(s *sandbox) {
	l, ok := s.clone.(Localizer)
	if !ok || s.idle.state != StateLocal || s.mu.busy() || l.LocalDir() == "" {
		return // a move under way saves the record as it ends (toLocalWithOptions)
	}
	// Through a flushed temporary file and a flushed rename: a crash leaves the old record or the new, never an empty
	// one (which a restart would have to set aside).
	if err := replaceSynced(filepath.Join(l.LocalDir(), recordName), recordOf(s)); err != nil {
		log.Printf("sandbox %s: its local record keeps its old settings (a restart would serve them): %v", s.id, err)
	}
}

// toLocal checkpoints a warm (or API-paused) sandbox to disk and ends its VM; the caller holds s.mu. A failure
// leaves the sandbox warm and waits a backoff before the next try. Returns the checkpoint error, if any.
// toLocal checkpoints a warm (or API-paused) sandbox to disk and ends its VM; the caller holds s.mu. Only
// customer-paused sandboxes queue an S3 upload; idle memory-pressure spills stay local on NVMe.
func (m *Manager) toLocal(ctx context.Context, s *sandbox) error {
	return m.toLocalWithOptions(ctx, s, 0, false, userPaused(s))
}

// toLocalForStore checkpoints a warm or paused sandbox to disk and unconditionally queues it for S3 upload
// (used by Spot interruption flushes). The caller holds s.mu.
func (m *Manager) toLocalForStore(ctx context.Context, s *sandbox) error {
	return m.toLocalWithOptions(ctx, s, 0, false, true)
}

// toLocalWithDisk is toLocal with an optional pre-reserved diskTakesMoveLocked count (diskNeed when diskReserved is
// true), so relieveFor can check the disk before publishing in-flight relief counters without double-reserving or
// leaking m.diskMoving.
func (m *Manager) toLocalWithDisk(ctx context.Context, s *sandbox, diskNeed int, diskReserved bool) error {
	return m.toLocalWithOptions(ctx, s, diskNeed, diskReserved, userPaused(s))
}

func (m *Manager) toLocalWithOptions(ctx context.Context, s *sandbox, diskNeed int, diskReserved bool, uploadToStore bool) error {
	releaseDisk := func() {
		if diskReserved {
			diskReserved = false
			if diskNeed > 0 {
				m.mu.Lock()
				m.diskMoving -= diskNeed
				m.mu.Unlock()
			}
		}
	}
	defer releaseDisk()
	if s.idle.wakePending != "" {
		// Whether its VM ran is not known: its state never becomes a checkpoint, and its VMM's end (watchVM) or a
		// restart rolls it back. Checked here, so no caller can move it.
		return nil
	}
	l, ok := s.clone.(Localizer)
	if !ok {
		return nil
	}
	if c, ok := s.clone.(localCapable); ok && !c.CanGoLocal() {
		return nil // warm for good after a failed move: no retries
	}
	now := m.clock()
	if now.Before(s.idle.localRetry) {
		return nil
	}
	if !diskReserved {
		m.mu.Lock()
		var diskOK bool
		diskNeed, diskOK = m.diskTakesMoveLocked(s)
		m.mu.Unlock()
		if !diskOK {
			// Something outside the count took the room its VM reserved (diskguard.go, rule 3): it stays warm, with no
			// backoff, and moves at the next step that finds the room again.
			return nil
		}
		diskReserved = true
	}
	// Whether the move goes up is settled before its unlocked I/O: a lease that runs out meanwhile never leaves a sandbox
	// whose lease had come back local and unstored. A sandbox its owner paused goes up, whenever the pause came.
	upload := uploadToStore || userPaused(s) || leaseBackStores(s, now)
	// As for a running checkpoint: the generation and revision never go back, so a copy a failed move left can never share them.
	if m.sandboxHasVolumesLocked(s) && m.volumes != nil {
		meta := m.volumes.CheckpointMetaForSandbox(s.id)
		if len(meta) > 0 {
			s.volumes = meta
		}
		if vc, ok := s.clone.(volumeClone); ok {
			vc.SetCheckpointVolumeMeta(s.volumes)
		}
	}
	cpNow := m.clock()
	rec, published := m.checkpointRecord(s, cpNow)
	startedMove := false
	clearMove := func() {
		if startedMove {
			startedMove = false
			m.mu.Lock()
			if m.clearMemMoveLocked(s) {
				m.wakeFreedLocked()
			}
			m.mu.Unlock()
		}
	}
	defer clearMove()
	m.mu.Lock()
	if !s.moving {
		m.beginMoveLocked(s, max(0, m.vcpuOf(s.template)), max(0, m.countedOf(s)),
			max(0, m.imageDiskOf(s)-s.diskCredit), max(0, m.moveOf(s.template)))
		startedMove = true
	}
	m.mu.Unlock()
	// Unbind strictly before ToLocal destroys the VM and releases its slot back to the pool.
	s.vmEpoch++
	m.unbindSecretProxy(s.id)
	// The checkpoint and its flushes run with the sandbox's lock released (sandboxlock.go): a call that needs its VM
	// waits for the move's end as before, while one that only reads or sets its own fields (a lifetime, a listing) and
	// every other sandbox's step go on meanwhile.
	err := unlockedIO(s, opToLocal, func() error { return l.ToLocal(ctx, rec) })
	published(err == nil)
	if err != nil {
		m.rebindSlotAfterFailedToLocalLocked(s)
		releaseDisk()
		s.idle.localBackoff = min(max(2*s.idle.localBackoff, localBackoffMin), localBackoffMax)
		s.idle.localRetry = now.Add(s.idle.localBackoff)
		s.idle.localFailed = true
		keptQuota := isKeptQuotaErr(err)
		if keptQuota {
			s.idle.localKeptQuota = true
		}
		clearMove()
		m.syncMovable(s)
		if keptQuota {
			m.notifyKeptQuotaFull(s.owner.Team)
		}
		log.Printf("sandbox %s: to local: %v (next try in %s)", s.id, err, s.idle.localBackoff)
		return err
	}
	s.idle.localRetry, s.idle.localBackoff = time.Time{}, 0
	s.idle.localFailed, s.idle.localKeptQuota = false, false
	s.idle.state = StateLocal
	s.warmSinceUnix.Store(0)
	s.pausedCheckpointed = false
	s.unstoredAt = time.Time{} // a new checkpoint: the store hears of it as any move's (below)
	// What the record holds may have changed while the move ran unlocked (the lifetime sweep's changes): the local
	// record takes it now.
	if !bytes.Equal(recordOf(s), rec) {
		m.saveRecord(s)
	}
	// A sandbox whose lease came back goes up too, whichever comes first, its move or its spread stored checkpoint. The
	// checkpoint just written is new (gen moved): nothing of it is noted until the store takes it.
	s.storeNoted = false
	if upload || userPaused(s) {
		m.noteCheckpointed(s)
	}
	s.checkpointed.Store(true)
	m.mu.Lock()
	m.holdLocalLocked(s)
	if diskReserved {
		diskReserved = false
		if diskNeed > 0 {
			m.diskMoving -= diskNeed
		}
	}
	rel, memDropped := m.dropVMStartLocked(s)
	startedMove = false
	m.mu.Unlock()
	m.finishDropVM(s, rel, memDropped)
	m.poke()
	return nil
}

// Recoverer is a runtime that can serve, after a restart, the local sandboxes an earlier daemon left on disk.
type Recoverer interface {
	LocalRoot() string
	Recover(dir string) (Clone, error)
}

// layer names this package's checkpoints in the quarantine (the engine's jailed checkpoints are "vm").
const layer = "sbx"

// Recover registers the local sandboxes an earlier daemon left on this host: they keep their IDs, owners, lifetimes
// and idle settings, and wake on their first call. Active and warm sandboxes do not survive a restart: their VMMs
// end with the daemon, and their owners see them gone (404).
//
// It deletes a checkpoint only through deleteCheckpoint (checkpoints.go): its owner deleted it, or a newer durable
// checkpoint of the same sandbox supersedes it. Each directory under the local root is one of:
//   - a valid record (recordName): served again; of two holding one sandbox, the newer by its record;
//   - an owner's delete under way (deletedName) or a tombstone (a .deleting name): the delete is finished;
//   - scratch marked at its creation with no record: deleted, with any VM still running from it;
//   - a checkpoint a VM ran past (retiredName) or a wake in progress (wakingName): rolled back to it, with a
//     rolled_back event, when its VM is gone; quarantined when that cannot be told;
//   - a move or a running checkpoint that a crash left half done: finished when its record is durable
//     (finishMoves, promoteRunning), quarantined otherwise;
//   - anything else (no record, a torn record, a checkpoint that does not load): quarantined, for an operator to
//     restore or remove.
func (m *Manager) Recover() int {
	r, ok := m.rt.(Recoverer)
	if !ok {
		return 0
	}
	// Reload dynamic goldens before reading the sandboxes that use them.
	m.reloadTeamTemplates()
	m.reloadShapedTemplates()
	root := r.LocalRoot()
	// Another daemon serving this root would see its own wakes and moves as crashes: the scan runs only under the lock.
	if !m.o.LocalRootLocked {
		release, err := quarantine.Lock(root)
		if err != nil {
			log.Printf("error: local sandboxes are not recovered: %v", err)
			return 0
		}
		m.mu.Lock()
		m.rootLock = release
		m.mu.Unlock()
	}
	quarantine.Sweep(root)
	m.recoverKept(root)
	// Folders staged for the store from jailed checkpoints (stageJailedForStore) are copies the store took or not: a
	// restart drops them, and the next checkpoint is staged again.
	_ = os.RemoveAll(filepath.Join(root, jailedStoreStage))
	m.mu.Lock()
	for id, e := range loadEndings(root, m.clock()) {
		if m.endings == nil {
			m.endings = map[string]Ending{}
		}
		m.endings[id] = e
	}
	m.mu.Unlock()
	// The owners' deletes this start finishes: those sandboxes get no ending (their owners deleted them).
	deleted := idsDeleted(root)
	finishDeletesWith(root, m.removeJailedCheckpoints)
	// After finishDeletes: the IDs whose marks it dropped are in the spent file now, and any mark that stayed (for a
	// copy still in quarantine) is kept spent in memory so removing that copy live cannot free its ID.
	m.mu.Lock()
	m.loadSpentLocked(root)
	for id := range deleted {
		m.spentLocked(id)
		if m.ownerDeleted == nil {
			m.ownerDeleted = map[string]bool{}
		}
		m.ownerDeleted[id] = true
	}
	m.mu.Unlock()
	// A name the restart could not clear for a newer checkpoint (blocked) is never served in its place.
	blocked := map[string]bool{}
	finishMoves(root, blocked)
	promoteRunning(root, blocked)
	copies := indexCopies(root) // every copy of every sandbox under the root, read once for this start
	ents, _ := os.ReadDir(root)
	n := 0
	served := map[string]string{} // sandbox ID to the directory serving it
	for _, e := range ents {
		// The quarantine, the delete marks and a tombstone (its delete finished by Sweep, or still under way) are never
		// passed on; recoverDir adopts only a name a served checkpoint can have.
		if !e.IsDir() || e.Name() == keptDirName || e.Name() == keptMetaDir || strings.HasPrefix(e.Name(), ".") || strings.HasSuffix(e.Name(), quarantine.Tombstone) {
			continue
		}
		if blocked[e.Name()] {
			continue
		}
		if s := m.recoverDir(r, root, e.Name(), copies); s != nil {
			// Two checkpoints of one sandbox (an operator's restore of an older copy): the newer, by what each recorded
			// about itself, is served; the other is set aside, never left unserved and unlisted.
			m.mu.Lock()
			prev, dup := m.live[s.id]
			lose, loser := "", s
			if dup {
				lose = e.Name()
				if recordNewer(
					localRecord{Epoch: s.epoch.Load(), Gen: s.gen, CheckpointN: s.checkpointN},
					localRecord{Epoch: prev.epoch.Load(), Gen: prev.gen, CheckpointN: prev.checkpointN},
				) {
					lose, loser = served[s.id], prev
					m.live[s.id] = s
					m.holdLocalLocked(s)
					served[s.id] = e.Name()
				}
			} else {
				m.live[s.id] = s
				m.holdLocalLocked(s)
				served[s.id] = e.Name()
				n++
			}
			_, hadEnding := m.endings[s.id]
			delete(m.endings, s.id)
			m.mu.Unlock()
			if hadEnding {
				ended := filepath.Join(root, endedDir)
				_ = os.Remove(filepath.Join(ended, s.id))
				_ = syncDir(ended)
			}
			if dup {
				if _, err := quarantine.Move(root, lose, layer, "a newer checkpoint holds sandbox "+loser.id); err != nil {
					log.Printf("error: local checkpoint %s could not be quarantined: %v", lose, err)
				}
			}
		}
	}
	m.endSetAside(root, copies, deleted)
	m.endUnsaved(root, copies, deleted)
	m.sweepOrphanedJailedCheckpoints(root)
	// Load pending eviction markers strictly after m.live is populated so any marker for a live checkpoint or
	// uncommitted epoch floor (crash before endMoved raised .epochs/<id>) is discarded rather than replayed.
	m.loadPendingEvictions(root, deleted)
	return n
}

// endSetAside gives an ending to each sandbox this restart did not serve while a copy of it stood under the root
// before the scan, and its owner did not delete it: the scan set its copies aside (issue 495). Its owner reads why,
// and that an operator can restore the copy, instead of a bare 404. A copy that was in the quarantine already is an
// earlier life's, with its own ending.
func (m *Manager) endSetAside(root string, copies *copyIndex, deleted map[string]bool) {
	q := filepath.Join(root, quarantine.Folder) + string(os.PathSeparator)
	for _, c := range copies.recs {
		id := c.rec.ID
		if strings.HasPrefix(c.dir, q) || id == "" || idMarkedDeleted(root, id) || deleted[id] || c.deleted {
			continue // a copy whose owner's delete an older daemon began: its owner deleted it, nothing to restore
		}
		if floor, unreadable := epochFloor(root, id); !unreadable && epochOf(c.rec.Epoch) < floor {
			continue
		}
		if _, err := os.Lstat(c.dir); err == nil {
			continue // still in place: kept for a template not configured here, or a move the disk refused
		}
		m.mu.Lock()
		_, live := m.live[id]
		_, ended := m.endings[id]
		m.mu.Unlock()
		if live || ended {
			continue
		}
		m.keepEndingWithToken(id, Owner{Team: c.rec.Team, Session: c.rec.Session}, c.rec.CreatedByToken, "set_aside", "the host's restart could not "+
			"serve the sandbox's checkpoint and set it aside in the quarantine, where an operator can restore it")
	}
}

// recoverDir handles one directory under the local root (Recover); it returns the sandbox to serve, if any.
func (m *Manager) recoverDir(r Recoverer, root, name string, copies *copyIndex) *sandbox {
	dir := filepath.Join(root, name)
	set := func(reason string) {
		if _, err := quarantine.Move(root, name, layer, reason); err != nil {
			log.Printf("error: local checkpoint %s could not be quarantined (%s), left in place: %v", name, reason, err)
		}
	}
	has := func(f string) bool {
		_, err := os.Lstat(filepath.Join(dir, f))
		return err == nil
	}
	stopped := func(what string) bool {
		if vmmState(dir) == vmmAlive && !stopVMM(dir) {
			set(what + " whose VM still runs and could not be stopped")
			return false
		}
		return true
	}
	// The one place a directory is adopted refuses a sandbox its owner deleted, whatever finishing the delete did:
	// a copy that could not be deleted is set aside, and the mark stands while it does.
	if id := CheckpointID(dir); id != "" && idMarkedDeleted(root, id) {
		set("its owner deleted sandbox " + id + ", and finishing the delete failed")
		return nil
	}
	// A copy below its sandbox's epoch floor is stale: another host served the sandbox since (issue 70). An unreadable
	// floor fails closed through deleteMoved (movedRefused), so recoverDir quarantines the copy instead of deleting it.
	if r, ok := readAnyRecord(dir); ok {
		floor, unreadable := epochFloor(root, r.ID)
		if unreadable || epochOf(r.Epoch) < floor {
			what := "a stale copy of sandbox " + r.ID
			if unreadable {
				what = "a checkpoint of sandbox " + r.ID + " with an unreadable epoch floor"
			}
			if !stopped(what) {
				return nil
			}
			if err := deleteMoved(root, dir, r.ID); err != nil {
				if unreadable {
					set(fmt.Sprintf("the epoch floor of sandbox %s cannot be read", r.ID))
				} else {
					set(fmt.Sprintf("a stale copy of sandbox %s, below its epoch floor", r.ID))
				}
			}
			return nil
		}
	}
	retired, waking := has(retiredName), has(wakingName)
	scratch, deleted := has(scratchName), has(deletedName)
	rec, recErr := readRecord(dir)
	switch {
	case deleted:
		// Its owner's delete, flushed before it was answered: keep the ID spent before removing its directory.
		var spentErr error
		team := ""
		if meta, jailed, merr := ReadJailedMeta(dir); merr == nil && jailed {
			team = meta.Team
		}
		if id := CheckpointID(dir); id != "" {
			if spentErr = keepSpentDurable(root, id); spentErr != nil {
				log.Printf("error: sandbox %s: its deleted checkpoint stays (its ID could not be kept as taken: %v)", id, spentErr)
			}
			m.mu.Lock()
			m.spentLocked(id)
			m.mu.Unlock()
		}
		if stopped("a deleted checkpoint") && spentErr == nil {
			id := CheckpointID(dir)
			if id != "" {
				if jerr := m.removeJailedCheckpoints(team, id); jerr != nil {
					log.Printf("local checkpoint %s: jailed checkpoint delete: %v", name, jerr)
					return nil
				}
			}
			if err := deleteCheckpoint(dir, ownerDeleted); err != nil {
				log.Printf("local checkpoint %s: delete: %v", name, err)
			}
		}
		return nil
	case scratch && !retired && !waking && errors.Is(recErr, os.ErrNotExist):
		// A running VM's memory, marked at its creation, never a checkpoint of record.
		if stopped("scratch") {
			if err := deleteScratch(dir); err != nil {
				log.Printf("local scratch %s: delete: %v", name, err)
			}
		}
		return nil
	case scratch:
		set("a scratch marker beside a record")
		return nil
	case strings.HasSuffix(name, ".new"), strings.HasSuffix(name, ".old"), strings.Contains(name, ".run-"):
		set("a move to local or a running checkpoint that a crash left half done")
		return nil
	case retired && !waking && errors.Is(recErr, os.ErrNotExist):
		// A wake ran past this checkpoint and its VM ended with the daemon (or is stopped now): the checkpoint is the
		// sandbox's newest whole state again, served at it with an event saying what was lost.
		if vmmState(dir) == vmmUnknown {
			set("a woken sandbox's checkpoint whose VM cannot be told alive or gone")
			return nil
		}
		if !stopped("a woken sandbox's checkpoint") {
			return nil
		}
		if err := os.Rename(filepath.Join(dir, retiredName), filepath.Join(dir, recordName)); err != nil {
			set("a woken sandbox's checkpoint that could not be rolled back: " + err.Error())
			return nil
		}
		_ = syncDir(dir)
		if rec, recErr = readRecord(dir); recErr == nil {
			rec.Events = append(rec.Events, rollbackEvent(checkpointTime(dir), m.clock(), causeDaemonEnded))
			log.Printf("error: sandbox_rolled_back sandbox=%s: its VM ended with the daemon; it is back at its checkpoint", rec.ID)
		}
	case retired:
		set("a retired checkpoint beside a record")
		return nil
	case waking && recErr == nil:
		set("a record beside a wake in progress")
		return nil
	case waking:
		// The daemon stopped during a wake. A VM that is gone never confirmed it ran: the sandbox is local again.
		switch vmmState(dir) {
		case vmmUnknown:
			set("a wake in progress whose VM cannot be told alive or gone")
			return nil
		case vmmAlive:
			// A VMM that outlived the daemon cannot be taken over: it is stopped, and the sandbox wakes again from its
			// checkpoint, which the woken VM never wrote to (its disk is a copy).
			if !stopVMM(dir) {
				set("a wake in progress whose VM still runs and could not be stopped")
				return nil
			}
		}
		if err := os.Rename(filepath.Join(dir, wakingName), filepath.Join(dir, recordName)); err != nil {
			set("a wake in progress that could not be rolled back: " + err.Error())
			return nil
		}
		_ = syncDir(dir)
		rec, recErr = readRecord(dir)
		if recErr == nil {
			// The owner sees why work is missing: what ran after the wake is gone with the VM.
			at := checkpointTime(dir)
			log.Printf("error: sandbox_rolled_back sandbox=%s checkpoint=%s: the daemon stopped during its wake",
				rec.ID, at.Format(time.RFC3339))
			rec.Events = append(rec.Events, rollbackEvent(at, m.clock(), causeStopWake))
		}
	}
	switch {
	case errors.Is(recErr, os.ErrNotExist):
		set("no record")
		return nil
	case recErr != nil:
		set("its record cannot be read: " + recErr.Error())
		return nil
	}
	if has(wakeName) {
		// A wake that loaded its VM paused and crashed before it ran: the record is still the newest state.
		if vmmState(dir) == vmmAlive && !stopVMM(dir) {
			set("a local checkpoint whose loaded VM still runs and could not be stopped")
			return nil
		}
		_ = os.Remove(filepath.Join(dir, wakeName))
		_ = syncDir(dir)
	}
	// A sandbox made from a first-create golden wakes from its own checkpoint, golden or not: it is served at the shape
	// its record gives. The same holds for an unshaped team-template checkpoint adopted from an empty-base S3 chain
	// whose golden was evicted meanwhile: its checkpoint carries the full rootfs and memory at the host's team size.
	if !m.knows(rec.Template) && isFirstCreateGolden(rec.Template) && recordShape(rec) != (Size{}) {
		m.keepFirstCreateSize(rec.Template, recordShape(rec))
	} else if !m.knows(rec.Template) && m.canAdoptTeamTemplateWithoutGolden(rec) {
		m.noteKeptSize(rec.Template, recordShape(rec))
	} else if !m.knows(rec.Template) && isShapedTemplate(rec.Template) {
		// A shaped sandbox adopted from the store, or one whose shaped golden went: its checkpoint carries the whole
		// rootfs and memory, served at its name's shape where this host serves that base at that shape (issue 2059).
		size, err := m.shapedAdoptable(rec)
		if err != nil {
			log.Printf("local sandbox %s: %v; its checkpoint is kept, not served", rec.ID, err)
			return nil
		}
		m.noteKeptSize(rec.Template, size)
	} else if !m.knows(rec.Template) {
		// Kept: the template may come back in the config, and the checkpoint does not need it to wake.
		log.Printf("local sandbox %s: template %q is not configured; its checkpoint is kept, not served", rec.ID, rec.Template)
		return nil
	}
	if !servableName(name) {
		set("its name is not one a served checkpoint can have")
		return nil
	}
	if q, ok := copies.newer(dir, rec); ok {
		set("a newer checkpoint of sandbox " + rec.ID + " is under the root (" + q + "), or a copy that cannot be read")
		return nil
	}
	var (
		c   Clone
		err error
	)
	if m.isShared() {
		if err := m.checkTeam(rec.Team); err != nil {
			set(err.Error())
			return nil
		}
		tr, ok := r.(TeamRecoverer)
		if !ok {
			set("jailed runtime does not support team-scoped checkpoint recovery")
			return nil
		}
		c, err = tr.RecoverFor(rec.Team, dir)
		if err == nil {
			if terr := m.checkCloneTeam(c, rec.Team); terr != nil {
				if e, ok := c.(vmEnder); ok {
					e.EndVM()
				}
				err = terr
			}
		}
	} else {
		c, err = r.Recover(dir)
	}
	if err != nil {
		set("its checkpoint cannot be loaded: " + err.Error())
		return nil
	}
	imageDiskMiB := 0
	if isShapedTemplate(rec.Template) || (IsTeamTemplateName(rec.Template) && m.diskMiBOf(rec.Template) == 0) {
		imageDiskMiB = max(0, rec.ImageDiskMiB)
		if imageDiskMiB == 0 {
			// Older records predate golden replacement. Read the actual checkpoint disk, which is a full copy.
			if d, ok := c.(interface{ checkpointDiskMiB() int }); ok {
				imageDiskMiB = d.checkpointDiskMiB()
			}
			if imageDiskMiB == 0 {
				imageDiskMiB = m.diskMiBOf(rec.Template)
			}
		}
	}
	now := m.clock()
	s := &sandbox{id: rec.ID, owner: Owner{Team: rec.Team, Session: rec.Session}, createdByToken: rec.CreatedByToken, forkedFrom: rec.ForkedFrom, template: rec.Template, checkpointBase: rec.CheckpointBase, checkpointVMM: rec.CheckpointVMM, shape: recordShape(rec), imageDiskMiB: imageDiskMiB, clone: c,
		created: rec.Created, expires: rec.Expires, paused: rec.Paused, pausedAt: rec.PausedAt, leaseUntil: now.Add(ProvisionalLease),
		// Its first report already carries a revision, above the last one it had (its record's) and the clock.
		lifeRev:     max(rec.LifeRev+1, now.UnixMicro(), savedRevFloor(m.localRoot())+1),
		orphanTerms: true,
		lastListed:  now, vmDropped: true, idle: idleState{state: StateLocal, idleAfter: time.Duration(rec.IdleAfter) * time.Millisecond,
			lastCall: now},
		secretPolicyRequired: rec.SecretPolicyRequired,
		autoRecover:          rec.AutoRecover && !isShapedTemplate(rec.Template),
		workdir:              rec.Workdir,
		pauseOnTimeout:       rec.PauseOnTimeout,
		ttl:                  time.Duration(max(rec.TTLSeconds, 0)) * time.Second,
		env:                  restoredEnv(rec.Env),
		hadSecrets:           rec.HadSecrets,
		// Above every revision this host answered before its restart, whatever the clock did across it.
		envRev:             max(now.UnixMicro(), savedRevFloor(m.localRoot())+1),
		netNone:            rec.NetNone,
		allowVPC:           rec.AllowVPC,
		allowPublicTraffic: rec.AllowPublicTraffic,
		extendedWakeBoost:  rec.ExtendedWakeBoost,
		ipRules:            derefIPRules(rec.IPRules),
		checkpointRev:      rec.CheckpointRev,
		interrupted:        rec.Interrupted,
		interruptedReason:  rec.InterruptedReason,
		volumes:            append([]vm.CheckpointVolumeMeta(nil), rec.Volumes...),
	}
	// Periodic live checkpoints are permanently disabled even for boxes whose on-disk record.json predates the
	// removal and carried checkpointSeconds: 60.
	s.checkpointDisabled = true
	s.checkpointInterval = 0
	s.storeNoted = rec.Paused && !s.leasePaused
	if rec.LastCheckpointN > 0 {
		s.lastCheckpointAt = time.Unix(0, rec.LastCheckpointN)
	} else if rec.CheckpointN > 0 {
		s.lastCheckpointAt = time.Unix(0, rec.CheckpointN)
	}
	if rec.InterruptedAtN > 0 {
		s.interruptedAt = time.Unix(0, rec.InterruptedAtN)
	}
	s.epoch.Store(rec.Epoch)
	s.genHigh = max(rec.Gen, copies.highestGen(rec.ID))
	s.checkpointed.Store(true)
	if rec.NextTimerN > 0 {
		s.idle.nextTimer = time.Unix(0, rec.NextTimerN)
	}
	s.gen, s.checkpointN = rec.Gen, rec.CheckpointN
	// Counted as given to the store, which the idle loop checks once the store is there (the daemon attaches it after
	// this recovery): an older daemon kept shaped sandboxes out of the store (issue 2059).
	s.storeUnchecked = s.storeNoted
	// The newest network policy, saved apart from the checkpoint, wins over the checkpoint's.
	wakeProxy := false
	if p, ok := m.savedNetPolicy(rec.ID); ok {
		s.netNone, s.allowVPC = p.None, p.VPC
		// Rules saved here (none as {}) win; an entry that names none keeps the checkpoint's.
		if p.IP != nil {
			s.ipRules = *p.IP
		}
		// The controller's word on the proxy policy the sandbox needs now wins over an older checkpoint's.
		if p.Proxy != nil {
			s.secretPolicyRequired, wakeProxy = *p.Proxy, true
		}
	}
	for _, e := range rec.Events {
		s.addEvent(e)
	}
	// The record keeps the revision this restore starts at (and a rollback's event) before any report carries it, so a
	// later restart, whatever its clock says, starts above every revision the controller has seen.
	if err := replaceSynced(filepath.Join(dir, recordName), recordOf(s)); err != nil {
		log.Printf("local sandbox %s: its record is not saved (a restart would serve the old one): %v", rec.ID, err)
	} else if wakeProxy {
		// The record holds the wake's proxy requirement now: a later restore takes the record's, which may be newer.
		if err := dropWakeProxy(m.localRoot(), rec.ID); err != nil {
			log.Printf("local sandbox %s: its wake's proxy requirement is not dropped: %v", rec.ID, err)
		}
	}
	return s
}

// checkpointTime is when a local checkpoint was written: its local.json, which the move writes last but the record.
func checkpointTime(dir string) time.Time {
	if fi, err := os.Stat(filepath.Join(dir, "local.json")); err == nil {
		return fi.ModTime().UTC()
	}
	if fi, err := os.Stat(filepath.Join(dir, recordName)); err == nil {
		return fi.ModTime().UTC()
	}
	return time.Time{}
}

// readRecord reads a checkpoint directory's record; os.ErrNotExist when it has none.
func readRecord(dir string) (localRecord, error) { return readRecordFile(dir, recordName) }

// readRecordFile reads a sandbox's record under one of its names (recordName, retiredName or wakingName).
func readRecordFile(dir, name string) (localRecord, error) {
	var rec localRecord
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return rec, err
	}
	if err := json.Unmarshal(b, &rec); err != nil {
		return rec, err
	}
	if rec.ID == "" {
		return rec, errors.New("no sandbox id")
	}
	return rec, nil
}

// finishMoves finishes the moves to local that wrote their checkpoint and record (<id>.new with a valid record) but
// crashed before the rename, then settles the checkpoints those moves set aside (<id>.old). What <id> held before a
// finished move goes first: deleted as superseded when it is a retired checkpoint of the same sandbox, quarantined
// otherwise. An <id>.old is deleted as superseded only when <id> holds a valid record of the same sandbox, and put
// back when <id> is missing; every other .new and .old is left for recoverDir, which quarantines it.
func finishMoves(root string, blocked map[string]bool) {
	ents, _ := os.ReadDir(root)
	for _, e := range ents {
		name := e.Name()
		if !e.IsDir() || !strings.HasSuffix(name, ".new") {
			continue
		}
		dir := filepath.Join(root, name)
		rec, err := readRecord(dir)
		if err != nil {
			continue
		}
		if has(dir, retiredName) || has(dir, deletedName) || has(dir, scratchName) {
			// A deleted one is finished by recoverDir, never put in place; so is one a failed move marked scratch, and
			// whose record a crash kept (markScratch flushes the marker first): recoverDir sets it aside.
			continue
		}
		base := strings.TrimSuffix(name, ".new")
		final := filepath.Join(root, base)
		if _, err := os.Lstat(final); err == nil {
			cur, recErr := readRecord(final)
			was, wasErr := readRecordFile(final, retiredName)
			if wasErr != nil {
				was, wasErr = readRecordFile(final, wakingName)
			}
			newer := recErr == nil && cur.ID == rec.ID && recordNewer(rec, cur)
			wasNewer := wasErr == nil && was.ID == rec.ID && recordNewer(rec, was)
			switch {
			case newer && !has(final, wakingName) && !has(final, scratchName):
				if !supersede(root, base, dir, blocked) {
					continue
				}
			case recErr == nil && cur.ID == rec.ID && !has(final, scratchName) && recordNewer(cur, rec):
				if err := deleteSuperseded(dir, final); err != nil { // the served one is newer
					log.Printf("local checkpoint %s: delete: %v", name, err)
				}
				continue
			case recErr == nil:
				if _, err := quarantine.Move(root, name, layer, "a finished move's copy beside a served record"); err != nil {
					log.Printf("error: %s could not be quarantined: %v", name, err)
				}
				continue
			case wasNewer && !has(final, wakingName) && !has(final, scratchName):
				if !supersede(root, base, dir, blocked) {
					continue
				}
			case wasErr == nil && was.ID == rec.ID && !has(final, scratchName) && recordNewer(was, rec):
				if err := deleteSuperseded(dir, final); err != nil { // the retired or waking one is newer
					log.Printf("local checkpoint %s: delete: %v", name, err)
				}
				continue
			case wasErr == nil:
				if _, err := quarantine.Move(root, name, layer, "a finished move's copy beside a retired record"); err != nil {
					log.Printf("error: %s could not be quarantined: %v", name, err)
				}
				continue
			default:
				if _, err := quarantine.Move(root, base, layer, "a finished move of sandbox "+rec.ID+" replaces it"); err != nil {
					log.Printf("error: %s could not be quarantined: %v", base, err)
					continue
				}
			}
		}
		if os.Rename(dir, final) == nil {
			_ = syncDir(root)
			log.Printf("local sandbox %s: a move to local that a crash interrupted is finished", base)
		}
	}
	ents, _ = os.ReadDir(root)
	for _, e := range ents {
		name := e.Name()
		if !e.IsDir() || !strings.HasSuffix(name, ".old") {
			continue
		}
		old := filepath.Join(root, name)
		base := strings.TrimSuffix(name, ".old")
		final := filepath.Join(root, base)
		if _, err := os.Lstat(final); errors.Is(err, os.ErrNotExist) {
			// A move set the checkpoint aside and could not put it back (both renames failed), and the daemon or the
			// host stopped before a rollback did: it goes back under its name, and recoverDir serves it (with a
			// rolled_back event when a wake ran past it), or sets it aside when a newer copy shows anywhere.
			if _, ok := readAnyRecord(old); ok && !has(old, scratchName) && !has(old, deletedName) &&
				os.Rename(old, final) == nil {
				_ = syncDir(root)
				log.Printf("local checkpoint %s: a move set it aside and never put it back; it takes its name again", base)
			}
			continue
		}
		cur, err := readRecord(final)
		if err != nil || has(final, scratchName) || has(final, deletedName) {
			continue
		}
		id := ""
		for _, f := range []string{recordName, retiredName, wakingName} {
			if r, err := readRecordFile(old, f); err == nil {
				id = r.ID
				break
			}
		}
		if id != "" && id == cur.ID {
			if err := deleteSuperseded(old, final); err != nil {
				log.Printf("local checkpoint %s: delete: %v", name, err)
			}
		}
	}
}

// promoteRunning settles, per sandbox, the checkpoints its owner wrote while its VM ran (<id>.run-<n> with local.json
// and a retired record, not scratch, not deleted): the newest of them and <id>, by the generation and time each
// recorded, takes the name <id>, and the others are deleted as superseded. Its VMMs are stopped first; when one cannot
// be told gone or stopped, nothing is touched and recoverDir quarantines the copies.
func promoteRunning(root string, blocked map[string]bool) {
	ents, _ := os.ReadDir(root)
	groups := map[string][]string{}
	for _, e := range ents {
		name := e.Name()
		i := strings.Index(name, ".run-")
		if !e.IsDir() || i <= 0 || strings.HasSuffix(name, quarantine.Tombstone) { // a tombstone is Sweep's
			continue
		}
		dir := filepath.Join(root, name)
		if has(dir, scratchName) || has(dir, deletedName) || !has(dir, "local.json") {
			continue
		}
		if _, ok := runRecord(dir); !ok {
			continue
		}
		groups[name[:i]] = append(groups[name[:i]], name)
	}
	for base, runs := range groups {
		final := filepath.Join(root, base)
		type cand struct {
			name string
			rec  localRecord
		}
		var all []cand
		for _, n := range runs {
			r, _ := runRecord(filepath.Join(root, n))
			all = append(all, cand{n, r})
		}
		if _, err := os.Lstat(final); err == nil {
			if has(final, deletedName) || has(final, wakingName) || has(final, scratchName) {
				continue
			}
			r, err := readRecord(final)
			if err != nil {
				r, err = readRecordFile(final, retiredName)
			}
			if err != nil {
				continue // nothing shows whose it is: quarantined with the copies
			}
			all = append(all, cand{base, r})
		}
		id := all[0].rec.ID
		best := all[0]
		same := true
		for _, c := range all[1:] {
			same = same && c.rec.ID == id
			if recordNewer(c.rec, best.rec) {
				best = c
			}
		}
		if !same {
			continue
		}
		ok := true
		for _, c := range all {
			dir := filepath.Join(root, c.name)
			if !has(dir, wakeName) {
				continue
			}
			switch vmmState(dir) {
			case vmmUnknown:
				ok = false
			case vmmAlive:
				ok = ok && stopVMM(dir)
			}
		}
		if !ok {
			// The newest cannot be settled: the older one is not served in its place either, and the operator
			// restores the newest (recoverDir quarantines the running ones by their names).
			if best.name != base {
				if _, err := os.Lstat(final); err == nil {
					if _, err := quarantine.Move(root, base, layer, "a newer checkpoint of sandbox "+id+
						", written while it ran, has a VM that cannot be told gone"); err != nil {
						log.Printf("error: %s could not be quarantined: %v; it is not served", base, err)
						blocked[base] = true
					}
				}
			}
			continue
		}
		for _, c := range all {
			if c.name == best.name {
				continue
			}
			if !supersede(root, c.name, filepath.Join(root, best.name), blocked) {
				ok = false
			}
		}
		if !ok || best.name == base {
			continue
		}
		if err := os.Rename(filepath.Join(root, best.name), final); err != nil {
			log.Printf("local checkpoint %s: %v", best.name, err)
			continue
		}
		_ = syncDir(root)
		log.Printf("local sandbox %s: its newest checkpoint, written while it ran, takes its place", id)
	}
}

// finishDeletes finishes the owners' deletes a stop or crash cut short: every directory whose record, under any of its
// names, names a sandbox marked deleted (deletedIDs) is deleted, after any VM still running from it is stopped; one
// whose VM cannot be stopped is set aside instead. A mark goes once nothing names its ID.
func finishDeletes(root string) {
	finishDeletesWith(root, nil)
}

func finishDeletesWith(root string, cleanJailed func(team, id string) error) {
	for id := range idsDeleted(root) {
		teams := map[string]bool{}
		quarantinedLive := false
		for _, dir := range ordered(dirsNaming(root, id)) {
			if meta, jailed, err := ReadJailedMeta(dir); err == nil && jailed && meta.Team != "" {
				teams[meta.Team] = true
			}
			name := filepath.Base(dir)
			if vmmState(dir) == vmmAlive && !stopVMM(dir) {
				quarantinedLive = true
				if _, err := quarantine.Move(root, name, layer, "its owner deleted sandbox "+id+
					", and the VM still running from it could not be stopped"); err != nil {
					log.Printf("error: %s could not be quarantined: %v", name, err)
				}
				continue
			}
			if err := deleteCheckpoint(dir, ownerDeleted); err != nil {
				log.Printf("local checkpoint %s: delete: %v", name, err)
			}
		}
		jailedOK := !quarantinedLive
		if cleanJailed != nil && !quarantinedLive {
			if len(teams) == 0 {
				if err := cleanJailed("", id); err != nil {
					log.Printf("local checkpoint %s: jailed checkpoint delete: %v", id, err)
					jailedOK = false
				}
			} else {
				for team := range teams {
					if err := cleanJailed(team, id); err != nil {
						log.Printf("local checkpoint %s (team %s): jailed checkpoint delete: %v", id, team, err)
						jailedOK = false
					}
				}
			}
		}
		if jailedOK {
			dropMarkIfUnused(root, id)
		}
	}
}

// supersede clears the way for a newer checkpoint of the same sandbox: the older one under name is deleted as
// superseded, or, when that fails, set aside in the quarantine, so the older one is never served in the newer one's
// place. It reports whether the name is free.
func supersede(root, name, by string, blocked map[string]bool) bool {
	dir := filepath.Join(root, name)
	err := deleteSuperseded(dir, by)
	if err == nil {
		return true
	}
	if _, serr := os.Lstat(dir); errors.Is(serr, os.ErrNotExist) {
		return true // renamed to its tombstone, whose removal failed: the name is free, and Sweep finishes it
	}
	if errors.Is(err, errNotSuperseded) {
		log.Printf("local checkpoint %s: %v; kept in place", name, err)
		return false
	}
	log.Printf("local checkpoint %s: delete: %v; it is set aside instead", name, err)
	if _, qerr := quarantine.Move(root, name, layer, "superseded by a newer checkpoint, and deleting it failed: "+
		err.Error()); qerr != nil {
		// Neither deleted nor set aside: it stays where it is, and is never served in the newer one's place.
		log.Printf("error: %s, superseded by a newer checkpoint, could not be deleted or quarantined: %v; it is not served",
			name, qerr)
		blocked[name] = true
		return false
	}
	return true
}

// servableName reports whether a directory's name is one a served checkpoint can have: its checkpoint's own name,
// never a move's (.new, .old), a running checkpoint's (.run-<n>), a tombstone or a dot-name.
func servableName(name string) bool {
	return name != "" && !strings.HasPrefix(name, ".") && !strings.HasSuffix(name, quarantine.Tombstone) &&
		checkpointNameOf(name) == name
}

// runRecord reads a running checkpoint's record: retired while its VM runs past it, or put back by a stop's rollback
// (prepareRollback). Never both.
func runRecord(dir string) (localRecord, bool) {
	var found []localRecord
	for _, f := range []string{recordName, retiredName, wakingName} {
		if r, err := readRecordFile(dir, f); err == nil {
			found = append(found, r)
		}
	}
	if len(found) != 1 {
		return localRecord{}, false
	}
	return found[0], true
}

// has reports whether dir holds the file name.
func has(dir, name string) bool {
	_, err := os.Lstat(filepath.Join(dir, name))
	return err == nil
}

// step is one sandbox's policy for one idle tick; the caller holds s.mu. It does the cheap parts (the guest's idle
// subscription, a rescan of its timers) and returns the slow step it needs, which the tick queues (idle_work.go).
func (m *Manager) step(ctx context.Context, s *sandbox, now time.Time, memoryLow bool, localAfter time.Duration) idleAction {
	return m.decide(ctx, s, now, memoryLow, localAfter, false)
}

// decide is step's policy. With recheck it changes nothing: a queued job asks it again under the lock before it runs,
// and runs only when the answer still stands. The caller holds s.mu.
func (m *Manager) decide(ctx context.Context, s *sandbox, now time.Time, memoryLow bool, localAfter time.Duration, recheck bool) idleAction {
	if s.gone || s.idle.wakePending != "" {
		return idleNone // a pending wake changes state only when its VMM ends (watchVM) or at a restart
	}
	if _, ok := s.clone.(DataPlane); !ok {
		return idleNone
	}
	i := &s.idle
	// A sandbox paused through the API follows the same memory policy; only its wake rule differs (nothing but
	// POST /resume wakes it). When headroom keeps it in RAM past LocalAfter, take one durable paused checkpoint at
	// LocalAfter so disk and S3 durability are never delayed. A lease-paused sandbox waits for its lease; once the
	// controller renews it, it follows the same policy too (its next call still wakes it), so a sandbox whose lease
	// lapsed for a moment never sits in RAM for good with nothing newer on disk (issue 2059: 38 hours).
	if s.paused {
		if (!s.leasePaused || leaseBack(s, now)) && i.state != StateLocal {
			warm := now.Sub(i.warmSince)
			if memoryLow {
				return idleRelieve
			}
			if localAfter > 0 && warm >= localAfter {
				// Past LocalAfter only because the host is short of headroom: a relief, which stops once headroom is back.
				if m.headroomExtends() && localAfter < m.o.LocalAfterHeadroom && warm < m.o.LocalAfterHeadroom {
					return idleRelieve
				}
				return idleToLocal
			}
			// A sandbox whose lease came back takes its stored checkpoint too, but spread over leaseBackUploadSpread
			// after the lease's return (by its id): a paused box is never left on one host's disk alone, and a controller
			// outage never turns into a burst of uploads at once.
			due := m.o.LocalAfter
			if s.leasePaused {
				due += leaseBackUploadDelay(s.id)
			}
			if m.o.LocalAfter > 0 && warm >= due && !s.pausedCheckpointed {
				return idleCheckpointPaused
			}
		}
		// One the sweep paused in RAM that went to local disk unstored while its lease was out (a relief) goes up in its
		// turn of the same spread: the checkpoint it has, as it is. One on local disk already at the sweep stays as it
		// was (leaseBackStores).
		if s.storeUnchecked && m.stateStore() != nil {
			m.recheckRecoveredStored(s, now)
		}
		if i.state == StateLocal && ((leaseBackStores(s, now) && m.leaseBackStoreDue(s, now)) || m.recoveredStoreDue(s, now)) {
			return idleStoreLocal
		}
		return idleNone
	}
	if i.idleAfter <= 0 && i.state == StateActive {
		if !recheck {
			m.watch(s) // for its workload's timers only: a sandbox that never idles is never paused here
		}
		return idleNone
	}
	switch stateOf(s) {
	case StateActive:
		if !recheck {
			m.watch(s)
		}
		if i.inflight > 0 || !i.guestIdle || now.Before(i.awakeUntil) || now.Sub(i.lastCall) < i.idleAfter {
			return idleNone
		}
		if !i.reclaimRetry.IsZero() && now.Before(i.reclaimRetry) {
			return idleNone
		}
		// A timer under the floor, or a reported one that has passed: the guest's report is stale, since the agent
		// looks at its timers only as it goes idle. Ask again (a new subscription scans afresh) instead of pausing.
		// A timer due within the idle time keeps the sandbox active: pausing it, and reclaiming its cache, only to resume
		// it moments later costs more than it saves.
		if !i.nextTimer.IsZero() && now.Before(i.nextTimer) && i.nextTimer.Sub(now) < min(i.idleAfter, nearTimer) {
			return idleNone
		}
		if i.shortTimers || (!i.nextTimer.IsZero() && !now.Before(i.nextTimer)) {
			if !recheck && now.Sub(i.rescanAt) >= rescanEvery {
				i.rescanAt = now
				i.guestIdle, i.shortTimers, i.nextTimer = false, false, time.Time{}
				i.watching = false
				m.watch(s)
			}
			return idleNone
		}
		if m.idleStopped.Load() {
			return idleNone // a host being reclaimed checkpoints its running sandboxes as they run (StopIdling)
		}
		// The host's own CPU check opens a one-second window on its first sample: a recheck trusts the tick's.
		if !recheck && m.cpuBusy(s, now) {
			return idleNone
		}
		return idlePause
	case StateWarm:
		if !i.nextTimer.IsZero() && !now.Before(i.nextTimer.Add(-resumeLead)) {
			// After a refusal it tries again when its backoff runs out, or at once when memory has been freed since.
			if (now.Before(i.wakeRetry) && !m.freedSince(i.wakeRetryGen)) || m.idleStopped.Load() {
				return idleNone
			}
			return idleTimerWake
		}
		// Idle-warm boxes stay in RAM and are not checkpointed to NVMe or S3 on a timer. Move to local disk only
		// under real memory pressure (without uploading to S3); durable S3 checkpoints happen only on customer pause,
		// Spot interruption notice, or explicit evacuation.
		if memoryLow || (m.warmMemoryPressure() && m.o.LocalAfter > 0 && now.Sub(i.warmSince) >= m.o.LocalAfter && i.nextTimer.IsZero()) {
			return idleRelieve
		}
	case StateLocal:
		if !i.nextTimer.IsZero() && !now.Before(i.nextTimer.Add(-wakeLead)) && !now.Before(i.wakeRetry) && !m.idleStopped.Load() {
			return idleTimerWake
		}
	}
	return idleNone
}

// checkpointRecord is the record of the checkpoint a move or a paused checkpoint is about to write: its generation,
// revision and time as they will be once it is kept; the caller holds s.mu. The sandbox shows them only once the
// write ends (published): the generation and revision whatever the outcome (they never go back, so a copy a failed
// write left never shares them), its time only when the checkpoint is kept. So a listing during the unlocked write
// never shows a revision whose checkpoint is not on disk yet.
func (m *Manager) checkpointRecord(s *sandbox, now time.Time) (rec []byte, published func(kept bool)) {
	gen, n, rev := m.nextGen(s), now.UnixNano(), s.checkpointRev+1
	prevGen, prevN, prevRev, prevAt := s.gen, s.checkpointN, s.checkpointRev, s.lastCheckpointAt
	s.gen, s.checkpointN, s.checkpointRev, s.lastCheckpointAt = gen, n, rev, now
	rec = recordOf(s)
	s.gen, s.checkpointN, s.checkpointRev, s.lastCheckpointAt = prevGen, prevN, prevRev, prevAt
	s.lastCheckpointAttempt = now
	return rec, func(kept bool) {
		s.gen, s.checkpointN = gen, n
		s.checkpointRev = max(s.checkpointRev, rev)
		if kept {
			s.lastCheckpointAt = now
		}
	}
}

// nextGen hands out a sandbox's next checkpoint generation: one above any it was ever given (genHigh) and above the
// one it holds; the caller holds s.mu.
func (m *Manager) nextGen(s *sandbox) int64 {
	s.genHigh = max(s.genHigh, s.gen) + 1
	return s.genHigh
}

// restoredEnv is a record's environment, or none when it breaks the limits (a record from an older or damaged host).
func restoredEnv(env map[string]string) map[string]string {
	if validateSandboxEnv(env) != nil {
		return nil
	}
	return cloneEnv(env)
}

// leaseBackUploadSpread is how long after their leases come back the stored checkpoints of lease-paused sandboxes
// are spread over (decide): after a controller outage every such sandbox goes up within it, plus LocalAfter, never
// all at once.
const leaseBackUploadSpread = 10 * time.Minute

// leaseBackUploadDelay is sandbox id's place in leaseBackUploadSpread, from its id alone, so it is the same after a
// restart.
func leaseBackUploadDelay(id string) time.Duration {
	h := fnv.New32a()
	_, _ = h.Write([]byte(id))
	return time.Duration(h.Sum32()%uint32(leaseBackUploadSpread/time.Second)) * time.Second
}

// leaseBackStoreRetry is how long a lease-back sandbox's local checkpoint that the store did not take waits before it
// is offered again (idleStoreLocal), doubling with each refusal in a row up to leaseBackStoreRetryMax.
const (
	leaseBackStoreRetry    = time.Minute
	leaseBackStoreRetryMax = 30 * time.Minute
)

// leaseBackStores says a sandbox whose lease came back (leaseBack) is stored as a paused one is: only one the sweep
// paused in RAM, active or warm, wherever it went since. One on local disk already at the sweep was an idle sandbox
// moved there, which nothing stores (no idle uploads since #2011): its owner still sees it running, and after a
// controller outage every such sandbox would otherwise queue a first full upload. The caller holds s.mu.
func leaseBackStores(s *sandbox, now time.Time) bool {
	return leaseBack(s, now) && !s.leasePausedLocal
}

// leaseBackStoreDue says a lease-back sandbox on local disk whose checkpoint the store does not hold has come to its
// turn: LocalAfter plus its place in leaseBackUploadSpread after its lease came back (leaseBackAt), on a host whose
// store takes its template's checkpoints. The caller holds s.mu.
func (m *Manager) leaseBackStoreDue(s *sandbox, now time.Time) bool {
	if s.storeNoted || m.o.LocalAfter <= 0 || s.leaseBackAt.IsZero() || now.Before(s.idle.storeRetry) ||
		now.Sub(s.leaseBackAt) < m.o.LocalAfter+leaseBackUploadDelay(s.id) {
		return false
	}
	// A shaped sandbox goes up as any other does (issue 2059).
	return m.stateStore() != nil && m.storedRef(s).Base != ""
}

// recoveredStoreDue says a paused sandbox this daemon's start recovered with a checkpoint its store does not know
// (unstoredAt) has come to its turn: its place in leaseBackUploadSpread after the start, so a restart never queues
// every such first full upload at once. One the store did not take is offered again after storeRetry. The caller holds
// s.mu.
func (m *Manager) recoveredStoreDue(s *sandbox, now time.Time) bool {
	if s.storeNoted || s.unstoredAt.IsZero() || s.leasePaused || now.Before(s.idle.storeRetry) ||
		now.Sub(s.unstoredAt) < leaseBackUploadDelay(s.id) {
		return false
	}
	return m.stateStore() != nil && m.storedRef(s).Base != ""
}

// recheckRecoveredStored asks the store, once it is there, about a sandbox this daemon's start recovered paused and
// counted as given to it (storeUnchecked). A checkpoint the store does not know was never given (an older daemon kept
// shaped sandboxes out of the store, issue 2059, so this disk holds their only copy): it goes up in its turn
// (recoveredStoreDue). Only where the store keeps state of the sandbox, so the upload goes on under that state's head,
// or for a shaped template, which no older daemon ever gave a head: a first upload of any other sandbox with no state
// here could meet a head this host cannot see, whose fence would end the sandbox as moved. The caller holds s.mu.
func (m *Manager) recheckRecoveredStored(s *sandbox, now time.Time) {
	s.storeUnchecked = false
	if !s.storeNoted || !s.paused || s.leasePaused || s.idle.state != StateLocal || m.storedRef(s).Base == "" {
		return
	}
	k, ok := m.stateStore().(storeKnower)
	if !ok || k.Knows(s.id, s.gen, s.checkpointN) || (!k.HasState(s.id) && !isShapedTemplate(s.template)) {
		return
	}
	s.storeNoted, s.unstoredAt = false, now
	log.Printf("sandbox %s: its store does not hold its paused checkpoint (gen %d); it goes up in its turn", s.id, s.gen)
}
