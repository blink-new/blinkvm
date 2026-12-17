// Package pool keeps warm, single-use runner VMs ready for the controller.
//
// One goroutine owns all state; VM goroutines report through a channel. For each pool (an owner or repository, plus a
// size label) the controller sets a target number of idle runners. The manager restores clones from the size's golden
// snapshot until the pool holds that many idle or booting runners, asks the controller for single-use configurations
// ahead of need (the stock), and refills the moment a runner takes a job. A VM runs one job and is destroyed.
package pool

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/blink-new/blinkvm/host/internal/capacity"
	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/meter"
	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/protocol"
)

// Sender is the controller connection (control.Client in production, a fake in tests).
type Sender interface {
	Send(ctx context.Context, m control.Msg) error
}

// Runtime restores and destroys VMs (the vm package in production, a fake in tests).
type Runtime interface {
	// Restore starts VM id of size in slot for team (on a shared host, the team's trust domain jails it).
	Restore(ctx context.Context, id, size, team string, slot *netslot.Slot) (Guest, error)
}

// ownDiskCapGuest is a Guest that says which disk cap of its own its host gave it (zero: the host's), for the restored
// event, so the controller's job timeline shows each warm job's disk class.
type ownDiskCapGuest interface {
	OwnDiskCap() control.DiskCap
}

// DiskCapRuntime is a Runtime that can start a job VM with its own disk cap (a start or prepare order's DiskCap): a
// jailed host's CI job VM above the gp3-level guest cap sandboxes keep. A Runtime without it starts every VM at the
// host's cap.
type DiskCapRuntime interface {
	RestoreWithDisk(ctx context.Context, id, size, team string, slot *netslot.Slot, disk control.DiskCap) (Guest, error)
}

// Guest is one restored clone waiting for its configuration.
type Guest interface {
	Start(req protocol.Request) (<-chan protocol.Event, error)
	Destroy() error
	Exited() <-chan struct{}
}

// goneTeller is a guest that says when its VMM (and, jailed, its cgroup) is really gone (vm.Instance.Gone):
// disk reservations wait on this rather than Destroy's return, so a lingering VMM stays counted (issue 585).
type goneTeller interface {
	Gone() <-chan struct{}
}

// runnerStopper is a guest whose runner the host can end as Ctrl-C ends it (vmGuest.StopRunner): Runner.Listener
// deletes its GitHub session and exits, and the guest reports exit and powers off.
type runnerStopper interface {
	StopRunner(ctx context.Context) error
}

// A start order's RetireStop (issue 2071). A runner whose VM is destroyed under it never closes its GitHub session, and
// GitHub can hand a job queued seconds later to that session and hold it about 72 s. Both values act only once the
// controller has deleted the registration, which GitHub allows only for an idle runner, so no job is ever cancelled:
// RetireStopAfter stops the runner at once; RetireStopAfterHold keeps it listening for Config.RetireHold, so a job GitHub
// still routes to the deleted runner meets a live listener, then destroys the VM as before (the window has closed).
const (
	RetireStopAfter     = "after"
	RetireStopAfterHold = "after-hold"
)

// stopRunnerWait is how long a runner told to stop has to exit by default (Config.StopRunnerWait); one still running
// is then destroyed. retireHold is RetireStopAfterHold's default hold (Config.RetireHold).
const (
	stopRunnerWait   = 5 * time.Second
	retireHold       = 90 * time.Second
	retireAnswerWait = 45 * time.Second
)

// OOMBusyCI lowers a busy CI job VM's kernel OOM kill preference below idle CI clones (fc.StartOOMScore = 1000) and
// idle sandbox ready clones (900), while keeping it above warm (600) and active (300) sandboxes and the daemon (-900).
const OOMBusyCI = 700

type oomScorer interface {
	SetOOMScore(adj int)
}

// DiskAdmitter admits a job VM's disk footprint (in MiB) against the host's shared disk door before it starts,
// returning a release function called once the VM is gone, or an error when the disk cannot hold it (issue 585).
type DiskAdmitter func(ctx context.Context, diskMiB int) (release func(), err error)

// Fanout runs fan-outs inside jobs for the job VMs the pool restores (host/internal/fanout, engine/mux/SPEC.md
// section 5.6). The pool starts one watcher per restored job VM and lends it slots and capacity through Lender.
type Fanout interface {
	Watch(ctx context.Context, g Guest, id, team string, l Lender)
}

// Lender is the pool's side of one job VM's fan-outs. Every child takes a slot and capacity through the manager's
// own accounting, in its event loop, is metered, and ends with its parent.
type Lender interface {
	// Grant lends up to n slots, with capacity for a child of the parent's size in each: n when they fit, else what
	// fits now (possibly none). A host shared by teams lends none and answers ErrNoFanout.
	Grant(ctx context.Context, n int) ([]*netslot.Slot, error)
	// Child records a running child; ChildGone forgets it.
	Child(id string, g ChildGuest)
	ChildGone(id string)
	// Return gives lent slots and their capacity back, once their children are gone.
	Return(slots []*netslot.Slot)
}

// ChildGuest is one fan-out child: metered while it runs, destroyed with its parent.
type ChildGuest interface {
	Destroy() error
	Metered
}

// ErrNoFanout is a shared host's answer to a fan-out: a team runs one VM per job there.
var ErrNoFanout = errors.New("this host does not fan jobs out: a host shared by teams runs one VM per job")

// Config is the manager's fixed setup.
type Config struct {
	// NoJobs says the host serves only sandboxes (sandboxApi.sandboxOnly): it refuses every prepare and start order,
	// whatever the controller's settings say now.
	NoJobs bool
	// MaxVMs caps the CI runner VMs this host holds at once when > 0 (sandboxApi.ciMaxVms): every VM booting, idle,
	// busy or ending, prepared clones and ready spares included, and each destroyed VM until its VMM teardown returns.
	// A start order past it is refused with a failed "no room on this host" event, so a controller bug or race can never
	// put a second team's job on a host capped at one. 0: no cap.
	MaxVMs    int
	Sizes     map[string]control.SizeSpec
	CapVCPUs  int
	CapMemMiB int
	// StockSpare is how many configurations to hold beyond the runners still to start.
	StockSpare int
	// IdleGrace is how long an idle runner above its target is kept before it is retired.
	IdleGrace time.Duration
	// MaxIdleAge recycles idle runners after this long (fresh session, fresh VM).
	MaxIdleAge time.Duration
	// DefaultLifetime caps a runner VM's whole life when the pool target sets none.
	DefaultLifetime time.Duration
	// Shared marks a host shared by teams: it never asks for registrations and keeps no idle runners; the controller
	// sends one registration with each start order, for a job it accepted.
	Shared bool
	// StartIdle is how long a started VM may wait for its job before its registration is retired.
	StartIdle time.Duration
	// StopRunnerWait is how long a runner told to stop (a start order's RetireStop) has to exit before its VM is
	// destroyed (default stopRunnerWait). RetireHold is how long RetireStopAfterHold keeps a runner listening after its
	// registration is deleted (default retireHold).
	StopRunnerWait time.Duration
	RetireHold     time.Duration
	// RetireAnswerWait is how long a runner proposed for retirement waits for the controller's answer ("retired" or
	// "keep") before it idles again and is proposed anew (default retireAnswerWait): a link reset or a controller
	// restart loses an answer, and the runner must not keep a live registration unchecked until its lifetime ends.
	RetireAnswerWait time.Duration
	// PrepareIdle is how long an unassigned clone started by "prepare" waits for its matching "start" before teardown.
	PrepareIdle time.Duration
	// ReclaimHold pauses speculative idle-target refills on a trusted host after an overflow reclaim ("retired" with
	// reason "reclaim") so the freed slot stays available for the incoming start order. Default 5s.
	ReclaimHold time.Duration
	// Fanout, when set, watches each job VM for a step's fan-out (never on a shared host).
	Fanout Fanout
	// Trusted makes this a jailed pool host for the listed accounts: their pools refill ahead (targets, minted, spawn),
	// each in its own trust domain, its account id. Nil: an unjailed pool host for one owner, or, with Shared, start
	// orders only.
	Trusted *Trusted
	// Budget, when set, shares host-wide vCPU, memory and disk admission atomically with internal/sbx (issue 395).
	Budget *capacity.Budget
	// AdmitDisk, when set, admits every job VM's disk footprint (DiskMiB[size]) through the host's shared disk door
	// before it starts and releases it when the VM is gone (vm.Instance.Gone, or Exited when absent) (issue 585).
	AdmitDisk DiskAdmitter
	// DiskMiB is each size's worst-case disk footprint (own disk or jail quota) in MiB, for Budget and AdmitDisk.
	DiskMiB map[string]int
	// CanFitDisk reports without side effects whether a job VM of diskMiB fits on the shared disk now, so reconcile
	// skips spawning and minting idle runners while the disk is full.
	CanFitDisk func(diskMiB int) bool
}

// Trusted is a jailed pool host's own list of the accounts it runs, from its config (never from a message).
type Trusted struct {
	Accounts []string
	// Egress is the domain's outbound ports: "open" (every port) or "hosted" (the hosted list).
	Egress string
}

func (t *Trusted) has(account string) bool {
	if t == nil {
		return false
	}
	for _, a := range t.Accounts {
		if a == account {
			return true
		}
	}
	return false
}

// accept says why a target cannot run here ("" if it can): its account, domain and egress must be this host's.
func (t *Trusted) accept(tg control.Target) string {
	switch {
	case !t.has(tg.AccountID):
		return fmt.Sprintf("account %q is not on this host's trusted list", tg.AccountID)
	case tg.Domain != "" && tg.Domain != tg.AccountID:
		return fmt.Sprintf("domain %q is not the account's own %q", tg.Domain, tg.AccountID)
	case tg.Egress != "" && tg.Egress != t.Egress:
		return fmt.Sprintf("egress %q is not this host's %q", tg.Egress, t.Egress)
	}
	return ""
}

type state int

const (
	booting state = iota
	idle
	busy
	ending
)

type startSignal struct {
	cfg        control.JitConfig
	assignedAt time.Time
	life       time.Duration
}

type runnerVM struct {
	id             string
	poolKey        string
	size           string
	cfg            control.JitConfig
	slot           *netslot.Slot
	guest          Guest
	st             state
	spawnedAt      time.Time
	assignedAt     time.Time
	restoredAt     time.Time
	onlineAt       time.Time
	guestStartedAt time.Time
	guestStartMs   int64
	hasGuestStart  bool
	diskAdmitMs    int64
	diskCap        control.DiskCap // the VM's own disk cap as its host applied it (ownDiskCapGuest); zero: the host's
	prepareHit     bool
	prepID         string
	startCh        chan startSignal
	cancelCh       chan struct{}
	cancelVM       context.CancelFunc
	cancelOnce     sync.Once
	idleSince      time.Time
	jobStartedAt   time.Time
	retiring       bool
	// team owns the VM: its account id on a jailed host (a start order's or a trusted pool's), else the pool's owner.
	team string
	// domain is the VM's trust domain on a jailed host (the trusted domain, or the account id); "" when unjailed.
	domain string
	// oneShot VMs came from a start order: no pool target keeps them, and an idle one retires after StartIdle.
	oneShot bool
	// retireStop is the start order's RetireStop; holdUntil is when a held runner's VM (RetireStopAfterHold) goes, and
	// stopAt when the host told the runner to stop (RetireStopAfter; zero: not yet).
	retireStop string
	holdUntil  time.Time
	stopAt     time.Time
	// retireSentAt is when the host last proposed this runner for retirement (zero: not proposed or answered), and
	// retireWait how long it waits for that answer before proposing again (zero: RetireAnswerWait; doubled each time).
	retireSentAt time.Time
	retireWait   time.Duration
	life         time.Duration
	// job is the job the VM's runner took ("job" event), for a died event if the VM ends under it.
	job string
	// diskPending is this VM's disk footprint (MiB) held in Manager.pendingDisk until its async AdmitDisk returns.
	diskPending int
	// children are the VM's fan-out children; lent counts the slots its fan-outs hold.
	children   map[string]ChildGuest
	lent       int
	restoreRel *restoreRelease
	// lingerGone is a failed restore's lingering VMM (update.gone), counted against MaxVMs until it closes.
	lingerGone <-chan struct{}
}

func (v *runnerVM) isUnassignedPrepared() bool {
	return v.prepID != "" && !v.prepareHit
}

func (v *runnerVM) cancelPrepareWait() {
	v.cancelOnce.Do(func() {
		if v.cancelCh != nil {
			close(v.cancelCh)
		}
		if v.cancelVM != nil {
			v.cancelVM()
		}
	})
}

func int64Ptr(v int64) *int64 { return &v }

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

type update struct {
	id         string
	kind       string // restored, disk-admitted, started, online, job, done, exit, failed, gone, slot, released, emit-exit; fanout, child, child-gone, return
	ev         protocol.Event
	exitEv     *control.RunnerEvent
	guest      Guest
	release    *restoreRelease
	slot       *netslot.Slot
	reclaimRes capacity.Resources
	// gone, on a failed restore, closes once the VMM that restore started is gone (vm.LingeringError): MaxVMs counts the
	// VM until then.
	gone  <-chan struct{}
	err   error
	at    time.Time
	durMs int64
	// A fan-out's request, child or returned slots (Lender).
	n       int
	grant   chan<- grantReply
	childID string
	child   ChildGuest
	slots   []*netslot.Slot
	size    string
}

type grantReply struct {
	slots []*netslot.Slot
	err   error
}

// lender is one job VM's Lender: each call is an update to the manager's event loop.
type lender struct {
	m      *Manager
	parent string
	size   string
}

func (l *lender) Grant(ctx context.Context, n int) ([]*netslot.Slot, error) {
	ch := make(chan grantReply, 1)
	select {
	case l.m.updates <- update{id: l.parent, kind: "fanout", n: n, grant: ch, at: time.Now()}:
	case <-l.m.done:
		return nil, context.Canceled
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	select {
	case r := <-ch:
		return r.slots, r.err
	case <-l.m.done:
		return nil, context.Canceled
	case <-ctx.Done():
		// The loop has answered or will: give back what it may lend.
		go func() {
			select {
			case r := <-ch:
				if len(r.slots) > 0 {
					l.Return(r.slots)
				}
			case <-l.m.done:
			}
		}()
		return nil, ctx.Err()
	}
}

func (l *lender) Child(id string, g ChildGuest) {
	l.m.sendUpdate(update{id: l.parent, kind: "child", childID: id, child: g, at: time.Now()})
}

func (l *lender) ChildGone(id string) {
	l.m.sendUpdate(update{id: l.parent, kind: "child-gone", childID: id, at: time.Now()})
}

func (l *lender) Return(slots []*netslot.Slot) {
	l.m.sendUpdate(update{id: l.parent, kind: "return", slots: slots, size: l.size, at: time.Now()})
}

// LenderFor returns a Lender targeting parent and size, subject to the manager's normal fan-out admission rules.
func (m *Manager) LenderFor(parent, size string) Lender {
	return &lender{m: m, parent: parent, size: size}
}

type orphanedLoan struct {
	count int
	unit  capacity.Resources
}

// Manager is the pool owner.
type Manager struct {
	cfg          Config
	rt           Runtime
	send         Sender
	slots        []*netslot.Slot
	vms          map[string]*runnerVM
	prepared     map[string]*runnerVM
	orphanedLent map[string]orphanedLoan
	stock        map[string][]control.JitConfig
	minting      map[string]time.Time
	targets      map[string]control.Target
	extra        map[string]int
	usedCPU      int
	usedMem      int
	// reclaimingCPU and reclaimingMem hold capacity of trusted ready clones destroyed for overflow reclaim until their
	// VMM teardown completes and their slot returns, so free capacity never advances past exiting processes.
	reclaimingCPU    int
	reclaimingMem    int
	reclaimHoldUntil time.Time
	// pendingDisk holds MiB for spawned VMs whose async AdmitDisk call has not yet reported back, so reconcile cannot
	// pop or mint past the remaining shared disk in one tick.
	pendingDisk int
	// held holds, by VM id, each CI VM destroyed (gone from vms) whose VMM is not gone yet: until its teardown has
	// returned and its Gone (or a failed restore's vm.LingeringError.Gone) has closed; one destroyed while its restore was
	// in flight also until that restore has ended. MaxVMs counts them, the state report shows them (control.CIHeld), and
	// a "released" update drops each.
	held map[string]heldVM

	draining bool
	updates  chan update
	inbox    chan control.Msg
	stopMu   sync.Mutex
	stopping bool
	done     chan struct{}
	doneOnce sync.Once
	watchWG  sync.WaitGroup
	// soon limits ReportNow's immediate reports to one a second; Run's 250 ms tick sends the one that waited.
	soon  control.Coalescer
	dirty bool
	seq   atomic.Int64
	// OnDrainStart is called once, synchronously, when the drain order arrives, before any other order is handled.
	OnDrainStart func()
	// OnDrained is called once when draining finishes with no VM left.
	OnDrained func()
	drained   bool
	// Extra adds fields to each state report (the sandbox count).
	Extra func(*control.Msg)
	// FreeDisk is the data disk's free bytes less its reserve, for state reports on a jailed host (nil: not sent).
	FreeDisk func() int64
	// FitChildren bounds how many fan-out children of size for team currently fit on disk (nil: unbounded by disk).
	FitChildren func(team, size string, want int) int
	// HeldMem is memory the host holds outside this manager's VMs, in MiB: on a shared host, the VMMs of fenced slots
	// a restart could not clean (vm.SharedHost.FencedMemMiB). Every admission and state report counts it as used.
	HeldMem func() int
	// HeldVMs is how many VMMs the host holds outside this manager: on a shared host, one per fenced slot whose jail a
	// restart could not clean (vm.SharedHost.FencedVMs), whose VMM may still run. MaxVMs counts them until cleaned.
	HeldVMs func() (n int, since time.Time)
	// VMCPU returns a running VM's cumulative metered CPU ms, allocated vCPU ms and recent rolling utilization
	// percentage (0 to 100) for state reports. Nil omits JobCPU from state reports.
	VMCPU func(id string) (cpuUsedMs, vcpuAllocatedMs, cpuPercent float64, ok bool)
	// meterVMs is the VM list the host meter reads, republished by the event loop after every event.
	meterVMs atomic.Pointer[[]meter.VM]
}

// Metered is what a guest tells the meter: its own cgroup (absolute; "" when unjailed), its VMM's process and its tap.
type Metered interface {
	MeterTarget() (cgroup string, pid int, tap string)
}

// VMs lists the runner VMs for the host meter (host/internal/meter). Safe from any goroutine.
func (m *Manager) VMs() []meter.VM {
	if p := m.meterVMs.Load(); p != nil {
		return *p
	}
	return nil
}

// meterSnapshot lists every assigned runner VM whose VMM is still running, charged to the team that owns it.
func (m *Manager) meterSnapshot() []meter.VM {
	out := make([]meter.VM, 0, len(m.vms))
	for _, v := range m.vms {
		mt, ok := v.guest.(Metered)
		if !ok || v.isUnassignedPrepared() || vmmExited(v.guest) {
			// A VM whose VMM has ended is metered no further: a died VM's job is re-run on a machine of its own and
			// its attempt is not charged. Unassigned prepared clones are not bound to a job yet.
			continue
		}
		cg, pid, tap := mt.MeterTarget()
		size := m.cfg.Sizes[v.size]
		out = append(out, meter.VM{
			ID: v.id, Team: v.team, Kind: "ci", Cgroup: cg, PID: pid, Tap: tap,
			VCPUs: size.VCPUs, MemMiB: size.MemMiB,
		})
		// Fan-out children are charged to their parent's team, at the parent's size.
		for id, c := range v.children {
			cg, pid, tap := c.MeterTarget()
			out = append(out, meter.VM{
				ID: id, Team: v.team, Kind: "ci", Cgroup: cg, PID: pid, Tap: tap,
				VCPUs: size.VCPUs, MemMiB: size.MemMiB,
			})
		}
	}
	return out
}

// New builds a manager over a set of free network slots.
func New(cfg Config, rt Runtime, send Sender, slots []*netslot.Slot) *Manager {
	if cfg.StockSpare <= 0 {
		cfg.StockSpare = 1
	}
	if cfg.IdleGrace <= 0 {
		cfg.IdleGrace = 30 * time.Second
	}
	if cfg.MaxIdleAge <= 0 {
		cfg.MaxIdleAge = 50 * time.Minute
	}
	if cfg.DefaultLifetime <= 0 {
		cfg.DefaultLifetime = 90 * time.Minute
	}
	if cfg.StartIdle <= 0 {
		cfg.StartIdle = 2 * time.Minute
	}
	if cfg.StopRunnerWait <= 0 {
		cfg.StopRunnerWait = stopRunnerWait
	}
	if cfg.RetireAnswerWait <= 0 {
		cfg.RetireAnswerWait = retireAnswerWait
	}
	if cfg.RetireHold <= 0 {
		cfg.RetireHold = retireHold
	}
	if cfg.PrepareIdle <= 0 {
		cfg.PrepareIdle = 15 * time.Second
	}
	if cfg.ReclaimHold <= 0 {
		cfg.ReclaimHold = 5 * time.Second
	}
	return &Manager{
		cfg: cfg, rt: rt, send: send, slots: slots,
		vms: map[string]*runnerVM{}, prepared: map[string]*runnerVM{}, orphanedLent: map[string]orphanedLoan{},
		stock: map[string][]control.JitConfig{}, minting: map[string]time.Time{},
		targets: map[string]control.Target{}, extra: map[string]int{},
		updates: make(chan update, 1024), inbox: make(chan control.Msg, 256),
		done: make(chan struct{}),
		soon: control.Coalescer{Every: time.Second},
	}
}

// Deliver hands a controller message to the manager.
func (m *Manager) Deliver(msg control.Msg) { m.inbox <- msg }

// ReportNow sends a state report soon instead of within 10 seconds: at most one such report a second, however many
// sandboxes are created or end, so churn never drives the controller's coordinator without a limit. It never blocks.
func (m *Manager) ReportNow() { m.soon.Kick() }

// Run owns the state until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	report := time.NewTicker(10 * time.Second)
	defer report.Stop()
	for {
		select {
		case <-ctx.Done():
			m.shutdown(ctx.Err())
			return
		case u := <-m.updates:
			m.apply(ctx, u)
		case msg := <-m.inbox:
			m.handle(ctx, msg)
		case <-tick.C:
		case <-report.C:
			m.dirty = true
		}
		if m.soon.Due(time.Now()) {
			m.dirty = true
		}
		m.reconcile(ctx)
		snap := m.meterSnapshot()
		m.meterVMs.Store(&snap)
		if m.dirty {
			m.dirty = false
			m.soon.Sent(time.Now())
			_ = m.send.Send(ctx, m.State())
		}
	}
}

// State is the pool report sent to the controller.
func (m *Manager) State() control.Msg {
	pools := map[string]control.PoolState{}
	for k := range m.targets {
		pools[k] = control.PoolState{}
	}
	for _, v := range m.vms {
		p := pools[v.poolKey]
		switch v.st {
		case booting:
			p.Booting++
		case idle:
			p.Idle++
		case busy, ending:
			p.Busy++
		}
		p.Busy += len(v.children)
		pools[v.poolKey] = p
	}
	for k, s := range m.stock {
		p := pools[k]
		p.Stock = len(s)
		pools[k] = p
	}
	freeCPU, freeMem, freeDisk, sbxFloorCPU, sbxFloorMem, hasDisk := m.freeCapacity()
	activeIDs := make([]int64, 0, len(m.vms))
	for _, v := range m.vms {
		if v.cfg.RunnerID > 0 {
			activeIDs = append(activeIDs, v.cfg.RunnerID)
		}
	}
	sort.Slice(activeIDs, func(i, j int) bool { return activeIDs[i] < activeIDs[j] })
	msg := control.Msg{
		Type: "state", Pools: pools, Draining: m.draining,
		FreeVCPUs: freeCPU, FreeMemMiB: freeMem,
		SandboxFloorVCPUs: sbxFloorCPU, SandboxFloorMemMiB: sbxFloorMem,
		ActiveRunnerIDs: &activeIDs,
	}
	if m.cfg.Trusted != nil && !m.cfg.Shared && !m.draining {
		for _, v := range m.vms {
			if v.st != idle || v.oneShot || v.retiring || v.cfg.RunnerID <= 0 {
				continue
			}
			sz, ok := m.cfg.Sizes[v.size]
			if !ok || sz.VCPUs <= 0 || sz.MemMiB <= 0 {
				continue
			}
			msg.ReclaimableVCPUs += sz.VCPUs
			msg.ReclaimableMemMiB += sz.MemMiB
			msg.ReclaimableClones = append(msg.ReclaimableClones, control.ReclaimableClone{
				RunnerID:    v.cfg.RunnerID,
				RunnerName:  v.cfg.RunnerName,
				PoolKey:     v.poolKey,
				Size:        v.size,
				VCPUs:       sz.VCPUs,
				MemMiB:      sz.MemMiB,
				IdleSinceMs: v.idleSince.UnixMilli(),
			})
		}
		sort.Slice(msg.ReclaimableClones, func(i, j int) bool {
			a, b := msg.ReclaimableClones[i], msg.ReclaimableClones[j]
			if a.IdleSinceMs != b.IdleSinceMs {
				return a.IdleSinceMs < b.IdleSinceMs
			}
			return a.RunnerID < b.RunnerID
		})
	}
	if m.FreeDisk != nil {
		mib := m.FreeDisk() >> 20
		if hasDisk {
			mib = min(mib, int64(freeDisk))
		}
		msg.FreeDiskMiB = &mib
	} else if hasDisk {
		mib := int64(freeDisk)
		msg.FreeDiskMiB = &mib
	}
	if m.VMCPU != nil {
		for _, v := range m.vms {
			if v.guest == nil || v.isUnassignedPrepared() || (v.jobStartedAt.IsZero() && v.st != busy && v.st != ending) || vmmExited(v.guest) {
				continue
			}
			cpuUsedMs, vcpuAllocatedMs, cpuPct, ok := m.VMCPU(v.id)
			if !ok ||
				math.IsNaN(cpuUsedMs) || math.IsInf(cpuUsedMs, 0) ||
				math.IsNaN(vcpuAllocatedMs) || math.IsInf(vcpuAllocatedMs, 0) ||
				math.IsNaN(cpuPct) || math.IsInf(cpuPct, 0) ||
				vcpuAllocatedMs <= 0 {
				continue
			}
			allocMs := int64(math.Round(vcpuAllocatedMs))
			if allocMs <= 0 {
				continue
			}
			clampedCPU := min(vcpuAllocatedMs, max(0, cpuUsedMs))
			usedMs := min(allocMs, max(int64(0), int64(math.Round(clampedCPU))))
			clampedPct := min(100, max(0, cpuPct))
			startedAt := v.jobStartedAt
			if startedAt.IsZero() {
				startedAt = v.spawnedAt
			}
			size := m.cfg.Sizes[v.size]
			msg.JobCPU = append(msg.JobCPU, control.JobCPU{
				RunnerID:        v.cfg.RunnerID,
				RunnerName:      v.cfg.RunnerName,
				PoolKey:         v.poolKey,
				Team:            v.team,
				VCPUs:           size.VCPUs,
				StartedMs:       startedAt.UnixMilli(),
				CPUUsedMs:       usedMs,
				VCPUAllocatedMs: allocMs,
				CPUPercent:      math.Round(clampedPct*10) / 10,
			})
		}
		sort.Slice(msg.JobCPU, func(i, j int) bool { return msg.JobCPU[i].RunnerID < msg.JobCPU[j].RunnerID })
	}
	msg.CIHeld = m.ciHeld()
	if m.Extra != nil {
		m.Extra(&msg)
	}
	return msg
}

func (m *Manager) handle(ctx context.Context, msg control.Msg) {
	if m.cfg.Trusted != nil {
		switch msg.Type {
		case "targets":
			// Only the trusted accounts' pools refill here, in the trusted domain, whatever the message says.
			kept := map[string]control.Target{}
			for k, t := range msg.Targets {
				if why := m.cfg.Trusted.accept(t); why != "" {
					log.Printf("pool: target %s refused: %s", k, why)
					continue
				}
				kept[k] = t
			}
			msg.Targets = kept
		case "minted", "spawn":
			// Registrations only for a pool this host keeps; any other is reported killed, so the controller deletes it.
			if _, ok := m.targets[msg.PoolKey]; !ok {
				log.Printf("pool: %s for %s refused: no trusted target for it", msg.Type, msg.PoolKey)
				delete(m.minting, msg.PoolKey)
				now := time.Now().UnixMilli()
				for _, c := range msg.Configs {
					m.emit(ctx, control.RunnerEvent{PoolKey: msg.PoolKey, RunnerID: c.RunnerID, RunnerName: c.RunnerName,
						Kind: "killed", UnixMs: now, Detail: "no trusted target for this pool on this host"})
				}
				return
			}
		}
	} else if m.cfg.Shared {
		switch msg.Type {
		case "targets", "minted", "spawn":
			// A shared host runs only the VMs of start orders, each for its team's account id: no idle pools, no
			// registrations ahead, no bursts, so no VM is ever started under a pool key's login.
			log.Printf("pool: %s ignored on a shared host", msg.Type)
			return
		}
	}
	switch msg.Type {
	case "targets":
		m.targets = msg.Targets
		m.dirty = true
	case "minted":
		if msg.Error != "" {
			// A refusal (a budget, a policy, the GitHub floor) stands for a while: the pool asks again once the
			// answer window has passed, not on the next pass, which would ask four times a second.
			m.minting[msg.PoolKey] = time.Now()
			log.Printf("pool: mint for %s failed: %s", msg.PoolKey, msg.Error)
			return
		}
		delete(m.minting, msg.PoolKey)
		m.stock[msg.PoolKey] = append(m.stock[msg.PoolKey], msg.Configs...)
		m.dirty = true
	case "spawn":
		// A burst: the controller saw more queued jobs than idle runners. Configurations may come with it.
		m.stock[msg.PoolKey] = append(m.stock[msg.PoolKey], msg.Configs...)
		m.extra[msg.PoolKey] += msg.Count
		m.dirty = true
	case "keep":
		// The controller kept these idle runners as spares instead of deleting their registrations (issue 2071: a job
		// queued just after a delete waits about 72 s): each idles again, and is proposed for retirement after its wait.
		ids := make(map[int64]bool, len(msg.Configs))
		for _, c := range msg.Configs {
			if c.RunnerID > 0 {
				ids[c.RunnerID] = true
			}
		}
		now := time.Now()
		for _, v := range m.vms {
			// Not a runner in a hold or stop window (RetireStop): its registration is already deleted.
			if ids[v.cfg.RunnerID] && v.st == idle && v.retiring && v.stopAt.IsZero() && v.holdUntil.IsZero() {
				v.retiring = false
				v.retireSentAt = time.Time{}
				v.retireWait = 0
				v.idleSince = now
				m.dirty = true
			}
		}
	case "retired":
		// The controller deleted these registrations, so GitHub can no longer give them a job: destroy the VMs.
		reclaim := m.cfg.Trusted != nil && !m.cfg.Shared && msg.Reason == "reclaim"
		ids := make(map[int64]bool, len(msg.Configs))
		for _, id := range msg.Configs {
			if id.RunnerID > 0 {
				ids[id.RunnerID] = true
			}
		}
		now := time.Now()
		for _, v := range m.vms {
			// Reclaim targets idle ready clones only; a non-reclaim retirement (whose GitHub registration was already
			// deleted by the controller, e.g. rollback or guard flip) also destroys booting VMs while preserving busy jobs.
			if !ids[v.cfg.RunnerID] || (v.st != idle && (reclaim || v.st != booting)) {
				continue
			}
			if reclaim {
				if v.oneShot {
					continue
				}
				sz := m.cfg.Sizes[v.size]
				res := capacity.Resources{VCPUs: sz.VCPUs, MemMiB: sz.MemMiB}
				m.reclaimHoldUntil = maxTime(m.reclaimHoldUntil, now.Add(m.cfg.ReclaimHold))
				m.reclaimingCPU += res.VCPUs
				m.reclaimingMem += res.MemMiB
				m.destroyWithOptions(v, "reclaimed", nil, res)
				continue
			}
			if v.st == idle && v.stopAt.IsZero() && v.holdUntil.IsZero() {
				// Its runner closes its GitHub session before the VM goes: its exit ends the VM, or StopRunnerWait does.
				if v.retireStop == RetireStopAfter && m.stopRunner(v, now) {
					continue
				}
				if v.retireStop == RetireStopAfterHold {
					v.holdUntil = now.Add(m.cfg.RetireHold)
					continue
				}
			}
			m.destroy(v, "retired")
		}
		if reclaim {
			// Emit state immediately even when a targeted clone just became busy so the controller does not wait.
			m.dirty = true
		}
	case "drain":
		log.Printf("pool: draining (%s)", msg.Reason)
		if !m.draining && m.OnDrainStart != nil {
			m.OnDrainStart()
		}
		m.draining = true
		m.dirty = true
	case "prepare":
		m.prepareOne(ctx, msg)
	case "cancel-prepare":
		accountID := msg.AccountID
		if accountID == "" {
			accountID = msg.Team
		}
		m.cancelPrepare(msg.ReqID, accountID)
	case "start":
		m.startOne(ctx, msg)
	case "retire-team":
		m.retireTeam(msg.Team)
	case "assigned":
		m.keepAssigned(ctx, msg.RunnerIDs)
	}
}

// keepAssigned destroys every VM on a shared host that the controller did not assign (A12): its runner is not among
// the start orders the controller still holds for this host. Each is reported, so the controller audits it. The
// controller records a start order before it sends it, so the list always holds every VM it started.
func (m *Manager) keepAssigned(ctx context.Context, runnerIDs []int64) {
	if !m.cfg.Shared && m.cfg.Trusted == nil {
		return // an unjailed pool host takes no start orders
	}
	assigned := make(map[int64]bool, len(runnerIDs))
	for _, id := range runnerIDs {
		assigned[id] = true
	}
	for _, v := range m.vms {
		// Only assigned start orders are checked here: trusted ready clones follow pool targets, and unassigned
		// prepare clones hold no runner registration and are bounded by PrepareIdle, cancel-prepare, and retire-team. A
		// held or stopping runner (RetireStop) is one whose registration the controller deleted and forgot: its hold or
		// StopRunnerWait ends it, and a job it took runs to its end.
		if assigned[v.cfg.RunnerID] || !v.oneShot || v.isUnassignedPrepared() || !v.holdUntil.IsZero() || !v.stopAt.IsZero() {
			continue
		}
		log.Printf("pool: %s (%s) was never assigned by the controller: destroyed", v.id, v.cfg.RunnerName)
		m.emit(ctx, m.event(v, "unassigned", time.Now(), func(e *control.RunnerEvent) {
			e.Detail = "the controller never assigned this VM"
		}))
		m.destroy(v, "unassigned")
	}
}

func (m *Manager) detachPrepared(v *runnerVM) {
	if v.prepID != "" && m.prepared[v.prepID] == v {
		delete(m.prepared, v.prepID)
	}
}

// prepareOne begins restoring a credential-free clone inside the requested team's trust domain while the controller
// fetches the job's single-use JIT config. The clone waits strictly keyed by (reqId, poolKey, team, size) and never
// launches a runner until a matching "start" arrives.
func (m *Manager) prepareOne(ctx context.Context, msg control.Msg) {
	if msg.AccountID == "" {
		msg.AccountID = msg.Team
	}
	if msg.ReqID == "" || msg.PoolKey == "" || msg.Size == "" || msg.AccountID == "" || len(msg.Configs) != 0 {
		log.Printf("pool: prepare for %s refused: requires reqId, poolKey, size, account and no credentials", msg.PoolKey)
		return
	}
	msg.Team = msg.AccountID
	if m.cfg.NoJobs || (!m.cfg.Shared && !m.cfg.Trusted.has(msg.AccountID)) {
		return
	}
	if (m.cfg.Shared || m.cfg.Trusted != nil) && !isAccountID(msg.Team) {
		return
	}
	if _, exists := m.prepared[msg.ReqID]; exists {
		return
	}
	if m.draining || !m.tryReserveBase(msg.Size) {
		return
	}
	v := m.launchVM(ctx, msg.PoolKey, msg.Team, control.Target{Size: msg.Size, LifetimeMinutes: msg.LifetimeMinutes}, control.JitConfig{}, msg.ReqID, orderDisk(msg))
	v.oneShot = true
	m.prepared[msg.ReqID] = v
}

// cancelPrepare tears down an unassigned prepared clone immediately when JIT config generation fails.
func (m *Manager) cancelPrepare(reqID, team string) {
	if reqID == "" {
		return
	}
	v, ok := m.prepared[reqID]
	if !ok {
		return
	}
	if team != "" && v.team != team {
		return
	}
	m.detachPrepared(v)
	m.destroy(v, "prepare canceled")
}

// startOne starts one runner VM for a job the controller accepted, with the registration that came with the order. When
// ReqID matches an in-flight or ready clone started by prepareOne for the exact same (poolKey, team, size), it binds
// the single-use registration straight to that clone instead of restoring a second VM. A host without room answers with
// a failed event, and the controller gives the job a machine of its own.
func (m *Manager) startOne(ctx context.Context, msg control.Msg) {
	if msg.AccountID == "" {
		msg.AccountID = msg.Team // a controller that names only the team means the account id
	}
	if len(msg.Configs) != 1 || msg.Size == "" || msg.AccountID == "" || msg.Configs[0].RunnerID <= 0 {
		log.Printf("pool: start for %s refused: it needs one registration with a positive runner id, a size and an account", msg.PoolKey)
		return
	}
	cfg := msg.Configs[0]
	msg.Team = msg.AccountID
	if m.cfg.NoJobs {
		log.Printf("pool: start for %s refused: this host serves only sandboxes", msg.PoolKey)
		m.emit(ctx, control.RunnerEvent{
			PoolKey: msg.PoolKey, RunnerID: cfg.RunnerID, RunnerName: cfg.RunnerName, AccountID: msg.AccountID,
			Kind: "failed", UnixMs: time.Now().UnixMilli(), Detail: "this host serves only sandboxes",
		})
		return
	}
	if !m.cfg.Shared && !m.cfg.Trusted.has(msg.AccountID) {
		// A jailed pool host starts jobs only for its trusted accounts; an unjailed one takes no start orders.
		log.Printf("pool: start for %s refused: account %q is not trusted on this host", msg.PoolKey, msg.AccountID)
		m.emit(ctx, control.RunnerEvent{
			PoolKey: msg.PoolKey, RunnerID: cfg.RunnerID, RunnerName: cfg.RunnerName, AccountID: msg.AccountID,
			Kind: "failed", UnixMs: time.Now().UnixMilli(), Detail: "the account is not trusted on this host",
		})
		return
	}
	if (m.cfg.Shared || m.cfg.Trusted != nil) && !isAccountID(msg.Team) {
		// A team's trust domain is its GitHub account id, which never changes hands; a login could, and a login of
		// digits alone could take another account's domain.
		log.Printf("pool: start for %s refused: team %q is not a GitHub account id", msg.PoolKey, msg.Team)
		m.emit(ctx, control.RunnerEvent{
			PoolKey: msg.PoolKey, RunnerID: cfg.RunnerID, RunnerName: cfg.RunnerName, Team: msg.Team,
			Kind: "failed", UnixMs: time.Now().UnixMilli(), Detail: "the team is not a GitHub account id",
		})
		return
	}
	if msg.ReqID != "" {
		if v, ok := m.prepared[msg.ReqID]; ok {
			delete(m.prepared, msg.ReqID)
			if v.st != ending && m.vms[v.id] == v {
				if v.poolKey != msg.PoolKey || v.team != msg.Team || v.size != msg.Size {
					log.Printf("pool: start for %s refused: prepared clone %s belongs to another binding", msg.PoolKey, v.id)
					m.emit(ctx, control.RunnerEvent{
						PoolKey: msg.PoolKey, RunnerID: cfg.RunnerID, RunnerName: cfg.RunnerName, Team: msg.Team,
						Kind: "failed", UnixMs: time.Now().UnixMilli(), Detail: "prepared VM binding mismatch",
					})
					m.destroy(v, "prepare mismatch")
					return
				}
				if m.draining {
					m.emit(ctx, control.RunnerEvent{
						PoolKey: msg.PoolKey, RunnerID: cfg.RunnerID, RunnerName: cfg.RunnerName, Team: msg.Team,
						Kind: "failed", UnixMs: time.Now().UnixMilli(), Detail: "no room on this host",
					})
					m.destroy(v, "draining")
					return
				}
				now := time.Now()
				v.cfg = cfg
				v.retireStop = orderRetireStop(msg)
				v.assignedAt = now
				v.prepareHit = true
				if msg.LifetimeMinutes > 0 {
					v.life = time.Duration(msg.LifetimeMinutes) * time.Minute
				}
				if v.guest != nil {
					m.emit(ctx, m.restoredEvent(v, v.restoredAt))
				}
				v.startCh <- startSignal{cfg: cfg, assignedAt: now, life: v.life}
				m.dirty = true
				return
			}
		}
	}
	if m.draining || !m.tryReserveBase(msg.Size) {
		m.emit(ctx, control.RunnerEvent{
			PoolKey: msg.PoolKey, RunnerID: cfg.RunnerID, RunnerName: cfg.RunnerName, Team: msg.Team,
			Kind: "failed", UnixMs: time.Now().UnixMilli(), Detail: "no room on this host",
		})
		return
	}
	v := m.launchVM(ctx, msg.PoolKey, msg.Team, control.Target{Size: msg.Size, LifetimeMinutes: msg.LifetimeMinutes}, cfg, "", orderDisk(msg))
	v.oneShot = true
	v.retireStop = orderRetireStop(msg)
}

// orderRetireStop is a start order's RetireStop when it is one this host knows, else "" (retire as before).
func orderRetireStop(msg control.Msg) string {
	switch msg.RetireStop {
	case RetireStopAfter, RetireStopAfterHold:
		return msg.RetireStop
	}
	return ""
}

// stopRunner tells v's runner to end as Ctrl-C ends it, on a connection of its own (never the start connection, which
// carries the runner's events), and records when. False when v's guest cannot be told.
func (m *Manager) stopRunner(v *runnerVM, now time.Time) bool {
	s, ok := v.guest.(runnerStopper)
	if !ok {
		return false
	}
	v.stopAt = now
	name, wait := v.cfg.RunnerName, m.cfg.StopRunnerWait
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), wait)
		defer cancel()
		if err := s.StopRunner(ctx); err != nil {
			log.Printf("pool: stop runner %s: %v", name, err)
		}
	}()
	return true
}

// orderDisk is the disk cap a start or prepare order gives its job VM: none when absent, or when out of bounds (the
// VM then keeps the host's cap, and the log says why).
func orderDisk(msg control.Msg) control.DiskCap {
	if msg.DiskCap == nil || *msg.DiskCap == (control.DiskCap{}) {
		return control.DiskCap{}
	}
	if !msg.DiskCap.Valid() {
		log.Printf("pool: %s order for %s asks for disk cap %+v, outside (0, %d] ops and (0, %d] MiB/s: the VM keeps the host's cap",
			msg.Type, msg.PoolKey, *msg.DiskCap, control.MaxDiskCapOps, control.MaxDiskCapMiBps)
		return control.DiskCap{}
	}
	return *msg.DiskCap
}

// retireTeam destroys every VM of a team at once, busy or idle: the controller's answer to a suspension, the kill
// switch or a hard cap. The controller deletes the team's registrations at GitHub itself.
func (m *Manager) retireTeam(team string) {
	if team == "" {
		return
	}
	for _, v := range m.vms {
		if v.team == team {
			m.destroy(v, "team retired")
		}
	}
	// A trusted pool's stock for that account goes too; the controller deletes those registrations.
	for k, t := range m.targets {
		if t.AccountID == team {
			delete(m.stock, k)
		}
	}
	// A shared host keeps no stock (it ignores registrations sent ahead), so the team's VMs are all there is to end.
}

// isAccountID says whether s is a GitHub account id written plainly: digits only, no sign, no leading zero.
func isAccountID(s string) bool {
	n, err := strconv.ParseUint(s, 10, 63)
	return err == nil && n > 0 && strconv.FormatUint(n, 10) == s
}

// teamOf is the owner part of a pool key (`owner/repo-or-*:size`).
func teamOf(poolKey string) string {
	if i := strings.IndexByte(poolKey, '/'); i > 0 {
		return poolKey[:i]
	}
	return ""
}

func (m *Manager) counts(poolKey string) (boot, idl, bsy int) {
	for _, v := range m.vms {
		if v.poolKey != poolKey {
			continue
		}
		switch v.st {
		case booting:
			boot++
		case idle:
			idl++
		default:
			bsy++
		}
	}
	return
}

// memUsed is the memory this manager's VMs hold plus what the host holds outside them (HeldMem).
func (m *Manager) memUsed() int {
	n := m.usedMem
	if m.HeldMem != nil {
		n += m.HeldMem()
	}
	return n
}

func (m *Manager) resOf(size string) capacity.Resources {
	s := m.cfg.Sizes[size]
	return capacity.Resources{VCPUs: s.VCPUs, MemMiB: s.MemMiB, DiskMiB: m.cfg.DiskMiB[size]}
}

func (m *Manager) freeCapacity() (cpu, mem, disk, sbxFloorCPU, sbxFloorMem int, hasDisk bool) {
	cpu = m.cfg.CapVCPUs - m.usedCPU - m.reclaimingCPU
	mem = m.cfg.CapMemMiB - m.memUsed() - m.reclaimingMem
	if b := m.cfg.Budget; b != nil {
		room, otherReserve, bounded := b.Snapshot(capacity.ClassCI)
		bc := b.Cap()
		if bc.VCPUs > 0 {
			cpu = min(cpu, room.VCPUs)
			sbxFloorCPU = otherReserve.VCPUs
		}
		if bc.MemMiB > 0 {
			mem = min(mem, room.MemMiB)
			sbxFloorMem = otherReserve.MemMiB
		}
		if bounded {
			disk, hasDisk = room.DiskMiB, true
		}
	}
	return cpu, mem, disk, sbxFloorCPU, sbxFloorMem, hasDisk
}

// goneOf is what says a guest's VMM is gone: its Gone (goneTeller), else its Exited; nil for no guest.
func goneOf(g Guest) <-chan struct{} {
	if g == nil {
		return nil
	}
	if gt, ok := g.(goneTeller); ok {
		if c := gt.Gone(); c != nil {
			return c
		}
	}
	return g.Exited()
}

// lingering is a failed restore's lingering VMM, when the error says one may outlive it (vm.LingeringError).
func lingering(err error) <-chan struct{} {
	var gt goneTeller
	if errors.As(err, &gt) {
		return gt.Gone()
	}
	return nil
}

// heldVM is a destroyed CI VM whose VMM is not gone yet (Manager.held).
type heldVM struct {
	since time.Time
	// lingering: its restore failed or was canceled while the VMM it started still shuts down.
	lingering bool
}

// hold counts the destroyed VM id until its "released" update (releaseWhenGone).
func (m *Manager) hold(id string, lingering bool) {
	if m.held == nil {
		m.held = map[string]heldVM{}
	}
	m.held[id] = heldVM{since: time.Now(), lingering: lingering}
}

// releaseWhenGone sends the "released" update that drops the destroyed VM id from held once gone and linger (a failed
// restore's lingering VMM) have closed (its VMM is gone), unless the manager stops first.
func (m *Manager) releaseWhenGone(id string, gone, linger <-chan struct{}) {
	go func() {
		for _, c := range []<-chan struct{}{gone, linger} {
			if c == nil {
				continue
			}
			select {
			case <-c:
			case <-m.done:
				return
			}
		}
		m.sendUpdate(update{kind: "released", id: id, at: time.Now()})
	}()
}

// heldVMs is how many VMMs the host holds outside this manager (HeldVMs) and since when the oldest; 0 without it.
func (m *Manager) heldVMs() (int, time.Time) {
	if m.HeldVMs == nil {
		return 0, time.Time{}
	}
	n, since := m.HeldVMs()
	return max(0, n), since
}

// ciVMCount is how many CI VMs this host holds against MaxVMs: every VM in vms whatever its state (an ending VM's
// runner and VMM still run), the destroyed ones whose VMM is not gone yet (held), and the VMMs the host holds outside
// this manager (HeldVMs: a fenced slot's VMM that outlived the daemon before).
func (m *Manager) ciVMCount() int {
	fenced, _ := m.heldVMs()
	return len(m.vms) + len(m.held) + fenced
}

// ciHeld is the state report's count of what the host holds against its CI VM cap beyond its live VMs; nil when none,
// and always nil on a host with no cap (MaxVMs 0: no CI cap to hold against, a sandbox-only host among them).
func (m *Manager) ciHeld() *control.CIHeld {
	if m.cfg.MaxVMs <= 0 {
		return nil
	}
	var c control.CIHeld
	var oldest time.Time
	older := func(t time.Time) {
		if !t.IsZero() && (oldest.IsZero() || t.Before(oldest)) {
			oldest = t
		}
	}
	for _, h := range m.held {
		if h.lingering {
			c.Lingering++
		} else {
			c.TearingDown++
		}
		older(h.since)
	}
	fenced, since := m.heldVMs()
	if fenced > 0 {
		c.FencedSlots = fenced
		older(since)
	}
	if c == (control.CIHeld{}) {
		return nil
	}
	if !oldest.IsZero() {
		c.OldestSinceMs = oldest.UnixMilli()
	}
	return &c
}

func (m *Manager) roomFor(size string) int {
	s, ok := m.cfg.Sizes[size]
	if !ok || s.VCPUs <= 0 || s.MemMiB <= 0 || !m.canFitDisk(size) {
		return 0
	}
	freeCPU, freeMem, freeDisk, _, _, hasDisk := m.freeCapacity()
	room := min(freeCPU/s.VCPUs, freeMem/s.MemMiB, len(m.slots))
	if m.cfg.MaxVMs > 0 {
		room = min(room, max(0, m.cfg.MaxVMs-m.ciVMCount()))
	}
	if hasDisk {
		if d := m.cfg.DiskMiB[size]; d > 0 {
			room = min(room, freeDisk/d)
		}
	}
	if diskMiB := m.diskMiBOf(size); m.cfg.CanFitDisk != nil && diskMiB > 0 {
		diskRoom := 0
		for diskRoom < room && m.cfg.CanFitDisk(m.pendingDisk+(diskRoom+1)*diskMiB) {
			diskRoom++
		}
		room = diskRoom
	}
	return max(0, room)
}

// fitsBase checks CPU, memory, per-host VM cap and network slots for one VM of size.
func (m *Manager) fitsBase(size string) bool {
	s, ok := m.cfg.Sizes[size]
	if !ok || len(m.slots) == 0 {
		return false
	}
	if m.cfg.MaxVMs > 0 && m.ciVMCount() >= m.cfg.MaxVMs {
		return false
	}
	return m.usedCPU+m.reclaimingCPU+s.VCPUs <= m.cfg.CapVCPUs && m.memUsed()+m.reclaimingMem+s.MemMiB <= m.cfg.CapMemMiB
}

func (m *Manager) diskMiBOf(size string) int {
	return m.cfg.DiskMiB[size]
}

func (m *Manager) clearPendingDisk(v *runnerVM) {
	if v.diskPending > 0 {
		m.pendingDisk -= v.diskPending
		v.diskPending = 0
	}
}

func (m *Manager) canFitDisk(size string) bool {
	diskMiB := m.diskMiBOf(size)
	if m.cfg.CanFitDisk == nil || diskMiB <= 0 {
		return true
	}
	return m.cfg.CanFitDisk(m.pendingDisk + diskMiB)
}

func (m *Manager) fits(size string) bool {
	return m.fitsBase(size) && m.canFitDisk(size)
}

// tryReserveBase checks CPU, memory and network slots (skipping CanFitDisk so start orders can relieve warm sandboxes
// via AdmitDisk) and atomically claims one VM of size from Budget (when configured).
func (m *Manager) tryReserveBase(size string) bool {
	if !m.fitsBase(size) {
		return false
	}
	if m.cfg.Budget != nil {
		cpuOK, memOK, diskOK := m.cfg.Budget.TryReserve(capacity.ClassCI, m.resOf(size))
		return cpuOK && memOK && diskOK
	}
	return true
}

// tryReserve checks the manager's local bounds (including CanFitDisk) and atomically claims one VM of size from Budget.
func (m *Manager) tryReserve(size string) bool {
	if !m.fits(size) {
		return false
	}
	if m.cfg.Budget != nil {
		cpuOK, memOK, diskOK := m.cfg.Budget.TryReserve(capacity.ClassCI, m.resOf(size))
		return cpuOK && memOK && diskOK
	}
	return true
}

func (m *Manager) releaseBudget(r capacity.Resources) {
	if m.cfg.Budget != nil {
		m.cfg.Budget.Release(capacity.ClassCI, r)
	}
}

// restoreRelease coordinates freeing a booting VM's base budget reservation when destroy or shutdown clears m.vms
// while m.rt.Restore is still in flight, so the reservation stays held until the restored guest (if any) is destroyed.
type restoreRelease struct {
	id       string // the VM's id (Manager.held)
	mu       sync.Mutex
	deferred bool
	finished bool
	m        *Manager
	res      capacity.Resources
}

func (r *restoreRelease) deferRelease() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.finished {
		return false
	}
	r.deferred = true
	return true
}

func (r *restoreRelease) handoff() {
	r.mu.Lock()
	r.finished = true
	r.mu.Unlock()
}

func (r *restoreRelease) finish(g Guest, gone <-chan struct{}) {
	r.mu.Lock()
	if r.finished {
		r.mu.Unlock()
		if g != nil {
			_ = g.Destroy()
		}
		return
	}
	r.finished = true
	release := r.deferred
	r.mu.Unlock()
	if release {
		r.m.destroyAndRelease(g, nil, r.res)
		r.m.releaseWhenGone(r.id, goneOf(g), gone)
		return
	}
	if g != nil {
		_ = g.Destroy()
	}
}

func (m *Manager) destroyAndRelease(g Guest, children map[string]ChildGuest, res capacity.Resources) {
	for _, c := range children {
		_ = c.Destroy()
	}
	if g != nil {
		_ = g.Destroy()
		if gw, ok := g.(goneTeller); ok {
			if gone := gw.Gone(); gone != nil {
				select {
				case <-gone:
				default:
					go func() {
						<-gone
						m.releaseBudget(res)
					}()
					return
				}
			}
		}
	}
	m.releaseBudget(res)
}

func (m *Manager) reconcile(ctx context.Context) {
	now := time.Now()
	keys := make([]string, 0, len(m.targets))
	for k := range m.targets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	refillHeld := now.Before(m.reclaimHoldUntil)
	retire := []control.JitConfig{}
	// A proposal the controller never answered idles again, to be proposed anew below: after RetireAnswerWait, then
	// twice as long each time up to StartIdle, so a runner whose delete keeps failing is not retried every 45 s.
	for _, v := range m.vms {
		wait := v.retireWait
		if wait <= 0 {
			wait = m.cfg.RetireAnswerWait
		}
		if v.retiring && v.st == idle && !v.retireSentAt.IsZero() && v.stopAt.IsZero() && v.holdUntil.IsZero() &&
			now.Sub(v.retireSentAt) >= wait {
			log.Printf("pool: %s (%s): no answer to its retire in %s; proposing again", v.id, v.cfg.RunnerName, wait)
			v.retiring = false
			v.retireSentAt = time.Time{}
			v.retireWait = min(2*wait, max(m.cfg.StartIdle, m.cfg.RetireAnswerWait))
		}
	}
	for _, k := range keys {
		t := m.targets[k]
		boot, idl, _ := m.counts(k)
		want := t.Idle + m.extra[k]
		if m.draining {
			want = 0
		}
		spawnWant := want
		if refillHeld {
			// Pause speculative idle-target refills briefly after reclaim without treating kept idle clones as excess.
			spawnWant = min(want, m.extra[k])
		}
		have := boot + idl
		for have < spawnWant && len(m.stock[k]) > 0 && m.tryReserve(t.Size) {
			cfg := m.stock[k][0]
			m.stock[k] = m.stock[k][1:]
			owner := teamOf(k)
			if m.cfg.Trusted != nil {
				owner = t.AccountID // checked against the trusted list when the target came
			}
			m.spawn(ctx, k, owner, t, cfg)
			have++
			if m.extra[k] > 0 {
				m.extra[k]--
			}
		}
		// Ask for configurations ahead of need, so a refill never waits on GitHub; never more than this host can start.
		room := m.roomFor(t.Size)
		short := min(spawnWant-have, room) + m.cfg.StockSpare - len(m.stock[k])
		if m.draining || (m.cfg.Shared && m.cfg.Trusted == nil) || !m.canFitDisk(t.Size) {
			// A host shared by customers never asks for registrations, and a host whose disk cannot fit this size does
			// not mint registrations ahead until room returns.
			short = 0
		}
		if since, ok := m.minting[k]; ok && now.Sub(since) > 15*time.Second {
			delete(m.minting, k) // the answer was lost; ask again
		}
		if short > 0 && m.minting[k].IsZero() {
			req := fmt.Sprintf("m%d", m.seq.Add(1))
			if err := m.send.Send(ctx, control.Msg{Type: "mint", ReqID: req, PoolKey: k, Count: short}); err == nil {
				m.minting[k] = now
			}
		}
		// Retire idle runners above the target after a grace period, and idle runners that are too old.
		if idl > 0 {
			extraIdle := have - want
			for _, v := range m.sortedIdle(k) {
				tooOld := now.Sub(v.spawnedAt) > m.cfg.MaxIdleAge
				if v.retiring || (extraIdle <= 0 && !tooOld) {
					continue
				}
				if now.Sub(v.idleSince) < m.cfg.IdleGrace && !m.draining && !tooOld {
					continue
				}
				v.retiring = true
				v.retireSentAt = now
				retire = append(retire, v.cfg)
				extraIdle--
			}
		}
	}
	// Pools the controller no longer wants: retire their idle runners and drop their stock. A VM from a start order
	// has no pool; it retires once it has waited StartIdle for a job.
	for _, v := range m.vms {
		if v.st != idle || v.retiring {
			continue
		}
		if v.oneShot {
			if now.Sub(v.idleSince) >= m.cfg.StartIdle {
				v.retiring = true
				v.retireSentAt = now
				retire = append(retire, v.cfg)
			}
			continue
		}
		if _, ok := m.targets[v.poolKey]; !ok {
			v.retiring = true
			v.retireSentAt = now
			retire = append(retire, v.cfg)
		}
	}
	for k := range m.stock {
		if _, ok := m.targets[k]; !ok && len(m.stock[k]) > 0 {
			retire = append(retire, m.stock[k]...)
			delete(m.stock, k)
		}
	}
	// Runners whose registration is gone (RetireStop): a held one is destroyed at the end of its hold, and one told to
	// stop that has not exited within StopRunnerWait is destroyed. A runner that took a job meanwhile keeps its VM.
	for _, v := range m.vms {
		if v.st != idle {
			continue
		}
		if (!v.holdUntil.IsZero() && !now.Before(v.holdUntil)) || (!v.stopAt.IsZero() && now.Sub(v.stopAt) >= m.cfg.StopRunnerWait) {
			m.destroy(v, "retired")
		}
	}
	if len(retire) > 0 {
		// The controller deletes the registrations, then answers "retired"; only then are the VMs destroyed, so a job
		// GitHub assigns in between still runs.
		_ = m.send.Send(ctx, control.Msg{Type: "retire", Configs: retire})
		m.dirty = true
	}
	// Lifetimes and unassigned prepare expiry.
	for _, v := range m.vms {
		if v.isUnassignedPrepared() {
			if m.draining || now.Sub(v.spawnedAt) >= m.cfg.PrepareIdle {
				m.destroy(v, "prepare expired")
			}
			continue
		}
		life := m.cfg.DefaultLifetime
		if t, ok := m.targets[v.poolKey]; ok && t.LifetimeMinutes > 0 {
			life = time.Duration(t.LifetimeMinutes) * time.Minute
		}
		if v.oneShot && v.life > 0 {
			life = v.life
		}
		if v.guest != nil && now.Sub(v.spawnedAt) > life {
			m.destroy(v, "max lifetime")
		}
	}
	if m.draining && len(m.vms) == 0 && !m.drained {
		m.drained = true
		if m.OnDrained != nil {
			go m.OnDrained()
		}
	}
}

func (m *Manager) sortedIdle(poolKey string) []*runnerVM {
	var out []*runnerVM
	for _, v := range m.vms {
		if v.poolKey == poolKey && v.st == idle {
			out = append(out, v)
		}
	}
	// Newest first: keep the runners whose sessions are longest established.
	sort.Slice(out, func(i, j int) bool { return out[i].spawnedAt.After(out[j].spawnedAt) })
	return out
}

func newMachineID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (m *Manager) spawn(ctx context.Context, poolKey, team string, t control.Target, cfg control.JitConfig) *runnerVM {
	return m.launchVM(ctx, poolKey, team, t, cfg, "", control.DiskCap{})
}

func (m *Manager) launchVM(ctx context.Context, poolKey, team string, t control.Target, cfg control.JitConfig, prepID string, disk control.DiskCap) *runnerVM {
	size := m.cfg.Sizes[t.Size]
	slot := m.slots[len(m.slots)-1]
	m.slots = m.slots[:len(m.slots)-1]
	m.usedCPU += size.VCPUs
	m.usedMem += size.MemMiB
	id := fmt.Sprintf("vm%d", m.seq.Add(1))
	life := m.cfg.DefaultLifetime
	if t.LifetimeMinutes > 0 {
		life = time.Duration(t.LifetimeMinutes) * time.Minute
	}
	rel := &restoreRelease{m: m, res: m.resOf(t.Size), id: id}
	diskPending := 0
	if m.cfg.AdmitDisk != nil {
		diskPending = max(0, m.diskMiBOf(t.Size))
	}
	now := time.Now()
	vmCtx := ctx
	var startCh chan startSignal
	var cancelCh chan struct{}
	var cancelVM context.CancelFunc
	assignedAt := now
	if prepID != "" {
		startCh = make(chan startSignal, 1)
		cancelCh = make(chan struct{})
		vmCtx, cancelVM = context.WithCancel(ctx)
		assignedAt = time.Time{}
	}
	v := &runnerVM{
		id: id, poolKey: poolKey, size: t.Size, cfg: cfg, slot: slot, st: booting,
		spawnedAt: now, assignedAt: assignedAt, prepID: prepID,
		startCh: startCh, cancelCh: cancelCh, cancelVM: cancelVM,
		team: team, life: life, diskPending: diskPending, restoreRel: rel,
	}
	m.pendingDisk += diskPending
	if m.cfg.Shared || m.cfg.Trusted != nil {
		v.domain = team // on a jailed host every account is its own trust domain
	}
	m.vms[id] = v
	m.dirty = true
	go func() {
		releaseDisk := func() {}
		var diskAdmitMs int64
		if m.cfg.AdmitDisk != nil {
			tAdmit := time.Now()
			var err error
			releaseDisk, err = m.cfg.AdmitDisk(vmCtx, m.diskMiBOf(t.Size))
			if err != nil {
				m.sendUpdate(update{id: id, kind: "failed", err: err, release: rel, at: time.Now()})
				return
			}
			diskAdmitMs = max(int64(0), time.Since(tAdmit).Milliseconds())
			if vmCtx.Err() != nil || !m.sendUpdate(update{id: id, kind: "disk-admitted", durMs: diskAdmitMs, at: time.Now()}) {
				releaseDisk()
				m.sendUpdate(update{id: id, kind: "failed", err: context.Canceled, release: rel, at: time.Now()})
				return
			}
		}
		var guest Guest
		var err error
		if dr, ok := m.rt.(DiskCapRuntime); ok && disk != (control.DiskCap{}) {
			guest, err = dr.RestoreWithDisk(vmCtx, id, t.Size, team, slot, disk)
		} else {
			guest, err = m.rt.Restore(vmCtx, id, t.Size, team, slot)
		}
		if err != nil {
			releaseDisk()
			m.sendUpdate(update{id: id, kind: "failed", err: err, release: rel, gone: lingering(err), at: time.Now()})
			return
		}
		watchDiskRelease(guest, releaseDisk)
		if !m.sendUpdate(update{id: id, kind: "restored", guest: guest, release: rel, durMs: diskAdmitMs, at: time.Now()}) {
			return
		}
		if startCh != nil {
			// Prioritize cancellation and shutdown over a buffered start signal or concurrent exit.
			select {
			case <-cancelCh:
				return
			case <-m.done:
				return
			default:
			}
			select {
			case sig := <-startCh:
				select {
				case <-cancelCh:
					return
				case <-m.done:
					return
				default:
				}
				cfg = sig.cfg
				if sig.life > 0 {
					life = sig.life
				}
			case <-cancelCh:
				return
			case <-guest.Exited():
				select {
				case <-cancelCh:
					return
				case <-m.done:
					return
				default:
				}
				m.sendUpdate(update{id: id, kind: "gone", guest: guest, at: time.Now()})
				return
			case <-m.done:
				return
			}
		}
		if m.cfg.Fanout != nil && m.fanoutAllowed(team) && m.startWatch() {
			go func() {
				defer m.watchWG.Done()
				m.cfg.Fanout.Watch(vmCtx, guest, id, team, &lender{m: m, parent: id, size: t.Size})
			}()
		}
		events, err := guest.Start(startRequest(cfg, life))
		if err != nil {
			m.sendUpdate(update{id: id, kind: "failed", err: err, guest: guest, at: time.Now()})
			return
		}
		for ev := range events {
			// Allowlist only guest-originated event kinds so an untrusted guest cannot inject host-internal updates
			// ("restored", "gone", "fanout", "child", "emit-exit", "failed", "disk-admitted", "slot", "released", "return", "child-gone").
			switch ev.Kind {
			case "started", "online", "job", "done", "exit", "error", "log":
			default:
				continue
			}
			if !m.sendUpdate(update{id: id, kind: ev.Kind, ev: ev, at: time.Now()}) {
				return
			}
		}
		select {
		case <-guest.Exited():
		case <-m.done:
			return
		case <-time.After(10 * time.Second):
		}
		m.sendUpdate(update{id: id, kind: "gone", guest: guest, at: time.Now()})
	}()
	return v
}

// startRequest is the guest's start order for cfg's runner: its registration, a fresh machine id, its name and
// lifetime, and the S3 actions cache the controller gave the registration (control.JitConfig.RunnerEnv).
func startRequest(cfg control.JitConfig, life time.Duration) protocol.Request {
	return protocol.Request{
		JitConfig: cfg.Encoded, MachineID: newMachineID(), Hostname: cfg.RunnerName,
		MaxLifetimeSec: int(life.Seconds()), Env: cfg.RunnerEnv(),
	}
}

// watchDiskRelease releases a job VM's disk reservation once its VMM is really gone (vm.Instance.Gone when available,
// else Guest.Exited), so a lingering VMM stays counted against the shared disk guard (issue 585).
func watchDiskRelease(g Guest, release func()) {
	if release == nil {
		return
	}
	var done <-chan struct{}
	if gt, ok := g.(goneTeller); ok {
		done = gt.Gone()
	}
	if done == nil {
		done = g.Exited()
	}
	if done == nil {
		release()
		return
	}
	go func() {
		<-done
		release()
	}()
}

func (m *Manager) event(v *runnerVM, kind string, at time.Time, f func(*control.RunnerEvent)) control.RunnerEvent {
	e := control.RunnerEvent{
		PoolKey: v.poolKey, RunnerID: v.cfg.RunnerID, RunnerName: v.cfg.RunnerName, Team: v.team,
		Kind: kind, UnixMs: at.UnixMilli(),
	}
	if v.domain != "" {
		e.Team, e.AccountID = v.domain, v.team
	}
	if f != nil {
		f(&e)
	}
	return e
}

func (m *Manager) restoredEvent(v *runnerVM, restoredAt time.Time) control.RunnerEvent {
	origin := v.assignedAt
	if origin.IsZero() {
		origin = v.spawnedAt
	}
	assignToResume := max(int64(0), restoredAt.Sub(origin).Milliseconds())
	return m.event(v, "restored", restoredAt, func(e *control.RunnerEvent) {
		e.RestoreMs = max(int64(0), restoredAt.Sub(v.spawnedAt).Milliseconds())
		e.DiskAdmitMs = v.diskAdmitMs
		e.DiskOps, e.DiskMiBps = v.diskCap.Ops, v.diskCap.MiBps
		e.HostAssignToResumeMs = int64Ptr(assignToResume)
		if v.prepareHit {
			e.PrepareHit = true
			e.PrepareMs = max(int64(0), origin.Sub(v.spawnedAt).Milliseconds())
		}
	})
}

func (m *Manager) emit(ctx context.Context, evs ...control.RunnerEvent) {
	_ = m.send.Send(ctx, control.Msg{Type: "event", Events: evs})
}

func (m *Manager) apply(ctx context.Context, u update) {
	if u.kind == "emit-exit" {
		if u.exitEv != nil {
			m.emit(ctx, *u.exitEv)
		}
		return
	}
	if u.kind == "released" {
		// A destroyed VM's VMM is gone: it no longer counts against MaxVMs.
		delete(m.held, u.id)
		m.dirty = true
		return
	}

	if u.kind == "slot" {
		if u.slot != nil {
			m.slots = append(m.slots, u.slot)
		}
		if u.reclaimRes.VCPUs > 0 {
			m.reclaimingCPU = max(0, m.reclaimingCPU-u.reclaimRes.VCPUs)
		}
		if u.reclaimRes.MemMiB > 0 {
			m.reclaimingMem = max(0, m.reclaimingMem-u.reclaimRes.MemMiB)
		}
		m.dirty = true
		return
	}
	if u.kind == "return" {
		// Lent slots come back even after their parent is gone.
		m.slots = append(m.slots, u.slots...)
		k := len(u.slots)
		if v, ok := m.vms[u.id]; ok {
			if k > v.lent {
				k = v.lent
			}
			v.lent -= k
			if k > 0 {
				unit := m.resOf(v.size)
				m.usedCPU -= k * unit.VCPUs
				m.usedMem -= k * unit.MemMiB
				m.releaseBudget(unit.Scale(k))
			}
		} else if loan, ok := m.orphanedLent[u.id]; ok {
			if k > loan.count {
				k = loan.count
			}
			loan.count -= k
			if loan.count <= 0 {
				delete(m.orphanedLent, u.id)
			} else {
				m.orphanedLent[u.id] = loan
			}
			if k > 0 {
				m.usedCPU -= k * loan.unit.VCPUs
				m.usedMem -= k * loan.unit.MemMiB
				m.releaseBudget(loan.unit.Scale(k))
			}
		}
		m.dirty = true
		return
	}
	v, ok := m.vms[u.id]
	if !ok {
		// Only updates still carrying restoreRelease own u.guest; later failed/gone updates rely on destroy or shutdown.
		if u.release != nil {
			go u.release.finish(u.guest, u.gone)
		}
		// A VM destroyed mid-restore whose restore failed with its VMM still shutting down is lingering, not tearing
		// down: the next report says so, and its release (releaseWhenGone) sends one at once.
		if h, held := m.held[u.id]; held && u.gone != nil && !h.lingering {
			h.lingering = true
			m.held[u.id] = h
		}
		if u.child != nil {
			go func() { _ = u.child.Destroy() }()
		}
		if u.grant != nil {
			u.grant <- grantReply{err: errors.New("the job VM is gone")}
		}
		return
	}
	switch u.kind {
	case "disk-admitted":
		v.diskAdmitMs = u.durMs
		m.clearPendingDisk(v)
	case "restored":
		v.guest = u.guest
		v.restoredAt = u.at
		if g, ok := u.guest.(ownDiskCapGuest); ok {
			v.diskCap = g.OwnDiskCap()
		}
		if u.durMs > 0 {
			v.diskAdmitMs = u.durMs
		}
		if u.release != nil {
			u.release.handoff()
			v.restoreRel = nil
		}
		if !v.isUnassignedPrepared() {
			m.emit(ctx, m.restoredEvent(v, u.at))
		}
	case "started":
		if v.st != booting || v.hasGuestStart {
			return
		}
		v.guestStartedAt = u.at
		v.guestStartMs = u.ev.SinceStartMs
		v.hasGuestStart = true
	case "online":
		if v.st != booting {
			return
		}
		v.st = idle
		v.idleSince = u.at
		v.onlineAt = u.at
		m.dirty = true
		origin := v.assignedAt
		if origin.IsZero() {
			origin = v.spawnedAt
		}
		m.emit(ctx, m.event(v, "online", u.at, func(e *control.RunnerEvent) {
			e.OnlineMs = max(int64(0), u.at.Sub(origin).Milliseconds())
			if !v.restoredAt.IsZero() {
				e.RestoreMs = max(int64(0), v.restoredAt.Sub(v.spawnedAt).Milliseconds())
				e.HostAssignToResumeMs = int64Ptr(max(int64(0), v.restoredAt.Sub(origin).Milliseconds()))
			}
			e.DiskAdmitMs = v.diskAdmitMs
			if v.prepareHit {
				e.PrepareHit = true
				e.PrepareMs = max(int64(0), origin.Sub(v.spawnedAt).Milliseconds())
			}
			if v.hasGuestStart {
				gs := v.guestStartMs
				if gs == 0 && !v.restoredAt.IsZero() {
					gs = max(int64(0), v.guestStartedAt.Sub(maxTime(origin, v.restoredAt)).Milliseconds())
				}
				e.GuestStartMs = int64Ptr(max(int64(0), gs))
				e.RunnerLaunchToOnlineMs = int64Ptr(max(int64(0), u.at.Sub(v.guestStartedAt).Milliseconds()))
			}
		}))
	case "job":
		if v.st != booting && v.st != idle {
			return
		}
		v.st = busy
		v.job = u.ev.Job
		v.jobStartedAt = u.at
		if !vmmExited(v.guest) {
			if o, ok := v.guest.(oomScorer); ok {
				o.SetOOMScore(OOMBusyCI)
			}
		}
		m.dirty = true
		m.emit(ctx, m.event(v, "job", u.at, func(e *control.RunnerEvent) {
			e.Job = u.ev.Job
			if !v.onlineAt.IsZero() {
				e.OnlineToJobMs = int64Ptr(max(int64(0), u.at.Sub(v.onlineAt).Milliseconds()))
			}
		}))
	case "done":
		if v.st == ending {
			return
		}
		v.st = ending
		m.dirty = true
		m.emit(ctx, m.event(v, "done", u.at, func(e *control.RunnerEvent) { e.Job, e.Result = u.ev.Job, u.ev.Result }))
	case "exit":
		v.st = ending
		ev := m.event(v, "exit", u.at, nil)
		// Destroy the VMM immediately and notify the controller only once the VMM has exited, so an untrusted guest
		// cannot spoof "exit" to drop controller tracking while keeping the VM running.
		m.destroyWithExit(v, "exited", &ev)
	case "failed":
		if u.guest != nil {
			v.guest = u.guest
		}
		if u.gone != nil {
			v.lingerGone = u.gone
		}
		if u.release != nil {
			u.release.handoff()
			v.restoreRel = nil
		}
		if v.isUnassignedPrepared() {
			log.Printf("pool: prepared %s failed before assignment: %v", v.id, u.err)
			m.destroy(v, "prepare failed")
			return
		}
		log.Printf("pool: %s (%s) failed: %v", v.id, v.cfg.RunnerName, u.err)
		m.emit(ctx, m.event(v, "failed", u.at, func(e *control.RunnerEvent) { e.Detail = fmt.Sprint(u.err) }))
		m.destroy(v, "failed")
	case "gone":
		if v.isUnassignedPrepared() {
			m.destroy(v, "prepare exited")
			return
		}
		if v.prepID != "" && v.st == booting && !v.hasGuestStart {
			m.emit(ctx, m.event(v, "failed", u.at, func(e *control.RunnerEvent) { e.Detail = "prepared VM exited before starting runner" }))
			m.destroy(v, "exited")
			return
		}
		// The VMM ended while its runner ran a job, with no "done" and no runner exit: the VM died under the job (the
		// host's fault, not the job's). The controller re-runs the job on its own machine and charges nothing.
		if v.st == busy {
			why := exitReason(u.guest, v.guest)
			log.Printf("pool: %s (%s) died under job %q: %s", v.id, v.cfg.RunnerName, v.job, why)
			m.emit(ctx, m.event(v, "died", u.at, func(e *control.RunnerEvent) { e.Job, e.Detail = v.job, why }))
		}
		m.destroy(v, "exited")
	case "error", "log":
		if u.ev.Detail != "" {
			log.Printf("pool: %s: %s", v.cfg.RunnerName, u.ev.Detail)
		}
	case "fanout":
		if err := m.fanoutRefusal(v); err != nil {
			u.grant <- grantReply{err: err}
		} else {
			u.grant <- grantReply{slots: m.lend(v, u.n)}
		}
	case "child":
		if v.children == nil {
			v.children = map[string]ChildGuest{}
		}
		v.children[u.childID] = u.child
		m.dirty = true
	case "child-gone":
		delete(v.children, u.childID)
		m.dirty = true
	}
}

// exitReason is how a dead VM's VMM ended (its exit status and last error, KVM_EXIT_FAIL_ENTRY for one), from the
// first guest that can say.
func exitReason(guests ...Guest) string {
	for _, g := range guests {
		if r, ok := g.(interface{ ExitReason() string }); ok {
			if why := r.ExitReason(); why != "" {
				return why
			}
		}
	}
	return "the VM ended under its job"
}

// vmmExited says whether a VM's VMM process has ended (false while it runs, or before the VM is restored).
func vmmExited(g Guest) bool {
	if g == nil {
		return false
	}
	select {
	case <-g.Exited():
		return true
	default:
		return false
	}
}

// fanoutAllowed reports whether a job VM owned by team may fan out on this host: unjailed single-owner hosts allow it
// when Fanout is configured; jailed trusted hosts allow it only for accounts listed in cfg.Trusted (isolated within
// each account's own trust domain); shared untrusted customer hosts (cfg.Shared) always refuse with ErrNoFanout.
func (m *Manager) fanoutAllowed(team string) bool {
	if m.cfg.Shared {
		return false
	}
	if m.cfg.Trusted != nil {
		return m.cfg.Trusted.has(team)
	}
	return true
}

func (m *Manager) fanoutRefusal(v *runnerVM) error {
	if !m.fanoutAllowed(v.team) {
		return ErrNoFanout
	}
	return nil
}

// lend takes up to n slots, with capacity for a child of v's size in each, as reconcile counts room.
func (m *Manager) lend(v *runnerVM, n int) []*netslot.Slot {
	if !m.fanoutAllowed(v.team) || m.draining {
		return nil
	}
	s, ok := m.cfg.Sizes[v.size]
	if !ok {
		return nil
	}
	freeCPU, freeMem, freeDisk, _, _, hasDisk := m.freeCapacity()
	room := min(freeCPU/max(1, s.VCPUs), freeMem/max(1, s.MemMiB), len(m.slots))
	if hasDisk {
		if d := m.cfg.DiskMiB[v.size]; d > 0 {
			room = min(room, freeDisk/d)
		}
	}
	if m.FitChildren != nil && room > 0 {
		room = min(room, max(0, m.FitChildren(v.team, v.size, room)))
	}
	k := max(0, min(n, room))
	if m.cfg.Budget != nil {
		unit := m.resOf(v.size)
		for k > 0 {
			if cOK, mOK, dOK := m.cfg.Budget.TryReserve(capacity.ClassCI, unit.Scale(k)); cOK && mOK && dOK {
				break
			}
			k--
		}
	}
	if k == 0 {
		return nil
	}
	slots := append([]*netslot.Slot(nil), m.slots[len(m.slots)-k:]...)
	m.slots = m.slots[:len(m.slots)-k]
	m.usedCPU += k * s.VCPUs
	m.usedMem += k * s.MemMiB
	v.lent += k
	m.dirty = true
	return slots
}

// destroy kills the VM (if still running), frees its capacity and slot, and forgets it.
func (m *Manager) destroy(v *runnerVM, why string) {
	m.destroyWithExit(v, why, nil)
}

func (m *Manager) destroyWithExit(v *runnerVM, why string, exitEv *control.RunnerEvent) {
	m.destroyWithOptions(v, why, exitEv, capacity.Resources{})
}

func (m *Manager) destroyWithOptions(v *runnerVM, why string, exitEv *control.RunnerEvent, reclaimRes capacity.Resources) {
	if _, ok := m.vms[v.id]; !ok {
		return
	}
	delete(m.vms, v.id)
	m.hold(v.id, v.lingerGone != nil)
	m.detachPrepared(v)
	v.cancelPrepareWait()
	m.clearPendingDisk(v)
	size := m.cfg.Sizes[v.size]
	m.usedCPU -= size.VCPUs
	m.usedMem -= size.MemMiB
	res := m.resOf(v.size)
	if v.lent > 0 {
		if m.orphanedLent == nil {
			m.orphanedLent = map[string]orphanedLoan{}
		}
		loan := m.orphanedLent[v.id]
		loan.count += v.lent
		loan.unit = res
		m.orphanedLent[v.id] = loan
		v.lent = 0
	}
	m.dirty = true
	g, slot, rel, linger := v.guest, v.slot, v.restoreRel, v.lingerGone
	children := v.children
	v.guest, v.children, v.restoreRel = nil, nil, nil
	deferred := g == nil && rel != nil && rel.deferRelease()
	go func() {
		// Fan-out children end before their parent; their lent slots come back through the fan-out's Return.
		// Hold the shared admission budget until teardown completes (and until Gone closes when supported).
		if deferred {
			for _, c := range children {
				_ = c.Destroy()
			}
		} else if reclaimRes.VCPUs > 0 || reclaimRes.MemMiB > 0 {
			for _, c := range children {
				_ = c.Destroy()
			}
			if g != nil {
				_ = g.Destroy()
				if gw, ok := g.(goneTeller); ok {
					if gone := gw.Gone(); gone != nil {
						select {
						case <-gone:
						case <-m.done:
							go func() {
								<-gone
								m.releaseBudget(res)
							}()
							return
						}
					}
				}
			}
			m.releaseBudget(res)
		} else {
			m.destroyAndRelease(g, children, res)
		}
		// The slot returns only after the VM is gone, so two VMs never share it.
		// Its teardown has returned: it stops counting against MaxVMs once its VMM is gone too. One destroyed mid-restore
		// counts until that restore has ended and its guest is gone (restoreRelease.finish).
		if !deferred {
			m.releaseWhenGone(v.id, goneOf(g), linger)
		}
		m.sendUpdate(update{kind: "slot", slot: slot, reclaimRes: reclaimRes, at: time.Now()})
		if exitEv != nil {
			if g != nil {
				if exited := g.Exited(); exited != nil {
					select {
					case <-exited:
					case <-m.done:
						return
					}
				}
			}
			m.sendUpdate(update{kind: "emit-exit", exitEv: exitEv, at: time.Now()})
		}
	}()
	if why != "exited" {
		log.Printf("pool: destroyed %s (%s): %s", v.id, v.cfg.RunnerName, why)
	}
}

func (m *Manager) startWatch() bool {
	m.stopMu.Lock()
	defer m.stopMu.Unlock()
	if m.stopping {
		return false
	}
	m.watchWG.Add(1)
	return true
}

func (m *Manager) sendUpdate(u update) bool {
	select {
	case <-m.done:
		discardUpdate(u, context.Canceled)
		return false
	default:
	}
	select {
	case m.updates <- u:
		select {
		case <-m.done:
			m.drainUpdates(context.Canceled)
			return false
		default:
		}
		return true
	case <-m.done:
		discardUpdate(u, context.Canceled)
		return false
	}
}

func discardUpdate(u update, err error) {
	if u.child != nil {
		_ = u.child.Destroy()
	}
	// Only updates still carrying restoreRelease own u.guest; later failed/gone updates rely on destroy or shutdown.
	if u.release != nil {
		u.release.finish(u.guest, u.gone)
	}
	if u.grant != nil {
		u.grant <- grantReply{err: err}
	}
}

func (m *Manager) drainUpdates(err error) {
	for {
		select {
		case u := <-m.updates:
			discardUpdate(u, err)
		default:
			return
		}
	}
}

func (m *Manager) shutdown(err error) {
	m.stopMu.Lock()
	m.stopping = true
	m.stopMu.Unlock()
	for id, v := range m.vms {
		delete(m.vms, id)
		m.detachPrepared(v)
		v.cancelPrepareWait()
		m.clearPendingDisk(v)
		count := 1 + v.lent
		size := m.cfg.Sizes[v.size]
		m.usedCPU -= count * size.VCPUs
		m.usedMem -= count * size.MemMiB
		unit := m.resOf(v.size)
		g, children, rel, lent := v.guest, v.children, v.restoreRel, v.lent
		v.guest, v.children, v.restoreRel = nil, nil, nil
		if g == nil && rel != nil && rel.deferRelease() {
			if lent > 0 || len(children) > 0 {
				m.destroyAndRelease(nil, children, unit.Scale(lent))
			}
			continue
		}
		m.destroyAndRelease(g, children, unit.Scale(count))
	}
	watchersDone := make(chan struct{})
	go func() {
		m.watchWG.Wait()
		close(watchersDone)
	}()
	for {
		select {
		case <-watchersDone:
			m.doneOnce.Do(func() { close(m.done) })
			m.drainUpdates(err)
			for id, loan := range m.orphanedLent {
				delete(m.orphanedLent, id)
				if loan.count <= 0 {
					continue
				}
				m.usedCPU -= loan.count * loan.unit.VCPUs
				m.usedMem -= loan.count * loan.unit.MemMiB
				m.releaseBudget(loan.unit.Scale(loan.count))
			}
			return
		case u := <-m.updates:
			discardUpdate(u, err)
		}
	}
}
