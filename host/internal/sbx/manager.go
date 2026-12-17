// Package sbx serves the sandbox API on a host: create a sandbox from a template (a golden snapshot), run commands in
// it, pause, resume and destroy it. Nothing a caller waits on leaves the host: the caller holds a token the host checks
// with the deployment's public key, and the host keeps ready clones per template (restored, warmed by one command,
// paused), so a create is a resume.
package sbx

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/blink-new/blinkvm/host/internal/capacity"
	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/guestmux"
	"github.com/blink-new/blinkvm/host/internal/meter"
	"github.com/blink-new/blinkvm/host/internal/quarantine"
	"github.com/blink-new/blinkvm/host/internal/redact"
	"github.com/blink-new/blinkvm/host/internal/secretproxy"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

// Result is one command's outcome.
type Result struct {
	Code   int    `json:"code"`
	Output string `json:"output"`
}

// Clone is one microVM restored from a template.
type Clone interface {
	// Activate resumes a freshly restored clone and connects to its guest agent; a command can run afterwards.
	Activate(ctx context.Context) error
	Exec(ctx context.Context, cmd string) (Result, error)
	Pause(ctx context.Context) error
	Resume(ctx context.Context) error
	Destroy() error
}

// freshRestorer is a runtime that restores a clone for a waiting request differently from one prepared ahead (the
// engine pre-populates prepared clones; on bare metal a waiting request is faster without).
type freshRestorer interface {
	RestoreFresh(ctx context.Context, template, id string) (Clone, error)
}

// Runtime restores paused clones from templates.
type Runtime interface {
	Restore(ctx context.Context, template, id string) (Clone, error)
	Templates() []string
}

// Options size the manager.
type Options struct {
	// Controlled says the host has a controller (a controller URL): from construction on, before Recover and Run, it
	// ends no paused sandbox for its retention until the controller names one (issue 1132).
	Controlled bool
	// StopBudget is how long a planned stop may spend moving sandboxes to local (DefaultStopBudget when zero).
	StopBudget time.Duration
	// ResumeWait is how long a resume of a paused sandbox waits for memory before it answers host_full
	// (DefaultResumeWait when zero; memhold.go).
	ResumeWait time.Duration
	// LocalRootLocked: the caller holds the local root's daemon lock (quarantine.Lock) for the manager's life, so
	// Recover does not take it.
	LocalRootLocked bool
	// ShapeBudget: Budget is there to admit shaped sandboxes by vCPUs only (a standalone host that serves shapes).
	// Every other start is charged to it without a check, as a host without a budget admits it, so a shaped start
	// still sees every live VM's vCPUs.
	ShapeBudget bool
	// Idle is how long a sandbox stays active after its last call before it goes warm (DefaultIdle when zero;
	// negative: never). LocalAfter is how long it stays warm before it goes local (0: never). LocalAfterHeadroom is how
	// long a paused or warm sandbox stays in RAM while the host has comfortable memory and slot headroom (<= 0:
	// disabled, always uses LocalAfter; odr-hostd defaults this to DefaultLocalAfterHeadroom).
	Idle               time.Duration
	LocalAfter         time.Duration
	LocalAfterHeadroom time.Duration
	// PauseStoreWait is how long an owner's pause waits for the store to hold the paused sandbox (pauseStorer) before
	// it answers: 0 is DefaultPauseStoreWait, negative answers at once as before (the store then takes the paused
	// checkpoint at LocalAfter). A pause that outlasts it is answered without the chain, and the upload goes on.
	PauseStoreWait time.Duration
	// MemoryLow reports that the host's free memory is below its reserve: warm and paused sandboxes go local at once.
	MemoryLow func() bool
	// CheckPhysicalMemory, when true (sandbox-only memory overcommit), blocks new creates/refills/boots/wakes and
	// ReserveMem holds whenever a fresh MemAvailable reading less admitted-but-not-yet-resident memory and the new
	// admission's size would fall below MemReserveMiB (or legacy MemoryLow() is true), and clamps reported free memory.
	CheckPhysicalMemory bool
	// ActiveVCPUs reports measured active vCPUs consumed by running VMs on this host (nil when unmeasured).
	ActiveVCPUs func() float64
	// PhysicalCores is the number of physical CPU cores available to VMs on this host (<= 0 when unmeasured).
	PhysicalCores int
	// EnforceActiveVCPUs, when true with ActiveVCPUs and PhysicalCores set, refuses new sandbox starts (create,
	// ready-clone claim, refill, template boot) once measured active vCPUs no longer fit within PhysicalCores.
	EnforceActiveVCPUs bool
	// MemAvailableMiB reads the host's current physical MemAvailable in MiB (fresh per admission check). When set with
	// MemReserveMiB > 0 and CheckPhysicalMemory, projected physical headroom governs admission instead of MemoryLow.
	MemAvailableMiB func() int
	// MemReserveMiB is the physical MemAvailable floor in MiB enforced by CheckPhysicalMemory.
	MemReserveMiB int
	// PhysSettleWindow is how long an admitted VM's size stays subtracted from MemAvailableMiB as admitted-but-not-yet-
	// resident memory (default DefaultPhysSettleWindow).
	PhysSettleWindow time.Duration
	// MemCapMiB is the memory the host's sandboxes may come to own, all together (0: unchecked). Pressure carries the
	// kernel's memory-pressure signal (memguard.go).
	MemCapMiB int
	Pressure  <-chan struct{}
	// DiskFree reports the local root's free space in bytes (DiskFreeOf); nil leaves the disk unchecked. DiskReserveMiB
	// is the space no checkpoint takes (DefaultDiskReserveMiB when zero; negative: none) (diskguard.go).
	DiskFree       func() (int64, error)
	DiskReserveMiB int
	// DiskMiB is each template's disk as the guard counts it, its allocated blocks: the headroom a running sandbox owes
	// for its next writes beside its checkpoint (diskguard.go).
	DiskMiB map[string]int
	// VMVCPULimit is how many VM vCPUs the host can hold (on a nested host, 4 per host vCPU, paused VMs included);
	// within 10% of it warm and paused sandboxes go local at once. 0: no limit.
	VMVCPULimit int
	// Ready is how many ready clones to keep per template.
	Ready map[string]int
	// Max caps sandboxes and ready clones together.
	Max int
	// Sizes are each template's vCPUs and memory, for the meter.
	Sizes map[string]Size
	// NoAgent are the goldens that run no data-plane agent (the host's sizes, on the runner's root file system): a
	// sandbox made from one could never report itself idle, so a create naming one is refused (issue 510).
	NoAgent map[string]bool
	// AgentOptional are goldens served without the agent on purpose (an engine benchmark host's sizes): a create from
	// one is not refused for an agent that does not answer.
	AgentOptional map[string]bool
	// WarmCommand runs in each ready clone before it is paused, so its first command after a create finds the guest's
	// pages already mapped. Default "true".
	WarmCommand string
	// WarmReadyPortsTeams lists the teams whose team-template ready clones have their listening servers asked for "/"
	// before they are paused (warmReadyPorts), so a create's first preview finds the dev server's first answer done.
	// Only the listed teams: an unasked request to a team's own service could change its state. Empty: none.
	WarmReadyPortsTeams []string
	// RefillAtOnce caps how many ready clones are prepared at the same time. Default 6.
	RefillAtOnce int
	// KeepReadyClock pauses team-template ready clones as before, their guest clocks running while they wait in the
	// pool. Unset, a clone whose VMM carries engine patch 0010 waits with its clock standing still (clockFreezer).
	KeepReadyClock bool
	// ReadySettle is how long a team-template ready clone that will wait with its clock frozen runs after its refill's
	// warm-up before it is paused (settleReadyClone), so the work its services do in their first moments after the
	// golden's restore happens there and not on the create's first request. A create waiting on the fill, or a start
	// short of disk, ends it at once. 0: none.
	ReadySettle time.Duration
	// Budget, when set, shares host-wide vCPU, memory and disk admission atomically with internal/pool (issue 395).
	Budget *capacity.Budget
	// WakeCPUOvercommit is how many times the Budget's vCPU cap a wake of a local sandbox may take vCPUs up to (issue
	// 746): a sandbox that exists shares the host's CPU with the running ones rather than be refused, while creates keep
	// the cap and memory and disk stay bounded for both. 0 means DefaultWakeCPUOvercommit; 1 or less none.
	WakeCPUOvercommit float64
	// KeepLocalRoom keeps each local (paged-out) sandbox's place, vCPUs and memory for its wake (issue 746): a create, a
	// fork or a golden's boot never takes them, and a move to local frees none for one, so a wake always finds room.
	// The host reports it (hello's localRoomReserved). odr-hostd always sets it; off, paging out makes room for creates.
	KeepLocalRoom bool
	// PausedRoomFor is how long after its pause a sandbox paused through the API keeps that room once it is local and
	// the store holds it as it is (ReleasePausedRoom, issue 1352). Past it, creates may take the room, and its resume
	// runs here only if room is free, else answers host_full and the controller restores it on another host from the
	// store. 0 gives the room back as soon as the store holds it.
	PausedRoomFor time.Duration
	// DiskStats returns (freeBytes, totalBytes, err) on the local root filesystem (DiskStatsOf), used by
	// EvictPausedLocal to enforce disk usage watermarks. Nil disables NVMe eviction.
	DiskStats func() (freeBytes, totalBytes int64, err error)
	// EvictPaused enables watermark-driven LRU eviction of stored-current paused sandboxes from local NVMe. Nil disables it.
	EvictPaused *EvictPausedOptions
	// OnKeptQuotaFull, when set, is notified non-blockingly with the team name when a jailed sandbox's move to local
	// hits per-domain kept-checkpoint quota (EDQUOT), so the host can evict older stored-current local checkpoints for
	// that team without holding the sandbox lock.
	OnKeptQuotaFull func(team string)
	// EvictKeptForTeam, when set, synchronously evicts oldest stored-current local checkpoints for team during urgent
	// flushes (MoveIdleToLocal) after an EDQUOT failure, returning the number of evicted sandboxes.
	EvictKeptForTeam func(ctx context.Context, team string) int
	// HeldMem optionally returns memory (MiB) pinned outside the manager (such as fenced jailed slots) on standalone
	// hosts where Budget is nil.
	HeldMem func() int
	// AllowedTeams, when non-empty on a jailed runtime, limits sandbox access to these numeric account ids.
	AllowedTeams []string
	// ReadyTeams lists the teams (account ids or team names) for which a jailed runtime maintains isolated per-team
	// ready clones.
	ReadyTeams []string
	// ReadyRecent keeps this many ready clones of a template for each team that created a sandbox of it on a jailed
	// host within ReadyRecentFor (default DefaultReadyRecentFor), for at most ReadyRecentTeams teams at once (default
	// DefaultReadyRecentTeams, the most recent first), each inside the team's own trust domain: a team that keeps
	// creating gets warm clones without being listed in ReadyTeams, and a team that goes quiet gives them back. 0: off.
	ReadyRecent      int
	ReadyRecentFor   time.Duration
	ReadyRecentTeams int
	// ReadyRecentBurst caps the burst-scaled ready clones kept for an active (team, template) when creates arrive
	// within ReadyRecentBurstFor (default DefaultReadyRecentBurstFor). <= ReadyRecent disables burst scaling.
	ReadyRecentBurst    int
	ReadyRecentBurstFor time.Duration
	// ReadyPrewarmedFor is how long a prepared team golden keeps a lowest-priority prewarmed ready clone when idle
	// (default DefaultReadyPrewarmedFor = 2 h). Always sits below ReadyTeams and active ReadyRecent teams.
	ReadyPrewarmedFor time.Duration
	// TeamTemplates lets carried creates name a team's own template, which the host fetches, fits with its guest
	// agents and boots in the team's trust domain (teamtemplates.go); nil: none.
	TeamTemplates *TeamTemplatesConfig
	Shapes        *ShapesConfig
	// Store keeps the sandboxes' checkpoints beside the host (statestore.go, store.go, issue 70); nil for none.
	Store StateStore
	// BaseOf names the base a template's sandboxes' stored chains start from, for the store (StoredRef.Base); nil names
	// it by the template. "" means this host knows none: the store protects none of that template's sandboxes (their
	// checkpoints are not handed to it, and they are no upload candidates).
	BaseOf func(template string) string
	// CheckpointBase gives the stored chain's full base mark for a checkpoint's file sizes.
	CheckpointBase   func(base, dir string) (string, error)
	CheckpointVMM    string
	CheckpointFormat int
	CheckpointArch   string
	// OnDeleteRefused fires only for explicit owner deletes (Destroy), never for lifetime expiry (expire), and runs
	// synchronously before Destroy returns whenever Store.Delete returns a non-nil error. Callers receive any non-nil
	// Store.Delete error, so they must filter for a stale-epoch refusal (stored.ErrStale / stored.StaleError) rather
	// than resending a delete on stored.ErrDeleted or transient errors. Durability across a host crash between removing
	// .deleted/<id> and calling Store.Delete relies on the controller-side delete record (issue 70, finding 14). Nil
	// logs the error only.
	OnDeleteRefused func(ref StoredRef, err error)
	// OnWakeBegin, when set, is called when a StateLocal wake begins and returns an idempotent release function
	// invoked once the wake and its first command (or WakeThrottleWindow) complete. Used to throttle background
	// checkpoint uploads only during active foreground wakes.
	OnWakeBegin func() func()
	// OnDiskPressure, when set, is called non-blockingly when disk space is tight during VM admission refusal,
	// disk reservation failure, or watermark eviction so background staging drops itself asynchronously without
	// ever blocking admission or eviction. Returns true when staging currently holds bytes (so non-emergency
	// eviction ticks skip victim selection until the drop frees disk on the next tick).
	OnDiskPressure func() bool
}

// Size is one template's allocation.
type Size struct {
	VCPUs  int
	MemMiB int
}

// Metered is what a clone tells the meter: its own cgroup (absolute; "" when unjailed), its VMM's process and its tap.
type Metered interface {
	MeterTarget() (cgroup string, pid int, tap string)
}

// Periodic live checkpoints are disabled (event-driven checkpoints only: customer pause, Spot notice, evacuation).
const (
	DefaultCheckpointSeconds  = 0
	MinCheckpointSeconds      = 10
	MaxCheckpointSeconds      = 86400
	DefaultCheckpointInterval = 0
)

// DirtyTracker is optionally implemented by a Clone that tracks whether its disk/state changed since a checkpoint.
type DirtyTracker interface {
	DirtySince(since time.Time) bool
}

var (
	ErrUnknownTemplate = errors.New("unknown template")
	ErrFull            = errors.New("host is full")
	ErrNotFound        = errors.New("no such sandbox")
	ErrPaused          = errors.New("sandbox is paused")
	// ErrExecTimeout is a command that ran past its timeout; it keeps running in the sandbox.
	ErrExecTimeout = errors.New("command timed out")
	ErrNotPaused   = errors.New("sandbox is not paused")
)

type sandbox struct {
	// mu guards the sandbox; a move to local disk or a durable checkpoint runs its I/O with it released
	// (sandboxlock.go), and Lock waits for that I/O to end.
	mu sandboxLock
	// events is what happened to the sandbox that its owner should see (Info.Events), newest last; kept in its local
	// record, so a restart keeps them.
	events []Event
	// runtime is what the processes the exec API started printed, and the events above, for GET runtime-logs
	// (runtimelogs.go); kept in memory only.
	runtime        runtimeLog
	id             string
	owner          Owner
	createdByToken string
	forkedFrom     string
	template       string
	checkpointBase string
	checkpointVMM  string
	// shape is the size its VM was made with (vCPUs and memory): its checkpoints carry it, and a host adopting one
	// restores it only into that shape (checkpointShapeFits). Zero when unknown (an older record).
	shape Size
	// Shaped sandboxes keep the size of their original root disk across golden replacements.
	imageDiskMiB int
	// physID is the physPending reservation id recorded when this VM was admitted (dropped under m.mu once exited).
	physID uint64
	clone  Clone
	paused bool
	// pausedAt is when its owner paused it (POST /pause, or its onTimeout "pause"): a sandbox paused that long ago by
	// more than the paused retention ends (issue 1132). Meaningful only while it is paused by its owner (userPaused).
	pausedAt time.Time
	// pausedCheckpointed records that a durable paused checkpoint was written to disk/store since the sandbox was
	// paused, so an adaptive headroom stay in RAM never weakens S3 durability. Guarded by s.mu.
	pausedCheckpointed bool
	// pauseCommit is the chain the store committed for its owner's current pause (storePausedLocked), which a repeated
	// pause answers at once; pauseSave is that pause's save, running or done, which a repeated pause joins. Both are
	// cleared by each new pause (pauseLocked) and whenever the VM runs (vmRan). Guarded by s.mu.
	pauseCommit *PausedCommit
	pauseSave   *pauseSave
	// storeFenced: a pause's save found a newer epoch owning the sandbox; this stale copy is never resumed here and ends
	// (the store's Moved). Guarded by s.mu.
	storeFenced bool
	// warmSinceUnix mirrors s.idle.warmSince (Unix ns, 0 when active/local) so idleStep can order warm/paused
	// sandboxes oldest-first without acquiring s.mu on every sandbox up front.
	warmSinceUnix atomic.Int64
	created       time.Time
	// expires ends the sandbox at that time (its ttlSeconds); zero lives until destroyed or stopped.
	expires time.Time
	// lifeFloor is the latest end an extend-only call asked for while running (in memory): ExpireIfRev never sets below
	// it.
	lifeFloor time.Time
	// Lease state (lease.go): when the lease ends, when a leases message last named the sandbox, and whether the
	// sweep (not its owner) paused it. leasePausedAt is when the sweep last paused it, and leaseBackAt when its lease
	// first came back after that (leaseBack): the policy of a paused sandbox counts from then, once per lease pause.
	// leasePausedLocal is whether it was on local disk already when the sweep paused it: an idle sandbox moved there,
	// which nothing stores (no idle uploads since #2011), and its lease's return does not store it either
	// (leaseBackStores).
	leaseUntil       time.Time
	lastListed       time.Time
	leasePaused      bool
	leasePausedLocal bool
	leasePausedAt    time.Time
	leaseBackAt      time.Time
	// unstoredAt is when this daemon's start recovered the sandbox paused on local disk with a checkpoint its store does
	// not know (storeKnower), or when the store did not take its paused checkpoint on local disk
	// (offerUnstoredAgainLocked): its upload's turn counts from then (recoveredStoreDue). Zero otherwise, and again once
	// the sandbox moves to local anew. Guarded by mu.
	unstoredAt time.Time
	// storeUnchecked marks a sandbox this daemon's start recovered paused, as given to its store, before the store was
	// asked whether it was: the daemon attaches its store after the recovery, so the idle loop asks it then
	// (recheckRecoveredStored). Guarded by mu.
	storeUnchecked bool
	// gone is set, under mu, when the sandbox is destroyed: a call that was waiting on mu answers ErrNotFound.
	gone bool
	// idle is the always-on state (idle.go).
	idle idleState
	// wakeThrottleEnd releases the host-level background upload throttle claimed by this sandbox's latest StateLocal
	// wake (closed on first command completion, pause, destroy, or wakeThrottleWindow timeout). Guarded by s.mu.
	wakeThrottleEnd   func()
	wakeThrottleTimer *time.Timer
	wakeThrottleGen   uint64
	// gen counts the sandbox's moves to local and checkpointN is when its newest checkpoint was written (Unix ns): kept
	// in its record, so a restart serves the newest of two checkpoints of one sandbox.
	gen, checkpointN int64
	// epoch is the sandbox's fence number (store.go): it only grows, with each wake on another host. Read without the
	// sandbox's lock, so a leases or stop message never waits on a sandbox a call holds.
	epoch atomic.Int64
	// genHigh is the highest generation this sandbox's checkpoints were ever given, here or (from the copies a restart
	// finds) before: a new checkpoint takes the next one, so two copies of one sandbox never share a generation and the
	// wall clock never decides between them, whatever a failed checkpoint or a rollback did (nextGen).
	genHigh int64
	// checkpointed is set once the sandbox has a checkpoint (a move to local, its owner's running checkpoint, or a
	// restart that serves it): read without its lock, so a stop orders a busy sandbox by it (stopOrder).
	checkpointed atomic.Bool
	// credit is what the sandbox counts below its size's full memory while its VM is paused (memhold.go); 0 while it
	// runs or is local.
	credit int
	// diskCredit is the disk-growth reservation released while this sandbox is paused in memory (issue 586): read
	// under s.mu, written under both s.mu and Manager.mu.
	diskCredit int
	// image is the golden image a paused clone with credit maps, held in Manager.imageRefs ("" for none).
	image string
	// caInstalled records whether this sandbox's public ephemeral egress CA has been installed in the guest VM
	// (host RAM state only; never serialized into checkpoints).
	caInstalled bool
	// secretPolicyRequired records that this sandbox must not wake or activate without an egress secret policy
	// installed in host RAM (persisted in localRecord so restarts and cross-host recovery fail closed).
	secretPolicyRequired bool
	// vmEpoch advances across VM teardown, local transitions, rollbacks, and wakes so an InstallCA running outside
	// s.mu never marks a newer or rolled-back VM instance as having the CA installed.
	vmEpoch uint64
	// volumes records the authoritative microVM persistent EBS volume bindings owned by this sandbox.
	// Persisted in localRecord so restarts and cross-host recovery fail closed on unauthenticated wakes.
	volumes []vm.CheckpointVolumeMeta
	// env holds the default environment variables (the create's env and secrets, then PUT /env) merged into exec,
	// background process, and PTY calls. secretKeys are the names whose values came from the API's `secrets`: those
	// values stay in host RAM only, never in the local record or a checkpoint, so a daemon restart or a move to another
	// host drops them (and the host's reports stop listing them); changing one needs the `secrets` scope. The rest of
	// env is kept in the local record and travels with the checkpoint. envRev orders env answers and reports.
	env        map[string]string
	secretKeys map[string]struct{}
	envRev     int64
	// masked holds every value the sandbox was given from `secrets`, removed ones included (a process started with one
	// may still print it), and redactor masks them in what the host sends back (issue 1214). RAM only, as the values
	// are. redactor is read without s.mu, so output never waits on a lifecycle change holding it.
	masked      map[string]struct{}
	maskedOrder []string
	// pinned are values a fork's parent had when the fork was made, newest generation first: kept masked as long as the
	// fork lives, within one environment's bounds.
	pinned      map[string]struct{}
	pinnedOrder []string
	redactor    atomic.Pointer[redact.Redactor]
	// netOp is the newest network change (the controller's change mark) the sandbox took: an older one is refused.
	netOp int64
	// flowsPending says an allow-list took effect but ending the slot's direct flows failed: the next policy applied
	// tries again.
	flowsPending bool
	// proxyOp is the newest of those that changed its egress proxy's policy: a controller replay read before it is
	// refused (takeProxyOp).
	proxyOp int64
	// hadSecrets says the sandbox was ever given a value from `secrets`: its memory may hold one (a process started
	// with it), so a fork, which copies that memory, needs the caller's leave to copy secrets. Kept in the record.
	hadSecrets bool
	// workdir is where commands and terminals that name no directory run; pauseOnTimeout pauses the sandbox at the end
	// of its lifetime instead of ending it. Both are kept in the local record.
	workdir            string
	pauseOnTimeout     bool
	allowPublicTraffic bool
	extendedWakeBoost  bool
	// ttl is the length of the sandbox's latest lifetime (its create's or POST /timeout's ttlSeconds; 0 for none): a
	// resume of a pause-on-timeout sandbox gives it that long again, as the relay's resume does. Kept in the record.
	ttl time.Duration
	// netNone closes the sandbox's network (its network policy "none"); allowVPC opens the deployment's private ranges
	// to it. Both are kept in the local record and applied to each slot the sandbox's VM gets (netpolicy.go).
	netNone  bool
	allowVPC bool
	// ipRules are the sandbox's IP rules (issue 968), kept and applied as its network policy is.
	ipRules IPRules
	// movableMem and movableDisk cache countedOf(s) and uncredited disk growth while s is unlocked and movable (0 while
	// moving or immovable), so concurrent admissions that miss TryLock recognize transiently locked warm sandboxes
	// without blocking on s.mu (issue 395).
	movableMem  atomic.Int64
	movableDisk atomic.Int64
	// vmDropped ensures a sandbox's live VM reservation is released at most once even under concurrent teardown;
	// read and written only under s.mu.
	vmDropped bool
	// moving, movingVCPU, movingMiB, movingDiskMiB and movingDiskWrite record this sandbox's in-flight move to local in
	// Manager.movingCount, vcpuMoving, memMoving, diskRelieving and diskRelievingWrite; written only under both s.mu
	// and Manager.mu.
	moving                                                bool
	movingVCPU, movingMiB, movingDiskMiB, movingDiskWrite int
	// Periodic incremental checkpoint and Spot interruption state (issue 118), read/written under s.mu.
	checkpointInterval time.Duration
	checkpointDisabled bool
	// storeNoted records whether the current local/paused checkpoint (s.gen) has already been queued with
	// StateStore via noteCheckpointed. Idle memory-pressure spills to local disk leave storeNoted=false so they do
	// not upload to S3 unless the box is later paused by the customer or flushed by a Spot notice. Guarded by s.mu.
	storeNoted            bool
	autoRecover           bool
	lastCheckpointAt      time.Time
	lastCheckpointAttempt time.Time
	checkpointRev         int64
	// orphanTerms marks a sandbox restored after a daemon restart: the terminals its guest still keeps have no client
	// and no keeper entry any more, and its next wake ends them (OnOrphanTerminals).
	orphanTerms bool
	// lifeRev orders the changes to the sandbox the controller's directory mirrors (paused, its lifetime): each such
	// change takes a larger one (bumpLifeRev), and lifecycle answers and reports carry it, so the directory never takes
	// a late answer or an old report over a newer change. Set when the sandbox is made or restored here (the host's
	// clock, in microseconds), so even a first report carries one.
	lifeRev           int64
	interrupted       bool
	interruptedAt     time.Time
	interruptedReason string
	// recoverPreSaved records that AdoptLocalForRecover already folded and persisted RecoverAdopted's pre-activate
	// metadata (expiry, ttl, sandbox.recovered event, paused=true) into sandbox.json so RecoverAdopted skips a second
	// redundant replaceSynced fsync before Activate. Guarded by s.mu.
	recoverPreSaved bool
}

// Created describes a new sandbox.
type Created struct {
	ID       string `json:"id"`
	Template string `json:"template"`
	// From is "ready", "new", "fork", or "kept", the source of the new sandbox.
	From string `json:"from"`
	// ForkedFrom names the parent sandbox when From is "fork".
	ForkedFrom string `json:"forkedFrom,omitempty"`
	KeptFrom   string `json:"keptFrom,omitempty"`
	// ExpiresAt is when the sandbox ends automatically, if a ttlSeconds was configured at creation or fork.
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
	// Timings are the create's steps in milliseconds (resume, or restore with the engine's own steps, and activate), and
	// agent: the check that its data-plane agent answers (issue 510).
	Timings map[string]float64 `json:"timings,omitempty"`
	// MountedVolumes carries explicit per-volume mount acknowledgements returned only after host bind + guest ext4 mount.
	MountedVolumes []MountedVolumeAck `json:"mountedVolumes,omitempty"`
}

// timed is a clone that reports the time of its restore's steps.
type timed interface {
	StepTimings() map[string]time.Duration
}

func msOf(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

// Manager owns a host's sandboxes and ready clones.
type Manager struct {
	keptMu sync.Mutex
	kept   map[string]*keptCheckpoint
	// keptHeld are kept checkpoints whose metadata a restart could not read (an I/O error, not proof they are gone):
	// their files stay, and no sweep takes them (under keptMu).
	keptHeld map[string]bool
	// keptStore stores new kept checkpoints and fetches stored ones (SetKeptStore; under keptMu).
	keptStore KeptStore
	// keptLost are the unstored kept copies a restart removed, to report kept-lost (TakeLostKept; under keptMu).
	keptLost []control.KeptReport
	// keptSizes are the shapes of templates this host knows only from a kept checkpoint restored here (a team
	// template whose golden was evicted): sizeOf counts their sandboxes by it, the same at every reserve and release.
	keptSizeMu sync.Mutex
	keptSizes  map[string]Size

	// pausedRetention is how long a sandbox its owner paused is kept (nanoseconds; 0 for DefaultPausedRetention): the
	// controller sets it with each leases message (issue 1132).
	pausedRetention atomic.Int64
	// pausedRetentionSet says the controller has named the retention: until then a host with a controller ends no
	// paused sandbox for it, so a restart never applies the default to a longer setting (issue 1132).
	pausedRetentionSet atomic.Bool
	// leasesOn mirrors leases (EnableLeases) for readers holding a sandbox's lock, which never take m.mu for it.
	leasesOn atomic.Bool
	rt       Runtime
	// revMu orders the lifecycle revision floor's saves; revSaved is the floor saved (reserveRev).
	revMu    sync.Mutex
	revSaved int64
	o        Options
	prefix   string
	known    map[string]bool
	// agentRefused counts new clones whose guest refused the data-plane agent's port, each ended (agentAnswers).
	agentRefused int
	mu           sync.Mutex
	// adoptMu orders AdoptLocal calls: two fetches of one sandbox never both take its place.
	// Lock order: adoptMu -> s.mu -> floorMu -> m.mu -> m.gmu.
	adoptMu sync.Mutex
	// floorMu serializes durable updates to .epochs/<id> outside m.mu (raiseFloor).
	floorMu sync.Mutex
	// epochFloors mirrors floors persisted by raiseFloor so AdoptLocal can re-check them under m.mu without I/O.
	epochFloors map[string]int64
	// endingID tracks an open channel per sandbox ID between take and the completion of end or endMoved (including
	// storedEnd / Store.Forget). Waiters must release s.mu and m.mu before waiting on the channel.
	endingID map[string]chan struct{}
	// adoptingID tracks an open channel per sandbox ID while AdoptLocal is replacing a stale copy or publishing a
	// fetched copy, so Destroy waits and retries instead of returning ErrNotFound across the handoff. Waiters must
	// release adoptMu, s.mu, floorMu and m.mu before waiting on the channel.
	adoptingID map[string]chan struct{}
	// ownerDeleted remembers sandbox IDs explicitly deleted by their owner on this host (Destroy, or a delete mark
	// finished during Recover) so a concurrent or late AdoptLocal in the same process is refused even after
	// dropMarkIfUnused removes .deleted/<id>.
	ownerDeleted     map[string]bool
	ready            map[string][]Clone
	filling          map[string]int
	teamReady        map[teamTemplate][]Clone
	teamFilling      map[teamTemplate]int
	readyClockSynced map[Clone]time.Time
	// readyClockFrozen holds the ready clones paused with their guest clocks standing still (engine VMM patch 0010):
	// their wall clocks read behind by their wait in the pool, so a claim must set them before handing one out.
	readyClockFrozen map[Clone]bool
	// fillWaiters and fillWaiting coordinate creates that arrive while a ready-clone fill for the exact same
	// (team, template) is already in flight, letting the create claim that finishing fill through admitVM(startReady)
	// instead of launching a competing RestoreFor. Guarded by m.mu.
	fillWaiters map[teamTemplate]chan struct{}
	fillWaiting map[teamTemplate]int
	// readyWarms are the ready-clone fills warming their servers now (warmReadyPorts), by fill key: a create that waits
	// on such a fill, or a start short of disk that waits on fills, ends their warm-ups so the fills finish at once.
	readyWarms map[teamTemplate]map[*readyWarm]struct{}
	// recent is when each team last created a sandbox of each template on a jailed host (ReadyRecent).
	// prewarmed tracks speculatively prewarmed team templates in a lower priority tier than real creates.
	recent map[teamTemplate]time.Time
	// localHeld is the room each local (paged-out) sandbox's wake takes back: a place, its vCPUs and its memory. A
	// create, a fork or a golden's boot never takes it (localReserveLocked), so a wake always finds its room (issue
	// 746). Set when a sandbox goes local, cleared in the step its wake counts its VM; entries of sandboxes no longer
	// in live are dropped when read. Under mu.
	localHeld map[*sandbox]localHold
	// creditKept is every paused sandbox's credit (memhold.go): memory it no longer counts but takes back when it
	// resumes. With KeepLocalRoom a create leaves it too (keptForWakesLocked), as it leaves local sandboxes' room, so a
	// resume, and a wake after it, always fit (issue 1241). Under mu.
	creditKept        int
	wakeReservedMem   atomic.Int64
	wakeReservedVCPUs atomic.Int64
	recentCreates     map[teamTemplate][]time.Time
	prewarmed         map[teamTemplate]time.Time
	prewarmTargets    map[teamTemplate]int
	prewarmPriorities map[teamTemplate]int
	// publicTargets holds controller-assigned shared unclaimed ready-clone targets for public templates (POST /v1/public-ready).
	publicTargets    map[string]int
	publicMaxPerHost int
	// teamWSGen records the highest working-set.list generation already refreshed for each (team, template). Under mu.
	teamWSGen map[teamTemplate]uint64
	// closedNew: the host is draining and takes no new sandbox (CloseNew); admitting counts new sandboxes admitted and
	// not yet published or given up (AdmitNew).
	closedNew bool
	// volumes owns host-local persistent EBS volume locks, idle volume tracking, and the fsynced resumeNonce journal.
	volumes *VolumeLedger
	// volumeReleases caches recent generation-specific volume release acks keyed by sandbox ID for stopAndAck.
	volumeReleasesMu sync.Mutex
	volumeReleases   map[string][]control.VolumeReleaseAck
	onVolumeReleased func([]control.VolumeReleaseAck)
	admitting        int
	// tt tracks dynamic goldens, including team templates and extra shapes.
	tt *teamTemplatesState
	// busyLockTimeout bounds retries when a warm sandbox is skipped on TryLock (default in jailed.go).
	busyLockTimeout time.Duration
	// creating counts creates restoring a fresh clone; the refill waits while any does, so a request never queues
	// behind clones being prepared for later requests.
	creating int
	live     map[string]*sandbox
	count    int
	wake     chan struct{}
	// leases is on with a controller; lastLeases is when its last leases message arrived (lease.go).
	leases     bool
	lastLeases time.Time
	now        func() time.Time
	// wakes counts warm and local sandboxes brought back to active.
	wakes atomic.Int64
	// idleWork runs the idle loop's slow steps off the loop (idle_work.go); relieving is set while a memory-pressure
	// relief runs beside the loop.
	idleWork  *idleWork
	relieving atomic.Bool
	// idleTickEvery is the idle loop's tick (ns), 0 until it runs: a timer wake due before the next tick is armed to
	// start at its own time (armTimerWake).
	idleTickEvery atomic.Int64
	// guestEvents takes what happened inside a sandbox, for the controller (OnGuestEvent), and guests is the guest
	// watch's record of each sandbox it read (guestwatch.go).
	guestEvents atomic.Pointer[func(control.SandboxEvent)]
	guests      guestWatch
	// idleStopped is set once the host received a Spot interruption notice (StopIdling).
	idleStopped atomic.Bool
	// clockFailed counts guests whose clock could not be set before they were handed out (syncGuestClock).
	clockFailed atomic.Int64
	// killed are VMs lost while their sandboxes should run; memCache is the committed memory as of the last step,
	// for the refill (which holds m.mu and must not take sandbox locks).
	killed killLog
	// memUsed is what the VMs counted in count may come to own, each at its size's full memory: the one number the
	// memory guard admits against, kept under mu with count (addVM), so concurrent creates and wakes never pass it.
	// movingCount, memMoving, diskRelieving and diskRelievingWrite track sandboxes whose relieveFor move to local is
	// currently running (places, memory, net disk room freed, and upper-bound checkpoint bytes being written).
	memUsed, memMoving, vcpuMoving, shapedMovingMem int
	readyDroppingVCPUs                              int
	movingCount, diskRelieving, diskRelievingWrite  int
	// memOutside is the memory work outside any VM holds through ReserveMem (a stored upload building a whole
	// checkpoint's delta): counted beside memUsed by every admission (heldMem), never a VM's. outside are those holds,
	// which a create or a wake short of memory ends (preemptOutsideLocked).
	memOutside int
	outside    map[*outsideHold]bool
	// lingeringIDs counts, per sandbox ID, the VMMs of it that outlived their kill and still run (holdUntilGone): a
	// host that may still run one holds the sandbox, whatever its records say (MovedReleased).
	lingeringIDs map[string]int
	// vmDiskMiB is what the VMs counted in count may take on the local root (diskguard.go); pausedDiskMiB is the
	// disk-growth credit held by paused-in-memory sandboxes (issue 586); jobDiskMiB is what live runner pool job VMs
	// owe (issue 585); disksRefused and movesHeldForDisk count the disk guard's refusals.
	vmDiskMiB, pausedDiskMiB, jobDiskMiB, disksRefused, movesHeldForDisk int
	// diskMoving is what the moves to local writing now may take; diskReserved is what in-flight stored checkpoint
	// downloads reserved via ReserveDisk (counted in diskOwedLocked as well as beside diskMoving). diskProblem says why
	// the free space is unread, and diskFault why moves are held now ("" when not). wakesRefusedDisk counts wakes and
	// resumes refused for disk; cannotWake are the sandboxes whose last wake or resume was refused, by needed MiB, until
	// they wake, end or room returns (Disk); wakeRefusals are the times of the refusals in the last hour.
	diskMoving             int
	diskReserved           int
	diskProblem, diskFault string
	wakesRefusedDisk       int
	cannotWake             map[string]int
	wakeRefusals           []time.Time
	// lingering counts VMs uncounted by their sandbox whose VMM outlived the kill: their memory and place stay
	// counted until they are gone (holdUntilGoneLocked).
	lingering int
	// physPending tracks memory recently admitted under CheckPhysicalMemory that may not yet be resident in
	// /proc/meminfo's MemAvailable reading (issue 1154), guarded by m.mu.
	physPending   []physAdmission
	physPendingID uint64
	// doorPasses counts the admissions the door granted, by kind (door.go).
	doorPasses map[startKind]int
	// reserving counts creates and wakes making room (memguard.go: reserve): the refill waits while any does, so the
	// memory a move to local frees goes to the request it was freed for.
	reserving int
	// uploadRoomMissAt is when a stored full upload last ended ready clones and still missed its hold (it did not fit,
	// or a create or a wake took it), uploadRoomMissMiB that upload's size, and uploadRoomMisses how many such misses
	// came in a row (ReserveMemMakingRoom): none ends for an upload at least that large again until uploadRoomWait has
	// passed, so a host whose free memory those clones barely held never ends and remakes its whole stock every round.
	uploadRoomMissAt  time.Time
	uploadRoomMissMiB int
	uploadRoomMisses  int
	// The resume queue (memhold.go: admit): tickets from admitHead to admitTail wait first-come for waitNeed MiB in
	// all; admitGone are tickets that gave up out of turn. freed is closed whenever memory or the queue frees.
	admitHead, admitTail uint64
	admitGone            map[uint64]bool
	waitNeed             int
	freed                chan struct{}
	// Resumes that waited for memory and how long, and those refused after waiting.
	resumeWaits                    int
	resumeWaitTotal, resumeWaitMax time.Duration
	resumesRefused                 int
	// wakesOverCap counts the wakes admitted past the strict vCPU cap (WakeCPUOvercommit), for the state report.
	wakesOverCap int
	// images are the golden images paused clones with credit map, each counted once while any does, at the size it
	// was counted at. imageSize stands in for the image's allocated size in tests.
	images    map[string]*imageCount
	imageSize func(path string) int
	// freedGen counts the times memory or the resume queue freed (freedLocked): a refused timer resume tries again once
	// it moves, without waiting out its backoff. memFreedSeq and memFreedAt move only when memUsed strictly drops, so
	// resume wait extensions track real memory progress rather than queue wakes (issue 575).
	freedGen    uint64
	memFreedSeq uint64
	memFreedAt  time.Time
	// resumeProgress and resumeWaitLimit override the package constants of the same names in tests.
	resumeProgress, resumeWaitLimit time.Duration
	// madeRoom, for tests, runs after a request moved a sandbox to local and before it reserves again.
	madeRoom func()
	// beforeAdoptPublish, for tests, runs in AdoptLocal after recoverDir and before clearing .ended and locking m.mu.
	beforeAdoptPublish func()
	// gone are called with each sandbox's id once it is removed, however it ended (destroy, stop, lease sweep).
	// claimed holds IDs a create asked for (CreateAs) while it runs, so a second create of the same ID is refused.
	claimed map[string]bool
	// createEnds holds, for each ID a create named (CreateWithOptions) while it runs, a channel closed once it ends: by
	// then its sandbox is in live, or the create failed. A carried delete of the ID waits for it (DestroyCarried).
	createEnds map[string]chan struct{}
	// spent holds every ID a create has asked for (CreateAs), in order, so an ID is taken once: a create that names
	// one already asked for is refused, even after that sandbox ended or its create failed. It keeps the last
	// maxSpentIDs IDs; the controller picks 64 random bits per ID, so only a replay ever repeats one.
	// spent holds requested IDs from CreateAs so replays are refused; spentPerm holds ended, deleted and recovered
	// IDs, which are never evicted so an ended or deleted sandbox ID is never taken again (issue 495).
	spent      map[string]bool
	spentPerm  map[string]bool
	spentOrder []string
	// spentFile keeps spent across restarts (spentPath); endings why sandboxes ended without their owner's delete
	// (endings.go).
	spentFile *os.File
	endings   map[string]Ending
	// endingsPruned is when the endings older than endingsFor were last dropped (pruneEndingsLocked).
	endingsPruned time.Time
	gmu           sync.Mutex
	gone          []func(id string)
	// orphans run when a sandbox restored after a restart first runs again (OnOrphanTerminals).
	orphans []func(id string)
	// rolled run with each sandbox put back at a checkpoint of the given time (OnRollback).
	rolled []func(id string, checkpointAt time.Time)
	// woke run with each sandbox that woke from warm or local (OnWake).
	woke         []func(id string)
	added        []func(id string)
	readyChanged []func()
	// evictedLocal remembers (id -> team) for paused sandboxes whose local NVMe copy was evicted by EvictPausedLocal
	// (bounded to maxEvictedLocalRemembered), so a racing POST /resume or POST /pause answers ErrEvicted instead of 404.
	evictedLocal   map[string]string
	evictedOrder   []string
	pendingEvicted map[string]EvictedSandbox
	// evictingTeam maps sandbox id -> team while takeForEviction..finishEnding (checkpoint removal) is in flight,
	// and keptEvictSem serializes per-team eviction relief across the async loop and MoveIdleToLocal. Guarded by mu.
	evictingTeam map[string]string
	keptEvictSem map[string]chan struct{}
	// evictTier tracks active disk-watermark hysteresis across ticks (0=normal, 1=high 70%->60%, 2=emergency 85%->75%).
	evictTier int
	// onKeptQuotaFull and evictKeptForTeam relieve per-domain kept-checkpoint quota (EDQUOT) pressure. Guarded by gmu.
	onKeptQuotaFull  func(team string)
	evictKeptForTeam func(ctx context.Context, team string) int
	// stopping: closeAll has begun; every call gets ErrStopping.
	stopping bool
	// beforeStop runs at the start of a planned stop, before any sandbox is paused (OnStop).
	beforeStop func()
	// minMoveTime and stopGrace are the constants of the same names; tests that cut a stop short set them.
	minMoveTime, stopGrace time.Duration
	// ending counts taken sandboxes whose end call is still running; endingDone closes when it reaches zero so
	// closeAll waits (within its stop deadline) for in-flight ending and delete flushes before returning.
	ending     int
	endingDone chan struct{}
	// adopting counts AdoptLocal calls inside their post-waitEnding filesystem and publish phase; adoptingDone closes
	// when it reaches zero so closeAll drains them before releasing rootLock.
	adopting     int
	adoptingDone chan struct{}
	// stopFinished closes when a planned stop's workers are done, which may be after closeAll returned (tests wait).
	stopFinished <-chan struct{}
	// stopMoved are the sandboxes this stop moved to local (reportStop).
	stopMoved map[*sandbox]bool
	// rootLock is the local root's daemon lock (quarantine.Lock), held while the manager serves it.
	rootLock func()
	// secretProxy holds the host egress secret-injection proxy manager and its gateway listener endpoints (issue 59).
	secretProxy    *secretproxy.Manager
	secretProxyCfg SecretProxyConfig
}

// OnAdded registers f to run with each new sandbox's id, once it is listed (for an immediate report to the
// controller, so its directory knows a sandbox created directly within milliseconds).
func (m *Manager) OnAdded(f func(id string)) {
	m.gmu.Lock()
	defer m.gmu.Unlock()
	m.added = append(m.added, f)
}

// OnGone registers f to run with each removed sandbox's id.
func (m *Manager) OnGone(f func(id string)) {
	m.gmu.Lock()
	defer m.gmu.Unlock()
	m.gone = append(m.gone, f)
}

// OnReadyChanged registers f to run when a team ready clone is stocked (so the host can report updated ready counts
// to the controller immediately rather than waiting for the next periodic state heartbeat).
func (m *Manager) OnReadyChanged(f func()) {
	m.gmu.Lock()
	defer m.gmu.Unlock()
	m.readyChanged = append(m.readyChanged, f)
}

func (m *Manager) notifyReadyChanged() {
	m.gmu.Lock()
	fns := append([]func(){}, m.readyChanged...)
	m.gmu.Unlock()
	for _, f := range fns {
		f()
	}
}

// OnOrphanTerminals registers f to run, once, when a sandbox restored after a daemon restart first runs again: the
// terminals its guest keeps belonged to the old daemon's connections.
func (m *Manager) OnOrphanTerminals(f func(id string)) {
	m.gmu.Lock()
	defer m.gmu.Unlock()
	m.orphans = append(m.orphans, f)
}

// OnWake registers f to run, in its own goroutine, with each sandbox that runs again: woken from warm or local, or
// resumed from a pause (its owner's, or its lease's).
func (m *Manager) OnWake(f func(id string)) {
	m.gmu.Lock()
	defer m.gmu.Unlock()
	m.woke = append(m.woke, f)
}

// ranAgain runs the OnWake hooks for a sandbox that runs again; the caller holds s.mu.
func (m *Manager) ranAgain(s *sandbox) {
	vmRan(s)
	m.gmu.Lock()
	fs := append([]func(string){}, m.woke...)
	m.gmu.Unlock()
	for _, f := range fs {
		go f(s.id)
	}
}

// runsNow says whether sandbox id runs (not paused, warm, local or waking), without waking it.
func (m *Manager) runsNow(id string) bool {
	m.mu.Lock()
	s := m.live[id]
	m.mu.Unlock()
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.gone && !s.paused && s.idle.wakePending == "" && (s.idle.state == StateActive || s.idle.state == "")
}

// SetKeptEvictor wires callbacks invoked when a jailed sandbox's move to local hits per-domain kept-checkpoint quota
// (EDQUOT): onFull runs non-blockingly under idleStep/toLocal, and evictSync runs synchronously (without s.mu held)
// during MoveIdleToLocal flushes.
func (m *Manager) SetKeptEvictor(onFull func(team string), evictSync func(ctx context.Context, team string) int) {
	m.gmu.Lock()
	m.onKeptQuotaFull = onFull
	m.evictKeptForTeam = evictSync
	m.gmu.Unlock()
}

func (m *Manager) notifyKeptQuotaFull(team string) {
	if team == "" {
		return
	}
	m.gmu.Lock()
	fn := m.onKeptQuotaFull
	m.gmu.Unlock()
	if fn != nil {
		fn(team)
	}
}

func (m *Manager) keptEvictor() func(ctx context.Context, team string) int {
	m.gmu.Lock()
	fn := m.evictKeptForTeam
	m.gmu.Unlock()
	return fn
}

// OnRollback registers f to run with each sandbox put back at its checkpoint, and that checkpoint's time: what ran
// after it is lost, the processes the API started then included.
func (m *Manager) OnRollback(f func(id string, checkpointAt time.Time)) {
	m.gmu.Lock()
	defer m.gmu.Unlock()
	m.rolled = append(m.rolled, f)
}

// DefaultIdle is how long a sandbox created with no idle time of its own stays active after its last call before it
// pauses itself: the host's idle setting (0 when it never idles).
func (m *Manager) DefaultIdle() time.Duration { return m.o.Idle }

// New returns a manager; prefix starts every sandbox id (it names the host, so a client can route by id).
func New(rt Runtime, o Options, prefix string) *Manager {
	if o.WarmCommand == "" {
		o.WarmCommand = "true"
	}
	if o.Idle == 0 {
		o.Idle = DefaultIdle
	} else if o.Idle < 0 {
		o.Idle = 0
	}
	if o.LocalAfter == 0 {
		o.LocalAfter = DefaultLocalAfter
	} else if o.LocalAfter < 0 {
		o.LocalAfter = 0
	}
	if o.LocalAfterHeadroom < 0 {
		o.LocalAfterHeadroom = 0
	}
	if o.PauseStoreWait == 0 {
		o.PauseStoreWait = DefaultPauseStoreWait
	}
	known := map[string]bool{}
	for _, t := range rt.Templates() {
		known[t] = true
	}
	m := &Manager{
		rt: rt, o: o, prefix: prefix, known: known,
		ready: map[string][]Clone{}, filling: map[string]int{},
		teamReady: map[teamTemplate][]Clone{}, teamFilling: map[teamTemplate]int{},
		fillWaiters: map[teamTemplate]chan struct{}{}, fillWaiting: map[teamTemplate]int{},
		localHeld: map[*sandbox]localHold{},
		recent:    map[teamTemplate]time.Time{}, recentCreates: map[teamTemplate][]time.Time{},
		prewarmed: map[teamTemplate]time.Time{}, prewarmTargets: map[teamTemplate]int{},
		prewarmPriorities: map[teamTemplate]int{},
		teamWSGen:         map[teamTemplate]uint64{},
		tt:                newTeamTemplatesState(),
		live:              map[string]*sandbox{},
		onKeptQuotaFull:   o.OnKeptQuotaFull,
		evictKeptForTeam:  o.EvictKeptForTeam,
		wake:              make(chan struct{}, 1), minMoveTime: minMoveTime, stopGrace: stopGrace,
		idleWork: newIdleWork(),
	}
	if o.Budget != nil {
		o.Budget.OnFree(capacity.ClassCI, m.notifyBudgetFreed)
	}
	if sub, ok := rt.(workingSetSubscriber); ok {
		sub.SetWorkingSetHook(m.RefreshTeamReadyForWorkingSet)
	}
	return m
}

func (m *Manager) newID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return m.prefix + "-" + hex.EncodeToString(b)
}

func (m *Manager) poke() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// Run keeps the ready clones topped up until ctx ends, then destroys everything.
func (m *Manager) Run(ctx context.Context) {
	go m.idleLoop(ctx, 250*time.Millisecond)
	grower, _ := m.rt.(diskGrower)
	if grower != nil {
		go m.diskGrowLoop(ctx, grower, 2*time.Second)
	}
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		m.refill(ctx)
		m.sweep(ctx)
		m.expire()
		select {
		case <-ctx.Done():
			m.closeAll()
			return
		case <-m.wake:
		case <-t.C:
		}
	}
}

// diskGrowLoop raises jailed VMs' XFS project quotas on a dedicated ticker so slow refill or sweep passes never delay
// quota growth for a guest writing into a thin-provisioned sparse disk.
func (m *Manager) diskGrowLoop(ctx context.Context, grower diskGrower, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			grower.GrowDisks()
		}
	}
}

// refillFits says whether one more ready clone of t fits in memory; the refill never moves anything to local.
// The caller holds m.mu.
// refillFitsLocked admits a ready clone through the door (door.go): one that does not fit is skipped, never made room
// for, and tried again at the next pass; the caller holds m.mu.
func (m *Manager) refillFitsLocked(t string) bool {
	ok, _ := m.refillFitsLockedID(t)
	return ok
}

func (m *Manager) refillFitsLockedID(t string) (bool, uint64) {
	ok, _, id := m.refillAdmitLocked(t)
	return ok, id
}

// refillAdmitLocked admits a ready clone of t through the door, as refillFitsLockedID does; coresShort says it was
// refused for the host's measured cores (activeCPUFull), which ending another ready clone cannot help: a paused clone
// uses none. The caller holds m.mu.
func (m *Manager) refillAdmitLocked(t string) (ok, noEvict bool, physID uint64) {
	s := start{kind: startRefill, t: t}
	// Ending a paused ready clone frees neither active CPU cores nor physical RAM below MemReserveMiB, and a refill
	// must not evict clones while a waiting resume needs memory.
	if m.activeCPUFull(s) || m.waitNeed > 0 || m.physMemLowLocked(s) {
		return false, true, 0
	}
	// Keep all shaped ready clones together within 40% of MemCapMiB so large shaped templates never starve smaller
	// unshaped templates out of host RAM.
	if lim := m.shapedReadyMemLimitLocked(); lim > 0 && isShapedTemplate(t) {
		need := m.memOf(t)
		if need > lim {
			return false, true, 0
		}
		if m.shapedReadyMemUsedLocked()+need > lim {
			return false, false, 0
		}
	}
	place, cpuOK, mem, disk := m.tryAdmitLocked(s)
	if place && cpuOK && mem && disk {
		m.passLocked(s)
		return true, false, m.recordPhysPendingLocked(m.physMemNeed(s))
	}
	return false, false, 0
}

// addVM counts n more VMs of template t (n < 0: fewer) toward Max and their memory toward MemCapMiB; the caller holds
// m.mu.
func (m *Manager) addVM(t string, n int) {
	m.addVMWithDisk(t, n, m.diskOf(t))
}

func (m *Manager) addVMWithDisk(t string, n, diskMiB int) {
	m.addVMSized(n, m.memOf(t), diskMiB)
}

// addVMSized is addVMWithDisk for VMs of memEach MiB counted (memOf) each. The caller holds m.mu.
func (m *Manager) addVMSized(n, memEach, diskMiB int) {
	m.count += n
	delta := n * memEach
	m.memUsed += delta
	m.vmDiskMiB += n * diskMiB
	if delta < 0 {
		m.memFreedLocked()
	} else if n < 0 {
		m.freedLocked()
	}
}

// dropVM uncounts a sandbox's VM once (guarded by s.vmDropped), releasing any shared host budget outside m.mu before
// clearing s.moving and waking waiters so woken callers always observe the freed budget. The caller holds s.mu and must
// not hold m.mu.
func (m *Manager) dropVM(s *sandbox) {
	m.mu.Lock()
	rel, memDropped := m.dropVMStartLocked(s)
	m.mu.Unlock()
	m.finishDropVM(s, rel, memDropped)
}

// dropVMLocked uncounts a sandbox's VM under m.mu when no shared host Budget requires unlocking before release.
func (m *Manager) dropVMLocked(s *sandbox) {
	_, _ = m.dropVMStartLocked(s)
}

func (m *Manager) dropVMStartLocked(s *sandbox) (rel capacity.Resources, memDropped bool) {
	if s.vmDropped {
		m.clearMemMoveLocked(s)
		return capacity.Resources{}, false
	}
	s.vmDropped = true
	before := m.memUsed
	counted := m.memOf(s.template) - s.credit
	diskMiB := m.diskFor(s.template, s.imageDiskMiB)
	diskCounted := max(0, diskMiB-s.diskCredit)
	m.count--
	m.memUsed -= counted
	m.vmDiskMiB -= diskMiB
	vcpus := m.vcpuOf(s.template)
	lingered := m.holdUntilGoneWithVCPULocked(s.clone, s.id, vcpus, counted)
	if !lingered && s.physID != 0 {
		m.dropPhysPendingLocked(s.physID)
	}
	s.physID = 0
	rel = capacity.Resources{VCPUs: vcpus, MemMiB: counted, DiskMiB: diskCounted}
	if lingered {
		rel.VCPUs, rel.MemMiB = 0, 0
	}
	m.creditKept -= s.credit
	s.credit = 0
	m.syncWakeMemLocked()
	m.clearDiskCreditLocked(s)
	rel.MemMiB += m.releaseImageLocked(s)
	memDropped = m.memUsed < before
	if m.o.Budget == nil || (rel.VCPUs == 0 && rel.MemMiB == 0 && rel.DiskMiB == 0) {
		m.clearMemMoveLocked(s)
		if memDropped {
			m.memFreedLocked()
		} else {
			m.freedLocked()
		}
		return capacity.Resources{}, false
	}
	return rel, memDropped
}

func (m *Manager) finishDropVM(s *sandbox, rel capacity.Resources, memDropped bool) {
	if m.o.Budget == nil || (rel.VCPUs == 0 && rel.MemMiB == 0 && rel.DiskMiB == 0) {
		return
	}
	m.releaseBudget(rel)
	m.mu.Lock()
	m.clearMemMoveLocked(s)
	if memDropped || rel.MemMiB > 0 {
		m.memFreedLocked()
	} else {
		m.freedLocked()
	}
	m.mu.Unlock()
}

// goneTeller is a clone that says when its last VMM is gone (vmClone.Gone): nil when it never had one.
type goneTeller interface {
	Gone() <-chan struct{}
}

// holdUntilGoneLocked keeps counting a VM the caller just uncounted, its mib of memory and its place, while its VMM
// outlives the kill (issue 486): the kernel still holds that memory, so the guard must not admit another VM into it.
// A watcher uncounts it once the VMM is gone. The caller holds m.mu.
func (m *Manager) holdUntilGoneLocked(c Clone, name string, mib int) {
	m.holdUntilGoneWithVCPULocked(c, name, 0, mib)
}

func (m *Manager) holdUntilGoneWithVCPULocked(c Clone, name string, vcpus, mib int) bool {
	g, ok := c.(goneTeller)
	if !ok {
		return false
	}
	gone := g.Gone()
	if gone == nil {
		return false
	}
	select {
	case <-gone:
		return false
	default:
	}
	// Its disk blocks stay allocated until it exits too; the disk guard sees those through the free space it reads.
	m.count++
	m.memUsed += mib
	m.lingering++
	if m.lingeringIDs == nil {
		m.lingeringIDs = map[string]int{}
	}
	m.lingeringIDs[name]++
	log.Printf("error: sandbox %s: its VMM outlived the kill; its %d MiB stay counted until it is gone", name, mib)
	go func() {
		<-gone
		m.mu.Lock()
		m.count--
		m.memUsed -= mib
		m.lingering--
		if m.lingeringIDs[name]--; m.lingeringIDs[name] <= 0 {
			delete(m.lingeringIDs, name)
		}
		rel := capacity.Resources{VCPUs: vcpus, MemMiB: mib}
		if m.o.Budget == nil || (rel.VCPUs == 0 && rel.MemMiB == 0) {
			if mib > 0 {
				m.memFreedLocked()
			} else {
				m.freedLocked()
			}
			m.mu.Unlock()
		} else {
			m.mu.Unlock()
			m.releaseBudget(rel)
			m.mu.Lock()
			if mib > 0 {
				m.memFreedLocked()
			} else {
				m.freedLocked()
			}
			m.mu.Unlock()
		}
		m.poke()
		log.Printf("sandbox %s: its VMM is gone; its memory is free", name)
	}()
	return true
}

func (m *Manager) refill(ctx context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()
	templates := make([]string, 0, len(m.o.Ready))
	for t := range m.o.Ready {
		templates = append(templates, t)
	}
	sort.Strings(templates)
	if m.isShared() {
		// On a jailed host, ready clones are never pooled across teams: prepare only per-team stock inside each listed
		// or recently active team's own trust domain, and give back what a team that went quiet held.
		targets := m.teamReadyTargetsLocked(templates, m.clock())
		want := make(map[teamTemplate]int, len(targets))
		maxN := 0
		for _, tg := range targets {
			want[tg.key] = tg.n
			if tg.n > maxN {
				maxN = tg.n
			}
		}
		var drop []readyVictim
		// Evict at most one batch per refill pass (and never while an async drop/move is already freeing room) so
		// larger victims are not over-evicted and concurrent pokes cannot double-evict before Budget is released.
		// When a higher tier is waiting on an in-flight or just-scheduled eviction to free room, lower tiers hold
		// off starting new refills so they cannot grab the partial headroom the eviction was meant to complete.
		canEvict := m.movingCount == 0
		higherAwaitingEvict := false
		// Fill in strict slotRank order — matching takeEvictableReadyLocked so allocate-evict livelock is impossible:
		//   rank 0: active level 1         (every active template's first warm clone)
		//   rank 1: pinned level 1         (every controller-pinned template's first warm clone)
		//   rank 2: pinned level 2+        (controller-pinned extra clones 2..pinnedN, in readyTierPinned or readyTierActive)
		//   rank 3: public                 (shared unclaimed public ready pool within vcpuBudget)
		//   rank 4: active burst level 2+  (unpinned active template burst clones above max(1, pinnedN))
		//   rank 5: speculative            (1-clone speculative prewarms)
		fillRank := func(rank, minLvl, maxLvl int) {
			if higherAwaitingEvict || minLvl > maxLvl {
				return
			}
			for lvl := minLvl; lvl <= maxLvl && m.creating == 0 && m.reserving == 0 && m.fillingAll() < m.refillAtOnce(); lvl++ {
				for i, tg := range targets {
					if tg.n < lvl || slotRank(tg, lvl) != rank {
						continue
					}
					if m.creating != 0 || m.reserving != 0 || m.fillingAll() >= m.refillAtOnce() {
						break
					}
					k := tg.key
					if len(m.teamReady[k])+m.teamFilling[k] >= lvl {
						continue
					}
					ok, noEvict, physID := m.refillAdmitLocked(k.template)
					if !ok {
						if !noEvict {
							if canEvict {
								if vs := m.takeEvictableReadyLocked(targets, i, lvl); len(vs) > 0 {
									drop = append(drop, vs...)
									canEvict = false
									higherAwaitingEvict = true
									return
								}
							} else if m.movingCount > 0 {
								higherAwaitingEvict = true
								return
							}
						}
						continue
					}
					m.teamFilling[k]++
					m.addVM(k.template, 1)
					go m.prepareForPhys(ctx, k.team, k.template, physID)
				}
			}
		}
		fillRank(0, 1, 1)
		fillRank(1, 1, 1)
		fillRank(2, 2, maxN)
		fillRank(3, 1, maxN)
		fillRank(4, 2, maxN)
		fillRank(5, 1, maxN)
		if drop = append(drop, m.takeUnwantedTeamReadyLocked(want)...); len(drop) > 0 {
			go m.dropTeamReady(drop)
		}
		return
	}
	for _, t := range templates {
		if m.templateFor("", t) != nil || m.o.NoAgent[t] {
			continue
		}
		for len(m.ready[t])+m.filling[t] < m.readyOf(t) && m.creating == 0 && m.reserving == 0 &&
			m.fillingAll() < m.refillAtOnce() {
			ok, physID := m.refillFitsLockedID(t)
			if !ok {
				break
			}
			m.filling[t]++
			m.addVM(t, 1)
			go m.prepareForPhys(ctx, "", t, physID)
		}
	}
}

// fillingVCPUsLocked is the vCPUs of the ready clones being made now; the caller holds m.mu.
func (m *Manager) fillingVCPUsLocked() int {
	n := 0
	m.forEachFillingLocked(func(t string, count int) { n += count * m.vcpuOf(t) })
	return n
}

func (m *Manager) fillingAll() int {
	n := 0
	m.forEachFillingLocked(func(_ string, count int) { n += count })
	return n
}

func (m *Manager) refillAtOnce() int {
	if m.o.RefillAtOnce > 0 {
		return m.o.RefillAtOnce
	}
	return 6
}

// readyFillTimeout bounds making one ready clone: a restore, a warm-up command (capped at 10 minutes itself) and a
// pause, normally well under a second.
var readyFillTimeout = 11 * time.Minute

// readyFillWaitCap bounds the time a start short of disk spends waiting on ready-clone fills alone (admitVM). A fill,
// restore to pause with the production warm command (`node -v`), takes under a second, so 5 s covers a slow one
// several times over; a fill still going by then has likely hung (its VMM stopped answering), and the start is refused
// disk_full rather than held, with every refill on the host behind it (m.reserving), until readyFillTimeout ends it.
var readyFillWaitCap = 5 * time.Second

// fillWaitCap bounds how long CreateWithOptions waits for an already-in-flight ready-clone fill of the exact same
// (team, template) before falling back to a fresh RestoreFor.
var fillWaitCap = 1500 * time.Millisecond

// maxReadyWaitMs bounds a ready-only create's readyWaitMs: never longer than fillWaitCap, the wait it shortens.
const maxReadyWaitMs = 1500

// noteReadyDemand counts a ready-only create this host refused (ErrNoReadyClone) as demand for its template, so the
// pool refills for the next one, as a create it served would.
func (m *Manager) noteReadyDemand(team, template string) {
	if !isFirstCreateGolden(template) {
		m.noteRecent(team, template)
	}
	m.poke()
}

// ErrNoReadyClone: a ready-only create (CreateOptions.ReadyWait) found no ready clone of its template in its wait, and
// made nothing (503 no_ready_clone): another host may hold one.
var ErrNoReadyClone = errors.New("no_ready_clone: no ready clone of this template on this host")

func (m *Manager) fillWaitKey(team, template string) teamTemplate {
	if m.isShared() {
		return teamTemplate{team: team, template: template}
	}
	return teamTemplate{template: template}
}

func (m *Manager) fillingCountForLocked(team, template string) int {
	if m.isShared() {
		return m.teamFilling[teamTemplate{team: team, template: template}]
	}
	return m.filling[template]
}

func (m *Manager) fillWaitChanLocked(k teamTemplate) chan struct{} {
	if m.fillWaiters == nil {
		m.fillWaiters = map[teamTemplate]chan struct{}{}
	}
	ch := m.fillWaiters[k]
	if ch == nil {
		ch = make(chan struct{})
		m.fillWaiters[k] = ch
	}
	return ch
}

func (m *Manager) decFillWaitingLocked(k teamTemplate) {
	if m.fillWaiting == nil {
		return
	}
	if m.fillWaiting[k]--; m.fillWaiting[k] <= 0 {
		delete(m.fillWaiting, k)
	}
}

func (m *Manager) wakeFillWaitersLocked(k teamTemplate) {
	if ch := m.fillWaiters[k]; ch != nil {
		delete(m.fillWaiters, k)
		close(ch)
	}
}

func (m *Manager) wakeAllFillWaitersLocked() {
	for k, ch := range m.fillWaiters {
		delete(m.fillWaiters, k)
		close(ch)
	}
}

// ReadyCountFor reports how many ready clones currently remain for (team, template).
func (m *Manager) ReadyCountFor(team, template string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.readyCountForLocked(team, template)
}

// prepare restores a clone, runs the warm command in it and pauses it again.
func (m *Manager) prepare(ctx context.Context, t string) {
	m.prepareForPhys(ctx, "", t, 0)
}

func (m *Manager) prepareFor(ctx context.Context, team, t string) {
	m.prepareForPhys(ctx, team, t, 0)
}

// readyMemWarmer is implemented by clones backed by a snapshot memory file that can pre-warm their page cache while
// paused in the ready pool and learn their post-resume working set for subsequent clones of the same golden.
type readyMemWarmer interface {
	WarmReadyMem(ctx context.Context)
	RecordWakeSpansAsync(slow bool)
}

// clockFreezer is implemented by clones whose VMM can pause with the guest's clock standing still (engine VMM patch
// 0010). A team-template ready clone paused so resumes at its claim as if no time had passed in the pool: timers that
// came due meanwhile (a warm browser's, a dev server's) do not all run at once and slow the create's first command.
type clockFreezer interface {
	PauseFreezingClock(ctx context.Context) (bool, error)
}

// readyRefillRestorer is implemented by runtimes that distinguish ready-pool refills from user-facing ready-pool
// misses so refills defer their SnapshotIO CreateBurst until WarmReadyMem arms it after Pause, while user-facing
// misses receive CreateBurst immediately on Activate.
type readyRefillRestorer interface {
	RestoreReadyFor(ctx context.Context, team, template, id string) (Clone, error)
}

// workNotifier is implemented by clones whose asynchronous working-set learner can be woken right after the first
// proxied port response or exec command completes, without adding latency to the call or to Delete/Destroy.
type workNotifier interface {
	NotifyWorkDone()
}

// workingSetSubscriber is implemented by runtimes that notify Manager whenever a team golden writes or expands
// working-set.list so stale ready clones created before it landed can be refreshed with KVM_PRE_FAULT_MEMORY.
type workingSetSubscriber interface {
	SetWorkingSetHook(func(team, template string, gen uint64))
}

// workingSetClone is implemented by clones that report the golden working-set.list generation placed on restore
// (0 when restored without working-set.list prepopulation).
type workingSetClone interface {
	WorkingSetGen() uint64
}

// NotifyFirstWork wakes a live sandbox's asynchronous working-set sampler when a proxied port request or exec
// command completes.
func (m *Manager) NotifyFirstWork(id string) {
	if id == "" {
		return
	}
	m.mu.Lock()
	s := m.live[id]
	var c Clone
	if s != nil {
		c = s.clone
	}
	m.mu.Unlock()
	if w, ok := c.(workNotifier); ok {
		w.NotifyWorkDone()
	}
}

// RefreshTeamReadyForWorkingSet drops stale ready clones of (team, template) restored before working-set.list gen
// landed and pokes the refill loop so replacements restore with KVM_PRE_FAULT_MEMORY active. Idempotent per gen.
func (m *Manager) RefreshTeamReadyForWorkingSet(team, template string, gen uint64) {
	if team == "" || template == "" || gen == 0 || !m.isShared() {
		return
	}
	k := teamTemplate{team: team, template: template}
	var victims []readyVictim
	m.mu.Lock()
	if m.stopping || m.closedNew || gen <= m.teamWSGen[k] {
		m.mu.Unlock()
		return
	}
	m.teamWSGen[k] = gen
	list := m.teamReady[k]
	if len(list) > 0 {
		keep := make([]Clone, 0, len(list))
		for _, c := range list {
			if wc, ok := c.(workingSetClone); ok && wc.WorkingSetGen() < gen {
				victims = append(victims, m.beginDropLocked(c, template))
				continue
			}
			keep = append(keep, c)
		}
		if len(victims) > 0 {
			if len(keep) > 0 {
				m.teamReady[k] = keep
			} else {
				delete(m.teamReady, k)
			}
		}
	}
	m.mu.Unlock()
	if len(victims) > 0 {
		m.dropTeamReady(victims)
	}
}

const (
	teamReadyWarmExecTimeout = 5 * time.Second
	wakeSpanSlowClock        = 30 * time.Millisecond
	// readyClockTrustWindow bounds how long a RAM-paused ready clone whose guest clock was synced during prepareForPhys
	// may skip a synchronous clock RPC on claim; KVM advances kvm-clock/arch_timer across RAM pause, and we also verify
	// wall vs monotonic delta so any host NTP step falls back to resumeGuestClock.
	readyClockTrustWindow = 5 * time.Minute
	readyClockMaxWallStep = 100 * time.Millisecond
)

func cloneKeyComparable(c Clone) bool {
	return c != nil && reflect.TypeOf(c).Comparable()
}

func (m *Manager) noteReadyClockSyncedLocked(c Clone, at time.Time) {
	if at.IsZero() || !cloneKeyComparable(c) {
		return
	}
	if m.readyClockSynced == nil {
		m.readyClockSynced = map[Clone]time.Time{}
	}
	m.readyClockSynced[c] = at
}

func (m *Manager) takeReadyClockSyncedLocked(c Clone) time.Time {
	if m.readyClockSynced == nil || !cloneKeyComparable(c) {
		return time.Time{}
	}
	at := m.readyClockSynced[c]
	delete(m.readyClockSynced, c)
	return at
}

func (m *Manager) forgetReadyClockSyncedLocked(c Clone) {
	if !cloneKeyComparable(c) {
		return
	}
	delete(m.readyClockSynced, c)
	delete(m.readyClockFrozen, c)
}

func (m *Manager) noteReadyClockFrozenLocked(c Clone) {
	if !cloneKeyComparable(c) {
		return
	}
	if m.readyClockFrozen == nil {
		m.readyClockFrozen = map[Clone]bool{}
	}
	m.readyClockFrozen[c] = true
}

func (m *Manager) takeReadyClockFrozenLocked(c Clone) bool {
	if !cloneKeyComparable(c) {
		return false
	}
	frozen := m.readyClockFrozen[c]
	delete(m.readyClockFrozen, c)
	return frozen
}

func readyClockStillTrusted(syncedAt, now time.Time) bool {
	if syncedAt.IsZero() {
		return false
	}
	mono := now.Sub(syncedAt)
	if mono < 0 || mono > readyClockTrustWindow {
		return false
	}
	wall := time.Duration(now.UnixNano() - syncedAt.UnixNano())
	diff := wall - mono
	if diff < 0 {
		diff = -diff
	}
	return diff <= readyClockMaxWallStep
}

func isTeamReadyTemplate(t string) bool {
	return IsTeamTemplateName(t) || isShapedTeamTemplate(t)
}

// hasStartHookTemplate reports whether template boots a persistent guest service (such as code-interpreter-v1's
// Jupyter HTTP server) whose ready clones benefit from freezing the guest clock while waiting in the pool.
func (m *Manager) hasStartHookTemplate(team, t string) bool {
	meta := m.E2bMetaOf(team, t)
	return meta != nil && meta.HasStartHook
}

// warmTeamReadyClone warms the guest clock and blink-guest exec path on a newly restored team-template ready clone
// before it is paused, without calling the legacy odr-guest WarmCommand (which team templates skip).
// Returns the host timestamp when guest clock sync succeeded (zero if not synced).
func (m *Manager) warmTeamReadyClone(ctx context.Context, c Clone, team, t string) (time.Time, error) {
	var syncedAt time.Time
	if _, ok := m.syncGuestClockOK(ctx, c, "ready:"+t, 0); ok {
		syncedAt = time.Now()
	}
	dp, ok := c.(DataPlane)
	if !ok {
		return syncedAt, nil
	}
	wctx, cancel := context.WithTimeout(ctx, teamReadyWarmExecTimeout)
	defer cancel()
	mc, err := dp.Mux(wctx)
	if err != nil || mc == nil {
		return syncedAt, nil
	}
	st, err := mc.Open("exec", map[string]any{
		"cmd":     []string{"/bin/sh", "-c", "true"},
		"session": newSessionID(),
	}, nil, false)
	if err != nil {
		return syncedAt, nil
	}
	defer st.Abort()
	_, _ = st.Result(wctx)
	if m.warmsReadyPorts(team) {
		wctx, done := m.startReadyWarm(ctx, m.fillWaitKey(team, t))
		err := warmReadyPorts(wctx, ctx, mc)
		done()
		if err != nil {
			return syncedAt, err
		}
	}
	return syncedAt, nil
}

// readyWarm is one fill's warm-up in progress (Manager.readyWarms).
type readyWarm struct{ cancel context.CancelFunc }

// startReadyWarm registers a fill's warm-up or settle under its fill key and returns its context, which a waiting create
// or a start short of disk cancels (yieldReadyWarmsLocked), and the func that ends it. A create already waiting on the fill,
// or a start already reserving (short of disk among others), gets a context that is done at once: no warm-up.
func (m *Manager) startReadyWarm(parent context.Context, k teamTemplate) (context.Context, func()) {
	ctx, cancel := context.WithCancel(parent)
	w := &readyWarm{cancel: cancel}
	m.mu.Lock()
	if m.fillWaiting[k] > 0 || m.reserving > 0 {
		m.mu.Unlock()
		cancel()
		return ctx, cancel
	}
	if m.readyWarms == nil {
		m.readyWarms = map[teamTemplate]map[*readyWarm]struct{}{}
	}
	if m.readyWarms[k] == nil {
		m.readyWarms[k] = map[*readyWarm]struct{}{}
	}
	m.readyWarms[k][w] = struct{}{}
	m.mu.Unlock()
	return ctx, func() {
		m.mu.Lock()
		delete(m.readyWarms[k], w)
		if len(m.readyWarms[k]) == 0 {
			delete(m.readyWarms, k)
		}
		m.mu.Unlock()
		cancel()
	}
}

// yieldReadyWarmsLocked ends the warm-ups of fills under key k: a create waits on them. The caller holds m.mu.
func (m *Manager) yieldReadyWarmsLocked(k teamTemplate) {
	for w := range m.readyWarms[k] {
		w.cancel()
	}
}

// yieldAllReadyWarmsLocked ends every fill's warm-up: a start short of disk waits on fills. The caller holds m.mu.
func (m *Manager) yieldAllReadyWarmsLocked() {
	for _, ws := range m.readyWarms {
		for w := range ws {
			w.cancel()
		}
	}
}

// settleReadyClone lets a ready clone run for Options.ReadySettle before its frozen pause, so the work its services do
// in their first moments after the golden's restore (timers, a dev server's watchers, a warm browser's renderers) is
// done in the pool and not on the create's first request. A create that waits on its fill, or a start short of disk
// waiting on fills, ends the settle at once (startReadyWarm): the fill never holds them for it. It fails only when the
// fill's own context ends.
func (m *Manager) settleReadyClone(ctx context.Context, k teamTemplate) error {
	sctx, done := m.startReadyWarm(ctx, k)
	defer done()
	timer := time.NewTimer(m.o.ReadySettle)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-sctx.Done():
	}
	return ctx.Err()
}

// warmsReadyPorts says whether team's ready clones get their servers warmed (Options.WarmReadyPortsTeams).
func (m *Manager) warmsReadyPorts(team string) bool {
	if team == "" {
		return false
	}
	for _, w := range m.o.WarmReadyPortsTeams {
		if w == team {
			return true
		}
	}
	return false
}

func (m *Manager) prepareForPhys(ctx context.Context, team, t string, physID uint64) {
	var (
		c   Clone
		err error
	)
	// A fill always ends: a VMM that stops answering mid-fill fails it at readyFillTimeout, and the fill uncounts its
	// clone, so nothing waits on it for long (an eviction of its golden waits for every fill: evictTeamTemplate). The
	// clone it makes outlives this context: only its calls' waits use it.
	daemonCtx := ctx
	ctx, cancel := context.WithTimeout(ctx, readyFillTimeout)
	defer cancel()
	var startWSGen uint64
	isShared := m.isShared()
	isPublic := isShared && team == ""
	if team != "" {
		m.mu.Lock()
		startWSGen = m.teamWSGen[teamTemplate{team: team, template: t}]
		m.mu.Unlock()
		if rr, ok := m.rt.(readyRefillRestorer); ok {
			c, err = rr.RestoreReadyFor(ctx, team, t, m.newID())
		} else {
			c, err = m.rt.(TeamRestorer).RestoreFor(ctx, team, t, m.newID(), false)
		}
		if err == nil {
			err = m.checkCloneTeam(c, team)
		}
	} else if isPublic {
		if pubRT, ok := m.rt.(PublicRestorer); ok {
			c, err = pubRT.RestoreUnclaimed(ctx, t, m.newID())
		} else {
			err = errors.New("public ready pool not supported by runtime")
		}
	} else {
		c, err = m.rt.Restore(ctx, t, m.newID())
	}
	var clockSyncedAt time.Time
	var frozen bool
	skipWarmCmd := isTeamReadyTemplate(t) || isFirstCreateGolden(t)
	if err == nil {
		err = c.Activate(ctx)
		if err == nil && !skipWarmCmd {
			_, err = c.Exec(ctx, m.o.WarmCommand)
		}
		if err == nil {
			// Checked as it is made, and its connection kept: a create that takes it pays nothing for the check.
			err = m.agentAnswers(ctx, t, c)
		}
		if err == nil {
			if skipWarmCmd {
				clockSyncedAt, err = m.warmTeamReadyClone(ctx, c, team, t)
			} else if _, ok := m.syncGuestClockOK(ctx, c, "ready:"+t, 0); ok {
				clockSyncedAt = time.Now()
			}
		}
		fz, freezes := c.(clockFreezer)
		freezes = freezes && (isTeamReadyTemplate(t) || isPublic || m.hasStartHookTemplate(team, t)) && !m.o.KeepReadyClock
		if err == nil && freezes && m.o.ReadySettle > 0 {
			// Its clock will stand still in the pool, so the settling done here is not undone by its wait there.
			err = m.settleReadyClone(ctx, m.fillWaitKey(team, t))
		}
		if err == nil {
			if freezes {
				frozen, err = fz.PauseFreezingClock(ctx)
				if frozen {
					// Its clock stands still in the pool and reads behind at its claim: the claim must set it,
					// never trusting the sync made above.
					clockSyncedAt = time.Time{}
				}
			} else {
				err = c.Pause(ctx)
			}
			setOOM(c, oomReady) // a ready clone is the first the kernel may take
		}
		if err == nil && isTeamReadyTemplate(t) {
			if w, ok := c.(readyMemWarmer); ok {
				w.WarmReadyMem(ctx)
			}
		}
	}
	if err != nil && c != nil {
		_ = c.Destroy()
	}
	fillKey := m.fillWaitKey(team, t)
	m.mu.Lock()
	if isShared {
		k := teamTemplate{team: team, template: t}
		m.teamFilling[k]--
		if m.teamFilling[k] <= 0 {
			delete(m.teamFilling, k)
		}
	} else {
		m.filling[t]--
	}
	if err != nil {
		// Its room is on its way until its budget is back, as a dropped ready clone's is (dropReadyFor): a start waiting
		// for this fill (admitVM) waits for that room rather than being refused.
		v := m.beginDropLocked(c, t)
		rel := m.uncountClonePhysLocked(c, "ready clone of "+t, t, v.res, physID)
		m.readyDroppingVCPUs -= v.droppingVCPUs
		m.mu.Unlock()
		m.releaseBudget(rel)
		m.mu.Lock()
		m.endDropLocked(v)
		m.wakeFillWaitersLocked(fillKey)
		m.mu.Unlock()
		log.Printf("sbx: ready clone for %s failed: %v", t, err)
		select {
		case <-daemonCtx.Done():
		case <-time.After(5 * time.Second):
		}
		m.poke()
		return
	}
	if m.stopping {
		v := m.readyVictimLocked(c, t) // its room read while its golden is known (an eviction may forget it next)
		m.wakeFillWaitersLocked(fillKey)
		m.mu.Unlock()
		_ = c.Destroy()
		m.mu.Lock()
		if physID != 0 {
			m.dropPhysPendingLocked(physID)
		}
		rel := m.uncountDropLocked(v)
		m.mu.Unlock()
		m.releaseBudget(rel)
		return
	}
	// The ready clone is now paused in RAM: its warmed pages are already accounted for in /proc/meminfo MemAvailable
	// and it cannot fault more memory while paused (claiming it records a fresh physPending via startReady).
	if physID != 0 {
		m.dropPhysPendingLocked(physID)
	}
	if isShared {
		k := teamTemplate{team: team, template: t}
		if team == "" {
			// Revalidate effective public-ready target (including current non-pinned sandbox room) and aggregate host
			// cap under m.mu before publishing so an in-flight refill cannot repopulate a pool after the kill switch
			// turned off, maxPerHost shrank, or pinned demand grew to claim the host's capacity. Pass this clone's
			// vCPUs as extraReadyVCPUs because teamFilling[k] was just decremented while its Budget charge is still held.
			want := m.publicEffectiveTargetLocked(t, m.vcpuOf(t))
			hostCap := m.publicMaxPerHost
			if hostCap <= 0 {
				hostCap = DefaultMaxPublicReadyPerHost
			}
			totalPub := 0
			for pk, list := range m.teamReady {
				if pk.team == "" {
					totalPub += len(list)
				}
			}
			if m.closedNew || want <= 0 || len(m.teamReady[k]) >= want || totalPub >= hostCap || !m.isPublicReadyTemplateLocked(t) {
				v := m.beginDropLocked(c, t)
				m.wakeFreedLocked()
				m.wakeFillWaitersLocked(fillKey)
				m.mu.Unlock()
				m.dropTeamReady([]readyVictim{v})
				return
			}
		} else {
			if curGen := m.teamWSGen[k]; curGen > startWSGen && !m.closedNew {
				if wc, ok := c.(workingSetClone); ok && wc.WorkingSetGen() < curGen {
					v := m.beginDropLocked(c, t)
					m.wakeFreedLocked()
					m.wakeFillWaitersLocked(fillKey)
					m.mu.Unlock()
					m.dropTeamReady([]readyVictim{v})
					return
				}
			}
		}
		m.teamReady[k] = append(m.teamReady[k], c)
	} else {
		m.ready[t] = append(m.ready[t], c)
	}
	m.watchReadyLocked(c)
	m.noteReadyClockSyncedLocked(c, clockSyncedAt)
	if frozen {
		m.noteReadyClockFrozenLocked(c)
	}
	// Droppable now: a start short of disk that waits for this fill (admitVM) checks again. Nothing was freed, so the
	// timer resumes' backoff (freedGen) stays.
	m.wakeFreedLocked()
	m.wakeFillWaitersLocked(fillKey)
	m.mu.Unlock()
	if isShared {
		m.notifyReadyChanged()
	}
	m.poke() // the next clone, now that this one is done
}

// watchReadyLocked ends a ready clone whose VM dies while it waits in stock, the kernel's OOM killer most likely (issue
// 2457): unwatched, it kept its room and its guest connection, counted toward its template's ready target, and failed
// the create that claimed it. Every other way out of stock takes the clone out under m.mu before it ends its VM, so a
// clone still in stock when its VM ends died there. A claimed clone's watcher finds it gone from stock and does nothing.
// The caller holds m.mu.
func (m *Manager) watchReadyLocked(c Clone) {
	e, ok := c.(Exiter)
	if !ok {
		return
	}
	ch := e.Exited()
	if ch == nil {
		return
	}
	go func() {
		<-ch
		m.mu.Lock()
		template, ok := m.takeReadyCloneLocked(c)
		if !ok {
			m.mu.Unlock()
			return
		}
		v := m.beginDropLocked(c, template)
		m.wakeFreedLocked()
		m.mu.Unlock()
		log.Printf("sbx: ready clone of %s ended in stock (%s): dropped, the refill makes another", template, e.ExitReason())
		m.dropTeamReady([]readyVictim{v})
	}()
}

// takeReadyCloneLocked takes exactly c out of the ready stock, shared or per team, and says which template it held.
// The caller holds m.mu.
func (m *Manager) takeReadyCloneLocked(c Clone) (string, bool) {
	for t, list := range m.ready {
		if i := slices.Index(list, c); i >= 0 {
			m.ready[t] = slices.Delete(slices.Clone(list), i, i+1)
			return t, true
		}
	}
	for k, list := range m.teamReady {
		if i := slices.Index(list, c); i >= 0 {
			if len(list) == 1 {
				delete(m.teamReady, k)
			} else {
				m.teamReady[k] = slices.Delete(slices.Clone(list), i, i+1)
			}
			return k.template, true
		}
	}
	return "", false
}

// Create hands out a ready clone of the template, or restores one when none is ready (or fresh is set). A command can
// run in the sandbox when it returns.
func (m *Manager) Create(ctx context.Context, o Owner, template string, fresh bool) (Created, error) {
	return m.CreateAs(ctx, o, template, fresh, "")
}

// ErrTemplateWithoutAgent refuses a create whose template runs no data-plane agent: such a sandbox could never report
// itself idle, never pause or move to local, and serves no files, processes or ports (issue 510).
var ErrTemplateWithoutAgent = errors.New("template_without_agent: this template runs no data-plane agent, so its sandboxes could never pause")

// ErrAgentUnavailable ends a new sandbox whose data-plane agent did not answer: that create alone fails, and can be
// tried again. Its template stays on: its golden was checked when it was built (vm.GoldenOptions.AgentPort).
var ErrAgentUnavailable = errors.New("agent_unavailable: the new sandbox's data-plane agent did not answer, so it was ended; create it again")

// agentAnswers checks that a new clone's data-plane agent answers (Mux), and fails with ErrAgentUnavailable, counted,
// when its guest refuses the agent's port; the caller ends the clone. A clone made ready is checked as it is made and
// keeps its connection, so a ready create pays nothing here. A clone without a data plane at all (a test's exec-only
// runtime) is not checked.
func (m *Manager) agentAnswers(ctx context.Context, template string, c Clone) error {
	dp, ok := c.(DataPlane)
	if !ok || m.o.AgentOptional[template] {
		return nil
	}
	_, err := dp.Mux(ctx)
	if !errors.Is(err, ErrNoDataPlane) {
		return nil
	}
	m.mu.Lock()
	m.agentRefused++
	m.mu.Unlock()
	log.Printf("sandbox %s: a new clone's data-plane agent did not answer, so it is ended: %v", template, err)
	return fmt.Errorf("%w (%s: %v)", ErrAgentUnavailable, template, err)
}

// ErrBadID refuses a requested sandbox ID that is not this host's prefix, a dash and 16 lowercase hex digits.
var ErrBadID = errors.New("bad_id: a requested sandbox id must be this host's prefix, a dash and 16 hex digits")

// ErrIDTaken refuses a requested sandbox ID that an earlier create already asked for: IDs are taken once.
var ErrIDTaken = errors.New("id_taken: a create already asked for this sandbox id; an id is taken once")

// ErrCreating answers a carried delete of a sandbox whose create is still running past createWaitMax: delete it again
// shortly. The sandbox is never answered not found while its create may still finish.
var ErrCreating = errors.New("creating: this sandbox's create is still running; delete it again in a few seconds")

// ErrNotFoundFenced is a carried delete's not found for an ID it has taken for good (DestroyCarried): no sandbox of the
// ID exists here, or ever will. Only this not found says so (its answer carries "fenced": true); any other, such as an
// access check's, does not.
var ErrNotFoundFenced = fmt.Errorf("%w: the id is taken for good, so no sandbox of it will exist here", ErrNotFound)

// createWaitMax is how long a carried delete waits for a create of the same ID to end before it answers ErrCreating.
var createWaitMax = 60 * time.Second

// maxSpentIDs is how many requested IDs a host remembers as taken (about 40 bytes each).
const maxSpentIDs = 1 << 16

// CreateAs is Create with an ID the caller chose (empty: a new one). The controller picks the ID before it asks, so a
// create whose answer is lost can be ended by that ID instead of being repeated blind.
func (m *Manager) CreateAs(ctx context.Context, o Owner, template string, fresh bool, id string) (Created, error) {
	cr, _, err := m.CreateWithOptions(ctx, o, template, fresh, CreateOptions{ID: id})
	return cr, err
}

// CreateWithToken is CreateAs that also records the creating token's kid, so tokens scoped to `sandboxes: "created"`
// can identify the sandboxes they created.
func (m *Manager) CreateWithToken(ctx context.Context, o Owner, template string, fresh bool, id, createdByToken string) (Created, error) {
	cr, _, err := m.CreateWithOptions(ctx, o, template, fresh, CreateOptions{ID: id, CreatedByToken: createdByToken})
	return cr, err
}

// CreateOptions configures optional per-sandbox create parameters beyond template and fresh.
type CreateOptions struct {
	ID             string
	CreatedByToken string
	SecretPolicy   *secretproxy.Policy
	Env            map[string]string
	// CheckpointSeconds overrides the default periodic checkpoint cadence (nil = 60s default, 0 = off).
	CheckpointSeconds *int
	// CheckpointInterval optionally sets an exact positive checkpoint duration (for sub-second tests).
	CheckpointInterval time.Duration
	// AutoRecover asks the controller to automatically recover the sandbox on Spot interruption or host loss.
	AutoRecover bool
	// Workdir is the working directory of commands and terminals that name none (the relay's workdir).
	Workdir string
	// AllowPublicTraffic marks sandboxes whose ports are publicly reachable via the regional edge's `public-port` grant
	// (set only on carried controller creates when E2B allowPublicTraffic is true).
	AllowPublicTraffic bool
	// ExtendedWakeBoost opts this sandbox's wakes into the extended hold-until-timer SnapshotIO window (set only on
	// carried controller creates for Pixel computer templates whose team-template host name is a content hash).
	ExtendedWakeBoost bool
	// PauseOnTimeout pauses the sandbox when its lifetime ends instead of ending it (the relay's onTimeout "pause").
	PauseOnTimeout bool
	// SecretNames are the names in Env whose values came from the API's `secrets` (kept in RAM only).
	SecretNames []string
	// NetNone and AllowVPC are the sandbox's network policy (netpolicy.go), put on its slot before its VM runs.
	NetNone  bool
	AllowVPC bool
	// IPRules are the sandbox's IP rules (issue 968).
	IPRules IPRules
	// ExpiresAt sets an explicit expiry timestamp during registration (avoids a second Expire write).
	ExpiresAt time.Time
	// TTL sets a relative lifetime from registration time when ExpiresAt is zero (avoids a second Expire write).
	TTL time.Duration
	// ReadyWait > 0 makes the create take a ready clone or nothing (the controller's ready-only create, readyWaitMs):
	// with none ready it waits at most this long for a fill already under way, then fails ErrNoReadyClone instead of
	// restoring a new clone.
	ReadyWait time.Duration
	// ReadyBy, when set, is the ready-only create's deadline itself (its arrival plus readyWaitMs), which its template's
	// preparation already spent part of; ReadyWait is then not read.
	ReadyBy time.Time
	// Volumes binds microVM-native persistent EBS volumes into the sandbox (carried controller creates only).
	Volumes []VolumeSpec
	// AllowLogicalID accepts a host-independent controller-allocated sandbox ID (sbx_...) on carried volume creates.
	AllowLogicalID bool
}

// CreateWithSecretPolicy creates a sandbox like CreateAs and, when policy is non-nil, binds its slot address and
// applies nftables proxy/strict/DNS rules while the VM is still paused so guest code never runs an unproxied window.
// The public ephemeral CA certificate is installed once the VM is running; failures destroy the sandbox cleanly.
func (m *Manager) CreateWithSecretPolicy(ctx context.Context, o Owner, template string, fresh bool, id string, policy *secretproxy.Policy) (cr Created, sum secretproxy.PolicySummary, err error) {
	return m.CreateWithOptions(ctx, o, template, fresh, CreateOptions{ID: id, SecretPolicy: policy})
}

// CreateWithTokenAndSecretPolicy combines CreateWithToken and CreateWithSecretPolicy so carried creates can record
// the creating token owner while installing an egress secret policy before guest execution begins.
func (m *Manager) CreateWithTokenAndSecretPolicy(ctx context.Context, o Owner, template string, fresh bool, id, createdByToken string, policy *secretproxy.Policy) (cr Created, sum secretproxy.PolicySummary, err error) {
	return m.CreateWithOptions(ctx, o, template, fresh, CreateOptions{ID: id, CreatedByToken: createdByToken, SecretPolicy: policy})
}

// CreateWithOptions creates a sandbox with an optional caller-chosen ID, creating token owner,
// host secret egress policy, and validated create-time default environment variables.
func (m *Manager) CreateWithOptions(ctx context.Context, o Owner, template string, fresh bool, opts CreateOptions) (cr Created, sum secretproxy.PolicySummary, err error) {
	if err := m.checkTeam(o.Team); err != nil {
		return Created{}, secretproxy.PolicySummary{}, err
	}
	if opts.AutoRecover && isShapedTemplate(template) {
		return Created{}, secretproxy.PolicySummary{}, ErrShapedAutoRecover
	}
	if isShapedTemplate(template) && (opts.CheckpointInterval > 0 || (opts.CheckpointSeconds != nil && *opts.CheckpointSeconds > 0)) {
		return Created{}, secretproxy.PolicySummary{}, ErrShapedCheckpoints
	}
	done, ok := m.AdmitNew()
	if !ok {
		return Created{}, secretproxy.PolicySummary{}, ErrHostDraining
	}
	defer done() // the sandbox is in m.live by the time this runs, or the create failed
	id, createdByToken, policy := opts.ID, opts.CreatedByToken, opts.SecretPolicy
	var preparedPolicy secretproxy.Policy
	if policy != nil {
		proxy, cfg := m.secretProxyState()
		if proxy == nil {
			return Created{}, secretproxy.PolicySummary{}, ErrSecretProxyDisabled
		}
		preparedPolicy = *policy
		if id != "" && preparedPolicy.SandboxID != "" && preparedPolicy.SandboxID != id {
			return Created{}, secretproxy.PolicySummary{}, fmt.Errorf("policy sandboxId %q does not match sandbox %q", preparedPolicy.SandboxID, id)
		}
		if id == "" && preparedPolicy.SandboxID != "" {
			return Created{}, secretproxy.PolicySummary{}, errors.New("policy sandboxId must be empty when create id is omitted")
		}
		check := preparedPolicy
		if check.SandboxID == "" {
			check.SandboxID = "pending"
		}
		if err := check.Validate(); err != nil {
			return Created{}, secretproxy.PolicySummary{}, err
		}
		if err := validateProxyConfigForPolicy(cfg, strings.EqualFold(strings.TrimSpace(check.Mode), secretproxy.ModeAllowlist)); err != nil {
			return Created{}, secretproxy.PolicySummary{}, &secretPolicyRuntimeError{status: http.StatusInternalServerError, err: err}
		}
	}
	if err := validateSandboxEnv(opts.Env); err != nil {
		return Created{}, secretproxy.PolicySummary{}, err
	}
	envCopy := cloneEnv(opts.Env)
	if id != "" {
		if !m.validID(id) && !((opts.AllowLogicalID || len(opts.Volumes) > 0) && ValidLogicalSandboxID(id)) {
			return Created{}, secretproxy.PolicySummary{}, ErrBadID
		}
		// An ID whose owner's delete is not finished (its mark stands until no directory names it) is taken too: a new
		// sandbox under it would have its checkpoints deleted with the old one's at the next start.
		marked := idMarkedDeleted(m.localRoot(), id)
		m.mu.Lock()
		_, live := m.live[id]
		_, ending := m.endingID[id]
		_, ended := m.endings[id]
		if live || ending || marked || ended || m.claimed[id] || m.spent[id] || m.spentPerm[id] {
			m.mu.Unlock()
			return Created{}, secretproxy.PolicySummary{}, ErrIDTaken
		}
		if m.claimed == nil {
			m.claimed = map[string]bool{}
		}
		m.claimed[id] = true
		m.spend(id)
		if m.createEnds == nil {
			m.createEnds = map[string]chan struct{}{}
		}
		createDone := make(chan struct{})
		m.createEnds[id] = createDone
		m.mu.Unlock()
		defer func() {
			m.mu.Lock()
			delete(m.claimed, id)
			if m.createEnds[id] == createDone {
				delete(m.createEnds, id)
			}
			m.mu.Unlock()
			close(createDone)
		}()
	}
	m.mu.Lock()
	stopping := m.stopping
	m.mu.Unlock()
	if stopping {
		return Created{}, secretproxy.PolicySummary{}, ErrStopping
	}
	if err := m.templateFor(o.Team, template); err != nil {
		return Created{}, secretproxy.PolicySummary{}, err
	}
	if m.o.NoAgent[template] {
		return Created{}, secretproxy.PolicySummary{}, fmt.Errorf("%w: %s is one of the host's sizes", ErrTemplateWithoutAgent, template)
	}
	teamRT, hasTeamRT := m.rt.(TeamRestorer)
	sharedRT := hasTeamRT && teamRT.Shared()
	finalID := id
	if finalID == "" && (policy != nil || sharedRT || len(opts.Volumes) > 0) {
		finalID = m.newID()
		marked := idMarkedDeleted(m.localRoot(), finalID)
		m.mu.Lock()
		_, live := m.live[finalID]
		_, ending := m.endingID[finalID]
		_, ended := m.endings[finalID]
		if live || ending || m.adoptingID[finalID] != nil || marked || ended || m.claimed[finalID] || m.spent[finalID] || m.spentPerm[finalID] {
			m.mu.Unlock()
			return Created{}, secretproxy.PolicySummary{}, ErrIDTaken
		}
		if m.claimed == nil {
			m.claimed = map[string]bool{}
		}
		m.claimed[finalID] = true
		m.mu.Unlock()
		defer func() {
			m.mu.Lock()
			delete(m.claimed, finalID)
			m.mu.Unlock()
		}()
	}
	if policy != nil {
		preparedPolicy.SandboxID = finalID
	}
	var dedupVols []VolumeSpec
	volRegistered := false
	volBound := false
	var volBoundClone Clone
	if len(opts.Volumes) > 0 {
		if !m.VolumesEnabled() {
			return Created{}, secretproxy.PolicySummary{}, errors.New("volumes_disabled: this host does not support microvm volumes")
		}
		if !m.templateSupportsVolumes(o.Team, template) {
			return Created{}, secretproxy.PolicySummary{}, fmt.Errorf("%w: template %q was not built with volumes-v1 layout", ErrVolumeOperationUnsupported, template)
		}
		var verr error
		dedupVols, verr = m.volumes.AcquireBatch(finalID, opts.Volumes)
		if verr != nil {
			return Created{}, secretproxy.PolicySummary{}, verr
		}
		defer func() {
			if !volRegistered {
				m.releaseFailedCreateVolumes(volBoundClone, finalID, volBound, err)
			}
		}()
	}
	notedRecent := false
	finishWithPolicy := func(created Created, caCertPEM []byte) (Created, secretproxy.PolicySummary, error) {
		// A first-create golden keeps no ready clones: the team's own golden serves its next creates.
		if !notedRecent && !isFirstCreateGolden(template) {
			m.noteRecentCreate(o.Team, template, false)
		}
		m.poke()
		if policy == nil {
			return created, secretproxy.PolicySummary{}, nil
		}
		if len(caCertPEM) > 0 {
			if ierr := m.installCAForSandbox(ctx, created.ID, caCertPEM); ierr != nil {
				_ = m.Destroy(o, created.ID)
				return Created{}, secretproxy.PolicySummary{}, &secretPolicyRuntimeError{
					status: http.StatusBadGateway,
					err:    fmt.Errorf("install sandbox egress CA in guest: %w", ierr),
				}
			}
		}
		proxy, _ := m.secretProxyState()
		if proxy != nil {
			sum, _ = proxy.PolicySummary(created.ID)
		}
		return created, sum, nil
	}
	// A ready clone takes over its own count: as a sandbox it comes to owe its checkpoint too, admitted through the
	// door like a fresh create, warm sandboxes moving first when the room is short (door.go). When none is ready yet
	// but a refill for the exact same (team, template) is already in flight (and not already spoken for by earlier
	// waiters), wait up to fillWaitCap for that fill to land in ready rather than launching a competing RestoreFor.
	var c Clone
	var fromPublic bool
	var readyClockAt time.Time
	var readyClockFrozen bool
	var physID uint64
	var fillWaitDur, admitDur time.Duration
	if !fresh {
		var waitDeadline time.Time
		// A ready-only create (ReadyWait) takes a ready clone within its wait or nothing: its whole claim, the admission
		// that may wait for room included, ends by then.
		readyBy := opts.ReadyBy
		if readyBy.IsZero() && opts.ReadyWait > 0 {
			readyBy = time.Now().Add(opts.ReadyWait)
		}
		for {
			m.mu.Lock()
			if m.stopping {
				m.mu.Unlock()
				return Created{}, secretproxy.PolicySummary{}, ErrStopping
			}
			hasReady := m.readyCountForLocked(o.Team, template) > 0
			if !hasReady {
				fillKey := m.fillWaitKey(o.Team, template)
				inFlight := m.fillingCountForLocked(o.Team, template)
				if inFlight == 0 && m.isShared() && m.canClaimPublicReadyLocked(template) {
					pubKey := teamTemplate{team: "", template: template}
					if pubInFlight := m.teamFilling[pubKey]; pubInFlight > 0 {
						fillKey = pubKey
						inFlight = pubInFlight
					}
				}
				// When the host is already short of disk for a create, skip the speculative fill wait and go straight
				// to admitVM so m.reserving pauses new refills and readyFillWaitCap bounds the wait (issue 1400).
				// A ready-only create only ever claims a ready clone: the disk it needs is a ready claim's.
				admitKind := startCreate
				if !readyBy.IsZero() {
					admitKind = startReady
				}
				_, _, _, diskOK := m.checkAdmitLocked(start{kind: admitKind, t: template, team: o.Team})
				if diskOK && inFlight > 0 && m.fillWaiting[fillKey] < inFlight {
					if waitDeadline.IsZero() {
						capDur := fillWaitCap
						if readyFillWaitCap > 0 && readyFillWaitCap < capDur {
							capDur = readyFillWaitCap
						}
						waitDeadline = time.Now().Add(capDur)
						if !readyBy.IsZero() && readyBy.Before(waitDeadline) {
							waitDeadline = readyBy
						}
					}
					rem := time.Until(waitDeadline)
					if rem > 0 {
						ch := m.fillWaitChanLocked(fillKey)
						if m.fillWaiting == nil {
							m.fillWaiting = map[teamTemplate]int{}
						}
						m.fillWaiting[fillKey]++
						m.yieldReadyWarmsLocked(fillKey)
						m.mu.Unlock()
						tWait := time.Now()
						timer := time.NewTimer(rem)
						select {
						case <-ch:
							timer.Stop()
						case <-ctx.Done():
							timer.Stop()
							m.mu.Lock()
							m.decFillWaitingLocked(fillKey)
							m.mu.Unlock()
							return Created{}, secretproxy.PolicySummary{}, ctx.Err()
						case <-timer.C:
						}
						fillWaitDur += time.Since(tWait)
						m.mu.Lock()
						m.decFillWaitingLocked(fillKey)
						m.mu.Unlock()
						continue
					}
				}
			}
			m.mu.Unlock()
			if !hasReady {
				break
			}
			tAdmit := time.Now()
			admitCtx, admitDone := ctx, context.CancelFunc(func() {})
			if !readyBy.IsZero() {
				admitCtx, admitDone = context.WithDeadline(ctx, readyBy)
			}
			err := m.admitVM(admitCtx, start{kind: startReady, t: template, team: o.Team, physID: &physID, readyOnly: !readyBy.IsZero()}, func() {
				c, fromPublic = m.popReadyForLocked(o.Team, template)
				if c != nil {
					readyClockAt = m.takeReadyClockSyncedLocked(c)
					readyClockFrozen = m.takeReadyClockFrozenLocked(c)
				}
			})
			admitDone()
			admitDur += time.Since(tAdmit)
			if err != nil {
				if !readyBy.IsZero() && errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
					m.noteReadyDemand(o.Team, template)
					return Created{}, secretproxy.PolicySummary{}, ErrNoReadyClone
				}
				return Created{}, secretproxy.PolicySummary{}, err
			}
			if c != nil {
				break
			}
			if !waitDeadline.IsZero() && !time.Now().Before(waitDeadline) {
				break
			}
		}
		// A ready-only create with no ready clone made nothing here: it goes to the controller's next host rather than
		// wait out a new clone's restore. Its demand still counts, so the pool refills for the next one.
		if c == nil && !readyBy.IsZero() {
			m.noteReadyDemand(o.Team, template)
			return Created{}, secretproxy.PolicySummary{}, ErrNoReadyClone
		}
	}
	if c != nil {
		if fromPublic {
			pubRT, ok := m.rt.(PublicRestorer)
			if !ok {
				m.releasePhys(c, template, physID)
				return Created{}, secretproxy.PolicySummary{}, errors.New("public ready pool not supported by runtime")
			}
			if err := pubRT.BindCloneTeam(c, o.Team, finalID); err != nil {
				m.releasePhys(c, template, physID)
				return Created{}, secretproxy.PolicySummary{}, err
			}
			m.notifyReadyChanged()
		}
		if err := m.checkCloneTeam(c, o.Team); err != nil {
			m.releasePhys(c, template, physID)
			return Created{}, secretproxy.PolicySummary{}, err
		}
		// Record the create before waking refill so the replacement clone starts immediately with the updated burst
		// target in parallel with Resume + clock check.
		if !isFirstCreateGolden(template) {
			m.noteRecentCreate(o.Team, template, fromPublic)
			notedRecent = true
		}
		m.poke()
		var caCertPEM []byte
		if policy != nil {
			caCertPEM, err = m.attachSecretPolicyToPausedClone(finalID, c, preparedPolicy)
			if err != nil {
				m.removeSecretProxy(finalID)
				m.releasePhys(c, template, physID)
				return Created{}, secretproxy.PolicySummary{}, err
			}
		}
		// The network policy goes on the slot while the VM is still paused, so its code never runs on an open network
		// it was not given. A failed create leaves it on: the clone is destroyed (release), and its slot is reset only
		// once its VMM has exited. Its egress proxy holds its IP rules by then too.
		// A create given no ID yet (no secret policy, no caller's ID) has no proxy hold to set: registerSandbox
		// publishes its rules under its ID before it is listed, and the proxy serves only a sandbox with a policy.
		if finalID != "" {
			m.publishIPRules(finalID, opts.IPRules)
		}
		if err := setCreateNetPolicyFor(c, opts, fromPublic); err != nil {
			m.removeSecretProxy(finalID)
			m.releasePhys(c, template, physID)
			return Created{}, secretproxy.PolicySummary{}, err
		}
		if len(dedupVols) > 0 {
			volBoundClone = c
			volBound = true
			if err := m.bindCreateVolumes(ctx, c, dedupVols); err != nil {
				m.removeSecretProxy(finalID)
				m.releasePhys(c, template, physID)
				return Created{}, secretproxy.PolicySummary{}, err
			}
		}
		t := time.Now()
		if err := c.Resume(ctx); err != nil {
			m.removeSecretProxy(finalID)
			m.releasePhys(c, template, physID)
			return Created{}, secretproxy.PolicySummary{}, err
		}
		tr := time.Since(t)
		if err := m.agentAnswers(ctx, template, c); err != nil {
			m.removeSecretProxy(finalID)
			m.releasePhys(c, template, physID)
			return Created{}, secretproxy.PolicySummary{}, err
		}
		var mountedVols []MountedVolumeAck
		if len(dedupVols) > 0 {
			var merr error
			mountedVols, merr = m.mountCreateVolumes(ctx, c, dedupVols)
			if merr != nil {
				m.removeSecretProxy(finalID)
				m.releasePhys(c, template, physID)
				return Created{}, secretproxy.PolicySummary{}, merr
			}
		}
		ta := time.Since(t) - tr
		// A ready clone synced during prepareForPhys stayed paused in RAM where KVM tracks wall time across pause:
		// skip the vsock clock RPC while within readyClockTrustWindow and host wall time did not step; fall back to
		// resumeGuestClock if older/stepped, or syncGuestClock if it was never synced during refill.
		var tc time.Duration
		switch {
		case readyClockFrozen:
			// Its clock stood still in the pool (engine VMM patch 0010) and reads behind by its wait: it is set and
			// read back, or the clone is not handed out.
			var ok bool
			tc, ok = m.setFrozenGuestClock(ctx, c, cloneLabel(finalID, template))
			if !ok {
				m.removeSecretProxy(finalID)
				m.releasePhys(c, template, physID)
				return Created{}, secretproxy.PolicySummary{}, fmt.Errorf("sandbox clock not set after its wait in the ready pool")
			}
		case readyClockStillTrusted(readyClockAt, time.Now()):
		case !readyClockAt.IsZero():
			tc = m.resumeGuestClock(ctx, c, cloneLabel(finalID, template), 0)
		default:
			tc = m.syncGuestClock(ctx, c, cloneLabel(finalID, template))
		}
		tReg := time.Now()
		cr, err := m.registerWithOptionsPhys(o, template, c, "ready", finalID, createdByToken, envCopy, opts, physID)
		regDur := time.Since(tReg)
		if err != nil {
			return Created{}, secretproxy.PolicySummary{}, err
		}
		volRegistered = true
		cr.MountedVolumes = mountedVols
		if isTeamReadyTemplate(template) {
			if w, ok := c.(readyMemWarmer); ok {
				w.RecordWakeSpansAsync(tc >= wakeSpanSlowClock || tr >= wakeSpanSlowClock)
			}
		}
		cr.Timings = map[string]float64{
			"admit":     msOf(admitDur),
			"fill_wait": msOf(fillWaitDur),
			"resume":    msOf(tr),
			"agent":     msOf(ta),
			"clock":     msOf(tc),
			"register":  msOf(regDur),
		}
		return finishWithPolicy(cr, caCertPEM)
	}
	// A clone of its own needs a place and memory the host can hold: ready clones give theirs up and warm sandboxes
	// go local to make room, or the create is refused (memguard.go).
	tAdmit := time.Now()
	physID, err = m.reserveWithPhys(ctx, o.Team, template, nil, 0)
	admitDur += time.Since(tAdmit)
	if err != nil {
		return Created{}, secretproxy.PolicySummary{}, err
	}
	m.mu.Lock()
	m.creating++
	m.mu.Unlock()
	t := time.Now()
	if sharedRT {
		c, err = teamRT.RestoreFor(ctx, o.Team, template, finalID, fresh)
	} else {
		restore := m.rt.Restore
		if f, ok := m.rt.(freshRestorer); ok {
			restore = f.RestoreFresh
		}
		c, err = restore(ctx, template, m.newID())
	}
	tr := time.Since(t)
	var ta, tActDur time.Duration
	if err == nil {
		if err = m.checkCloneTeam(c, o.Team); err != nil {
			_ = c.Destroy()
		}
	}
	var caCertPEM []byte
	if err == nil && policy != nil {
		caCertPEM, err = m.attachSecretPolicyToPausedClone(finalID, c, preparedPolicy)
		if err != nil {
			m.removeSecretProxy(finalID)
			_ = c.Destroy()
		}
	}
	if err == nil {
		// As for a ready clone: the policy is on the slot, and the IP rules with the egress proxy, before the VM runs;
		// a destroyed clone's slot is reset.
		// A create given no ID yet (no secret policy, no caller's ID) has no proxy hold to set: registerSandbox
		// publishes its rules under its ID before it is listed, and the proxy serves only a sandbox with a policy.
		if finalID != "" {
			m.publishIPRules(finalID, opts.IPRules)
		}
		if err = setCreateNetPolicy(c, opts); err != nil {
			m.removeSecretProxy(finalID)
			_ = c.Destroy()
		}
	}
	var tc time.Duration
	var mountedVols []MountedVolumeAck
	if err == nil && len(dedupVols) > 0 {
		volBoundClone = c
		volBound = true
		if err = m.bindCreateVolumes(ctx, c, dedupVols); err != nil {
			m.removeSecretProxy(finalID)
			_ = c.Destroy()
		}
	}
	if err == nil {
		tAct := time.Now()
		if err = c.Activate(ctx); err != nil {
			tActDur = time.Since(tAct)
			m.removeSecretProxy(finalID)
			_ = c.Destroy()
		} else {
			tActDur = time.Since(tAct)
			t0 := time.Now()
			if err = m.agentAnswers(ctx, template, c); err != nil {
				m.removeSecretProxy(finalID)
				_ = c.Destroy()
			} else if len(dedupVols) > 0 {
				if mountedVols, err = m.mountCreateVolumes(ctx, c, dedupVols); err != nil {
					m.removeSecretProxy(finalID)
					_ = c.Destroy()
				}
			}
			ta = time.Since(t0)
		}
	}
	if err == nil {
		// A clone of a template's image wakes with the clock its golden was taken at (issue 1103).
		tc = m.syncGuestClock(ctx, c, cloneLabel(finalID, template))
	}
	m.mu.Lock()
	m.creating--
	var rel capacity.Resources
	if err != nil {
		rel = m.uncountClonePhysLocked(c, finalID, template, m.vmRes(template), physID)
	}
	m.mu.Unlock()
	m.releaseBudget(rel)
	m.poke() // the refill waited for this create
	if err != nil {
		return Created{}, secretproxy.PolicySummary{}, err
	}
	tReg := time.Now()
	if cr, err = m.registerWithOptionsPhys(o, template, c, "new", finalID, createdByToken, envCopy, opts, physID); err != nil {
		return Created{}, secretproxy.PolicySummary{}, err
	}
	volRegistered = true
	cr.MountedVolumes = mountedVols
	regDur := time.Since(tReg)
	if isTeamReadyTemplate(template) {
		if w, ok := c.(readyMemWarmer); ok {
			w.RecordWakeSpansAsync(true)
		}
	}
	cr.Timings = map[string]float64{
		"admit":     msOf(admitDur),
		"fill_wait": msOf(fillWaitDur),
		"restore":   msOf(tr),
		"activate":  msOf(tActDur),
		"agent":     msOf(ta),
		"clock":     msOf(tc),
		"register":  msOf(regDur),
	}
	if st, ok := c.(timed); ok {
		for k, d := range st.StepTimings() {
			cr.Timings["restore_"+k] = msOf(d)
		}
	}
	return finishWithPolicy(cr, caCertPEM)
}

// cloneLabel names a clone in a log line before it is registered: its sandbox ID, or its template when the ID is
// assigned at registration.
func cloneLabel(id, template string) string {
	if id != "" {
		return id
	}
	return "(new clone of " + template + ")"
}

// spend records id as taken; m.mu is held.
func (m *Manager) spend(id string) {
	if m.spent == nil {
		m.spent = map[string]bool{}
	}
	m.spent[id] = true
	m.spentOrder = append(m.spentOrder, id)
	m.keepSpentLocked(id)
	if len(m.spentOrder) > maxSpentIDs {
		evict := m.spentOrder[0]
		m.spentOrder = m.spentOrder[1:]
		if !m.spentPerm[evict] {
			delete(m.spent, evict)
		}
	}
}

func (m *Manager) validID(id string) bool {
	if validIDWithPrefix(id, m.prefix) {
		return true
	}
	return m.volumes != nil && ValidLogicalSandboxID(id)
}

func validIDWithPrefix(id, prefix string) bool {
	hex, ok := strings.CutPrefix(id, prefix+"-")
	return ok && validIDHex(hex)
}

func validIDHex(hex string) bool {
	if len(hex) != 16 {
		return false
	}
	for _, r := range hex {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}

func (m *Manager) register(o Owner, template string, c Clone, from, id string) (Created, error) {
	return m.registerWithOptions(o, template, c, from, id, "", nil, CreateOptions{})
}

type registerOptions struct {
	imageDiskMiB         int
	from                 string
	id                   string
	createdByToken       string
	forkedFrom           string
	keptFrom             string
	checkpointBase       string
	checkpointVMM        string
	env                  map[string]string
	expires              time.Time
	ttl                  time.Duration
	idleAfter            *time.Duration
	secretPolicyRequired bool
	checkpointSeconds    *int
	checkpointInterval   time.Duration
	autoRecover          bool
	workdir              string
	pauseOnTimeout       bool
	allowPublicTraffic   bool
	extendedWakeBoost    bool
	secretNames          []string
	hadSecrets           bool
	// masked is the parent's masking history and pinned the values it had then, for a fork: its memory may print any
	// of those values.
	masked, pinned []string
	netNone        bool
	allowVPC       bool
	ipRules        IPRules
	// shape is the VM's own when it is not the template's size now (a fork's is its parent's, zero when unknown); nil
	// takes the template's.
	shape   *Size
	physID  uint64
	volumes []vm.CheckpointVolumeMeta
}

// shapeOr is *shape when given, else size.
func shapeOr(shape *Size, size Size) Size {
	if shape != nil {
		return *shape
	}
	return size
}

func (m *Manager) registerWithTokenAndEnv(o Owner, template string, c Clone, from, id, createdByToken string, env map[string]string) (Created, error) {
	return m.registerSandbox(o, template, c, registerOptions{
		from:           from,
		id:             id,
		createdByToken: createdByToken,
		env:            env,
	})
}

func (m *Manager) registerWithOptions(o Owner, template string, c Clone, from, id, createdByToken string, env map[string]string, opts CreateOptions) (Created, error) {
	return m.registerWithOptionsPhys(o, template, c, from, id, createdByToken, env, opts, 0)
}

func (m *Manager) registerWithOptionsPhys(o Owner, template string, c Clone, from, id, createdByToken string, env map[string]string, opts CreateOptions, physID uint64) (Created, error) {
	var volMeta []vm.CheckpointVolumeMeta
	if m.volumes != nil && id != "" && len(opts.Volumes) > 0 {
		volMeta = m.volumes.CheckpointMetaForSandbox(id)
	}
	return m.registerSandbox(o, template, c, registerOptions{
		from:                 from,
		id:                   id,
		createdByToken:       createdByToken,
		env:                  env,
		secretPolicyRequired: opts.SecretPolicy != nil,
		checkpointSeconds:    opts.CheckpointSeconds,
		checkpointInterval:   opts.CheckpointInterval,
		autoRecover:          opts.AutoRecover,
		workdir:              opts.Workdir,
		pauseOnTimeout:       opts.PauseOnTimeout,
		allowPublicTraffic:   opts.AllowPublicTraffic,
		extendedWakeBoost:    opts.ExtendedWakeBoost,
		secretNames:          opts.SecretNames,
		netNone:              opts.NetNone,
		allowVPC:             opts.AllowVPC,
		ipRules:              opts.IPRules,
		expires:              opts.ExpiresAt,
		ttl:                  opts.TTL,
		physID:               physID,
		volumes:              volMeta,
	})
}

func (m *Manager) registerSandbox(o Owner, template string, c Clone, opts registerOptions) (Created, error) {
	from, id, createdByToken, env := opts.from, opts.id, opts.createdByToken, opts.env
	// A first-create golden's sandbox keeps it too: the golden may be evicted while it runs (firstcreate.go), and its
	// release must give back the disk its admission took.
	if opts.imageDiskMiB == 0 && (isShapedTemplate(template) || isFirstCreateGolden(template)) {
		opts.imageDiskMiB = m.diskMiBOf(template)
	}
	if err := m.checkCloneTeam(c, o.Team); err != nil {
		if id != "" {
			m.removeSecretProxy(id)
		}
		m.releaseWithDiskPhys(c, template, opts.imageDiskMiB, opts.physID)
		return Created{}, err
	}
	now := m.clock()
	callerClaimed := id != ""
	if !callerClaimed {
		id = m.newID()
		m.mu.Lock()
		if m.stopping {
			m.mu.Unlock()
			m.releaseWithDiskPhys(c, template, opts.imageDiskMiB, opts.physID)
			return Created{}, ErrStopping
		}
		if m.live[id] != nil || m.endingID[id] != nil || m.adoptingID[id] != nil || m.claimed[id] || m.spent[id] || m.spentPerm[id] {
			m.mu.Unlock()
			m.releaseWithDiskPhys(c, template, opts.imageDiskMiB, opts.physID)
			return Created{}, ErrIDTaken
		}
		if m.claimed == nil {
			m.claimed = map[string]bool{}
		}
		m.claimed[id] = true
		m.mu.Unlock()
		defer func() {
			m.mu.Lock()
			delete(m.claimed, id)
			m.mu.Unlock()
		}()
	} else {
		m.mu.Lock()
		if m.stopping {
			m.mu.Unlock()
			m.removeSecretProxy(id)
			m.releaseWithDiskPhys(c, template, opts.imageDiskMiB, opts.physID)
			return Created{}, ErrStopping
		}
		if m.live[id] != nil || m.endingID[id] != nil || m.adoptingID[id] != nil {
			m.mu.Unlock()
			m.removeSecretProxy(id)
			m.releaseWithDiskPhys(c, template, opts.imageDiskMiB, opts.physID)
			return Created{}, ErrIDTaken
		}
		m.mu.Unlock()
	}
	if from == "ready" {
		if setter, ok := c.(idSetter); ok {
			setter.SetID(id)
		}
	}
	idleAfter := m.o.Idle
	if opts.idleAfter != nil {
		idleAfter = *opts.idleAfter
	}
	// Periodic live checkpoints are permanently disabled; only event-driven checkpoints (customer pause, Spot notice,
	// evacuation) run.
	var cpInterval time.Duration
	cpDisabled := true
	checkpointBase, checkpointVMM := opts.checkpointBase, opts.checkpointVMM
	if checkpointBase == "" {
		checkpointBase = m.baseOf(template)
	}
	if checkpointVMM == "" {
		checkpointVMM = m.o.CheckpointVMM
	}
	expires := opts.expires
	if expires.IsZero() && opts.ttl > 0 {
		expires = now.Add(opts.ttl)
	}
	s := &sandbox{id: id, owner: o.base(), createdByToken: createdByToken, forkedFrom: opts.forkedFrom,
		checkpointBase: checkpointBase, checkpointVMM: checkpointVMM,
		template: template, shape: shapeOr(opts.shape, m.sizeOf(template)), imageDiskMiB: opts.imageDiskMiB, physID: opts.physID, clone: c, created: now, expires: expires, ttl: lifeLen(expires, now),
		lifeRev:    now.UnixMicro(),
		leaseUntil: now.Add(ProvisionalLease), lastListed: now,
		idle:                 idleState{state: StateActive, idleAfter: idleAfter, lastCall: now},
		env:                  env,
		secretKeys:           keysIn(env, opts.secretNames),
		hadSecrets:           len(keysIn(env, opts.secretNames)) > 0 || opts.hadSecrets,
		envRev:               now.UnixMicro(),
		secretPolicyRequired: opts.secretPolicyRequired,
		checkpointInterval:   cpInterval,
		checkpointDisabled:   cpDisabled,
		autoRecover:          opts.autoRecover,
		workdir:              opts.workdir,
		pauseOnTimeout:       opts.pauseOnTimeout,
		allowPublicTraffic:   opts.allowPublicTraffic,
		extendedWakeBoost:    opts.extendedWakeBoost,
		netNone:              opts.netNone,
		allowVPC:             opts.allowVPC,
		ipRules:              opts.ipRules,
		volumes:              append([]vm.CheckpointVolumeMeta(nil), opts.volumes...)}
	m.publishIPRules(s.id, s.ipRules)
	s.noteSecretsLocked(opts.masked, opts.pinned)
	s.epoch.Store(1) // a sandbox created here starts at epoch 1; a later one reaches a host only by a wake from the store
	m.markLive(s)
	setOOM(c, oomActive)
	m.mu.Lock()
	if m.stopping {
		// A create that raced the stop: closeAll has taken its list, so this sandbox would end unseen.
		m.mu.Unlock()
		m.removeSecretProxy(s.id)
		m.releaseWithDiskPhys(c, template, opts.imageDiskMiB, opts.physID)
		return Created{}, ErrStopping
	}
	if m.live[s.id] != nil || m.endingID[s.id] != nil || m.adoptingID[s.id] != nil {
		m.mu.Unlock()
		m.removeSecretProxy(s.id)
		m.releaseWithDiskPhys(c, template, opts.imageDiskMiB, opts.physID)
		return Created{}, ErrIDTaken
	}
	m.live[s.id] = s
	m.mu.Unlock()
	// The kill watch starts once the sandbox is listed, so a VM that dies at once still ends its sandbox.
	s.mu.Lock()
	m.watchVM(s)
	s.mu.Unlock()
	m.gmu.Lock()
	added := append([]func(string){}, m.added...)
	m.gmu.Unlock()
	for _, f := range added {
		f(s.id)
	}
	if opts.netNone || opts.allowVPC || !opts.ipRules.Empty() {
		if err := m.persistNetPolicyIP(s.id, opts.netNone, opts.allowVPC, &opts.ipRules); err != nil {
			log.Printf("sandbox %s: its network policy is not saved apart from its checkpoints: %v", s.id, err)
		}
	}
	return Created{ID: s.id, Template: template, From: from, ForkedFrom: opts.forkedFrom, KeptFrom: opts.keptFrom, ExpiresAt: expiresOf(s)}, nil
}

func (m *Manager) release(c Clone, t string) {
	m.releaseWithDiskPhys(c, t, 0, 0)
}

func (m *Manager) releasePhys(c Clone, t string, physID uint64) {
	m.releaseWithDiskPhys(c, t, 0, physID)
}

func (m *Manager) releaseWithDisk(c Clone, t string, imageDiskMiB int) {
	m.releaseWithDiskPhys(c, t, imageDiskMiB, 0)
}

func (m *Manager) releaseWithDiskPhys(c Clone, t string, imageDiskMiB int, physID uint64) {
	_ = c.Destroy()
	m.mu.Lock()
	rel := m.uncountVMPhysLocked(c, "sandbox of "+t, t, imageDiskMiB, physID)
	m.mu.Unlock()
	m.releaseBudget(rel)
	m.poke()
}

// ErrForbidden is returned when a sandbox exists for the session but was not created by the caller's token ownership group.
var ErrForbidden = errors.New("token is not allowed to access this sandbox")

// CreatedBy reports the creating token kid for a live sandbox owned by o's team and session, and whether it exists.
func (m *Manager) CreatedBy(o Owner, id string) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.live[id]
	if s == nil || !o.sameSession(s.owner) {
		return "", false
	}
	return s.createdByToken, true
}

// IsPublicTraffic reports whether the live sandbox id owned by o permits unauthenticated public port previews
// (via the regional edge's restricted `public-port` capability). Returns false when not found or not owned by o.
func (m *Manager) IsPublicTraffic(o Owner, id string) bool {
	if err := m.checkTeam(o.Team); err != nil {
		return false
	}
	m.mu.Lock()
	s := m.live[id]
	m.mu.Unlock()
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if o.allows(s.owner.Team, s.owner.Session, s.createdByToken) != nil {
		return false
	}
	return s.allowPublicTraffic
}

// CheckSandboxAccess atomically checks live and ended sandbox ownership for o (including TokenOwner) under m.mu.
func (m *Manager) CheckSandboxAccess(o Owner, id string) error {
	if err := m.checkTeam(o.Team); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if s := m.live[id]; s != nil {
		return o.allows(s.owner.Team, s.owner.Session, s.createdByToken)
	}
	if e, ok := m.endings[id]; ok && endingLive(e, m.clock()) {
		return o.allows(e.Team, e.Session, e.CreatedByToken)
	}
	return ErrNotFound
}

// Owns checks that o is authorized to access live sandbox id without activating or waking it.
func (m *Manager) Owns(o Owner, id string) error {
	_, err := m.get(o, id)
	return err
}

// get returns a sandbox only to the team, session, and (when restricted to "created") token ownership group that created it.
func (m *Manager) get(o Owner, id string) (*sandbox, error) {
	if err := m.checkTeam(o.Team); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopping {
		return nil, ErrStopping
	}
	s := m.live[id]
	if s == nil {
		return nil, m.endedLocked(o, id)
	}
	if err := o.allows(s.owner.Team, s.owner.Session, s.createdByToken); err != nil {
		return nil, err
	}
	return s, nil
}

// DataPlane is a clone whose template runs the data-plane agent: files, processes, ports and terminals go over one
// mux connection to it, a stream per call (engine/mux/SPEC.md section 8).
type DataPlane interface {
	Mux(ctx context.Context) (*guestmux.Client, error)
}

// ErrNoDataPlane: the sandbox's template has no data-plane agent (a runner image), so only exec is served.
var ErrNoDataPlane = errors.New("this sandbox's template serves exec only: no files, processes, ports or terminals")

// Mux returns the connection to a running sandbox's data-plane agent. Streams on it run concurrently; the sandbox's
// lock is held only while its state is checked.
//
// The sandbox is held active until ctx ends (the request's), and woken first when it is warm or local; woke says
// from which state and how long that took.
func (m *Manager) Mux(ctx context.Context, o Owner, id string) (*guestmux.Client, Woke, error) {
	s, err := m.get(o, id)
	if err != nil {
		return nil, Woke{}, err
	}
	if _, ok := s.clone.(DataPlane); !ok {
		return nil, Woke{}, ErrNoDataPlane
	}
	done, woke, err := m.Use(ctx, o, id)
	if err != nil {
		return nil, Woke{}, err
	}
	context.AfterFunc(ctx, done)
	s.mu.Lock()
	dp := s.clone.(DataPlane)
	s.mu.Unlock()
	mc, err := dp.Mux(ctx)
	if err != nil {
		return nil, woke, fmt.Errorf("%w (%v)", ErrNoDataPlane, err)
	}
	return mc, woke, nil
}

// cachedDataPlane returns an already-open, healthy data-plane client without dialling, so activeMux can inspect it
// while holding s.mu and never redial a VM mid-teardown or mid-pause.
type cachedDataPlane interface {
	cachedMux() *guestmux.Client
}

// releaseMux is activeMux that also dials a running sandbox whose guest connection is not open (it was cut, and no call
// has dialled it since): a kept terminal's end must reach the guest even when no other call comes. It never wakes a
// sandbox: one that is not running answers no client and alive.
func (m *Manager) releaseMux(id string) (*guestmux.Client, bool) {
	mc, alive := m.activeMux(id)
	if mc != nil || !alive {
		return mc, alive
	}
	m.mu.Lock()
	s := m.live[id]
	m.mu.Unlock()
	if s == nil {
		return nil, false
	}
	s.mu.Lock()
	active := !s.gone && !s.paused && s.idle.wakePending == "" && (s.idle.state == StateActive || s.idle.state == "")
	dp, ok := s.clone.(DataPlane)
	s.mu.Unlock()
	if !active || !ok {
		return nil, true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	mc, err := dp.Mux(ctx)
	if err != nil {
		return nil, true
	}
	return mc, true
}

// activeMux returns a live, active sandbox's data-plane mux without waking it or counting as an in-flight call.
// alive is false once the sandbox is gone or the manager is stopping.
func (m *Manager) activeMux(id string) (mc *guestmux.Client, alive bool) {
	m.mu.Lock()
	stopping := m.stopping
	s := m.live[id]
	m.mu.Unlock()
	if stopping || s == nil {
		return nil, false
	}
	s.mu.Lock()
	if s.gone {
		s.mu.Unlock()
		return nil, false
	}
	active := !s.paused && s.idle.wakePending == "" && (s.idle.state == StateActive || s.idle.state == "")
	if !active {
		s.mu.Unlock()
		return nil, true
	}
	if cdp, ok := s.clone.(cachedDataPlane); ok {
		mc := cdp.cachedMux()
		s.mu.Unlock()
		return mc, true
	}
	dp, ok := s.clone.(DataPlane)
	s.mu.Unlock()
	if !ok {
		return nil, true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	mc, err := dp.Mux(ctx)
	if err != nil {
		return nil, true
	}
	return mc, true
}

// Exec runs one command in a running sandbox, waking it first when it is warm or local.
func (m *Manager) Exec(ctx context.Context, o Owner, id, cmd string) (Result, error) {
	done, _, err := m.Use(ctx, o, id)
	if err != nil {
		return Result{}, err
	}
	defer done()
	s, err := m.get(o, id)
	if err != nil {
		return Result{}, err
	}
	s.mu.Lock()
	if s.gone {
		s.mu.Unlock()
		return Result{}, m.goneErr()
	}
	if s.idle.wakePending != "" {
		s.mu.Unlock()
		return Result{}, ErrWakePending
	}
	if s.interrupted {
		s.mu.Unlock()
		return Result{}, ErrInterrupted
	}
	if _, err := m.leaseCheck(ctx, s); err != nil {
		s.mu.Unlock()
		return Result{}, err
	}
	if s.paused {
		s.mu.Unlock()
		return Result{}, ErrPaused
	}
	clone := s.clone
	// The command runs without the sandbox's lock: it may take minutes, and the host's loops (expiry, metering, state
	// reports) and every other call on this sandbox take that lock. A delete meanwhile ends the command's VM.
	s.mu.Unlock()
	return clone.Exec(ctx, cmd)
}

// MaxTTL is the longest lifetime a create may ask for.
const MaxTTL = 7 * 24 * time.Hour

// Expire sets when a sandbox ends by itself, however it is used meanwhile.
func (m *Manager) Expire(o Owner, id string, at time.Time) error {
	_, _, _, err := m.ExpireRev(o, id, at)
	return err
}

// ExpireRev is Expire returning the change's revision (lifeRev).
func (m *Manager) ExpireRev(o Owner, id string, at time.Time) (int64, time.Time, time.Duration, error) {
	s, err := m.get(o, id)
	if err != nil {
		return 0, time.Time{}, 0, err
	}
	// It waits for a move under way (sandboxlock.go): its answer acknowledges a lifetime the sandbox's record must
	// hold, and only the move's end lets the record take it.
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expires = at
	s.ttl = lifeLen(at, m.clock())
	// A plain set is its caller's word: what extend-only calls asked for before no longer holds.
	s.lifeFloor = time.Time{}
	m.bumpLifeRev(s)
	m.saveRecord(s)
	return s.lifeRev, s.expires, s.ttl, nil
}

// ExtendRev is ExpireRev that only ever extends: an expiry already at or after at, or none at all, is kept (a zero at,
// no expiry, always extends). The read and the write are one step under the sandbox's lock, so two calls never shorten
// each other's lifetime. It answers the expiry the sandbox has after it.
func (m *Manager) ExtendRev(o Owner, id string, at time.Time) (int64, time.Time, time.Duration, error) {
	s, err := m.get(o, id)
	if err != nil {
		return 0, time.Time{}, 0, err
	}
	// It waits for a move under way (sandboxlock.go): its answer acknowledges a lifetime the sandbox's record must
	// hold, and only the move's end lets the record take it.
	s.mu.Lock()
	defer s.mu.Unlock()
	// What it asked for holds as a floor, also when the expiry already covers it (ExpireIfRev never goes below).
	if at.After(s.lifeFloor) {
		s.lifeFloor = at
	}
	if !at.IsZero() && (s.expires.IsZero() || !s.expires.Before(at)) {
		return m.answeredRev(s), s.expires, s.ttl, nil
	}
	s.expires = at
	// The lifetime's length too, as ExpireRev keeps it: a resume of an onTimeout "pause" sandbox reuses it.
	s.ttl = lifeLen(at, m.clock())
	m.bumpLifeRev(s)
	m.saveRecord(s)
	return s.lifeRev, s.expires, s.ttl, nil
}

// ExpireIfRev is ExpireRev while the expiry still is `want` (Unix ms), in one step under the sandbox's lock: a caller
// drops a temporary lifetime of its own without undoing another caller's change. It answers the expiry it leaves.
func (m *Manager) ExpireIfRev(o Owner, id string, at time.Time, want int64) (int64, time.Time, time.Duration, error) {
	s, err := m.get(o, id)
	if err != nil {
		return 0, time.Time{}, 0, err
	}
	// It waits for a move under way (sandboxlock.go): its answer acknowledges a lifetime the sandbox's record must
	// hold, and only the move's end lets the record take it.
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.expires.IsZero() || s.expires.UnixMilli() != want {
		return m.answeredRev(s), s.expires, s.ttl, nil
	}
	// Never below what an extend-only call asked for meanwhile.
	if s.lifeFloor.After(at) {
		at = s.lifeFloor
	}
	s.expires = at
	s.ttl = lifeLen(at, m.clock())
	m.bumpLifeRev(s)
	m.saveRecord(s)
	return s.lifeRev, s.expires, s.ttl, nil
}

// lifeLen is how long a lifetime ending at `at` lasts from now, whole seconds (0 for none).
func lifeLen(at, now time.Time) time.Duration {
	if at.IsZero() || !at.After(now) {
		return 0
	}
	return at.Sub(now).Round(time.Second)
}

// answeredRev is the revision a lifecycle answer carries: the sandbox's lifeRev, given one first when nothing on this
// host changed it yet (a pause of a sandbox restored paused), so every answer orders against the others. The caller
// holds s.mu.
func (m *Manager) answeredRev(s *sandbox) int64 {
	if s.lifeRev == 0 {
		m.bumpLifeRev(s)
	}
	return s.lifeRev
}

// bumpLifeRev gives a change the directory mirrors a revision larger than every earlier one of this sandbox: the
// microseconds of the host's clock, or one more than the last when the clock has not moved on (or stepped back), so a
// restarted host still orders its changes after the ones before the restart. The caller holds s.mu.
func (m *Manager) bumpLifeRev(s *sandbox) {
	s.lifeRev = max(s.lifeRev+1, m.clock().UnixMicro())
	m.reserveRev(s.lifeRev)
}

// revReserve is how far ahead of the revisions it hands out a host saves its floor (lifeRevFile): one write a minute
// keeps every revision it ever answered below what a restart starts at, whatever the clock does across it.
const revReserve = int64(60 * time.Second / time.Microsecond)

// lifeRevFile holds, under the host's local root, a revision above every one this host has answered.
const lifeRevFile = "liferev"

// reserveRev makes sure the saved floor is above rev before rev is answered (a failed write is logged: the clock still
// orders a restart's revisions after the old ones unless it stepped back).
func (m *Manager) reserveRev(rev int64) {
	root := m.localRoot()
	if root == "" {
		return
	}
	m.revMu.Lock()
	defer m.revMu.Unlock()
	if m.revSaved == 0 {
		m.revSaved = savedRevFloor(root)
	}
	if rev < m.revSaved {
		return
	}
	next := rev + revReserve
	if err := replaceSynced(filepath.Join(root, lifeRevFile), []byte(strconv.FormatInt(next, 10))); err != nil {
		log.Printf("lifecycle revisions: the floor is not saved: %v", err)
		return
	}
	m.revSaved = next
}

// savedRevFloor is the saved revision floor (0 for none).
func savedRevFloor(root string) int64 {
	b, err := os.ReadFile(filepath.Join(root, lifeRevFile))
	if err != nil {
		return 0
	}
	n, _ := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	return n
}

// expire ends the sandboxes whose lifetime is over.
func (m *Manager) expire() {
	now := m.clock()
	m.mu.Lock()
	m.pruneEndingsLocked(now)
	m.mu.Unlock()
	// The live list is copied first: a sandbox's lock is never taken under m.mu (Use takes them the other way, through
	// leaseCheck), so the two cannot deadlock.
	m.mu.Lock()
	all := make([]*sandbox, 0, len(m.live))
	for _, s := range m.live {
		all = append(all, s)
	}
	m.mu.Unlock()
	var over, pause []*sandbox
	for _, s := range all {
		s.mu.LockState() // its lifetime only; what it lists is taken below under the full lock
		if userPaused(s) {
			// A paused sandbox has no running lifetime (issue 1099, as on E2B): it is kept until it is resumed, deleted,
			// or paused longer than the paused retention (issue 1132), and its resume starts a new lifetime. A deadline
			// it still holds (a record paused before this rule, a POST /timeout while paused) is dropped, its length
			// kept for the resume.
			if !s.gone && !s.expires.IsZero() {
				m.dropLifetimeLocked(s)
			}
			if !s.gone && s.pausedAt.IsZero() {
				// Paused before pauses were timed: its retention counts from now.
				s.pausedAt = now
				m.saveRecord(s)
			}
			if t := m.pausedUntil(s); !s.gone && !t.IsZero() && !now.Before(t) {
				over = append(over, s)
			}
			s.mu.Unlock()
			continue
		}
		if !s.expires.IsZero() && !now.Before(s.expires) {
			switch {
			case s.pauseOnTimeout && s.interrupted:
				// onTimeout "pause" on a host being reclaimed: never ended here, which would delete the checkpoint its
				// recovery needs; the host that recovers it applies the due pause.
			case s.pauseOnTimeout:
				// onTimeout "pause": paused below, under its lock, if its lifetime is still over then.
				pause = append(pause, s)
			default:
				over = append(over, s)
			}
		}
		s.mu.Unlock()
	}
	for _, s := range pause {
		// The deadline is checked again and the sandbox paused under one hold of its lock: a POST /timeout that
		// extended it meanwhile wins. Its lifetime is cleared only once it is paused (a resume gives it a new one).
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		s.mu.Lock()
		due := !s.gone && s.pauseOnTimeout && !s.interrupted && !s.expires.IsZero() && !m.clock().Before(s.expires)
		var err error
		if due {
			if err = m.pauseLocked(ctx, s); err == nil {
				s.expires = time.Time{}
				// A sandbox the lease had paused already stays paused for its lifetime now: a renewed lease must not
				// start it again (only POST /resume does).
				s.leasePaused, s.leasePausedLocal = false, false
				m.bumpLifeRev(s)
				s.addEvent(Event{At: now.UTC(), Type: "paused_on_timeout",
					Message: "The sandbox's lifetime ended and it was paused (onTimeout: pause); POST /resume starts it again."})
				m.saveRecord(s)
			}
		}
		s.mu.Unlock()
		cancel()
		if !due {
			continue
		}
		if err != nil {
			// Never ended for a failed pause (a wake being settled, a transient VM error): it would lose the state it was
			// to keep. Its deadline stays due and the next pass tries again.
			log.Printf("sandbox %s: lifetime over, and its pause failed (%v): trying again", s.id, err)
			continue
		}
		log.Printf("sandbox %s: lifetime over, paused", s.id)
		m.storePausedSoon(s)
	}
	for _, s := range over {
		// The deadline is checked again in the same hold of the sandbox's lock that takes it: a POST /timeout that
		// extended it after it was listed (a slow pause above widens that window) wins, and every lifetime change takes
		// this lock, so none lands between the check and the take.
		var why string
		due := func() bool {
			if userPaused(s) {
				t := m.pausedUntil(s)
				why = "paused past its retention"
				return !t.IsZero() && !m.clock().Before(t)
			}
			why = "onTimeout delete"
			return !s.pauseOnTimeout && !s.expires.IsZero() && !m.clock().Before(s.expires)
		}
		if m.takeAndEndIf(s, endExpired, due) {
			// Said apart from "lifetime over, paused": this end was asked for (its onTimeout, or its paused retention),
			// and any store error logged with it is the end's best-effort delete mark, never its cause.
			log.Printf("sandbox %s: lifetime over, ended (%s)", s.id, why)
		}
	}
}

// Workdir is where sandbox id's commands and terminals run when they name no directory ("" for the image's own).
func (m *Manager) Workdir(o Owner, id string) string {
	s, err := m.get(o, id)
	if err != nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.workdir
}

// SetEnv changes sandbox id's default environment for the commands and terminals it starts from now on: set adds or
// replaces variables, unset removes them. Running processes keep theirs.
// ErrSecretsScope is a change to a variable that came from `secrets`, or a new secret, by a caller without the
// `secrets` scope.
var ErrSecretsScope = errors.New("forbidden: changing a variable set from secrets needs the secrets scope")

// EnvState is a sandbox's default environment's names after a change: all of them, those whose values came from
// `secrets`, and the change's revision.
type EnvState struct {
	Names       []string
	SecretNames []string
	Rev         int64
	// Dropped are the names that held a value from `secrets` before the change and no longer do (removed, or set to a
	// plain value): the controller's audit names them.
	Dropped []string
}

// SetEnv changes the default environment of the commands and terminals a sandbox starts from now on: `set` and `unset`,
// with `secret` the names in `set` whose values came from the API's `secrets`. Without `scope` (the caller's `secrets`
// scope), a change that sets a secret, or touches a name that holds one, is refused whole (ErrSecretsScope): checked
// against the environment being changed, under its lock. The limits hold for the whole environment after the change.
func (m *Manager) SetEnv(o Owner, id string, set map[string]string, unset []string, secret []string, scope bool) (EnvState, error) {
	return m.SetEnvSecrets(o, id, set, unset, secret, nil, scope)
}

// SetEnvSecrets is SetEnv with unsetSecret: names removed only where their value came from `secrets` (the API's
// `secrets: {K: null}`), so a plain variable of the same name stays.
func (m *Manager) SetEnvSecrets(o Owner, id string, set map[string]string, unset []string, secret []string, unsetSecret []string, scope bool) (EnvState, error) {
	s, err := m.get(o, id)
	if err != nil {
		return EnvState{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gone {
		return EnvState{}, m.goneErr()
	}
	isSecret := map[string]bool{}
	for _, k := range secret {
		if _, ok := set[k]; !ok {
			return EnvState{}, fmt.Errorf("%w: secret names must be among the names set", ErrInvalidEnv)
		}
		isSecret[k] = true
	}
	for _, k := range unsetSecret {
		if _, ok := s.secretKeys[k]; ok {
			unset = append(unset, k)
		}
	}
	if !scope {
		if len(secret) > 0 || len(unsetSecret) > 0 {
			return EnvState{}, ErrSecretsScope
		}
		for k := range set {
			if _, ok := s.secretKeys[k]; ok {
				return EnvState{}, ErrSecretsScope
			}
		}
		for _, k := range unset {
			if _, ok := s.secretKeys[k]; ok {
				return EnvState{}, ErrSecretsScope
			}
		}
	}
	env := cloneEnv(s.env)
	if env == nil {
		env = map[string]string{}
	}
	keys := map[string]struct{}{}
	for k := range s.secretKeys {
		keys[k] = struct{}{}
	}
	for _, k := range unset {
		delete(env, k)
		delete(keys, k)
	}
	for k, v := range set {
		env[k] = v
		if isSecret[k] {
			keys[k] = struct{}{}
		} else {
			delete(keys, k)
		}
	}
	if len(env) == 0 {
		env = nil
	}
	// The limits hold for the whole environment, not only this change: every command copies it.
	if err := validateSandboxEnv(env); err != nil {
		return EnvState{}, err
	}
	var dropped []string
	for k := range s.secretKeys {
		if _, ok := keys[k]; !ok {
			dropped = append(dropped, k)
		}
	}
	sort.Strings(dropped)
	s.env = env
	s.secretKeys = keys
	if len(keys) > 0 {
		s.hadSecrets = true
	}
	s.noteSecretsLocked(nil, nil)
	s.envRev = max(s.envRev+1, m.clock().UnixMicro())
	m.reserveRev(s.envRev)
	m.saveRecord(s)
	st := envStateOf(s)
	st.Dropped = dropped
	return st, nil
}

// envStateOf is a sandbox's environment's names now; the caller holds s.mu.
func envStateOf(s *sandbox) EnvState {
	st := EnvState{Names: make([]string, 0, len(s.env)), SecretNames: make([]string, 0, len(s.secretKeys)), Rev: s.envRev}
	for k := range s.env {
		st.Names = append(st.Names, k)
	}
	for k := range s.secretKeys {
		st.SecretNames = append(st.SecretNames, k)
	}
	sort.Strings(st.Names)
	sort.Strings(st.SecretNames)
	return st
}

// keysIn is the set of names that are both in env and in names.
func keysIn(env map[string]string, names []string) map[string]struct{} {
	out := map[string]struct{}{}
	for _, k := range names {
		if _, ok := env[k]; ok {
			out[k] = struct{}{}
		}
	}
	return out
}

// A sandbox's masking history holds its current values from `secrets` and at most maxMaskedPast values it no longer
// has (maxMaskedPastBytes in all), the newest kept: rotating a value again and again never grows it past that. The
// bound holds a whole environment's worth of values and more, so a fork keeps every value its parent's memory may
// hold.
const (
	maxMaskedPast      = maxSandboxEnvVars + 32
	maxMaskedPastBytes = maxSandboxEnvTotalBytes + 16<<10
)

// noteSecretsLocked adds the sandbox's current values from `secrets` to those its output is masked with, and takes in
// a fork's inheritance: its parent's history (past) and the values its parent had then (pinned, never dropped: the
// fork's memory may hold them as long as it lives). The caller holds s.mu (or s is not shared yet). A value the
// sandbox no longer has stays masked, as a process started with it may still print it, within the history's bounds.
func (s *sandbox) noteSecretsLocked(past, pinned []string) {
	// Pins are bounded as one environment is (a fork's own current values come first in what it passes on), so a chain
	// of forks never grows them past that: the oldest generations' go first.
	pinnedBytes := 0
	for v := range s.pinned {
		pinnedBytes += len(v)
	}
	for _, v := range pinned {
		if _, ok := s.pinned[v]; ok {
			continue
		}
		if len(s.pinned) >= maxSandboxEnvVars || pinnedBytes+len(v) > maxSandboxEnvTotalBytes {
			break
		}
		if s.pinned == nil {
			s.pinned = map[string]struct{}{}
		}
		s.pinned[v] = struct{}{}
		s.pinnedOrder = append(s.pinnedOrder, v)
		pinnedBytes += len(v)
	}
	current := map[string]struct{}{}
	for k := range s.secretKeys {
		if v, ok := s.env[k]; ok {
			current[v] = struct{}{}
		}
	}
	for v := range s.pinned {
		current[v] = struct{}{}
	}
	if s.masked == nil {
		s.masked = map[string]struct{}{}
	}
	changed := false
	note := func(v string) {
		if _, seen := s.masked[v]; seen {
			return
		}
		s.masked[v] = struct{}{}
		s.maskedOrder = append(s.maskedOrder, v)
		changed = true
	}
	for _, v := range past {
		note(v)
	}
	for _, v := range pinned {
		note(v)
	}
	for v := range current {
		note(v)
	}
	// The oldest values the sandbox no longer has go first.
	nPast, pastBytes := 0, 0
	for _, v := range s.maskedOrder {
		if _, ok := current[v]; !ok {
			nPast++
			pastBytes += len(v)
		}
	}
	kept := s.maskedOrder[:0]
	for _, v := range s.maskedOrder {
		if _, ok := current[v]; !ok && (nPast > maxMaskedPast || pastBytes > maxMaskedPastBytes) {
			nPast--
			pastBytes -= len(v)
			delete(s.masked, v)
			changed = true
			continue
		}
		kept = append(kept, v)
	}
	s.maskedOrder = kept
	if changed {
		s.redactor.Store(redact.New(s.maskedOrder))
	}
}

// currentMaskedLocked is the values the sandbox has now (its own from `secrets`, and those a fork inherited as its
// parent's then); the caller holds s.mu.
func (s *sandbox) currentMaskedLocked() []string {
	var out []string
	for k := range s.secretKeys {
		if v, ok := s.env[k]; ok {
			out = append(out, v)
		}
	}
	return append(out, s.pinnedOrder...)
}

// maskedLocked is the sandbox's masking history, oldest first; the caller holds s.mu.
func (s *sandbox) maskedLocked() []string { return append([]string(nil), s.maskedOrder...) }

// Redactor masks sandbox id's values from `secrets` in what the host sends back from its guest: command, process and
// terminal output and file-watch events, as the relay masks them (issue 1214). The function it returns gives the
// current redactor at each call, so a value set later with PUT /env is masked in streams already open, and it keeps
// masking after the sandbox ends. Callers are handlers the sandbox's guard let through; a sandbox not on the host
// (its call fails on its own) gets one that masks nothing.
func (m *Manager) Redactor(id string) func() *redact.Redactor {
	s, err := m.getByID(id)
	if err != nil {
		return func() *redact.Redactor { return nil }
	}
	return s.redactor.Load
}

// plainEnv is the environment without the values that came from `secrets`: what the local record keeps.
func plainEnv(s *sandbox) map[string]string {
	if len(s.secretKeys) == 0 {
		return cloneEnv(s.env)
	}
	out := map[string]string{}
	for k, v := range s.env {
		if _, ok := s.secretKeys[k]; !ok {
			out[k] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// Pause stops a sandbox's vCPUs; its memory stays on the host and it resumes in about a millisecond.
func (m *Manager) Pause(ctx context.Context, o Owner, id string) error {
	_, err := m.PauseRev(ctx, o, id)
	return err
}

// PauseRev is Pause returning the revision (lifeRev) of the sandbox's paused state.
func (m *Manager) PauseRev(ctx context.Context, o Owner, id string) (int64, error) {
	p, err := m.PauseStored(ctx, o, id)
	return p.Rev, err
}

// PauseAdopted pauses a sandbox a move or a recovery adopted to keep it paused (wake-stored keepPaused): the bucket
// holds the chain it was just woken from, which is its state, so it never waits for the store as an owner's pause
// (PauseStored) does.
func (m *Manager) PauseAdopted(ctx context.Context, o Owner, id string) error {
	s, err := m.get(o, id)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return m.pauseLocked(ctx, s)
}

// PausedAnswer is an owner's pause as the host answers it: the paused state's revision and, once the store holds the
// paused sandbox, the chain it committed (nil when the host keeps no store for it, or its checkpoint can never go up
// from here: ErrPauseUnstorable). StoreWait is how long the answer waited for the store.
type PausedAnswer struct {
	Rev       int64
	Stored    *PausedCommit
	StoreWait time.Duration
}

// Errors of an owner's pause on a host with the store (PauseStored).
var (
	// ErrPauseNotStored: the sandbox is paused, but the store does not hold this pause yet. Its save goes on, and a
	// repeated pause joins it and answers once the store holds it. Never a success: a host lost now would lose it.
	ErrPauseNotStored = errors.New("pause_not_stored")
	// ErrPauseFenced is the store's answer that a newer epoch owns the sandbox (it was woken on another host): this
	// host's copy is stale and ends, and is never resumed here.
	ErrPauseFenced = errors.New("sandbox_moved")
	// ErrPauseUnstorable is the store's answer that this sandbox's checkpoint can never go up from this host (its full
	// upload never fits the host's memory): the pause is answered without a chain, as before the store, and the host
	// reports the sandbox (storedTooLarge).
	ErrPauseUnstorable = errors.New("pause_unstorable")
)

// pauseSave is the store's save of an owner's pause (StoreNow of its checkpoint gen-n): one per pause, which a repeated
// pause joins instead of starting another. Its result is set before done closes.
type pauseSave struct {
	gen, n int64
	done   chan struct{}
	commit PausedCommit
	err    error
}

func (v *pauseSave) finished() bool {
	select {
	case <-v.done:
		return true
	default:
		return false
	}
}

// PauseStored is PauseRev that, on a host with the store, answers only once the bucket holds the paused sandbox
// (storePausedLocked): a host that dies after the answer never takes a paused sandbox with it. A repeated pause joins
// the first one's save and waits at most PauseStoreWait from its own call.
func (m *Manager) PauseStored(ctx context.Context, o Owner, id string) (PausedAnswer, error) {
	deadline := time.Now().Add(m.o.PauseStoreWait)
	s, err := m.get(o, id)
	if err != nil {
		if errors.Is(err, ErrNotFound) && m.wasEvictedLocally(o.Team, id) {
			return PausedAnswer{}, ErrEvicted
		}
		return PausedAnswer{}, err
	}
	if s.mu.LockState() {
		// An operation runs on it. One its owner paused is only answered, so a repeated pause never waits on a move's
		// disk I/O: at once when the store holds this pause (or the host keeps none), or by joining this pause's save.
		if userPaused(s) && !s.gone {
			ps, perr := m.pauseStorerOf(s)
			if s.pauseCommit != nil || (ps == nil && perr == nil) {
				out := PausedAnswer{Rev: m.answeredRev(s), Stored: copyCommit(s.pauseCommit)}
				s.mu.Unlock()
				return out, nil
			}
			if v := s.pauseSave; v != nil {
				rev := m.answeredRev(s)
				s.mu.Unlock()
				t0 := time.Now()
				out, err := pauseAnswerOf(s.id, v, waitPauseSave(ctx, v, deadline), time.Since(t0))
				out.Rev = rev
				return out, err
			}
		}
		// It has to pause the VM the operation owns, or take its checkpoint: wait for the operation's end, by its deadline
		// for a sandbox its owner paused already (a lifetime pause's checkpoint may hold it).
		// One operation may follow another (a lifetime pause's checkpoint, then its copy): each is waited for by the
		// same deadline.
		for userPaused(s) {
			done := s.mu.opDone()
			s.mu.Unlock()
			if done == nil {
				s.mu.LockState()
				break
			}
			t := time.NewTimer(max(0, time.Until(deadline)))
			select {
			case <-done:
				t.Stop()
			case <-t.C:
				return PausedAnswer{}, fmt.Errorf("%w: its checkpoint is still being written; a repeated pause answers once the store holds it", ErrPauseNotStored)
			case <-ctx.Done():
				t.Stop()
				return PausedAnswer{}, fmt.Errorf("%w: %v", ErrPauseNotStored, ctx.Err())
			}
			s.mu.LockState()
		}
		s.mu.Unlock()
		s.mu.Lock()
	}
	err = m.pauseLocked(ctx, s)
	var out PausedAnswer
	if err == nil {
		out, err = m.storePausedLocked(ctx, s, deadline)
		out.Rev = m.answeredRev(s)
	}
	s.mu.Unlock()
	if err != nil {
		if errors.Is(err, ErrNotFound) && m.wasEvictedLocally(o.Team, id) {
			return PausedAnswer{}, ErrEvicted
		}
		return PausedAnswer{}, err
	}
	return out, nil
}

func copyCommit(c *PausedCommit) *PausedCommit {
	if c == nil {
		return nil
	}
	cc := *c
	return &cc
}

// DefaultPauseStoreWait is how long an owner's pause waits for the store to hold the paused sandbox (PauseStoreWait):
// under the controller's 60 s wait for a host's answer, so the answer always reaches it.
const DefaultPauseStoreWait = 45 * time.Second

// pauseStoreLimit bounds a pause's save after its answer too; the store's rounds take the checkpoint after that.
const pauseStoreLimit = 10 * time.Minute

// errNoStoredBase: the host keeps the store, but names no base for the sandbox's template (its version file is
// missing), so no chain of it could be woken elsewhere: its owner's pause is never answered as stored.
var errNoStoredBase = errors.New("the host names no stored base for its template (its version is unknown)")

// pauseStorerOf is the store an owner's pause waits for: nil and no error when the host keeps none or the wait is
// turned off (the pause answers at once, as before the store); errNoStoredBase when it keeps one but cannot name the
// template's base.
func (m *Manager) pauseStorerOf(s *sandbox) (pauseStorer, error) {
	if m.o.PauseStoreWait <= 0 {
		return nil, nil
	}
	ps, ok := m.stateStore().(pauseStorer)
	if !ok || ps == nil {
		return nil, nil
	}
	if m.storedRef(s).Base == "" {
		return nil, errNoStoredBase
	}
	return ps, nil
}

// vmRan forgets what was saved of the sandbox's pause: its VM may run (a resume or a wake is about to run its vCPUs,
// or did, whatever its answer), so its paused checkpoint and the chain stored for it may be behind it, and its next
// pause takes and stores one of its own. The caller holds s.mu.
func vmRan(s *sandbox) {
	s.pausedCheckpointed = false
	s.pauseCommit = nil
	s.pauseSave = nil
	// The store's copy is behind a VM that ran: its next checkpoint is not noted until the store takes it, so a refused
	// hand-off is offered again (offerUnstoredAgainLocked) and a Spot flush still writes it (checkpointOne, moveIdleOne).
	s.storeNoted = false
}

// storePausedLocked has the store hold a sandbox its owner just paused before the pause is answered. The pause's save
// (pauseSave) is published first, so a repeated pause joins it from the start. A paused VM still in RAM writes its
// durable checkpoint now (as LocalAfter would later), the checkpoint is given to the store unless the store has it
// (a copy that failed before is given again), both with the sandbox's lock released, and StoreNow commits the head
// that holds it. The answer waits for that until deadline, with the lock released (an operation: a resume or a move
// waits for it, listings and reports do not). The save goes on after the answer and records its own result. It
// answers ErrPauseNotStored when the store does not hold the pause by deadline, ErrPauseFenced when a newer epoch owns
// the sandbox. The caller holds s.mu.
func (m *Manager) storePausedLocked(ctx context.Context, s *sandbox, deadline time.Time) (PausedAnswer, error) {
	ps, perr := m.pauseStorerOf(s)
	if s.gone || !userPaused(s) || (ps == nil && perr == nil) {
		return PausedAnswer{}, nil
	}
	if perr != nil {
		log.Printf("error: sandbox %s: paused, but %v: answered pause_not_stored", s.id, perr)
		return PausedAnswer{}, fmt.Errorf("%w: %v", ErrPauseNotStored, perr)
	}
	if s.pauseCommit != nil {
		return PausedAnswer{Stored: copyCommit(s.pauseCommit)}, nil
	}
	t0 := time.Now()
	v := s.pauseSave
	if v != nil && v.finished() && v.err != nil && !errors.Is(v.err, ErrPauseFenced) {
		v = nil // a save that failed: this pause saves again
	}
	if v == nil {
		v = &pauseSave{done: make(chan struct{})}
		s.pauseSave = v
		if err := m.startPauseSaveLocked(ctx, s, ps, v); err != nil {
			v.err = err
			close(v.done)
		}
	}
	var finished bool
	_ = unlockedIO(s, opStorePaused, func() error {
		finished = waitPauseSave(ctx, v, deadline)
		return nil
	})
	return pauseAnswerOf(s.id, v, finished, time.Since(t0))
}

// startPauseSaveLocked takes the pause's checkpoint and hands it to the store, both with the sandbox's lock released
// under operations, then starts the save (StoreNow), which records its own result on the sandbox once it ends: the
// chain for a repeated pause to answer (pauseCommit), or a newer epoch owning it (storeFenced). The caller holds s.mu,
// and holds it again on return.
func (m *Manager) startPauseSaveLocked(ctx context.Context, s *sandbox, ps pauseStorer, v *pauseSave) error {
	if s.idle.state != StateLocal && !s.pausedCheckpointed {
		if err := m.writePausedCheckpointLocked(ctx, s, m.clock()); err != nil {
			log.Printf("sandbox %s: paused, but its paused checkpoint failed: %v", s.id, err)
			return fmt.Errorf("%w: its paused checkpoint failed: %v", ErrPauseNotStored, err)
		}
	}
	if s.gone || !userPaused(s) || s.pauseSave != v || s.checkpointN == 0 {
		return fmt.Errorf("%w: it has no checkpoint of this pause to store", ErrPauseNotStored)
	}
	gen, n, id := s.gen, s.checkpointN, s.id
	// The store's lookups read its state files: with the sandbox's lock released, as its copy is.
	knows := func() (k bool) {
		_ = unlockedIO(s, opStorePaused, func() error { k = ps.Knows(id, gen, n); return nil })
		return k
	}
	if !knows() {
		m.noteCheckpointedUnlocked(s)
		if s.pauseSave != v || s.gen != gen || s.checkpointN != n || !knows() {
			return fmt.Errorf("%w: the store did not take its checkpoint", ErrPauseNotStored)
		}
	}
	v.gen, v.n = gen, n
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), pauseStoreLimit)
	go func() {
		defer cancel()
		c, err := ps.StoreNow(wctx, id, gen, n)
		v.commit, v.err = c, err
		// Its result is the sandbox's while this is still its pause's save (no new pause, no resume since: vmRan).
		s.mu.LockState()
		if s.pauseSave == v && !s.gone {
			switch {
			case err == nil && userPaused(s):
				cc := c
				s.pauseCommit = &cc
			case errors.Is(err, ErrPauseFenced):
				s.storeFenced = true // a stale copy: never resumed here; the store's Moved ends it
			}
		}
		s.mu.Unlock()
		close(v.done)
	}()
	return nil
}

// waitPauseSave waits for a pause's save until deadline or the caller leaves, and says whether it finished.
func waitPauseSave(ctx context.Context, v *pauseSave, deadline time.Time) bool {
	t := time.NewTimer(max(0, time.Until(deadline)))
	defer t.Stop()
	select {
	case <-v.done:
		return true
	case <-t.C:
	case <-ctx.Done():
	}
	return v.finished()
}

// pauseAnswerOf is a pause's answer from its save, finished or not. It reads only the save, which its own goroutine
// wrote before done closed, so a repeated pause answers without the sandbox's lock.
func pauseAnswerOf(id string, v *pauseSave, finished bool, took time.Duration) (PausedAnswer, error) {
	out := PausedAnswer{StoreWait: took}
	if !finished {
		log.Printf("sandbox %s: paused; the store does not hold it yet after %s: answered pause_not_stored, the save goes on",
			id, took.Round(time.Millisecond))
		return out, fmt.Errorf("%w: the store does not hold it yet; its save goes on, and a repeated pause answers once it does", ErrPauseNotStored)
	}
	switch {
	case v.err == nil:
	case errors.Is(v.err, ErrPauseFenced):
		log.Printf("sandbox %s: paused, but the store says a newer epoch owns it: %v", id, v.err)
		return out, v.err
	case errors.Is(v.err, ErrPauseUnstorable):
		log.Printf("error: sandbox %s: paused, but its checkpoint can never go up from this host (%v): answered without a chain", id, v.err)
		return out, nil
	case errors.Is(v.err, ErrPauseNotStored):
		return out, v.err
	default:
		log.Printf("error: sandbox %s: paused, but the store did not take its checkpoint: %v", id, v.err)
		return out, fmt.Errorf("%w: %v", ErrPauseNotStored, v.err)
	}
	c := v.commit
	log.Printf("sandbox %s: paused and stored in %s (epoch %d, %d deltas, %d bytes)", id, took.Round(time.Millisecond),
		c.Epoch, len(c.Chain), c.Bytes)
	out.Stored = &c
	return out, nil
}

// storePausedSoon gives the store a sandbox its lifetime paused (onTimeout "pause"), which no caller waits for: its
// paused checkpoint is written now, not at LocalAfter, and the store's next round puts it up. It runs on its own
// goroutine: the lifetime sweep never waits on a checkpoint's disk I/O.
func (m *Manager) storePausedSoon(s *sandbox) {
	if ps, _ := m.pauseStorerOf(s); ps == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.gone || !userPaused(s) {
			return
		}
		if s.idle.state != StateLocal && !s.pausedCheckpointed {
			if err := m.writePausedCheckpointLocked(ctx, s, m.clock()); err != nil {
				log.Printf("sandbox %s: its paused checkpoint after its lifetime failed (%v): it goes at LocalAfter", s.id, err)
				return
			}
		} else if s.idle.state != StateLocal || s.storeNoted {
			return
		}
		// The store's copy runs with the sandbox's lock released, so a slow disk never holds the host's report.
		m.noteCheckpointedUnlocked(s)
	}()
}

func (m *Manager) pauseLocked(ctx context.Context, s *sandbox) error {
	if s.gone {
		return m.goneErr()
	}
	if s.idle.wakePending != "" {
		return ErrWakePending
	}
	if s.interrupted {
		return ErrInterrupted
	}
	if s.paused {
		// Paused already by its lease: now by its owner too, so a renewed lease no longer starts it. A paused checkpoint
		// its lease's return took records a sandbox its owner had not paused: the owner's pause takes its own.
		if s.leasePaused {
			s.leasePaused, s.leasePausedLocal = false, false
			s.pausedCheckpointed = false
			s.pauseCommit, s.pauseSave = nil, nil
			s.pausedAt = m.clock()
			m.dropLifetimeLocked(s)
			m.savePausedLocalLocked(s)
		}
		if end := s.takeWakeThrottleLocked(); end != nil {
			end()
		}
		return nil
	}
	if end := s.takeWakeThrottleLocked(); end != nil {
		end()
	}
	// A warm or local sandbox runs nothing already; it is only marked, so nothing but POST /resume wakes it.
	if s.idle.state == StateActive || s.idle.state == "" {
		prepareCommandPause(ctx, s.clone)
		if err := m.pauseVMWithVolumeFreezeLocked(ctx, s); err != nil {
			return err
		}
		s.idle.warmSince = m.clock() // the memory policy counts from the pause
		s.warmSinceUnix.Store(s.idle.warmSince.UnixNano())
		s.pausedCheckpointed = false
		setOOM(s.clone, oomWarm)
		m.countPaused(s)
		m.pauseDisk(s)
	}
	s.paused = true
	s.pausedAt = m.clock()
	s.pauseCommit, s.pauseSave = nil, nil
	// A pause ends the running lifetime (issue 1099): the resume starts a new one, of the length asked then or this one's.
	s.expires = time.Time{}
	m.bumpLifeRev(s)
	m.syncMovable(s)
	m.savePausedLocalLocked(s)
	return nil
}

// savePausedLocalLocked persists the paused local record and, if this local checkpoint was spilled under memory
// pressure without an S3 upload, queues it with the state store now that the customer explicitly paused it.
// Caller holds s.mu.
func (m *Manager) savePausedLocalLocked(s *sandbox) {
	m.saveRecord(s)
	if s.idle.state == StateLocal && !s.storeNoted {
		// With a pause storer, the owner's pause (storePausedLocked) and the lifetime's (storePausedSoon) hand the
		// checkpoint over with the sandbox's lock released; a move's adoption came from the store, which has it.
		if ps, perr := m.pauseStorerOf(s); ps != nil || perr != nil {
			return
		}
		m.noteCheckpointed(s)
	}
}

// DefaultPausedRetention is how long a sandbox its owner paused is kept when the controller names no retention: 30
// days, as on E2B (issue 1132).
const DefaultPausedRetention = 30 * 24 * time.Hour

// SetPausedRetention sets how long a sandbox its owner paused is kept (the controller's setting, issue 1132); d <= 0
// keeps DefaultPausedRetention.
func (m *Manager) SetPausedRetention(d time.Duration) {
	if d < 0 {
		d = 0
	}
	m.pausedRetention.Store(int64(d))
	m.pausedRetentionSet.Store(true)
}

// pausedUntil is when a sandbox its owner paused ends, kept no longer (zero when it is not paused by its owner, its
// pause is not timed yet, or a host with a controller has not heard the controller's retention yet). The caller holds
// s.mu.
func (m *Manager) pausedUntil(s *sandbox) time.Time {
	if !userPaused(s) || s.pausedAt.IsZero() {
		return time.Time{}
	}
	if !m.pausedRetentionSet.Load() && (m.o.Controlled || m.leasesOn.Load()) {
		return time.Time{}
	}
	d := time.Duration(m.pausedRetention.Load())
	if d <= 0 {
		d = DefaultPausedRetention
	}
	return s.pausedAt.Add(d)
}

// userPaused is whether a sandbox is paused by its owner (POST /pause, or its onTimeout "pause"), not only by a lapsed
// lease, which pauses a running sandbox until the lease comes back. The caller holds s.mu.
func userPaused(s *sandbox) bool {
	return s.paused && !s.leasePaused
}

// dropLifetimeLocked clears a paused sandbox's deadline, keeping its length (s.ttl) for the resume. The caller holds s.mu.
func (m *Manager) dropLifetimeLocked(s *sandbox) {
	if s.expires.IsZero() {
		return
	}
	s.expires = time.Time{}
	s.lifeFloor = time.Time{}
	m.bumpLifeRev(s)
	m.saveRecord(s)
}

// Resume restarts a paused sandbox; a command can run when it returns.
func (m *Manager) Resume(ctx context.Context, o Owner, id string) error {
	_, err := m.ResumeRev(ctx, o, id)
	return err
}

// ResumeRev is Resume returning the revision (lifeRev) of the sandbox's running state.
func (m *Manager) ResumeRev(ctx context.Context, o Owner, id string) (int64, error) {
	rev, _, _, _, err := m.ResumeFor(ctx, o, id, 0, false)
	return rev, err
}

// ResumeFor resumes a sandbox and gives it a new lifetime, as the relay's resume does: ttl from now when ttl > 0, or
// for an onTimeout "pause" sandbox its latest lifetime's length again. With extendOnly, a deadline already at or after
// ttl from now is kept, read and kept under the sandbox's lock (a connect never shortens). It returns the revision, the
// lifetime's end and its length, and whether an extend-only resume kept the deadline it found (so a caller never
// treats a kept deadline as one it installed).
func (m *Manager) ResumeFor(ctx context.Context, o Owner, id string, ttl time.Duration, extendOnly bool) (int64, *time.Time, time.Duration, bool, error) {
	rev, expires, life, kept, _, _, _, err := m.ResumeForTimed(ctx, o, id, ttl, extendOnly)
	return rev, expires, life, kept, err
}

// ResumeForTimed is ResumeFor returning the wake timing breakdown and record save duration for Server-Timing.
// Updating s.paused and the new lifetime before a single saveRecord avoids a duplicate fsync on every resume with a TTL.
func (m *Manager) ResumeForTimed(ctx context.Context, o Owner, id string, ttl time.Duration, extendOnly bool) (int64, *time.Time, time.Duration, bool, Woke, time.Duration, bool, error) {
	return m.resumeForTimedWithAuth(ctx, o, id, ttl, extendOnly, nil)
}

func (m *Manager) resumeForTimedWithAuth(ctx context.Context, o Owner, id string, ttl time.Duration, extendOnly bool, auth *ResumeAuth) (int64, *time.Time, time.Duration, bool, Woke, time.Duration, bool, error) {
	s, err := m.get(o, id)
	if err != nil {
		if errors.Is(err, ErrNotFound) && m.wasEvictedLocally(o.Team, id) {
			return 0, nil, 0, false, Woke{}, 0, false, ErrEvicted
		}
		return 0, nil, 0, false, Woke{}, 0, false, err
	}
	s.mu.Lock()
	woke, leaseResumed, err := m.resumeWakeLocked(ctx, s, auth)
	if err != nil {
		s.mu.Unlock()
		if errors.Is(err, ErrNotFound) && m.wasEvictedLocally(o.Team, id) {
			return 0, nil, 0, false, Woke{}, 0, false, ErrEvicted
		}
		return 0, nil, 0, false, Woke{}, 0, false, err
	}
	defer s.mu.Unlock()
	// A pause ended its lifetime (issue 1099): without a ttl, the resume gives it its latest lifetime's length again.
	if ttl <= 0 && (s.pauseOnTimeout || s.expires.IsZero()) {
		ttl = s.ttl
	}
	// A resume starts a new running lifetime: floors asked for the one before no longer hold.
	s.lifeFloor = time.Time{}
	kept := extendOnly && ttl > 0 && !s.expires.IsZero() && !s.expires.Before(m.clock().Add(ttl))
	if kept {
		ttl = 0
	}
	changed := !leaseResumed
	if ttl > 0 {
		s.expires = m.clock().Add(ttl)
		s.ttl = ttl
		changed = true
	}
	var saveDur time.Duration
	if changed {
		tSave := time.Now()
		m.bumpLifeRev(s)
		m.saveRecord(s)
		saveDur = time.Since(tSave)
	}
	return m.answeredRev(s), expiresOf(s), s.ttl, kept, woke, saveDur, changed, nil
}

func (m *Manager) resumeWakeLocked(ctx context.Context, s *sandbox, auth *ResumeAuth) (Woke, bool, error) {
	if s.gone {
		return Woke{}, false, m.goneErr()
	}
	if s.storeFenced {
		return Woke{}, false, ErrPauseFenced // a stale copy: a newer epoch owns it on another host
	}
	if s.idle.wakePending != "" {
		return Woke{}, false, ErrWakePending
	}
	if s.interrupted {
		return Woke{}, false, ErrInterrupted
	}
	hasVols := m.sandboxHasVolumesLocked(s)
	if hasVols {
		if m.volumes == nil {
			return Woke{}, false, errors.New("volumes_disabled")
		}
		if auth == nil {
			return Woke{}, false, fmt.Errorf("%w: volume-backed sandbox requires Global single-use resumeAuth", ErrResumeGenerationMismatch)
		}
		if err := m.volumes.ValidateResumeAuth(s.id, *auth, s.volumes); err != nil {
			return Woke{}, false, err
		}
	}
	if !hasVols {
		resumed, err := m.leaseCheck(ctx, s)
		if err != nil {
			return Woke{}, false, err
		}
		if resumed {
			return Woke{}, true, nil // the lease came back and the check resumed it
		}
	} else {
		// Volume-backed sandboxes verify lease validity without auto-resuming inside leaseCheck so Global single-use
		// resumeAuth is always committed immediately before vCPU execution and FITHAW completes under s.mu.
		m.mu.Lock()
		leasesOn := m.leases
		m.mu.Unlock()
		if leasesOn && m.clock().After(s.leaseUntil) {
			return Woke{}, false, ErrLeaseExpired
		}
	}
	if !s.paused && !s.leasePaused && !(hasVols && s.idle.state == StateLocal) {
		return Woke{}, false, ErrNotPaused
	}
	s.movableMem.Store(0)
	defer m.syncMovable(s)
	var woke Woke
	if s.idle.state == StateActive || s.idle.state == "" {
		if err := m.admitResume(ctx, s, true); err != nil {
			return Woke{}, false, err
		}
		if hasVols {
			if err := m.volumes.CommitResumeAuth(s.id, *auth, s.volumes); err != nil {
				return Woke{}, false, err
			}
		}
		vmRan(s) // before its vCPUs may run: a resume whose answer is lost may have run them
		if err := s.clone.Resume(ctx); err != nil {
			if hasVols {
				// ResumeAuth was already committed and contentGen advanced: never leave a half-resumed VM or unthawed EBS volume.
				m.interruptVolumeSandboxLocked(s, "post_commit_resume_failed: "+err.Error(), err)
				return Woke{}, false, err
			}
			if errors.Is(err, ErrRanPausedAgain) {
				m.pauseDisk(s)
			}
			return Woke{}, false, err
		}
		if hasVols {
			vc, ok := s.clone.(volumeClone)
			if !ok {
				m.interruptVolumeSandboxLocked(s, "resume_clone_missing_volume_controller", nil)
				return Woke{}, false, errors.New("clone does not support microvm volume thaw")
			}
			if terr := ThawSandboxVolumes(ctx, m.volumes, s.id, vc); terr != nil {
				m.interruptVolumeSandboxLocked(s, "post_resume_thaw_failed: "+terr.Error(), terr)
				return Woke{}, false, fmt.Errorf("post-resume volume thaw failed: %w", terr)
			}
			s.volumes = m.volumes.CheckpointMetaForSandbox(s.id)
		}
		setOOM(s.clone, oomActive)
		m.resumeGuestClock(ctx, s.clone, s.id, m.commandPause(s))
		m.ensurePendingCALocked(ctx, s)
		s.paused = false
		s.leasePaused, s.leasePausedLocal = false, false
		m.ranAgain(s)
	} else {
		var err error
		if woke, err = m.activateWithAuth(ctx, s, "resume", auth); err != nil {
			return Woke{}, false, err
		}
	}
	s.paused = false
	s.leasePaused, s.leasePausedLocal = false, false
	s.pausedCheckpointed = false
	s.warmSinceUnix.Store(0)
	return woke, false, nil
}

// waitAdoptingIDOrReplaced reports whether Destroy should retry because AdoptLocal is currently replacing or publishing
// id (waiting for its completion without holding any lock) or already installed a newer sandbox instance.
func (m *Manager) waitAdoptingIDOrReplaced(id string, prev *sandbox) bool {
	m.mu.Lock()
	ch := m.adoptingID[id]
	replaced := prev != nil && m.live[id] != nil && m.live[id] != prev
	m.mu.Unlock()
	if ch != nil {
		<-ch
		return true
	}
	return replaced
}

// Destroy ends a sandbox; nothing of it survives.
func (m *Manager) Destroy(o Owner, id string) error {
	return m.destroy(context.Background(), o, id, false)
}

// DestroyCarried is the controller's delete (a carried call), whose answer the controller takes as the host's word on
// what is left of the ID. A create of the ID still running is waited for (up to createWaitMax, then ErrCreating), so
// the delete ends the sandbox it makes. An ID it answers not found for is taken for good first, so neither a create of
// it that arrives later nor a first-create fallback's retry under it can make a sandbox (ErrIDTaken): its not found
// means no sandbox of the ID exists here, or ever will (Hello DeleteFencesCreate).
func (m *Manager) DestroyCarried(ctx context.Context, o Owner, id string) error {
	return m.destroy(ctx, o, id, true)
}

func (m *Manager) destroy(ctx context.Context, o Owner, id string, carried bool) error {
	if err := m.checkTeam(o.Team); err != nil {
		return err
	}
	for {
		m.mu.Lock()
		if m.stopping {
			m.mu.Unlock()
			return ErrStopping
		}
		s := m.live[id]
		adoptCh := m.adoptingID[id]
		// A create of the ID still running (carried deletes only): its sandbox may yet be listed.
		inCreate := carried && s == nil && adoptCh == nil && m.claimed[id]
		createCh := m.createEnds[id]
		var getErr error
		if s == nil && adoptCh == nil && !inCreate {
			getErr = m.endedLocked(o, id)
			// The not found must hold for good: the ID is spent (kept on disk) and marked taken for good in memory, so
			// neither a create arriving later nor a first-create fallback (reuseFirstCreateID) can take it again.
			if carried && getErr == ErrNotFound && m.validID(id) {
				if !m.spent[id] && !m.spentPerm[id] {
					m.spend(id)
				}
				m.spentLocked(id)
				getErr = ErrNotFoundFenced
			}
		} else if s != nil {
			getErr = o.allows(s.owner.Team, s.owner.Session, s.createdByToken)
		}
		m.mu.Unlock()
		if s == nil && adoptCh != nil {
			<-adoptCh
			continue
		}
		if inCreate {
			// Another claim (no end signal) cannot be waited for: answered as still creating, never as not found.
			if createCh == nil {
				return ErrCreating
			}
			wait := time.NewTimer(createWaitMax)
			select {
			case <-createCh:
				wait.Stop()
				continue
			case <-wait.C:
				return ErrCreating
			case <-ctx.Done():
				wait.Stop()
				return ErrCreating
			}
		}
		if getErr != nil {
			return getErr
		}
		// The delete is marked, flushed, for the sandbox's ID before it is answered: a restart never serves a copy of it
		// again. When that fails the sandbox stays, and the delete can be retried. Its lock is held until the sandbox is
		// taken, so it cannot go local in between or lose takeFor to a concurrent ender.
		s.mu.Lock()
		if s.gone {
			s.mu.Unlock()
			if m.waitAdoptingIDOrReplaced(id, s) {
				continue
			}
			return m.goneErr()
		}
		m.mu.Lock()
		stopping := m.stopping
		m.mu.Unlock()
		if stopping {
			s.mu.Unlock()
			return ErrStopping
		}
		if root := m.localRoot(); root != "" {
			if err := markIDDeleted(root, s.id); err != nil {
				s.mu.Unlock()
				return fmt.Errorf("deleting sandbox %s: %w", s.id, err)
			}
		}
		ch, taken := m.takeFor(s, endOwner, true)
		if taken {
			s.gone = true
		}
		s.mu.Unlock()
		if !taken {
			if m.waitAdoptingIDOrReplaced(id, s) {
				continue
			}
			return m.goneErr() // a concurrent stop timed out and cleared m.live
		}
		defer m.finishEnding(s.id, ch, true)
		m.end(s, endOwner)
		return nil
	}
}

// take acquires s.mu across !s.gone, takeFor and s.gone = true, returning the per-ID ending barrier opened for s (which
// the caller must release via finishEnding(s.id, ch, false)).
func (m *Manager) take(s *sandbox) (chan struct{}, bool) {
	s.mu.Lock()
	if s.gone {
		s.mu.Unlock()
		return nil, false
	}
	ch, taken := m.takeFor(s, endOwner, false)
	if taken {
		s.gone = true
	}
	s.mu.Unlock()
	return ch, taken
}

// takeAndEnd acquires s.mu across !s.gone, takeFor and s.gone = true (marking the ID spent and, for non-owner exits,
// recording its ending atomically under m.mu) and runs end tracked against endingID and closeAll.
func (m *Manager) takeAndEnd(s *sandbox, why endReason) bool {
	return m.takeAndEndIf(s, why, nil)
}

// takeAndEndIf is takeAndEnd only while ok (when given) holds, checked under s.mu in the same hold that takes s.
func (m *Manager) takeAndEndIf(s *sandbox, why endReason, ok func() bool) bool {
	s.mu.Lock()
	if s.gone || (ok != nil && !ok()) {
		s.mu.Unlock()
		return false
	}
	ch, taken := m.takeFor(s, why, true)
	if taken {
		s.gone = true
	}
	s.mu.Unlock()
	if !taken {
		return false
	}
	defer m.finishEnding(s.id, ch, true)
	m.end(s, why)
	return true
}

// takeFor removes a live sandbox under m.mu. Callers must hold s.mu, verify !s.gone before calling, set s.gone = true
// when taken is true, and release the returned channel with finishEnding(s.id, ch, track).
func (m *Manager) takeFor(s *sandbox, why endReason, track bool) (chan struct{}, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.takeForLocked(s, why, track)
}

func (m *Manager) takeForLocked(s *sandbox, why endReason, track bool) (chan struct{}, bool) {
	if m.live[s.id] != s {
		return nil, false
	}
	delete(m.live, s.id)
	delete(m.localHeld, s)
	m.syncWakeMemLocked()
	ch := make(chan struct{})
	if m.endingID == nil {
		m.endingID = map[string]chan struct{}{}
	}
	m.endingID[s.id] = ch
	m.spentLocked(s.id)
	if why == endOwner {
		m.forgetEvictedLocked(s.id)
		if m.ownerDeleted == nil {
			m.ownerDeleted = map[string]bool{}
		}
		m.ownerDeleted[s.id] = true
	}
	if e, ok := m.endingFor(s, why); ok {
		m.setEndingLocked(e)
	}
	if track {
		m.ending++
	}
	m.gmu.Lock()
	gone := append([]func(string){}, m.gone...)
	m.gmu.Unlock()
	for _, f := range gone {
		f(s.id)
	}
	return ch, true
}

// finishEnding deletes m.endingID[id] only when it still matches ch, closes ch, and when track is true decrements the
// in-flight ending count waited on by closeAll.
func (m *Manager) finishEnding(id string, ch chan struct{}, track bool) {
	m.mu.Lock()
	if ch != nil && m.endingID[id] == ch {
		delete(m.endingID, id)
		delete(m.evictingTeam, id)
	}
	if track {
		m.ending--
		if m.ending == 0 && m.endingDone != nil {
			close(m.endingDone)
			m.endingDone = nil
		}
	}
	m.mu.Unlock()
	if ch != nil {
		close(ch)
	}
}

func (m *Manager) waitEndings() {
	for {
		m.mu.Lock()
		if m.ending == 0 {
			m.mu.Unlock()
			return
		}
		ch := m.endingDone
		if ch == nil {
			ch = make(chan struct{})
			m.endingDone = ch
		}
		m.mu.Unlock()
		<-ch
	}
}

func (m *Manager) waitAdopting() {
	for {
		m.mu.Lock()
		if m.adopting == 0 {
			m.mu.Unlock()
			return
		}
		ch := m.adoptingDone
		if ch == nil {
			ch = make(chan struct{})
			m.adoptingDone = ch
		}
		m.mu.Unlock()
		<-ch
	}
}

// endReason says why a taken sandbox ends, which decides what becomes of its checkpoint (checkpoints.go).
type endReason int

const (
	// endOwner: its owner deleted it explicitly through Destroy: the checkpoint and stored state go, and a Store.Delete
	// error is reported through Options.OnDeleteRefused.
	endOwner endReason = iota + 1
	// endExpired: its lifetime ended (expire): local delete and Store.Delete match endOwner, except Store.Delete errors
	// never call Options.OnDeleteRefused (a stale host expiring an old epoch must not delete a live, extended copy).
	endExpired
	// endNoLease: the controller no longer lists it, which may be a fault on our side: the checkpoint is quarantined.
	endNoLease
	// endVMOnly: its VM is gone and it never had a checkpoint: nothing is left to keep.
	endVMOnly
	// endMovedReason: another host now serves a newer copy (endMoved): no ending record and no owner-delete mark.
	endMovedReason
)

// end marks a taken sandbox gone, ends its VM (uncounting its memory) and, for an owner delete or lifetime expiry,
// deletes its checkpoint; the lease sweep quarantines it instead. The caller holds ownership from takeFor and calls
// finishEnding after end returns.
func (m *Manager) end(s *sandbox, why endReason) {
	// The store hears of the end once the sandbox's lock is released: an owner's delete may wait on the object store.
	var stored func()
	defer func() {
		if stored != nil {
			stored()
		}
	}()
	var endThrottle func()
	defer func() {
		if endThrottle != nil {
			endThrottle()
		}
	}()
	s.mu.Lock()
	defer s.mu.Unlock()
	endThrottle = s.takeWakeThrottleLocked()
	s.gone = true
	s.movableMem.Store(0)
	m.unmarkLive(s.id)
	gone := why == endOwner || why == endExpired
	if m.stateStore() != nil && why != endVMOnly {
		ref, epoch := m.storedRef(s), epochOf(s.epoch.Load())
		stored = func() { m.storedEnd(ref, epoch, why) }
	}
	root := m.localRoot()
	marked := false
	if gone && root != "" {
		// Flushed before anything goes: a crash from here on finishes the delete, never serves the sandbox again.
		if err := markIDDeleted(root, s.id); err != nil {
			log.Printf("error: sandbox %s: its delete could not be marked; its copies are set aside instead: %v", s.id, err)
		} else {
			marked = true
		}
	}
	if e, ok := m.endingFor(s, why); ok {
		m.recordEnding(s, e.Code, e.Message)
	}
	// Remove secret proxy mapping, DNS policy, ephemeral CA, and default env BEFORE destroying the clone and returning its slot.
	s.vmEpoch++
	s.env = nil
	m.removeSecretProxy(s.id)
	if m.volumes != nil && len(m.volumes.LocksForSandbox(s.id)) > 0 {
		m.teardownVolumeCloneLocked(context.Background(), s, m.cloneHasLiveVMM(s))
	} else {
		_ = s.clone.Destroy()
	}
	m.mu.Lock()
	var rel capacity.Resources
	var memDropped bool
	if s.idle.state != StateLocal {
		rel, memDropped = m.dropVMStartLocked(s)
	} else {
		m.clearMemMoveLocked(s)
	}
	delete(m.cannotWake, s.id)
	m.mu.Unlock()
	m.finishDropVM(s, rel, memDropped)
	m.poke()
	if root == "" || why == endVMOnly {
		return
	}
	if gone && !marked {
		// One more try, now that the VM is gone: only a mark lets the copies be deleted and never served again.
		if err := markIDDeleted(root, s.id); err == nil {
			marked = true
		}
	}
	// Every directory whose record names the sandbox, whatever it is called: the one it holds, a running
	// checkpoint, a copy a failed move kept or set aside.
	// A delete without its mark deletes nothing: a crash part way would leave copies nothing refuses. They are set
	// aside instead, never served again.
	for _, dir := range ordered(dirsNaming(root, s.id)) {
		switch {
		case gone && marked:
			if err := deleteCheckpoint(dir, ownerDeleted); err != nil {
				log.Printf("error: sandbox %s: its checkpoint delete: %v (the next start finishes it)", s.id, err)
			}
		case gone:
			if _, err := quarantine.Move(root, filepath.Base(dir), layer,
				"its owner deleted sandbox "+s.id+", and the delete could not be marked"); err != nil {
				log.Printf("error: sandbox %s: its checkpoint could not be quarantined: %v", s.id, err)
			}
		case why == endNoLease:
			if _, err := quarantine.Move(root, filepath.Base(dir), layer,
				"no_lease: the controller no longer lists sandbox "+s.id); err != nil {
				log.Printf("error: sandbox %s: its checkpoint could not be quarantined: %v", s.id, err)
			}
		}
	}
	if gone {
		if marked {
			jErr := removeCloneCheckpoint(s)
			if rErr := m.removeJailedCheckpoints(s.owner.Team, s.id); rErr != nil {
				jErr = errors.Join(jErr, rErr)
			}
			if name := cloneCheckpointName(s); name != "" && name != s.id {
				if rErr := m.removeJailedCheckpoints(s.owner.Team, name); rErr != nil {
					jErr = errors.Join(jErr, rErr)
				}
			}
			if jErr != nil {
				log.Printf("error: sandbox %s: removing jailed checkpoint (retaining delete mark): %v", s.id, jErr)
			} else {
				dropMarkIfUnused(root, s.id)
			}
		} else if err := keepSpentDurable(root, s.id); err != nil {
			log.Printf("error: sandbox %s: its ID is not kept as taken on disk: %v", s.id, err)
		}
		// An owner's delete or expiry takes its ID for good (dropMarkIfUnused or keepSpentDurable flushed it to the spent file).
		m.mu.Lock()
		m.spentLocked(s.id)
		m.mu.Unlock()
	}
}

// LocalRoot is the runtime's local root, where local checkpoints live ("" for a runtime without one).
func (m *Manager) LocalRoot() string { return m.localRoot() }

// SetStore attaches a StateStore and template-to-base resolver after New (used by odr-hostd to break the init cycle
// between Manager and stored.Stored).
func (m *Manager) SetStore(store StateStore, baseOf func(template string) string) {
	m.mu.Lock()
	m.o.Store = store
	m.o.BaseOf = baseOf
	m.mu.Unlock()
}

// SetOnWakeBegin attaches a wake-activity callback after New (e.g. stored.UploadThrottle.BeginWake).
func (m *Manager) SetOnWakeBegin(fn func() func()) {
	m.mu.Lock()
	m.o.OnWakeBegin = fn
	m.mu.Unlock()
}

// SetOnDiskPressure attaches a non-blocking disk-pressure signal after New (e.g. storedBridge.TriggerDiskPressure).
func (m *Manager) SetOnDiskPressure(fn func() bool) {
	m.mu.Lock()
	m.o.OnDiskPressure = fn
	m.mu.Unlock()
}

func (m *Manager) beginWakeThrottle() func() {
	m.mu.Lock()
	fn := m.o.OnWakeBegin
	m.mu.Unlock()
	if fn == nil {
		return nil
	}
	return fn()
}

func (m *Manager) stateStore() StateStore {
	m.mu.Lock()
	s := m.o.Store
	m.mu.Unlock()
	return s
}

// HasLive reports whether id is currently registered as a live sandbox belonging to team on this host.
func (m *Manager) HasLive(team, id string) bool {
	if team == "" || id == "" {
		return false
	}
	m.mu.Lock()
	s := m.live[id]
	m.mu.Unlock()
	return s != nil && s.owner.Team == team
}

// DeleteLocal ends a sandbox on this host for a controller-ordered owner delete (`delete {id, epoch}`).
// Uses takeFor(s, endOwner, true) and finishEnding so closeAll/waitEndings track completion. Even when the sandbox is
// absent on this host, it persists markIDDeleted and records ownerDeleted in memory (unless a copy belongs to another
// team) so a late adoption or restart cannot serve the deleted ID. Returns ErrNotFound when not live on this host.
func (m *Manager) DeleteLocal(team, id string) error {
	if id == "" || team == "" || strings.ContainsAny(id, `/\`) || strings.HasPrefix(id, ".") {
		return ErrNotFound
	}
	markAbsent := func() (retry bool, err error) {
		m.adoptMu.Lock()
		defer m.adoptMu.Unlock()
		m.mu.Lock()
		if m.live[id] != nil || m.adoptingID[id] != nil || m.endingID[id] != nil {
			m.mu.Unlock()
			return true, nil
		}
		m.mu.Unlock()
		if root := m.localRoot(); root != "" {
			for _, dir := range dirsNaming(root, id) {
				if rec, ok := anyRecordOf(dir); ok && rec.Team != "" && rec.Team != team {
					return false, ErrNotFound
				}
			}
			if err := markIDDeleted(root, id); err != nil {
				return false, fmt.Errorf("deleting sandbox %s: %w", id, err)
			}
		}
		m.mu.Lock()
		m.spentLocked(id)
		m.forgetEvictedLocked(id)
		if m.ownerDeleted == nil {
			m.ownerDeleted = map[string]bool{}
		}
		m.ownerDeleted[id] = true
		m.mu.Unlock()
		return false, ErrNotFound
	}
	markStopping := func() error {
		if root := m.localRoot(); root != "" {
			if err := markIDDeleted(root, id); err != nil {
				return fmt.Errorf("deleting sandbox %s: %w", id, err)
			}
		}
		m.mu.Lock()
		m.spentLocked(id)
		m.forgetEvictedLocked(id)
		if m.ownerDeleted == nil {
			m.ownerDeleted = map[string]bool{}
		}
		m.ownerDeleted[id] = true
		m.mu.Unlock()
		return ErrStopping
	}
	for {
		m.mu.Lock()
		s := m.live[id]
		adoptCh := m.adoptingID[id]
		endingCh := m.endingID[id]
		if s != nil && s.owner.Team != team {
			m.mu.Unlock()
			return ErrNotFound
		}
		m.mu.Unlock()
		if s == nil {
			if adoptCh != nil {
				<-adoptCh
				continue
			}
			if endingCh != nil {
				<-endingCh
				continue
			}
			retry, err := markAbsent()
			if retry {
				continue
			}
			return err
		}
		s.mu.Lock()
		if s.gone {
			s.mu.Unlock()
			m.mu.Lock()
			stoppingSame := m.stopping && m.live[id] == s
			m.mu.Unlock()
			if stoppingSame {
				return markStopping()
			}
			if m.waitAdoptingIDOrReplaced(id, s) {
				continue
			}
			retry, err := markAbsent()
			if retry {
				continue
			}
			return err
		}
		if root := m.localRoot(); root != "" {
			if err := markIDDeleted(root, s.id); err != nil {
				s.mu.Unlock()
				return fmt.Errorf("deleting sandbox %s: %w", s.id, err)
			}
		}
		ch, taken := m.takeFor(s, endOwner, true)
		if taken {
			s.gone = true
		}
		s.mu.Unlock()
		if !taken {
			m.mu.Lock()
			stoppingSame := m.stopping && m.live[id] == s
			m.mu.Unlock()
			if stoppingSame {
				return markStopping()
			}
			if m.waitAdoptingIDOrReplaced(id, s) {
				continue
			}
			retry, err := markAbsent()
			if retry {
				continue
			}
			return err
		}
		defer m.finishEnding(s.id, ch, true)
		m.end(s, endOwner)
		return nil
	}
}

func tryLockFor(mu *sandboxLock, wait time.Duration) bool {
	if mu.TryLock() {
		return true
	}
	if wait <= 0 {
		return false
	}
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
		if mu.TryLock() {
			return true
		}
	}
	return mu.TryLock()
}

// StoredCandidates lists live sandboxes eligible for the stored-state uploader.
// Locked sandboxes are waited on boundedly and still reported as active if busy so a flush never skips them silently.
func (m *Manager) StoredCandidates() []StoredCandidate {
	m.mu.Lock()
	all := make([]*sandbox, 0, len(m.live))
	for _, s := range m.live {
		all = append(all, s)
	}
	m.mu.Unlock()
	var out []StoredCandidate
	for _, s := range all {
		_, canLocal := s.clone.(Localizer)
		_, canRun := s.clone.(RunningCheckpointer)
		if !canLocal && !canRun {
			continue
		}
		// A template whose base this host does not know: the store protects none of its sandboxes (noteCheckpointed).
		ref := m.storedRef(s)
		if ref.Base == "" {
			continue
		}
		if !tryLockFor(&s.mu, 100*time.Millisecond) {
			out = append(out, StoredCandidate{
				Ref:        ref,
				Active:     true,
				Written:    true,
				LastActive: m.clock(),
			})
			continue
		}
		if !s.gone {
			active := s.idle.state == StateActive || s.idle.state == ""
			running := active && !s.paused && !s.interrupted
			written := running
			if written {
				if dt, ok := s.clone.(DirtyTracker); ok {
					written = dt.DirtySince(s.lastCheckpointAt)
				}
			}
			pacedFrom := s.lastCheckpointAt
			if s.lastCheckpointAttempt.After(pacedFrom) {
				pacedFrom = s.lastCheckpointAttempt
			}
			out = append(out, StoredCandidate{
				Ref:             ref,
				Active:          running,
				Written:         written,
				LastActive:      s.idle.lastCall,
				CheckpointEvery: checkpointEveryOf(s),
				LastCheckpoint:  pacedFrom,
				Created:         s.created,
			})
		}
		s.mu.Unlock()
	}
	return out
}

// CheckpointByTeam checkpoints a running sandbox identified by team and id (stored.Manager.Checkpoint).
func (m *Manager) CheckpointByTeam(ctx context.Context, team, id string) error {
	m.mu.Lock()
	s := m.live[id]
	m.mu.Unlock()
	if s == nil || s.owner.Team != team {
		return ErrNotFound
	}
	for !s.mu.TryLock() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Millisecond):
		}
	}
	owner := s.owner
	s.mu.Unlock()
	_, err := m.Checkpoint(ctx, owner, id)
	return err
}

// localRoot is the runtime's local root, where checkpoints live ("" for a runtime without one).
func (m *Manager) localRoot() string {
	if r, ok := m.rt.(Recoverer); ok {
		return r.LocalRoot()
	}
	return ""
}

// checkpointDirOf is the local checkpoint a sandbox holds or woke from ("" for none); the caller holds s.mu.
func checkpointDirOf(s *sandbox) string {
	if h, ok := s.clone.(checkpointHolder); ok {
		return h.CheckpointDir()
	}
	return ""
}

// endPending kills a pending wake's VMM and reports whether its end was seen within killWait: only then may the
// clone be destroyed and its slot reused.
func endPending(c Clone) bool {
	k, ok := c.(interface{ KillVMM() error })
	x, ok2 := c.(interface{ Exited() <-chan struct{} })
	if !ok || !ok2 || x.Exited() == nil {
		return false
	}
	_ = k.KillVMM()
	select {
	case <-x.Exited():
		return true
	case <-time.After(killWait):
		return false
	}
}

// anyRecordOf reads a checkpoint directory's record under any of its names.
func anyRecordOf(dir string) (localRecord, bool) {
	for _, f := range []string{recordName, retiredName, wakingName} {
		if rec, err := readRecordFile(dir, f); err == nil {
			return rec, true
		}
	}
	return localRecord{}, false
}

// checkpointHolder is a clone that names the newest checkpoint of record it holds, wrote or woke from, even while
// its VM runs.
type checkpointHolder interface {
	CheckpointDir() string
}

// checkpointNamer is a clone that reports the base directory name its checkpoints use under the local root, even
// before its first checkpoint is written.
type checkpointNamer interface {
	CheckpointName() string
}

// cloneCheckpointName returns the checkpoint directory base name for s under the local root, or "" when unknown.
func cloneCheckpointName(s *sandbox) string {
	if n, ok := s.clone.(checkpointNamer); ok {
		if name := n.CheckpointName(); name != "" {
			return copyBase(name)
		}
	}
	if dir := checkpointDirOf(s); dir != "" {
		return copyBase(filepath.Base(dir))
	}
	return ""
}

// Info describes one sandbox.
type Info struct {
	ID       string `json:"id"`
	Template string `json:"template"`
	// Shape is the VM shape the sandbox was made with (its checkpoints restore only into it), zero when unknown (a
	// record from before records kept one). It may differ from the template's size now, after a resize.
	Shape      Size      `json:"-"`
	ForkedFrom string    `json:"forkedFrom,omitempty"`
	Paused     bool      `json:"paused"`
	Created    time.Time `json:"created"`
	// Expires is when the sandbox ends by itself (its ttlSeconds), if it does.
	Expires *time.Time `json:"expiresAt,omitempty"`
	// PausedUntil is when a sandbox its owner paused is deleted, kept no longer (the paused retention, issue 1132).
	PausedUntil *time.Time `json:"pausedUntil,omitempty"`
	// PausedAt is when its owner paused it, from which the controller works out its retention's end with the setting
	// it holds now.
	PausedAt *time.Time `json:"pausedAt,omitempty"`
	// State is active, warm, local, paused or interrupted (idle.go), and StateReason says why it is in that state.
	State       string `json:"state"`
	StateReason string `json:"stateReason,omitempty"`
	// Events is what happened to the sandbox that its owner should see, such as a rollback after a restart.
	Events []Event `json:"events,omitempty"`
	// CreatedByToken is the kid of the token that created this sandbox (omitted from wire JSON; used for filtering).
	CreatedByToken string `json:"-"`
	// CheckpointSeconds is the per-sandbox periodic checkpoint cadence (0 = disabled).
	CheckpointSeconds int `json:"checkpointSeconds"`
	// AutoRecover reports whether the controller should recover this sandbox automatically on interruption/host loss.
	AutoRecover bool `json:"autoRecover,omitempty"`
	// LastCheckpointAt is when the sandbox's newest durable checkpoint was written.
	LastCheckpointAt *time.Time `json:"lastCheckpointAt,omitempty"`
	// CheckpointRev is the monotonic revision of the sandbox's newest durable checkpoint.
	CheckpointRev int64 `json:"checkpointRev,omitempty"`
	// Rev is the revision of the sandbox's paused state and lifetime (lifeRev): the directory keeps the newest.
	Rev int64 `json:"rev,omitempty"`
	// EnvNames and SecretNames are its default environment's names (never values) at revision EnvRev.
	EnvNames    []string `json:"-"`
	SecretNames []string `json:"-"`
	EnvRev      int64    `json:"-"`
	// PauseOnTimeout: its lifetime's end pauses it (onTimeout "pause"), so the controller never takes it for an end.
	PauseOnTimeout bool `json:"-"`
	// LifeSeconds is the length of its latest lifetime (sandbox.ttl), at revision Rev.
	LifeSeconds int64 `json:"-"`
	// OnDisk says its memory and disk are saved on the host (moved to local), and CkGen and CkN name its newest
	// checkpoint (its record's gen and checkpointUnixNano): the store holds it as it is when its chain ends there.
	OnDisk     bool  `json:"-"`
	CkGen, CkN int64 `json:"-"`
}

func checkpointSecondsOf(_ *sandbox) int {
	return 0
}

func checkpointEveryOf(_ *sandbox) time.Duration {
	return -1
}

func lastCheckpointOf(s *sandbox) *time.Time {
	if s.lastCheckpointAt.IsZero() {
		return nil
	}
	t := s.lastCheckpointAt.UTC()
	return &t
}

// infoOf describes a sandbox; the caller holds s.mu.
func (m *Manager) infoOf(s *sandbox) Info {
	es := envStateOf(s)
	var pausedUntil, pausedAt *time.Time
	if t := m.pausedUntil(s); !t.IsZero() {
		pausedUntil = &t
	}
	if t := pausedAtOf(s); !t.IsZero() {
		pausedAt = &t
	}
	return Info{ID: s.id, Template: s.template, Shape: s.shape, ForkedFrom: s.forkedFrom, Paused: s.paused, Created: s.created, Expires: expiresOf(s), PausedUntil: pausedUntil, PausedAt: pausedAt,
		State: stateOf(s), StateReason: stateReasonOf(s, m.clock()), Events: eventsOf(s),
		CreatedByToken: s.createdByToken, CheckpointSeconds: checkpointSecondsOf(s),
		AutoRecover: s.autoRecover, LastCheckpointAt: lastCheckpointOf(s), CheckpointRev: s.checkpointRev, Rev: s.lifeRev,
		EnvNames: es.Names, SecretNames: es.SecretNames, EnvRev: es.Rev, PauseOnTimeout: s.pauseOnTimeout,
		LifeSeconds: int64(s.ttl / time.Second), OnDisk: s.idle.state == StateLocal, CkGen: s.gen, CkN: s.checkpointN}
}

// Event is one entry in a sandbox's own events.
type Event struct {
	At      time.Time `json:"at"`
	Type    string    `json:"type"`
	Message string    `json:"message,omitempty"`
}

// maxEvents is how many events a sandbox keeps.
const maxEvents = 20

// addEvent records an event the owner should see; the caller holds s.mu.
func (s *sandbox) addEvent(e Event) {
	s.logEvent(e)
	s.events = append(s.events, e)
	if len(s.events) > maxEvents {
		s.events = s.events[len(s.events)-maxEvents:]
	}
}

func eventsOf(s *sandbox) []Event { return append([]Event(nil), s.events...) }

func expiresOf(s *sandbox) *time.Time {
	if s.expires.IsZero() {
		return nil
	}
	t := s.expires
	return &t
}

// SandboxStatus is the read-only live status returned by GET /v1/sandboxes/{id} when a sandbox is running.
type SandboxStatus struct {
	ID        string     `json:"id"`
	Status    string     `json:"status"`
	State     string     `json:"state"`
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
	Rev       int64      `json:"rev,omitempty"`
}

// SandboxNotRunningError reports that a sandbox exists on this host but is not currently running
// (paused, pausing, waking, interrupted, stopping, or running a slow disk operation).
type SandboxNotRunningError struct {
	State  string
	Reason string
}

func (e *SandboxNotRunningError) Error() string {
	if e.Reason != "" {
		return fmt.Sprintf("sandbox is not running (%s: %s)", e.State, e.Reason)
	}
	return fmt.Sprintf("sandbox is not running (%s)", e.State)
}

// Status returns the live status, residency state, deadline (pause deadline when onTimeout is "pause"), and lifeRev
// of sandbox id for owner o without waking the VM, touching idle timers, or writing any state.
// Reads under the sandbox's lock (waiting for any in-flight pause/resume/destroy and refusing any in-flight slow disk
// operation) and answers SandboxNotRunningError whenever the box is not strictly running.
func (m *Manager) Status(o Owner, id string) (SandboxStatus, error) {
	s, err := m.get(o, id)
	if err != nil {
		return SandboxStatus{}, err
	}
	busy := s.mu.LockState()
	defer s.mu.Unlock()
	if s.gone {
		return SandboxStatus{}, m.goneErr()
	}
	m.mu.Lock()
	stopping := m.stopping
	stillLive := m.live[id] == s
	m.mu.Unlock()
	if stopping {
		return SandboxStatus{}, ErrStopping
	}
	if !stillLive {
		return SandboxStatus{}, ErrNotFound
	}
	if busy {
		return SandboxStatus{}, &SandboxNotRunningError{State: stateOf(s), Reason: "busy"}
	}
	if s.interrupted {
		return SandboxStatus{}, &SandboxNotRunningError{State: StateInterrupted, Reason: "interrupted"}
	}
	if s.idle.wakePending != "" {
		return SandboxStatus{}, &SandboxNotRunningError{State: "waking", Reason: "wake_pending"}
	}
	if s.paused {
		return SandboxStatus{}, &SandboxNotRunningError{State: StatePaused, Reason: "paused"}
	}
	if !s.expires.IsZero() && !m.clock().Before(s.expires) {
		if s.pauseOnTimeout {
			return SandboxStatus{}, &SandboxNotRunningError{State: "pausing", Reason: "pausing"}
		}
		return SandboxStatus{}, &SandboxNotRunningError{State: "stopping", Reason: "stopping"}
	}
	var exp *time.Time
	if !s.expires.IsZero() {
		t := s.expires.UTC()
		exp = &t
	}
	return SandboxStatus{
		ID:        s.id,
		Status:    "running",
		State:     stateOf(s),
		ExpiresAt: exp,
		Rev:       s.lifeRev,
	}, nil
}

// List returns a session's sandboxes, oldest first.
func (m *Manager) List(o Owner) []Info {
	m.mu.Lock()
	var all []*sandbox
	for _, s := range m.live {
		if o.allows(s.owner.Team, s.owner.Session, s.createdByToken) == nil {
			all = append(all, s)
		}
	}
	m.mu.Unlock()
	out := make([]Info, 0, len(all))
	for _, s := range all {
		s.mu.LockState() // its fields only: a listing never waits on a move's disk I/O
		out = append(out, m.infoOf(s))
		s.mu.Unlock()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	return out
}

// Owned is one sandbox with its owner, for the host's state reports.
type Owned struct {
	Info
	Owner Owner
}

// All returns every sandbox on the host with its owner, oldest first.
func (m *Manager) All() []Owned {
	m.mu.Lock()
	all := make([]*sandbox, 0, len(m.live))
	for _, s := range m.live {
		all = append(all, s)
	}
	m.mu.Unlock()
	out := make([]Owned, 0, len(all))
	for _, s := range all {
		s.mu.LockState() // its fields only: the host's report never waits on a move's disk I/O
		out = append(out, Owned{Info: m.infoOf(s), Owner: s.owner})
		s.mu.Unlock()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	return out
}

// VMs lists every sandbox for the host meter (host/internal/meter): owned sandboxes only, since ready clones are the
// host's own stock and are charged to nobody.
func (m *Manager) VMs() []meter.VM {
	m.mu.Lock()
	all := make([]*sandbox, 0, len(m.live))
	for _, s := range m.live {
		all = append(all, s)
	}
	m.mu.Unlock()
	out := make([]meter.VM, 0, len(all))
	for _, s := range all {
		busy := s.mu.LockState()
		mt, ok := s.clone.(Metered)
		if ok && !s.gone && busy {
			// A move or a durable checkpoint owns its paused VM (sandboxlock.go): it runs nothing, so it bills nothing.
			size := m.sizeOf(s.template)
			out = append(out, meter.VM{ID: s.id, Team: s.owner.Team, Kind: "sandbox", VCPUs: size.VCPUs, MemMiB: size.MemMiB, Paused: true})
		} else if ok && !s.gone {
			cg, pid, tap := mt.MeterTarget()
			size := m.sizeOf(s.template)
			out = append(out, meter.VM{
				ID: s.id, Team: s.owner.Team, Kind: "sandbox", Cgroup: cg, PID: pid, Tap: tap,
				// A warm or local sandbox runs nothing, as surely as one paused through the API: the meter bills it
				// nothing and drops its counters, so a later wake starts a new interval.
				VCPUs: size.VCPUs, MemMiB: size.MemMiB, Paused: s.paused || (s.idle.state != StateActive && s.idle.state != ""),
			})
		}
		s.mu.Unlock()
	}
	return out
}

// Stats counts sandboxes and ready clones.
type Stats struct {
	Live int `json:"live"`
	// Arriving counts new sandboxes admitted and not yet published or given up (AdmitNew): creates, forks, recoveries.
	Arriving int            `json:"arriving,omitempty"`
	Ready    map[string]int `json:"ready"`
	Max      int            `json:"max"`
	// AgentRefused counts new clones ended because their data-plane agent did not answer (agentAnswers).
	AgentRefused int `json:"agentRefused"`
	// ClockFailed counts guests whose wall clock could not be set to the host's before they were handed out.
	ClockFailed int64 `json:"clockFailed"`
}

func (m *Manager) Stats() Stats {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := Stats{Live: len(m.live), Arriving: m.admitting, Ready: map[string]int{}, Max: m.o.Max, AgentRefused: m.agentRefused,
		ClockFailed: m.clockFailed.Load()}
	m.forEachReadyLocked(func(t string, count int) {
		st.Ready[t] += count
	})
	return st
}

// closeAll stops the manager for a planned daemon stop (issue 424): a stop never destroys a sandbox's state.
//   - Calls get ErrStopping (503 host_stopping, retryable) from here on, never a 404.
//   - Ready clones end: stock the next daemon remakes.
//   - Every sandbox that can go local does, active ones included (paused first), stopWorkers at a time within
//     StopBudget, each with an event saying so; it wakes on its next call to the restarted daemon.
//   - A sandbox that cannot be checkpointed (a shared host's) ends, as it always has.
//   - One the budget leaves no time for keeps every checkpoint it has, for the restart scan; only its VM ends.
func (m *Manager) closeAll() {
	// The stop's clock starts here: the link's goodbye, the waits for sandboxes' locks and the moves all count
	// against the budget, so the daemon gives up before systemd's kill.
	t0 := time.Now()
	budget := m.o.StopBudget
	if budget <= 0 {
		budget = DefaultStopBudget
	}
	m.mu.Lock()
	m.stopping = true
	m.freedLocked()
	m.wakeAllFillWaitersLocked()
	m.stopMoved = map[*sandbox]bool{}
	var ready []readyVictim // their room read now (readyVictimLocked): a golden forgotten meanwhile changes nothing
	for t, l := range m.ready {
		for _, c := range l {
			ready = append(ready, m.readyVictimLocked(c, t))
		}
	}
	for k, l := range m.teamReady {
		for _, c := range l {
			ready = append(ready, m.readyVictimLocked(c, k.template))
		}
	}
	live := make([]*sandbox, 0, len(m.live))
	for _, s := range m.live {
		live = append(live, s)
	}
	m.ready = map[string][]Clone{}
	m.teamReady = map[teamTemplate][]Clone{}
	release := m.rootLock
	m.rootLock = nil
	m.mu.Unlock()
	if release != nil {
		defer release() // after the local sandboxes are written
	}
	for _, v := range ready {
		_ = v.clone.Destroy()
		m.mu.Lock()
		rel := m.uncountDropLocked(v)
		m.mu.Unlock()
		m.releaseBudget(rel)
	}
	// Calls through the controller are told the host is restarting before anything moves (the link's goodbye).
	m.mu.Lock()
	before := m.beforeStop
	m.mu.Unlock()
	if before != nil {
		before()
	}
	// A sandbox whose lock is held (a checkpoint writing, a move, a wake) is not waited for here: its worker takes
	// it in turn, and a restart rolls a woken one back anyway.
	var busy []*sandbox
	for _, s := range live {
		if s.mu.TryLock() {
			m.prepareRollback(s)
			s.mu.Unlock()
		} else {
			busy = append(busy, s)
			log.Printf("sandbox %s: busy at the stop's start (its lock is held); its worker takes it in turn", s.id)
		}
	}
	ctx, cancel := context.WithDeadline(context.Background(), t0.Add(budget))
	defer cancel()
	first, moveMiB := m.stopOrder(live)
	// The sandboxes without a checkpoint go first only when the disk cannot hold every move at once; otherwise all
	// move together, four at a time.
	m.mu.Lock()
	if free, ok := m.diskFreeLocked(); !ok || free-m.diskMoving-m.diskReserved >= moveMiB {
		first = 0
	}
	m.mu.Unlock()
	work := make(chan *sandbox)
	var wg, firstDone sync.WaitGroup
	firstDone.Add(first)
	isFirst := make(map[*sandbox]bool, first)
	for _, s := range live[:first] {
		isFirst[s] = true
	}
	for range min(stopWorkers, max(1, len(live))) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for s := range work {
				m.stopOne(ctx, s)
				if isFirst[s] {
					firstDone.Done()
				}
			}
		}()
	}
	go func() {
		// The sandboxes without a checkpoint all move before any that has one starts: they have nothing else to go
		// back to, so the disk is theirs first (diskguard.go); one with a checkpoint that then does not fit goes back
		// to it with a rolled_back event.
		for _, s := range live[:first] {
			work <- s
		}
		firstDone.Wait()
		for _, s := range live[first:] {
			work <- s
		}
		close(work)
	}()
	// The daemon finishes before systemd's SIGKILL: a move already writing past the budget gets stopGrace, then the
	// daemon goes on without it (that sandbox ends with the process; any checkpoint it had stays for the restart).
	finished := make(chan struct{})
	go func() {
		wg.Wait()
		// Clear m.live before waiting on in-flight endings so no concurrent takeFor can start a new end past waitEndings.
		m.mu.Lock()
		m.live = map[string]*sandbox{}
		m.mu.Unlock()
		m.waitEndings()
		m.waitAdopting()
		close(finished)
	}()
	m.mu.Lock()
	m.stopFinished = finished
	m.mu.Unlock()
	select {
	case <-finished:
	case <-time.After(time.Until(t0.Add(budget + m.stopGrace))):
		log.Printf("error: the stop's moves to local did not finish within %s; the daemon stops without them", budget+m.stopGrace)
	}
	m.reportStop(live, busy, time.Since(t0))
	m.mu.Lock()
	m.live = map[string]*sandbox{}
	m.mu.Unlock()
}

// OnStop sets what runs at the start of a planned stop, before any sandbox is paused: the daemon closes its host link
// there, so calls through the controller get the same answer as direct ones for the whole stop.
func (m *Manager) OnStop(f func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.beforeStop = f
}

// reportStop logs what a planned stop did: how many sandboxes moved to local, how many it skipped at its start
// because they were busy, and what became of each of those. A sandbox still busy is reported as such, never as saved.
func (m *Manager) reportStop(live, busy []*sandbox, took time.Duration) {
	moved := 0
	outcome := func(s *sandbox) string {
		m.mu.Lock()
		byThisStop := m.stopMoved[s]
		m.mu.Unlock()
		if byThisStop {
			return "moved to local" // only what this stop moved, never an earlier stop's event
		}
		if !s.mu.TryLock() {
			return "still busy when the daemon stopped (not moved; its checkpoint, if any, stays for the restart)"
		}
		defer s.mu.Unlock()
		switch {
		case s.idle.state == StateLocal:
			return "local (back at its checkpoint, or local already)"
		default:
			return "its VM ended with the daemon"
		}
	}
	for _, s := range live {
		if outcome(s) == "moved to local" {
			moved++
		}
	}
	log.Printf("stop_report: %d sandboxes, %d moved to local, %d busy at the start, in %s", len(live), moved, len(busy),
		took.Round(time.Millisecond))
	for _, s := range busy {
		log.Printf("stop_report: busy sandbox %s: %s", s.id, outcome(s))
	}
}

// stopOrder sorts a stop's sandboxes by what a stop cut short would lose: first those that never had a checkpoint
// (they lose everything), then woken ones (they lose what ran since their checkpoint), then local ones (nothing to
// move); within a group the smallest move first, so the most fit in the budget. A sandbox whose lock is held goes
// last in its order: it is busy, and its worker takes it in turn. It returns how many come first without a checkpoint.
func (m *Manager) stopOrder(live []*sandbox) (first, moveMiB int) {
	type key struct {
		group, mib int
	}
	keys := make(map[*sandbox]key, len(live))
	for _, s := range live {
		if !s.mu.TryLock() {
			// Busy: its group comes from what is known without its lock, so one that never had a checkpoint keeps
			// its place among the first (issue 534 review).
			g := 3
			if !s.checkpointed.Load() {
				g = 0
			}
			keys[s] = key{g, 0}
			moveMiB += m.moveOf(s.template)
			continue
		}
		g := 2
		switch {
		case s.idle.state == StateLocal:
		case checkpointDirOf(s) == "":
			g = 0
		default:
			g = 1
		}
		keys[s] = key{g, m.moveMiB(s)}
		if g != 2 {
			moveMiB += m.moveOf(s.template)
		}
		s.mu.Unlock()
	}
	sort.SliceStable(live, func(i, j int) bool {
		a, b := keys[live[i]], keys[live[j]]
		if a.group != b.group {
			return a.group < b.group
		}
		return a.mib < b.mib
	})
	for first < len(live) && keys[live[first]].group == 0 {
		first++
	}
	return first, moveMiB
}

// moveMiB is the memory a move to local writes for a sandbox: what its VM holds, or what the guard counts for it;
// the caller holds s.mu.
func (m *Manager) moveMiB(s *sandbox) int {
	if h, ok := s.clone.(MemHolder); ok {
		if mib, _, ok := h.HeldMiB(); ok {
			return mib
		}
	}
	return m.countedOf(s)
}

// goneErr is what a call on a sandbox found gone answers: ErrStopping while the daemon stops (it is moving, or moved,
// to local), ErrNotFound otherwise.
func (m *Manager) goneErr() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopping {
		return ErrStopping
	}
	return ErrNotFound
}

// stopOne moves one sandbox to local for a planned stop when it can (closeAll).
func (m *Manager) stopOne(ctx context.Context, s *sandbox) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gone || s.idle.state == StateLocal {
		s.gone = true
		s.movableMem.Store(0)
		s.vmEpoch++
		s.env = nil
		m.removeSecretProxy(s.id)
		return // a local sandbox keeps its checkpoint, and the restarted daemon serves it
	}
	if _, isLocalizer := s.clone.(Localizer); !isLocalizer {
		s.gone = true
		s.movableMem.Store(0)
		s.vmEpoch++
		s.env = nil
		m.removeSecretProxy(s.id)
		_ = s.clone.Destroy() // it cannot be checkpointed: it ends with the daemon, as it always has
		if m.o.Budget != nil {
			m.dropVM(s)
		}
		return
	}
	if s.idle.wakePending != "" {
		// Whether its VM ran is not known: it is never moved, only its VM ends and it goes back to its checkpoint.
		m.endVMOnly(s, "its wake did not finish")
		return
	}
	// A sandbox whose lock was held at the stop's start skipped closeAll's upfront prepareRollback pass; restore its
	// checkpoint record here before pausing, ending, or moving its VM (no-op if the upfront pass already ran).
	m.prepareRollback(s)
	if c, ok := s.clone.(localCapable); ok && !c.CanGoLocal() {
		// It cannot move (a shared host's, or warm for good after a failed move): only its VM ends, and one woken from
		// a checkpoint goes back to it.
		m.endVMOnly(s, "it cannot move to local")
		return
	}
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) < m.minMoveTime {
		m.endVMOnly(s, "the stop ran out of time before it moved to local")
		return
	}
	if !s.paused && s.idle.state != StateWarm {
		if err := m.pauseVMWithVolumeFreezeLocked(ctx, s); err != nil {
			m.endVMOnly(s, "its VM could not be paused to move to local: "+err.Error())
			return
		}
		if m.sandboxHasVolumesLocked(s) {
			// Volume-backed sandboxes moved to local on planned restart are frozen and must wake through Global ResumeAuth.
			s.paused = true
			s.pausedAt = m.clock()
		}
	}
	now := m.clock().UTC()
	s.addEvent(Event{At: now, Type: "stopped_to_local", Message: "The host's daemon stopped for an update: the " +
		"sandbox moved to local with its memory and disk, and wakes on its next call."})
	s.idle.localRetry, s.idle.localBackoff = time.Time{}, 0 // a stop does not wait out an earlier move's backoff
	m.toLocal(ctx, s)
	if s.idle.state != StateLocal {
		s.events = s.events[:len(s.events)-1]
		m.endVMOnly(s, "its move to local failed")
		return
	}
	s.gone = true
	s.vmEpoch++
	s.env = nil
	m.removeSecretProxy(s.id)
	m.mu.Lock()
	m.stopMoved[s] = true
	m.mu.Unlock()
	log.Printf("sandbox %s: moved to local for the daemon's stop", s.id)
}

// endVMOnly ends a sandbox's VM for a stop that could not move it, and keeps every checkpoint it has (a stop never
// deletes one to fit its time). A sandbox with a checkpoint goes back to its newest, as when its VM dies (it got its
// record at the stop's start, prepareRollback); the caller holds s.mu.
func (m *Manager) endVMOnly(s *sandbox, why string) {
	log.Printf("error: sandbox %s: %s; its running state ends with the daemon, and any checkpoint it has stays", s.id, why)
	e, ok := s.clone.(vmEnder)
	if !ok {
		s.gone = true
		s.movableMem.Store(0)
		s.vmEpoch++
		s.env = nil
		m.removeSecretProxy(s.id)
		_ = s.clone.Destroy()
		if m.o.Budget != nil && s.idle.state != StateLocal {
			m.dropVM(s)
		}
		return
	}
	if s.idle.wakePending != "" && !endPending(s.clone) {
		// Its VMM did not end when killed: its network slot stays held (issue 486), and its record stays aside for
		// the restart, which stops that VMM and rolls the sandbox back.
		log.Printf("error: sandbox %s: its pending wake's VMM did not end; its slot stays held", s.id)
		s.gone = true
		s.movableMem.Store(0)
		s.vmEpoch++
		s.env = nil
		m.removeSecretProxy(s.id)
		return
	}
	s.vmEpoch++
	s.env = nil
	m.removeSecretProxy(s.id)
	e.EndVM() // first: a record must never be served beside a VM that still runs
	if checkpointDirOf(s) != "" && s.idle.state != StateLocal {
		m.rollbackToCheckpoint(s, causeStop, "the daemon stopped before it moved to local ("+why+")")
	} else if s.idle.state != StateLocal {
		if m.o.Budget != nil {
			m.dropVM(s)
		}
		// It never had a checkpoint: it exists only in memory, so its owner is told why it is gone (issue 495).
		m.recordEnding(s, "host_stopped", "the host's daemon stopped for an update before the sandbox could move to "+
			"local ("+why+"), and it had no checkpoint, so it ended")
	}
	s.gone = true
	s.movableMem.Store(0)
}

// prepareRollback gives a sandbox whose VM runs past its newest checkpoint (woken from it, or its owner's running
// checkpoint) that checkpoint's record back, with a rolled_back event, at the start of a stop and before its VM is
// paused or ended: however the stop ends (cut off at its deadline, killed by systemd, the host crashing), the restart
// serves the sandbox at that checkpoint. A move to local that succeeds supersedes it. The caller holds s.mu.
func (m *Manager) prepareRollback(s *sandbox) {
	if s.gone || s.idle.state == StateLocal || s.idle.wakePending != "" || m.sandboxHasVolumesLocked(s) {
		return // local: its record is in place; pending wake keeps its record aside; volume-backed sandboxes never roll back to stale memory
	}
	dir := checkpointDirOf(s)
	if dir == "" {
		return
	}
	if _, err := os.Lstat(filepath.Join(dir, retiredName)); err != nil {
		return
	}
	rec, err := readRecordFile(dir, retiredName)
	if err != nil {
		return
	}
	// The record is the checkpoint's own (its generation and time), with what the sandbox is now and the event.
	gen, at, events := s.gen, s.checkpointN, s.events
	s.gen, s.checkpointN = rec.Gen, rec.CheckpointN
	s.events = append(append([]Event(nil), s.events...), rollbackEvent(checkpointTime(dir), m.clock(), causeStop))
	b := recordOf(s)
	s.gen, s.checkpointN, s.events = gen, at, events
	// Written under the retired name, then renamed: the directory never holds both names.
	if err := replaceSynced(filepath.Join(dir, retiredName), b); err != nil {
		log.Printf("error: sandbox %s: its rollback record for the stop: %v", s.id, err)
		return
	}
	if err := os.Rename(filepath.Join(dir, retiredName), filepath.Join(dir, recordName)); err != nil {
		log.Printf("error: sandbox %s: its rollback record for the stop: %v", s.id, err)
		return
	}
	_ = syncDir(dir)
}

// vmEnder is a clone that can end its VM and keep its checkpoints on disk.
type vmEnder interface {
	EndVM()
}

// A planned stop's budget and how many sandboxes move to local at once (closeAll). The budget stays inside the
// systemd unit's TimeoutStopSec (image/microvm/host-bootstrap.sh), which leaves the rest of the daemon its time.
const (
	DefaultStopBudget = 100 * time.Second
	// minMoveTime is the least budget left for a move to start: a move's flush and renames do not stop at the budget.
	minMoveTime = 15 * time.Second
	// stopGrace is how long the daemon waits past the budget for moves already writing (DefaultStopBudget +
	// stopGrace stays under the unit's TimeoutStopSec of 150 s).
	stopGrace = 30 * time.Second
)

// UnitStopTimeout is the least TimeoutStopSec the daemon's unit needs for a planned stop: the budget, the grace for
// moves already writing, and 20 s for the link's goodbye and the daemon's exit (image/microvm/host-bootstrap.sh
// writes 150 s).
const UnitStopTimeout = DefaultStopBudget + stopGrace + 20*time.Second

// stopWorkers is how many sandboxes a planned stop moves at once (a variable for tests that need one at a time).
var stopWorkers = 4

// ErrStopping refuses a call while the host's daemon stops: retry in a few seconds; the sandbox is served again by
// the restarted daemon.
var ErrStopping = errors.New("host_stopping: this host's daemon is stopping; retry in a few seconds")
