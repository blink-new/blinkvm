//go:build linux

package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/blink-new/blinkvm/host/internal/guestmux"

	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/secretproxy"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

// VMRuntime restores sandboxes from the host's golden snapshots, each into a network slot of its own.
type VMRuntime struct {
	Goldens  map[string]*vm.Golden
	WorkRoot string
	Slots    chan *netslot.Slot
	// AheadVCPUs starts a VMM ahead in free slots for clones of this many vCPUs (engine VMM change 5), at most
	// AheadMax of them; 0 starts none.
	AheadVCPUs, AheadMax int
	// FreshPrepopulate pre-populates the image's working set in clones restored for a waiting request too. Leave it
	// off on bare metal, where the guest's own first touches cost less than the pre-population; nested hosts set it.
	// Clones prepared ahead (the ready pool) are always pre-populated.
	FreshPrepopulate bool

	amu   sync.Mutex
	ahead []*vm.VMMAhead // slots out of Slots, each with its VMM waiting
	// starting counts VMMs being started ahead, so no more than AheadMax run at once.
	starting int
	// waking counts wakes in progress: a slot freed for one (a dropped ready clone's) stays free for it.
	waking int
	// Checkpointable names the templates whose sandboxes can go local: their clones are loaded with dirty-page
	// tracking from the start, since a clone cannot switch later.
	Checkpointable map[string]bool
	// AgentOptional names configured templates that may run without blink-guest (AllowSizeTemplates): freshly restored
	// clones of those skip the blink-guest-first Activate fast path and go straight to dual-dial.
	AgentOptional map[string]bool
	// TeamCheckpointable is Checkpointable for every team template (sandboxApi.jailedCheckpoints).
	TeamCheckpointable bool
	// TeamTemplateSize is the shape this host gives team templates (sandboxApi.teamTemplates.size), used by
	// ImportStored when an idle team golden was evicted mid-download while its self-contained checkpoint is adopted.
	TeamTemplateSize Size
	// Isolation, when set, routes every sandbox launch, checkpoint, wake and recovery through vm.SharedHost in the
	// caller's trust domain (issue 456). Restore and RestoreFresh refuse calls without a team when set.
	Isolation *SharedIsolation
	// Kernel boots team templates' goldens (MakeTeamTemplate); FreePageReporting gives them the balloon device, as the
	// host's own templates get. VolumeSlots configures pre-registered Writeback virtio-blk placeholder slots (volumes-v1),
	// and VolumeTemplates names the configured sandbox templates that must carry the volumes-v1 layout (excluding CI runner goldens).
	Kernel            string
	FreePageReporting bool
	VolumeSlots       int
	VolumeTemplates   map[string]bool
	// ShapedBases holds the boot options of each configured base that can be shaped.
	ShapedBases map[string]vm.GoldenOptions
	// SharedGoldenTeams is the per-team opt-in allowlist for same-team jail.Link golden page-cache sharing (default
	// nil/OFF for every team). Only single-tenant teams that explicitly accept same-team shared read-only golden frames
	// may be opted in; multi-end-user teams stay OFF and always map private reflinked copies (0 shared physical frames).
	SharedGoldenTeams map[string]bool

	tgMu        sync.RWMutex
	teamGoldens map[string]teamGolden
	// wsHookMu guards onWorkingSetReady, invoked asynchronously when a team golden persists working-set.list.
	wsHookMu          sync.RWMutex
	onWorkingSetReady func(team, template string, gen uint64)
	// disks are the live jailed VMs' disk charges, which grow with their disks (GrowDisks).
	disks sharedDisks
}

// SetWorkingSetHook registers a callback invoked asynchronously when a team golden writes or expands working-set.list.
func (r *VMRuntime) SetWorkingSetHook(fn func(team, template string, gen uint64)) {
	r.wsHookMu.Lock()
	r.onWorkingSetReady = fn
	r.wsHookMu.Unlock()
}

func (r *VMRuntime) notifyWorkingSetReady(team, template string, gen uint64) {
	if r == nil || team == "" || template == "" || gen == 0 {
		return
	}
	r.wsHookMu.RLock()
	fn := r.onWorkingSetReady
	r.wsHookMu.RUnlock()
	if fn != nil {
		go fn(team, template, gen)
	}
}

// GrowDisks raises each live jailed VM's disk charge and quota to what its disk now holds (sharedDisk.grow).
func (r *VMRuntime) GrowDisks() { r.disks.grow() }

// diskChargeMiB is what the disk guard charges a running VM for its disk (diskguard.go): its apparent size, the most
// its guest can write there, and on an unjailed host twice that for a checkpointable VM, since a checkpoint pins
// every block the disk holds and the guest may then write each one again. A jailed VM's quota holds its checkpoints.
func (r *VMRuntime) diskChargeMiB(path string, checkpointable bool) (int, error) {
	mib, err := apparentMiBOf(path)
	if err == nil && r.Isolation == nil && checkpointable {
		mib *= 2
	}
	return mib, err
}

// preferAgentFor reports whether a freshly restored clone of template is expected to run blink-guest and should try
// blink-guest-only Activate first (with fallback to dual-dial if blink-guest does not answer within agentFastBudget).
func (r *VMRuntime) preferAgentFor(template string) bool {
	if r == nil {
		return false
	}
	return !r.AgentOptional[template]
}

// goldenCheckpointable is checkpointableFor for a template golden being sealed or loaded, before it is registered.
func (r *VMRuntime) goldenCheckpointable(team, name string) bool {
	if v, ok := r.Checkpointable[name]; ok {
		return v
	}
	if team == "" {
		base, _, _ := ParseShapedTemplate(name)
		if v, ok := r.Checkpointable[base]; ok {
			return v
		}
	}
	return r.TeamCheckpointable
}

func (r *VMRuntime) Templates() []string {
	out := make([]string, 0, len(r.Goldens))
	for t := range r.Goldens {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// Restore restores a clone prepared ahead of a request (the ready pool): pre-populated.
func (r *VMRuntime) Restore(ctx context.Context, template, id string) (Clone, error) {
	if r.Isolation != nil {
		return nil, fmt.Errorf("%w: jailed runtime requires RestoreFor", ErrBadTeam)
	}
	return r.restore(ctx, template, id, true)
}

// RestoreFresh restores a clone for a request that waits on it: pre-populated only with FreshPrepopulate.
func (r *VMRuntime) RestoreFresh(ctx context.Context, template, id string) (Clone, error) {
	if r.Isolation != nil {
		return nil, fmt.Errorf("%w: jailed runtime requires RestoreFor", ErrBadTeam)
	}
	return r.restore(ctx, template, id, r.FreshPrepopulate)
}

func (r *VMRuntime) restore(ctx context.Context, template, id string, prepopulate bool) (Clone, error) {
	g := r.goldenFor("", template)
	if g == nil {
		return nil, ErrUnknownTemplate
	}
	// Prefer a matching VMM started ahead. A different shape may reclaim a slot after its VMM exits.
	var slot *netslot.Slot
	var ahead *vm.VMMAhead
	if r.AheadVCPUs == g.VCPUs {
		slot, ahead = r.takeAhead(g.VCPUs)
	}
	if slot == nil {
		slot = r.takeSlot()
	}
	if slot == nil {
		return nil, ErrFull
	}
	in, err := vm.RestorePaused(ctx, vm.RestoreOptions{ID: id, Golden: g, WorkRoot: r.WorkRoot, Slot: slot,
		Ahead: ahead, NoPrepopulate: !prepopulate, Checkpointable: r.checkpointableFor(template)})
	r.fillAhead() // the slot it used is replaced
	if err != nil {
		if rerr := slot.Reset(); rerr != nil {
			log.Printf("error: sandbox %s: restore failed and slot %d reset failed; retiring slot: %v", id, slot.Index, rerr)
		} else {
			r.release(slot)
		}
		return nil, err
	}
	return &vmClone{in: in, release: r.release, slots: r.Slots, rt: r, id: id, checkpointable: r.checkpointableFor(template), preferAgent: r.preferAgentFor(template)}, nil
}

// takeAhead takes a slot whose VMM, started ahead for clones of vcpus vCPUs, is still waiting. A slot holding a VMM
// is kept out of the free slots, so a restore always finds the VMMs started ahead first.
func (r *VMRuntime) takeAhead(vcpus int) (*netslot.Slot, *vm.VMMAhead) {
	r.amu.Lock()
	defer r.amu.Unlock()
	for len(r.ahead) > 0 {
		a := r.ahead[len(r.ahead)-1]
		r.ahead = r.ahead[:len(r.ahead)-1]
		if a.VCPUs == vcpus && a.Alive() {
			return a.Slot, a
		}
		// A VMM that exited, or one for another size: its slot goes back to the free ones.
		slot := a.Slot
		go func() { a.Discard(); _ = slot.Reset(); r.Slots <- slot }()
	}
	return nil, nil
}

// takeSlot takes a free slot for a wake, or failing that the slot of a VMM started ahead (its VMM ends): a wake
// restores from a checkpoint, which cannot use a VMM started for a golden.
func (r *VMRuntime) takeSlot() *netslot.Slot {
	select {
	case s := <-r.Slots:
		return s
	default:
	}
	r.amu.Lock()
	n := len(r.ahead)
	if n == 0 {
		r.amu.Unlock()
		return nil
	}
	a := r.ahead[n-1]
	r.ahead = r.ahead[:n-1]
	r.amu.Unlock()
	a.Discard()
	_ = a.Slot.Reset()
	return a.Slot
}

// release returns a slot to the free ones and tops the VMMs started ahead up.
func (r *VMRuntime) release(slot *netslot.Slot) {
	r.Slots <- slot
	r.fillAhead()
}

// BeginWake holds free slots for a wake: no VMM is started ahead in one until the wake ends.
func (r *VMRuntime) BeginWake() (end func()) {
	r.amu.Lock()
	r.waking++
	r.amu.Unlock()
	return func() {
		r.amu.Lock()
		r.waking--
		r.amu.Unlock()
		r.fillAhead()
	}
}

// fillAhead starts VMMs ahead in free slots until AheadMax are waiting or starting.
func (r *VMRuntime) fillAhead() {
	if r.AheadVCPUs < 1 {
		return
	}
	// Not while a burst restores: starting VMMs would take its CPU. The last restore of the burst fills.
	if vm.Restoring() > 0 {
		return
	}
	for {
		r.amu.Lock()
		// A wake in progress keeps the free slots (a dropped ready clone's is its own); it tops the VMMs up when it
		// ends. Checked in the same locked step that takes a slot, so a wake that begins meanwhile is never raced.
		if r.waking > 0 || len(r.ahead)+r.starting >= r.AheadMax {
			r.amu.Unlock()
			return
		}
		var slot *netslot.Slot
		select {
		case slot = <-r.Slots:
		default:
			r.amu.Unlock()
			return
		}
		r.starting++
		r.amu.Unlock()
		go func() {
			a, err := vm.StartAhead(context.Background(), r.WorkRoot, slot, r.AheadVCPUs)
			r.amu.Lock()
			r.starting--
			if err == nil {
				r.ahead = append(r.ahead, a)
			}
			r.amu.Unlock()
			if err != nil {
				r.Slots <- slot
			}
		}()
	}
}

// StartAhead starts VMMs ahead in up to AheadMax free slots, and stops every one left when ctx ends.
func (r *VMRuntime) StartAhead(ctx context.Context) {
	r.fillAhead()
	<-ctx.Done()
	r.amu.Lock()
	defer r.amu.Unlock()
	for _, a := range r.ahead {
		a.Discard()
	}
	r.ahead = nil
}

// LocalRoot is where local sandboxes' checkpoints live, one directory each; they survive a daemon restart.
func (r *VMRuntime) LocalRoot() string { return filepath.Join(r.WorkRoot, "local") }

// Recover returns a clone for a checkpoint left in dir by an earlier daemon: it is local and wakes on first use.
func (r *VMRuntime) Recover(dir string) (Clone, error) {
	if r.Isolation != nil {
		return nil, fmt.Errorf("%w: jailed runtime requires RecoverFor", ErrBadTeam)
	}
	var l vm.Local
	b, err := os.ReadFile(filepath.Join(dir, "local.json"))
	if err == nil {
		var meta JailedMeta
		if json.Unmarshal(b, &meta) == nil && meta.Jailed {
			return nil, errors.New("refusing to load a jailed checkpoint on an unjailed host")
		}
		err = json.Unmarshal(b, &l)
	}
	if err != nil {
		return nil, err
	}
	l.Dir = dir
	rec, hasRec := anyRecordOf(dir)
	return &vmClone{
		release: r.release, slots: r.Slots, rt: r, id: filepath.Base(dir), template: rec.Template,
		checkpointable: true, local: &l, hadAgent: hasRec && rec.HadAgent,
		preferAgent:     rec.Template != "" && r.preferAgentFor(rec.Template),
		expectedVolumes: append([]vm.CheckpointVolumeMeta(nil), rec.Volumes...),
	}, nil
}

type vmClone struct {
	in *vm.Instance
	// release returns a slot to the free ones (and tops the VMMs started ahead up); slots is where a wake takes one.
	release func(*netslot.Slot)
	// gone is the last ended VMM's Gone (endVMM).
	gone  <-chan struct{}
	slots chan *netslot.Slot
	rt    *VMRuntime
	id    string
	// checkpointable clones can go local; local is their checkpoint while they have no VMM.
	checkpointable bool
	local          *vm.Local
	// running is the newest checkpoint taken while the VM kept running: the VM's memory source until the next one.
	running string
	// forkSource is a child-owned scratch checkpoint directory that an unjailed forked VMM woke from. Because vm.Wake
	// pins in.mapped to filepath.Join(forkSource, "mem") for the VMM's entire process lifetime, checkpointUnjailed
	// never deletes forkSource while the VMM is alive; it is deleted with deleteScratch only after endVMM in Destroy,
	// ToLocal, or AbortWake.
	forkSource string
	// ofRecord is the newest checkpoint taken while running that holds the sandbox's record (retired, since the VM
	// runs past it): the newest whole state until a newer checkpoint supersedes it ("" for none).
	ofRecord string
	// forkClean is true when ofRecord/ofRecordLocal was taken while the VM remained paused and the VM has not resumed
	// since: subsequent forks while paused reuse that checkpoint directly with zero snapshot or disk I/O.
	forkClean bool
	// invalid is a checkpoint a failed move could not mark retired: the VM stays paused until it is (Resume).
	invalid string
	// kept are checkpoints a failed move to local left as the VM's memory source: they go when the VM does. After
	// one, the clone stays warm for good (its next checkpoint could not build on a file it lost), and resetOnResume
	// reconnects its agents on the next resume, since the snapshot reset its vsock.
	kept          []string
	resetOnResume bool
	// mmu guards in, gone, mc, noAgent and hadAgent; lock order is strictly sandbox.mu -> Manager.mu -> vmClone.mmu.
	// mc is the connection to the guest's data-plane agent, made on first use and again after it fails.
	mmu sync.Mutex
	mc  *guestmux.Client
	// noAgent is set when the guest refused the data-plane port: a runner image, which has no such agent.
	noAgent bool
	// hadAgent records that this sandbox's guest already answered the data-plane agent at least once; unlike mc, it
	// survives ToLocal/wake so a transient post-restore ErrPortRefused retries instead of latching noAgent (501).
	hadAgent bool
	// preferAgent is a hint on a freshly restored clone whose golden is expected to run blink-guest: Activate tries
	// blink-guest first (skipping the unused legacy odr-guest dial) and falls back to dual-dial if it does not answer.
	preferAgent bool
	// actMuxDur is the vsock mux connect+handshake duration inside the most recent Activate call (for Server-Timing).
	actMuxDur time.Duration
	// Jailed clone state (vmruntime_shared_linux.go): trust-domain sandbox team id, template name, metadata directory
	// under LocalRoot(), open handle for the latest in-jail memory source of a running checkpoint (runningLocal), open
	// kept handle published under the trust domain for the newest running checkpoint of record (ofRecordLocal), failed
	// in-jail scratch handles (keptLocals), and superseded domain-kept handles pending retry removal (staleLocals).
	team              string
	unclaimed         bool
	template          string
	extendedWakeBoost atomic.Bool
	metaDir           string
	disk              *sharedDisk
	runningLocal      *vm.Local
	ofRecordLocal     *vm.Local
	pendingLocal      *vm.Local
	pendingLocalName  string
	keptLocals        []*vm.Local
	staleLocals       []staleDomainLocal
	// netSet, netNone and netVPC are the network policy last put on netSetIn's slot (SetNetPolicy).
	netSet, netNone, netVPC bool
	netSetIn                *vm.Instance
	// workDone signals RecordWakeSpansAsync when the sandbox's first proxied port request or exec finishes so
	// short-lived single-request sandboxes (e.g. code-interpreter-v1 run_code, agent-browser-v1 browser_open) record
	// their working set asynchronously while the response is in flight, adding zero latency to customer Delete/Destroy.
	workDone atomic.Pointer[chan struct{}]
	// volumeGateErr caches the authoritative pre-slot-reuse volume teardown gate result from Instance.Destroy().
	volumeGateErr error
	// volumeGateFn reads deferred volume teardown gate errors from a *vm.LingeringError after Gone() closes.
	volumeGateFn func() error
	// expectedVolumes records the authorized volume metadata expected when waking a local checkpoint.
	expectedVolumes []vm.CheckpointVolumeMeta
}

// WorkingSetGen reports the golden working-set.list generation placed on this clone at restore (0 when not prepopulated).
func (c *vmClone) WorkingSetGen() uint64 {
	return c.instance().WorkingSetGen()
}

var errVMNotRunning = errors.New("sandbox VM is not running")

func (c *vmClone) HadAgent() bool {
	c.mmu.Lock()
	defer c.mmu.Unlock()
	return c.hadAgent
}

func (c *vmClone) instance() *vm.Instance {
	c.mmu.Lock()
	in := c.in
	c.mmu.Unlock()
	return in
}

func (c *vmClone) setInstance(in *vm.Instance) {
	c.mmu.Lock()
	c.in = in
	c.mmu.Unlock()
}

// takeInstance clears in and any cached data-plane mux together under c.mmu so concurrent Mux or cachedMux callers
// never dereference a nil instance or redial during teardown. The detached mux is closed after releasing c.mmu.
func (c *vmClone) takeInstance() *vm.Instance {
	c.mmu.Lock()
	mc, in := c.mc, c.in
	c.mc, c.in = nil, nil
	if in != nil {
		c.gone = in.Gone()
	}
	c.mmu.Unlock()
	if mc != nil {
		_ = mc.Close()
	}
	return in
}

// cachedMux returns the live, already-open data-plane connection without dialling (called under sandbox.mu).
func (c *vmClone) cachedMux() *guestmux.Client {
	c.mmu.Lock()
	defer c.mmu.Unlock()
	if c.in == nil || c.mc == nil || c.mc.Err() != nil {
		return nil
	}
	return c.mc
}

// peekMux is cachedMux that never waits: nil while a dial holds the connection's lock (the guest watch).
func (c *vmClone) peekMux() *guestmux.Client {
	if !c.mmu.TryLock() {
		return nil
	}
	defer c.mmu.Unlock()
	if c.in == nil || c.mc == nil || c.mc.Err() != nil {
		return nil
	}
	return c.mc
}

// Mux connects to the data-plane agent of a template that has one (files, processes, ports and terminals).
func (c *vmClone) Mux(ctx context.Context) (*guestmux.Client, error) {
	c.mmu.Lock()
	defer c.mmu.Unlock()
	if c.mc != nil && c.mc.Err() == nil {
		return c.mc, nil
	}
	if c.noAgent {
		return nil, ErrNoDataPlane
	}
	if c.in == nil {
		return nil, errVMNotRunning
	}
	mc, refused, err := dialAgent(ctx, c.in.VsockPath(), c.mc != nil || c.hadAgent)
	if refused {
		c.noAgent = true
	}
	if err != nil {
		return nil, err
	}
	c.mc = mc
	c.hadAgent = true
	return mc, nil
}

// muxFor dials or reuses the data-plane mux only while c still holds the exact VM instance in.
func (c *vmClone) muxFor(ctx context.Context, in *vm.Instance) (*guestmux.Client, error) {
	return c.muxForOpts(ctx, in, true, false)
}

func (c *vmClone) muxForOpts(ctx context.Context, in *vm.Instance, latchNoAgent, retryRefused bool) (*guestmux.Client, error) {
	if in == nil {
		return nil, errVMNotRunning
	}
	return c.muxForPathOpts(ctx, in, in.VsockPath(), latchNoAgent, retryRefused)
}

func (c *vmClone) muxForPath(ctx context.Context, in *vm.Instance, uds string, latchNoAgent bool) (*guestmux.Client, error) {
	return c.muxForPathOpts(ctx, in, uds, latchNoAgent, false)
}

func (c *vmClone) muxForPathOpts(ctx context.Context, in *vm.Instance, uds string, latchNoAgent, retryRefused bool) (*guestmux.Client, error) {
	if in == nil {
		return nil, errVMNotRunning
	}
	c.mmu.Lock()
	defer c.mmu.Unlock()
	if c.in != in {
		return nil, errVMNotRunning
	}
	if c.mc != nil && c.mc.Err() == nil {
		return c.mc, nil
	}
	if c.noAgent {
		return nil, ErrNoDataPlane
	}
	mc, refused, err := dialAgent(ctx, uds, retryRefused || c.mc != nil || c.hadAgent)
	if refused && latchNoAgent {
		c.noAgent = true
	}
	if err != nil {
		return nil, err
	}
	c.mc = mc
	c.hadAgent = true
	return mc, nil
}

// Activate runs a VM loaded paused and connects its control agent (overlapping the data-plane mux dial so the guest
// clock RPC and first command hit an already-open connection). When the control agent does not answer, the VM has run
// all the same: it is paused again (ErrRanPausedAgain) and its next resume reconnects, or, when that fails too, it
// runs on (ErrRunsUnconnected).
func (c *vmClone) Activate(ctx context.Context) error {
	c.forkClean = false
	// Capture in, hadAgent, and preferAgent before spawning any goroutine: muxForOpts holds c.mmu across
	// dialAgent/DialRetry, so post-Reconnect must never acquire c.mmu before arming graceTimer or cancelling muxCtx.
	c.mmu.Lock()
	in := c.in
	hadAgent := c.hadAgent
	preferAgent := c.preferAgent
	c.actMuxDur = 0
	c.mmu.Unlock()
	if in == nil {
		return errVMNotRunning
	}
	if err := in.Resume(ctx); err != nil {
		// Nothing shows the VM ran (its agent never answered): its VMM is stopped, and the wake is undone.
		return afterResumeError(err, in.Proc.Exited(), c.killVMM)
	}
	if hadAgent {
		// A sandbox known to run blink-guest connects only its data-plane mux on wake: skipping the unused legacy
		// control-agent (odr-guest) dial avoids faulting a second Go binary from disk during wake. Legacy in.ExecContext
		// reconnects lazily if ever called.
		dialCtx, cancelDial := context.WithCancel(ctx)
		var vmExited atomic.Bool
		if in.Proc != nil {
			go func() {
				select {
				case <-in.Proc.Exited():
					vmExited.Store(true)
					cancelDial()
				case <-dialCtx.Done():
				}
			}()
		}
		tMux := time.Now()
		_, err := c.muxForOpts(dialCtx, in, false, false)
		muxDur := time.Since(tMux)
		cancelDial()
		if err != nil {
			// Do not leak a synthetic context.Canceled from VMM exit to HTTP handlers (dpFailCtx treats
			// context.Canceled as a client disconnect and writes an empty 200 OK).
			if vmExited.Load() && ctx.Err() == nil {
				err = fmt.Errorf("data-plane agent unreachable after resume: VM exited (%s)", in.ExitReason())
			}
			c.mmu.Lock()
			mc := c.mc
			c.mc = nil
			c.mmu.Unlock()
			if mc != nil {
				_ = mc.Close()
			}
			return c.repause(err)
		}
		c.mmu.Lock()
		c.actMuxDur = muxDur
		c.mmu.Unlock()
		in.TrackRecent()
		return nil
	}
	if preferAgent {
		// A clone restored from a golden expected to run blink-guest dials blink-guest first, avoiding faulting the
		// legacy odr-guest binary and the 50 ms dual-dial grace window. If blink-guest does not answer within
		// agentFastBudget while the VM and ctx stay live, fall through to the dual-dial path so a create never fails
		// where today's path would succeed.
		var exited <-chan struct{}
		if in.Proc != nil {
			exited = in.Proc.Exited()
		}
		tMux := time.Now()
		err, fallback := activateAgentFirst(ctx, agentFastBudget, exited, func(dctx context.Context) error {
			_, err := c.muxForOpts(dctx, in, false, true)
			return err
		})
		muxDur := time.Since(tMux)
		if err == nil {
			c.mmu.Lock()
			c.actMuxDur = muxDur
			c.mmu.Unlock()
			in.TrackRecent()
			return nil
		}
		c.mmu.Lock()
		mc := c.mc
		c.mc = nil
		c.mmu.Unlock()
		if mc != nil {
			_ = mc.Close()
		}
		if !fallback {
			if errors.Is(err, errVMExitedDuringDial) {
				err = fmt.Errorf("data-plane agent unreachable after resume: VM exited (%s)", in.ExitReason())
			}
			return c.repause(err)
		}
	}
	muxCtx, cancelMux := context.WithCancel(ctx)
	reconnectDone := make(chan struct{})
	muxDone := make(chan struct{})
	go func() {
		defer close(muxDone)
		// Speculative pre-dial runs concurrently with in.Reconnect before vsock-reset-on-restore settles, so a
		// transient ErrPortRefused must never latch c.noAgent = true, and retries while Reconnect is still settling.
		preDialMuxLoop(muxCtx, reconnectDone, time.Millisecond, func(dctx context.Context) error {
			_, err := c.muxForOpts(dctx, in, false, false)
			return err
		})
	}()
	err := in.Reconnect(ctx)
	if err != nil {
		cancelMux()
		close(reconnectDone)
		<-muxDone
		// Drop any mux connection opened before Reconnect failed so repause leaves no idle client loop running.
		c.mmu.Lock()
		mc := c.mc
		c.mc = nil
		c.mmu.Unlock()
		if mc != nil {
			_ = mc.Close()
		}
		return c.repause(err)
	}
	close(reconnectDone)
	// Give the overlapped data-plane mux dial a brief grace window to finish its handshake so setGuestClock and the
	// first exec hit a warm connection on images whose agent presence was not yet known (hadAgent=false).
	graceTimer := time.NewTimer(50 * time.Millisecond)
	defer graceTimer.Stop()
	select {
	case <-muxDone:
		cancelMux()
	case <-ctx.Done():
		cancelMux()
		<-muxDone
	case <-graceTimer.C:
		cancelMux()
		<-muxDone
	}
	in.TrackRecent()
	return nil
}

// ActivateMuxDur returns the data-plane mux connect duration recorded on the most recent Activate call.
func (c *vmClone) ActivateMuxDur() time.Duration {
	c.mmu.Lock()
	defer c.mmu.Unlock()
	return c.actMuxDur
}

// WakeTimings returns a copy of the VMM restore timings recorded on the current instance.
func (c *vmClone) WakeTimings() map[string]time.Duration {
	in := c.instance()
	if in == nil || len(in.Timings) == 0 {
		return nil
	}
	out := make(map[string]time.Duration, len(in.Timings))
	for k, v := range in.Timings {
		out[k] = v
	}
	return out
}

// killVMM kills the VM's process (its own child, not yet reaped, so the pid is still its own).
// KillVMM kills the VM's process without waiting for it (Exited says when it is gone).
func (c *vmClone) KillVMM() error { return c.killVMM() }

func (c *vmClone) killVMM() error {
	in := c.instance()
	if in == nil || in.Proc == nil || in.Proc.Cmd == nil || in.Proc.Cmd.Process == nil {
		return errors.New("no VMM process")
	}
	return in.Proc.Cmd.Process.Kill()
}

// repause pauses a VM whose resume or agent failed, with a context of its own (the caller's may be what ended), so
// its next resume reconnects; afterRunError says what the failure means.
func (c *vmClone) repause(cause error) error {
	in := c.instance()
	c.resetOnResume = true
	return afterRunError(cause, in.Proc.Exited(), func() error {
		pctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return in.Pause(pctx)
	})
}

// VMMProcess is the VM's process, for a restart to tell whether it outlived the daemon (wakeName).
func (c *vmClone) VMMProcess() (int, bool) {
	in := c.instance()
	if in == nil || in.Proc == nil || in.Proc.Cmd == nil || in.Proc.Cmd.Process == nil {
		return 0, false
	}
	return in.Proc.Cmd.Process.Pid, true
}

// HeldMiB is what the paused VM holds (memhold.go), from its process's resident set: its anonymous and shared memory
// (written pages, the VMM's heap) is its own; its file pages are its own when it maps its own checkpoint, and the
// golden image's, shared with every clone of it, when it maps the golden. It does not see guest memory on hugetlbfs
// (HugetlbPages) or swapped out (VmSwap): neither is used today (guest memory is a private file mapping, and jailed
// VMs' cgroups allow no swap); a VM that used either would need them added here.
func (c *vmClone) HeldMiB() (int, string, bool) {
	in := c.instance()
	if in == nil || in.Proc == nil || in.Proc.Cmd == nil || in.Proc.Cmd.Process == nil {
		return 0, "", false
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", in.Proc.Cmd.Process.Pid))
	if err != nil {
		return 0, "", false
	}
	kib := map[string]int{}
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) >= 2 {
			switch f[0] {
			case "RssAnon:", "RssFile:", "RssShmem:":
				n, err := strconv.Atoi(f[1])
				if err != nil {
					return 0, "", false
				}
				kib[f[0]] = n
			}
		}
	}
	if len(kib) != 3 {
		return 0, "", false
	}
	own := kib["RssAnon:"] + kib["RssShmem:"]
	mapped, shared := in.MappedFile(), ""
	for _, g := range c.rt.Goldens {
		if g != nil && mapped != "" && filepath.Dir(mapped) == filepath.Clean(g.Dir) {
			shared = mapped
		}
	}
	if shared == "" {
		own += kib["RssFile:"]
	}
	return (own + 1023) / 1024, shared, true
}

// StepTimings are the engine's restore steps (disk, vmm, paused), measured from the restore's start.
func (c *vmClone) StepTimings() map[string]time.Duration {
	if in := c.instance(); in != nil {
		return in.Timings
	}
	return nil
}
func (c *vmClone) Pause(ctx context.Context) error {
	in := c.instance()
	if in == nil {
		return errVMNotRunning
	}
	return in.Pause(ctx)
}

// PauseFreezingClock pauses a ready clone with its guest's clock standing still until its claim (engine VMM patch
// 0010), reporting whether the clock was frozen; a VMM without the patch pauses it as Pause does.
func (c *vmClone) PauseFreezingClock(ctx context.Context) (bool, error) {
	in := c.instance()
	if in == nil {
		return false, errVMNotRunning
	}
	return in.PauseFreezingClock(ctx)
}

// NetPolicySupported says the runtime's clones take a network policy on their slot (SetNetPolicy).
func (r *VMRuntime) NetPolicySupported() bool { return true }

// SetNetPolicy puts a sandbox's network policy on its VM's slot (netpolicy.go): none closes the slot to all traffic,
// allowVPC opens the deployment's private ranges to it. A clone with no VM has no slot; the policy goes on the slot its
// next wake takes (Manager.applyNetPolicyLocked), and a slot given back is reset (Slot.Reset), which opens and
// un-VPCs it.
func (c *vmClone) SetNetPolicy(none, allowVPC bool) error {
	in := c.instance()
	if in == nil || in.Slot == nil || in.Slot.Net() == nil {
		return nil
	}
	if c.netSet && c.netSetIn == in && c.netNone == none && c.netVPC == allowVPC {
		return nil
	}
	n := in.Slot.Net()
	if err := n.SetVPC(allowVPC); err != nil {
		return err
	}
	if none {
		if err := n.Close(); err != nil {
			return err
		}
	} else if err := n.Release(); err != nil {
		return err
	}
	// A narrower policy also ends the flows the wider one let start; the same policy again (a warm resume) keeps the
	// VM's live connections. The first policy on this clone ends flows only when it closes the slot.
	narrower := policyNarrows(c.netSet && c.netSetIn == in, c.netNone, c.netVPC, none, allowVPC)
	c.netSet, c.netSetIn, c.netNone, c.netVPC = true, in, none, allowVPC
	if narrower {
		return n.ForgetConnections()
	}
	return nil
}

// Resume restarts the paused VM. After a checkpoint that did not end the VM (a failed move to local), it reconnects
// the control agent and resumes the data-plane streams, since the snapshot reset the guest's vsock.
func (c *vmClone) Resume(ctx context.Context) error {
	in := c.instance()
	if in == nil {
		return errVMNotRunning
	}
	if c.invalid != "" {
		// A failed move left a checkpoint a restart could still serve: the VM may not run until it is marked retired.
		if err := markScratch(c.invalid); err != nil {
			return fmt.Errorf("its stale checkpoint cannot be marked retired yet, so it stays paused: %w", err)
		}
		c.invalid = ""
	}
	// Clear any sealed in-jail checkpoint saved for an EDQUOT retry BEFORE calling in.Resume: Firecracker can resume
	// the VM before a cancelled HTTP call returns an error, so a later ToLocal retry must never publish a pre-resume
	// snapshot. The handle stays in runningLocal as in.memSource until a newer checkpoint or VM teardown supersedes it.
	if c.pendingLocal != nil {
		_ = c.pendingLocal.DropDisk()
		c.pendingLocal = nil
		c.pendingLocalName = ""
	}
	// If this paused VM has a clean paused durability checkpoint on disk (recordName, never run past), retire it
	// BEFORE resuming vCPUs so any crash after resume properly reports rolled_back instead of treating it as paused.
	if c.forkClean {
		if c.ofRecord != "" {
			recPath := filepath.Join(c.ofRecord, recordName)
			retPath := filepath.Join(c.ofRecord, retiredName)
			if err := os.Rename(recPath, retPath); err == nil {
				if err := syncDir(c.ofRecord); err != nil {
					return fmt.Errorf("sync retired paused checkpoint dir before resume: %w", err)
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("retire paused checkpoint before resume: %w", err)
			}
		}
		c.forkClean = false
	}
	if err := in.Resume(ctx); err != nil {
		return err
	}
	if !c.resetOnResume {
		return nil
	}
	c.mmu.Lock()
	preferOnly := c.hadAgent && c.preferAgent
	var staleMC *guestmux.Client
	if preferOnly && c.mc != nil {
		staleMC = c.mc
		c.mc = nil
	}
	c.mmu.Unlock()
	if preferOnly {
		if staleMC != nil {
			_ = staleMC.Close()
		}
		if _, err := c.Mux(ctx); err != nil {
			return c.repause(err)
		}
		c.resetOnResume = false
		return nil
	}
	if err := in.Reconnect(ctx); err != nil {
		// Paused again, so its state (warm) stays true and the next resume tries again.
		return c.repause(err)
	}
	c.resetOnResume = false
	c.mmu.Lock()
	if c.mc != nil {
		c.mc.Reset()
	}
	c.mmu.Unlock()
	return nil
}

// CanGoLocal says the clone can still move to local (not after a failed move, which left it warm for good).
func (c *vmClone) CanGoLocal() bool { return c.checkpointable && c.instance() != nil }

func (c *vmClone) checkpointDiskMiB() int {
	if c.local == nil || c.local.Path() == "" {
		return 0
	}
	g := vm.Golden{Dir: c.local.Path()}
	mib, err := c.rt.diskChargeMiB(g.RootfsPath(), c.checkpointable)
	if err != nil {
		return 0
	}
	return mib
}

// EndVM ends the VM and gives its slot back, keeping every checkpoint directory it has (the local one it woke from,
// running and kept ones) for the restart scan: a planned stop that could not move it to local (closeAll).
func (c *vmClone) EndVM() {
	c.forkClean = false
	in := c.takeInstance()
	if c.team != "" {
		if c.runningLocal != nil {
			if in != nil {
				in.SkipKeep(c.runningLocal)
			}
			_ = c.runningLocal.Remove()
			c.runningLocal = nil
		}
		c.pendingLocal = nil
		c.pendingLocalName = ""
		for _, kl := range c.keptLocals {
			if in != nil {
				in.SkipKeep(kl)
			}
			_ = kl.Remove()
		}
		c.keptLocals = nil
	}
	if in != nil {
		_ = c.endVMM(in)
	}
}

// AbortWake ends a VM a wake loaded but never ran: the sandbox stays local, its checkpoint unchanged.
func (c *vmClone) cleanupForkSource() error {
	if c.forkSource == "" {
		return nil
	}
	err := deleteScratch(c.forkSource)
	c.forkSource = ""
	return err
}

func (c *vmClone) AbortWake() {
	if c.local == nil {
		// A VM that never went local and died, whose newest running checkpoint could not take its place
		// (PromoteRunning failed): it is still ended, so its guest connection closes and its network slot goes back once
		// its VMM is gone (issue 2458). Its checkpoints stay where they are for the restart to settle.
		if in := c.takeInstance(); in != nil {
			_ = c.endVMM(in)
		}
		return
	}
	in := c.takeInstance()
	if c.team != "" {
		c.pendingLocal = nil
		c.pendingLocalName = ""
		if c.runningLocal != nil {
			if in != nil {
				in.SkipKeep(c.runningLocal)
			}
			_ = c.runningLocal.Remove()
			c.runningLocal = nil
		}
		for _, kl := range c.keptLocals {
			if in != nil {
				in.SkipKeep(kl)
			}
			_ = kl.Remove()
		}
		c.keptLocals = nil
	}
	if in != nil {
		_ = c.endVMM(in)
	}
	_ = c.cleanupForkSource()
}

// endVMM ends the clone's VM. Its network slot goes back to the pool only once its VMM is gone (issue 486): at once
// when it ended within the kill's wait, else when a watcher sees it go; until then the manager keeps counting its memory
// (Gone).
func (c *vmClone) endVMM(in *vm.Instance) error {
	rel := c.release
	err := in.DestroyThen(func() {
		if rel != nil {
			rel(in.Slot)
		}
	})
	if gerr := in.VolumeGateErr(); gerr != nil {
		c.mmu.Lock()
		c.volumeGateErr = gerr
		c.mmu.Unlock()
	}
	return err
}

// Gone is closed once the clone's last VMM is gone (nil when it never had one): the memory guard counts a VM's memory
// until then.
func (c *vmClone) Gone() <-chan struct{} {
	c.mmu.Lock()
	in, gone := c.in, c.gone
	c.mmu.Unlock()
	if in != nil {
		return in.Gone()
	}
	return gone
}

// Exec runs a shell string through the control agent until ctx's deadline (the request's timeout) or
// vm.DefaultExecTimeout, and gives up when ctx ends (the caller went away).
func (c *vmClone) Exec(ctx context.Context, cmd string) (Result, error) {
	in := c.instance()
	if in == nil {
		return Result{}, errVMNotRunning
	}
	ev, err := in.ExecContext(ctx, cmd, vm.DefaultExecTimeout)
	if errors.Is(err, vm.ErrExecTimeout) || errors.Is(err, context.DeadlineExceeded) {
		return Result{}, fmt.Errorf("%w: %v", ErrExecTimeout, err)
	}
	if err != nil {
		return Result{}, err
	}
	if ev.Kind == "error" {
		return Result{Code: -1, Output: ev.Detail}, nil
	}
	return Result{Code: ev.Code, Output: ev.Detail}, nil
}

// MeterTarget is the clone's own cgroup when it is jailed, its VMM's process and its tap.
func (c *vmClone) MeterTarget() (cgroup string, pid int, tap string) {
	in := c.instance()
	if in == nil {
		return "", 0, "" // local: no VMM, nothing running to meter
	}
	if in.Jail != nil {
		cgroup = in.Jail.Cgroup
	}
	if in.Proc != nil && in.Proc.Cmd != nil && in.Proc.Cmd.Process != nil {
		pid = in.Proc.Cmd.Process.Pid
	}
	if in.Slot != nil {
		tap = in.Slot.Tap
	}
	return cgroup, pid, tap
}

func (c *vmClone) Destroy() error {
	c.forkClean = false
	var err error
	in := c.takeInstance()
	if c.runningLocal != nil {
		if in != nil {
			in.SkipKeep(c.runningLocal)
		}
		// Remove scratch in-jail checkpoint before endVMM so keepCheckpoints does not move it to the domain directory.
		err = errors.Join(err, c.runningLocal.Remove())
		c.runningLocal = nil
	}
	if c.pendingLocal != nil {
		_ = c.pendingLocal.DropDisk()
		c.pendingLocal = nil
		c.pendingLocalName = ""
	}
	for _, kl := range c.keptLocals {
		if in != nil {
			in.SkipKeep(kl)
		}
		err = errors.Join(err, kl.Remove())
	}
	c.keptLocals = nil
	if in != nil {
		err = errors.Join(err, c.endVMM(in))
	}
	err = errors.Join(err, c.cleanupForkSource())
	// Its VM's scratch memory goes with it; its checkpoints of record never do here (deleteCheckpoint, for its
	// owner's delete or a newer checkpoint).
	if c.running != "" && c.running != c.ofRecord {
		err = errors.Join(err, deleteScratch(c.running))
	}
	c.running = ""
	for _, d := range c.kept {
		err = errors.Join(err, deleteScratch(d))
	}
	c.kept = nil
	err = errors.Join(err, c.drainStaleLocals(false))
	return err
}

// CheckpointName is the base directory name this clone's checkpoints use under the local root.
func (c *vmClone) CheckpointName() string { return c.id }

// CheckpointDir is the newest checkpoint of record the clone holds, wrote while running or woke from ("" for none).
func (c *vmClone) CheckpointDir() string {
	if c.ofRecord != "" {
		return c.ofRecord
	}
	if c.local == nil {
		return ""
	}
	return c.localDir()
}

// CheckpointDirs is every checkpoint of record the clone holds: the one it holds or woke from, one a move set aside,
// and the newest it wrote while running.
func (c *vmClone) CheckpointDirs() []string {
	var dirs []string
	if dir := c.localDir(); c.local != nil && dir != "" {
		dirs = append(dirs, dir)
		// One a move set aside and has not deleted yet (its root's flush failed): it goes with the sandbox.
		if _, err := os.Lstat(dir + ".old"); err == nil {
			dirs = append(dirs, dir+".old")
		}
	}
	if c.ofRecord != "" {
		dirs = append(dirs, c.ofRecord)
	}
	return dirs
}

// PromoteRunning makes the newest checkpoint written while running the one the clone holds, under the sandbox's
// checkpoint name, once its VM has ended: the one it woke from is superseded.
func (c *vmClone) PromoteRunning() error {
	c.forkClean = false
	if c.team != "" {
		return c.promoteRunningShared()
	}
	if c.ofRecord == "" {
		return nil
	}
	// It takes the checkpoint's own name when the one it supersedes can be cleared; otherwise it is held where it is,
	// and the restart settles the two (promoteRunning). Never is the older one's directory labelled with its record.
	base := filepath.Join(c.rt.LocalRoot(), c.id)
	dst := base
	if _, err := os.Lstat(base); err == nil {
		if err := deleteSuperseded(base, c.ofRecord); err != nil {
			if _, serr := os.Lstat(base); serr == nil {
				dst = c.ofRecord
			}
		}
	}
	if dst == base {
		if err := os.Rename(c.ofRecord, base); err != nil {
			dst = c.ofRecord
		} else {
			_ = syncDir(c.rt.LocalRoot())
		}
	}
	var l vm.Local
	b, err := os.ReadFile(filepath.Join(dst, "local.json"))
	if err == nil {
		err = json.Unmarshal(b, &l)
	}
	if err != nil {
		return err
	}
	l.Dir = dst
	if c.running == c.ofRecord {
		c.running = ""
	}
	c.local, c.ofRecord, c.forkClean = &l, "", false
	return nil
}

// CheckpointRunning writes the VM's state to disk while it keeps running (the stored state's cadence, a fork). The
// snapshot resets the guest's vsock: the control agent reconnects here, and the data-plane client resumes its streams
// by itself, so no call in flight notices.
func (c *vmClone) CheckpointRunning(ctx context.Context, record []byte) error {
	if c.team != "" {
		return c.checkpointShared(ctx, record, true)
	}
	return c.checkpointUnjailed(ctx, record, true)
}

// CheckpointPaused writes a durable checkpoint of an already-paused VM to disk while keeping the paused VMM alive in
// RAM (so adaptive headroom can serve fast in-RAM resumes while preserving disk and S3 durability).
func (c *vmClone) CheckpointPaused(ctx context.Context, record []byte) error {
	if c.team != "" {
		return c.checkpointShared(ctx, record, false)
	}
	return c.checkpointUnjailed(ctx, record, false)
}

func (c *vmClone) checkpointUnjailed(ctx context.Context, record []byte, keepRunning bool) error {
	c.forkClean = false
	in := c.instance()
	if !c.checkpointable || in == nil {
		return vm.ErrNotCheckpointable
	}
	if err := os.MkdirAll(c.rt.LocalRoot(), 0o750); err != nil {
		return err
	}
	dir := filepath.Join(c.rt.LocalRoot(), fmt.Sprintf("%s.run-%d", c.id, time.Now().UnixNano()))
	if keepRunning {
		// Whatever happens below, the snapshot may have ended the data-plane agent's connection on the guest's side only
		// (a stock VMM leaves the host's end open and silent): resume its streams, or one that only reads, such as a
		// command's output, would wait on the dead connection. With a VMM that keeps the connection, this costs one
		// reconnect.
		defer func() {
			c.mmu.Lock()
			if c.mc != nil {
				c.mc.Reset()
			}
			c.mmu.Unlock()
		}()
	}
	l, err := in.Checkpoint(ctx, dir, keepRunning)
	if !keepRunning {
		c.resetOnResume = true
	}
	if err != nil {
		_ = deleteScratch(dir)
		if keepRunning {
			// An error before the engine resumed the VM leaves it paused while its sandbox is active: resume it.
			_ = in.Resume(ctx)
			_ = in.Reconnect(ctx)
		}
		return err
	}
	// A checkpoint of record: its files, its process note and its record (retired: the VM runs past it) reach the
	// disk, in that order, before it supersedes anything. Short of that it is only the VM's memory, marked scratch.
	recErr := func() error {
		if err := syncTree(dir); err != nil {
			return err
		}
		l.Dir = dir
		lb, _ := json.Marshal(l)
		if err := writeSynced(filepath.Join(dir, "local.json"), lb); err != nil {
			return err
		}
		if err := writeWakeUnsynced(dir, c); err != nil {
			return err
		}
		recFile := retiredName
		if !keepRunning {
			// Paused checkpoint (never run past): write under recordName so adoption/restart never emit a false
			// rolled_back event; Resume() renames recordName -> retiredName before vCPUs run.
			recFile = recordName
		}
		if err := writeSynced(filepath.Join(dir, recFile), record); err != nil {
			return err
		}
		return syncDir(dir)
	}()
	c.rotateRunningCheckpoint(dir, recErr)
	if keepRunning {
		if err := in.Reconnect(ctx); err != nil {
			return err
		}
	}
	if recErr != nil {
		return fmt.Errorf("the checkpoint is not kept (the VM runs on): %w", recErr)
	}
	if !keepRunning && c.ofRecord != "" {
		c.forkClean = true
	}
	return nil
}

// rotateRunningCheckpoint advances c.running and c.ofRecord after an unjailed checkpoint, deleting any superseded
// scratch running checkpoint while intentionally leaving c.forkSource intact for the VMM's lifetime.
func (c *vmClone) rotateRunningCheckpoint(dir string, recErr error) {
	prev, prevRecord := c.running, c.ofRecord
	c.running = dir
	if recErr != nil {
		_ = markScratch(dir)
		if prev != "" && prev != prevRecord {
			_ = deleteScratch(prev) // no longer the VM's memory source
		}
		return
	}
	c.ofRecord = dir
	if prev != "" && prev != prevRecord {
		_ = deleteScratch(prev)
	}
	_ = deleteSuperseded(prevRecord, dir) // the new one is durable with its record
}

// CanFork reports whether this clone was loaded with checkpoint tracking enabled and still holds a VM or local snapshot.
func (c *vmClone) CanFork() bool {
	return c.checkpointable && (c.local != nil || c.instance() != nil)
}

// ForkReusable reports whether this clone already holds a clean paused-in-memory checkpoint that subsequent forks can
// reuse directly without taking a new snapshot.
func (c *vmClone) ForkReusable() bool {
	if !c.forkClean {
		return false
	}
	if c.team != "" {
		return c.ofRecordLocal != nil && c.ofRecordLocal.Path() != ""
	}
	return c.ofRecord != ""
}

// Fork produces a freshly loaded, paused, independent child vmClone backed by a copy-on-write clone of this sandbox's
// checkpoint files so deleting the parent never breaks the child or its subsequent checkpoints.
func (c *vmClone) Fork(ctx context.Context, childID string, pausedInMemory, local bool, record []byte) (Clone, bool, error) {
	if c.team != "" {
		return c.forkShared(ctx, childID, pausedInMemory, local, record)
	}
	src, checkpointed, err := c.checkpointForCopy(ctx, pausedInMemory, local, record)
	if err != nil {
		return nil, checkpointed, err
	}
	c.mmu.Lock()
	parentHadAgent := c.hadAgent
	c.mmu.Unlock()
	child, err := c.rt.wakeCheckpointCopy(ctx, childID, src, c.checkpointable, parentHadAgent)
	return child, checkpointed, err
}

func (c *vmClone) checkpointForCopy(ctx context.Context, pausedInMemory, local bool, record []byte) (vm.Local, bool, error) {
	if !c.checkpointable {
		return vm.Local{}, false, fmt.Errorf("%w: %v", ErrForkUnsupported, vm.ErrNotCheckpointable)
	}
	if local {
		if c.local == nil || c.local.Path() == "" {
			return vm.Local{}, false, errors.New("local sandbox has no checkpoint")
		}
		return *c.local, false, nil
	}
	checkpointed := false
	// A checkpoint taken while the VM stayed paused, which has not run since (ForkReusable), is the VM's state as it
	// is: it is copied again, with no new checkpoint.
	if !(pausedInMemory && c.ForkReusable()) {
		prevOfRecord := c.ofRecord
		var err error
		if c.team == "" {
			err = c.checkpointUnjailed(ctx, record, !pausedInMemory)
		} else {
			err = c.checkpointShared(ctx, record, !pausedInMemory)
		}
		checkpointed = c.ofRecord != "" && c.ofRecord != prevOfRecord
		if errors.Is(err, vm.ErrNotCheckpointable) {
			return vm.Local{}, checkpointed, fmt.Errorf("%w: %v", ErrForkUnsupported, err)
		}
		if err != nil {
			return vm.Local{}, checkpointed, err
		}
	}
	if c.team != "" {
		if c.ofRecordLocal == nil || c.ofRecordLocal.Path() == "" {
			return vm.Local{}, checkpointed, errors.New("jailed checkpoint is no longer available")
		}
		return *c.ofRecordLocal, checkpointed, nil
	}
	src := vm.Local{}
	b, err := os.ReadFile(filepath.Join(c.ofRecord, "local.json"))
	if err != nil {
		return vm.Local{}, checkpointed, err
	}
	if err := json.Unmarshal(b, &src); err != nil {
		return vm.Local{}, checkpointed, err
	}
	src.Dir = c.ofRecord
	return src, checkpointed, nil
}

// RestoreCheckpoint starts a paused sandbox with its own VM state and network slot.
func (r *VMRuntime) RestoreCheckpoint(ctx context.Context, id string, src CheckpointSource) (Clone, error) {
	meta := src.Metadata
	if src.Jailed != nil && r.Isolation != nil {
		if src.Jailed.VCPUs != meta.VCPUs || src.Jailed.MemMiB != meta.MemMiB {
			return nil, ErrKeptIncompatible
		}
		return r.launchCheckpointCopy(ctx, id, meta.Team, meta.Template, src.Jailed, true, true, false)
	}
	if src.Jailed != nil || r.Isolation != nil || src.Dir == "" {
		return nil, ErrKeptIncompatible
	}
	return r.wakeCheckpointCopy(ctx, id, vm.Local{Dir: src.Dir, VCPUs: meta.VCPUs, MemMiB: meta.MemMiB}, true, false)
}

// wakeCheckpointCopy wakes a paused VM from its own copy of the checkpoint srcLocal; hadAgent says its guest's agent
// answered before (a fork child's parent's did), so an agent that refuses at first is waited for.
func (r *VMRuntime) wakeCheckpointCopy(ctx context.Context, childID string, srcLocal vm.Local, checkpointable, hadAgent bool) (Clone, error) {
	if err := os.MkdirAll(r.LocalRoot(), 0o750); err != nil {
		return nil, err
	}
	forkDir := filepath.Join(r.LocalRoot(), fmt.Sprintf("%s.fork-%d", childID, time.Now().UnixNano()))
	if err := cloneCheckpointForFork(srcLocal.Dir, forkDir); err != nil {
		return nil, err
	}
	slot := r.takeSlot()
	if slot == nil {
		_ = deleteScratch(forkDir)
		return nil, ErrFull
	}
	childLocal := vm.Local{Dir: forkDir, VCPUs: srcLocal.VCPUs, MemMiB: srcLocal.MemMiB}
	in, err := vm.Wake(ctx, childLocal, vm.RestoreOptions{ID: childID, WorkRoot: r.WorkRoot, Slot: slot, Paused: true})
	if err != nil {
		if rerr := slot.Reset(); rerr != nil {
			log.Printf("error: sandbox %s: fork wake failed and slot %d reset failed; retiring slot: %v", childID, slot.Index, rerr)
		} else {
			r.release(slot)
		}
		_ = deleteScratch(forkDir)
		return nil, err
	}
	// Hold forkDir in child.forkSource (NOT child.running) because vm.Wake binds in.mapped to forkDir/mem for the
	// VMM's entire process lifetime: checkpointUnjailed must never delete it while the VMM is alive, and it is
	// reclaimed with deleteScratch only after endVMM in ToLocal, Destroy, or AbortWake.
	return &vmClone{
		in: in, release: r.release, slots: r.Slots, rt: r, id: childID,
		checkpointable: checkpointable, forkSource: forkDir, hadAgent: hadAgent,
	}, nil
}

func (c *vmClone) promoteCleanPausedUnjailed(record []byte) error {
	in := c.instance()
	if in == nil || c.ofRecord == "" {
		return vm.ErrNotCheckpointable
	}
	if err := replaceSynced(filepath.Join(c.ofRecord, recordName), record); err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(c.ofRecord, retiredName))
	_ = os.Remove(filepath.Join(c.ofRecord, wakeName))
	if err := syncDir(c.ofRecord); err != nil {
		return err
	}
	if taken := c.takeInstance(); taken != nil {
		_ = c.endVMM(taken)
	}
	_ = c.cleanupForkSource()
	if c.running != "" && c.running != c.ofRecord {
		_ = deleteScratch(c.running)
		c.running = ""
	}
	return c.PromoteRunning()
}

// ToLocal checkpoints the paused VM into the runtime's local root and ends its VMM; its network slot goes back to
// the pool. The directory holds local.json, so a daemon that restarts finds it (Recover). When a clean paused
// durability checkpoint is already on disk (forkClean && ofRecord != ""), promote it directly without a duplicate
// snapshot or 2x kept-quota spike.
func (c *vmClone) ToLocal(ctx context.Context, record []byte) error {
	if c.team != "" {
		return c.toLocalShared(ctx, record)
	}
	if c.forkClean && c.ofRecord != "" {
		return c.promoteCleanPausedUnjailed(record)
	}
	c.forkClean = false
	in := c.instance()
	if !c.checkpointable || in == nil {
		return vm.ErrNotCheckpointable
	}
	if err := os.MkdirAll(c.rt.LocalRoot(), 0o750); err != nil {
		return err
	}
	dir := filepath.Join(c.rt.LocalRoot(), c.id)
	tmp, old := dir+".new", dir+".old"
	if err := deleteScratch(tmp); err != nil { // left by a checkpoint that failed earlier
		return err
	}
	l, err := in.Checkpoint(ctx, tmp, false)
	if err != nil {
		_ = deleteScratch(tmp)
		return err
	}
	l.Dir = dir
	lb, _ := json.Marshal(l)
	// The checkpoint's files reach the disk before its records say it is whole: a host crash must not leave a
	// checkpoint a restart serves missing its newest pages.
	if err := syncTree(tmp); err != nil {
		return c.keepAfterCheckpoint(tmp, err)
	}
	if err := writeSynced(filepath.Join(tmp, "local.json"), lb); err != nil {
		return c.keepAfterCheckpoint(tmp, err)
	}
	if err := writeSynced(filepath.Join(tmp, recordName), record); err != nil {
		return c.keepAfterCheckpoint(tmp, err)
	}
	if err := syncDir(tmp); err != nil {
		return c.keepAfterCheckpoint(tmp, err)
	}
	// The new checkpoint takes the directory's name. One the VM woke from is its memory until the VM ends, so it moves
	// aside first and goes last. Every step that can fail comes before the VM ends: an error leaves it paused and whole.
	if err := deleteSuperseded(old, tmp); err != nil { // a move before this one left it; the new copy is newer
		return c.keepAfterCheckpoint(tmp, err)
	}
	_, statErr := os.Stat(dir)
	had := statErr == nil
	if had {
		if err := os.Rename(dir, old); err != nil {
			return c.keepAfterCheckpoint(tmp, err)
		}
	}
	if err := os.Rename(tmp, dir); err != nil {
		if had {
			_ = os.Rename(old, dir)
		}
		return c.keepAfterCheckpoint(tmp, err)
	}
	// The new checkpoint and its record are durable under one name or the other: a crash that loses the rename
	// leaves <id>.new, which the restart finishes (finishMoves). So a failed flush of the root does not undo the move;
	// only the one set aside stays, for the restart to delete as superseded once the new name is on disk.
	flushed := syncDir(c.rt.LocalRoot()) == nil
	if taken := c.takeInstance(); taken != nil {
		_ = c.endVMM(taken)
	}
	_ = c.cleanupForkSource()
	if flushed {
		_ = deleteSuperseded(old, dir) // the new checkpoint and its record are durable under its name
	}
	if c.running != "" && c.running != c.ofRecord {
		_ = deleteScratch(c.running)
	}
	_ = deleteSuperseded(c.ofRecord, dir)
	c.running, c.ofRecord = "", ""
	c.local = &l
	return nil
}

// keepAfterCheckpoint handles a failure after a checkpoint succeeded: the checkpoint is now the VM's memory source,
// so it stays (removed with the VM), the clone stops going local, and its next resume reconnects its agents.
func (c *vmClone) keepAfterCheckpoint(dir string, err error) error {
	c.kept = append(c.kept, dir)
	c.checkpointable = false
	c.resetOnResume = true
	// Marked scratch, the directory is only the VM's memory: a restart deletes it and never serves it. Until the mark
	// is on disk the VM stays paused (Resume), since a restart could serve this copy after the VM ran on.
	if rerr := markScratch(dir); rerr != nil {
		c.invalid = dir
		return fmt.Errorf("after the checkpoint (the sandbox stays paused until its copy is marked scratch: %v): %w",
			rerr, err)
	}
	return fmt.Errorf("after the checkpoint (the sandbox stays warm from now on): %w", err)
}

// CPUTime is the VM's CPU time so far: its VMM process's user and system time, which includes its vCPU threads.
func (c *vmClone) CPUTime() (time.Duration, bool) {
	in := c.instance()
	if in == nil || in.Proc == nil || in.Proc.Cmd == nil || in.Proc.Cmd.Process == nil {
		return 0, false
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", in.Proc.Cmd.Process.Pid))
	if err != nil {
		return 0, false
	}
	// The command name is in parentheses and may hold spaces: the fields after its closing one start at field 3.
	i := strings.LastIndexByte(string(b), ')')
	if i < 0 {
		return 0, false
	}
	f := strings.Fields(string(b[i+1:]))
	if len(f) < 13 {
		return 0, false
	}
	utime, err1 := strconv.ParseInt(f[11], 10, 64)
	stime, err2 := strconv.ParseInt(f[12], 10, 64)
	if err1 != nil || err2 != nil {
		return 0, false
	}
	return time.Duration(utime+stime) * time.Second / clockTicks, true
}

// clockTicks is the kernel's USER_HZ, the unit of /proc/<pid>/stat's times: 100 on every Linux build we run.
const clockTicks = 100

// SetOOMScore gives the VM's process its kill preference (oom_score_adj).
func (c *vmClone) SetOOMScore(adj int) {
	in := c.instance()
	if in == nil || in.Proc == nil || in.Proc.Cmd == nil || in.Proc.Cmd.Process == nil {
		return
	}
	_ = os.WriteFile(fmt.Sprintf("/proc/%d/oom_score_adj", in.Proc.Cmd.Process.Pid), []byte(strconv.Itoa(adj)), 0)
}

// Exited is closed when the current VM's process ends (nil while local).
func (c *vmClone) Exited() <-chan struct{} {
	in := c.instance()
	if in == nil || in.Proc == nil {
		return nil
	}
	return in.Proc.Exited()
}

// ExitReason says how the VM's process ended.
func (c *vmClone) ExitReason() string {
	in := c.instance()
	if in == nil || in.Proc == nil || in.Proc.Cmd == nil || in.Proc.Cmd.ProcessState == nil {
		return "unknown"
	}
	return in.Proc.Cmd.ProcessState.String()
}

// LocalDir is the clone's checkpoint directory while it is local ("" otherwise).
func (c *vmClone) LocalDir() string {
	if c.local == nil || c.instance() != nil {
		return ""
	}
	return c.localDir()
}

// FromLocal wakes the VM from its checkpoint into a free network slot, running, with its control agent connected;
// the data-plane agent is redialled on the next call.
func (c *vmClone) FromLocal(ctx context.Context) error {
	c.forkClean = false
	if c.team != "" {
		return c.fromLocalShared(ctx)
	}
	if c.local == nil {
		return nil
	}
	slot := c.rt.takeSlot()
	if slot == nil {
		return ErrFull
	}
	c.mmu.Lock()
	expVols := append([]vm.CheckpointVolumeMeta(nil), c.expectedVolumes...)
	c.mmu.Unlock()
	vols, verr := resolveCheckpointVolumeBindings(ctx, c.local.Dir, expVols)
	if verr != nil {
		c.release(slot)
		return verr
	}
	// Loaded paused: the manager retires the sandbox's record, then Activate runs it (idle.go: activate).
	in, err := vm.Wake(ctx, *c.local, vm.RestoreOptions{ID: c.id, WorkRoot: c.rt.WorkRoot, Slot: slot, Paused: true, Volumes: vols})
	if err != nil {
		c.recordFailedWake(err)
		if rerr := slot.Reset(); rerr != nil {
			log.Printf("error: sandbox %s: wake failed and slot %d reset failed; retiring slot: %v", c.id, slot.Index, rerr)
		} else {
			c.release(slot)
		}
		return err
	}
	c.setInstance(in)
	// The checkpoint stays: the woken VM's memory is loaded from it, until the next checkpoint replaces it.
	return nil
}

// SetExtendedWakeBoost opts this clone's next StateLocal wake into the extended hold-until-timer SnapshotIO window.
func (c *vmClone) SetExtendedWakeBoost(on bool) {
	c.extendedWakeBoost.Store(on)
}

// WakeWindowCloser returns a callback bound to the currently active VM instance that closes its wake I/O window.
// Binding the specific *vm.Instance ensures a delayed callback never closes a newer epoch's wake window.
func (c *vmClone) WakeWindowCloser() func() {
	in := c.instance()
	if in == nil {
		return nil
	}
	return in.EndWakeWindow
}

// SlotAddr returns the host-side translated IP of the clone's current network slot (zero while local).
func (c *vmClone) SlotAddr() netip.Addr {
	in := c.instance()
	if in == nil || in.Slot == nil {
		return netip.Addr{}
	}
	return in.Slot.Addr
}

// SlotZone returns the path of the network namespace that holds the clone's current slot ("" while local).
func (c *vmClone) SlotZone() string {
	in := c.instance()
	if in == nil || in.Slot == nil {
		return ""
	}
	return in.Slot.NSPath()
}

// ForgetConnections ends the clone's slot's tracked connections: a policy that narrows (an allow-list taking effect)
// leaves no established flow that its rules would refuse as a new one.
func (c *vmClone) ForgetConnections() error {
	in := c.instance()
	if in == nil || in.Slot == nil || in.Slot.Net() == nil {
		return nil
	}
	return in.Slot.Net().ForgetConnections()
}

// SetIPRules puts the sandbox's IP rules on the clone's slot (issue 968). A clone with no VM (a local sandbox) takes
// them at its next wake, which puts its whole policy on the slot it gets (Manager.applyNetPolicyLocked), as
// SetNetPolicy's are.
func (c *vmClone) SetIPRules(allow, deny []netip.Prefix, strict bool) error {
	in := c.instance()
	if in == nil {
		return nil
	}
	if in.Slot == nil || in.Slot.Net() == nil {
		return errors.New("sandbox VM has no network slot for its IP rules")
	}
	return in.Slot.Net().SetIPRules(allow, deny, strict)
}

// SetProxy directs the clone's outbound TCP 80/443 through the host secret egress proxy (issue 59).
func (c *vmClone) SetProxy(httpAddr, httpsAddr netip.AddrPort, strict bool) error {
	enabling := httpAddr.IsValid() || httpsAddr.IsValid()
	in := c.instance()
	if in == nil {
		if !enabling {
			return nil
		}
		return errors.New("sandbox has no running VM for secret proxy")
	}
	if in.Slot == nil || in.Slot.Net() == nil {
		return errors.New("sandbox VM has no network slot for secret proxy")
	}
	return in.Slot.Net().SetProxy(httpAddr, httpsAddr, strict)
}

// SetDNS directs the clone's DNS queries to the host filtering resolver when in allowlist mode.
func (c *vmClone) SetDNS(resolver netip.AddrPort) error {
	in := c.instance()
	if in == nil {
		if !resolver.IsValid() {
			return nil
		}
		return errors.New("sandbox has no running VM for secret proxy DNS")
	}
	if in.Slot == nil || in.Slot.Net() == nil {
		return errors.New("sandbox VM has no network slot for secret proxy DNS")
	}
	return in.Slot.Net().SetDNS(resolver)
}

// InstallCA installs ONLY the sandbox's public ephemeral egress CA certificate inside the guest VM.
// It tries odr-guest's native install-ca op first and falls back to /usr/local/bin/blink-trust-ca
// over the data-plane mux for older guest agents.
func (c *vmClone) InstallCA(ctx context.Context, certPEM []byte) error {
	if _, err := secretproxy.ValidatePublicCertPEM(certPEM); err != nil {
		return fmt.Errorf("invalid CA certificate PEM: %w", err)
	}
	in := c.instance()
	if in == nil {
		return errors.New("sandbox has no running VM")
	}
	err := in.InstallCA(ctx, certPEM)
	if err == nil {
		return nil
	}
	mc, muxErr := c.muxFor(ctx, in)
	if muxErr != nil {
		return err
	}
	st, openErr := mc.Open("exec", map[string]any{
		"cmd":     []string{"/usr/local/bin/blink-trust-ca"},
		"session": newSessionID(),
		"stdin":   true,
	}, nil, false)
	if openErr != nil {
		return fmt.Errorf("install-ca (%v) and mux fallback (%w)", err, openErr)
	}
	defer st.Abort()
	if _, repErr := st.Reply(ctx); repErr != nil {
		return fmt.Errorf("install-ca (%v) and mux fallback (%w)", err, repErr)
	}
	if wErr := st.Write(ctx, certPEM, true); wErr != nil {
		return fmt.Errorf("install-ca (%v) and mux fallback stdin (%w)", err, wErr)
	}
	res, resErr := st.Result(ctx)
	if resErr != nil {
		return fmt.Errorf("install-ca (%v) and mux fallback result (%w)", err, resErr)
	}
	if exitOf(res) != 0 {
		return fmt.Errorf("install-ca (%v) and blink-trust-ca exited %d", err, exitOf(res))
	}
	return nil
}

// WarmReadyMem snapshots the paused clone's pre-wake resident pages and pre-warms its snapshot memory file in the host
// page cache (bounded by the 2 GiB MemAvailable floor, host-wide concurrency 1, and disk read-rate cap). Private-copy
// clones stay capped at DefaultWarmMemCacheBytes (64 MiB; pages already pre-faulted by KVM_PRE_FAULT_MEMORY are skipped
// via mincore with zero disk reads). Opt-in linked shared goldens use DefaultGoldenWarmMaxBytes.
func (c *vmClone) WarmReadyMem(ctx context.Context) {
	in := c.instance()
	if in == nil {
		return
	}
	in.ArmCreateBurst()
	in.CapturePreWake()
	limit := vm.DefaultWarmMemCacheBytes
	if in.LinkedGolden() {
		limit = vm.DefaultGoldenWarmMaxBytes
	}
	wctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	_, _ = in.WarmMemCache(wctx, limit)
}

// NotifyWorkDone wakes an active RecordWakeSpansAsync sampler when a proxied port request or exec completes. It is
// lock-free, non-blocking, and a single nil atomic load once the golden has finished its initial real-traffic
// working-set learning.
func (c *vmClone) NotifyWorkDone() {
	if p := c.workDone.Load(); p != nil {
		select {
		case *p <- struct{}{}:
		default:
		}
	}
}

// RecordWakeSpansAsync teaches the clone's golden the pages faulted after create (immediate post-resume pages at
// 250 ms, immediately after the first proxied port response or completed exec for short-lived sandboxes like
// code-interpreter-v1 and agent-browser-v1, and 5 s for long-lived dev-server boxes), asynchronously so it adds zero
// latency to create, port/exec calls, or delete.
func (c *vmClone) RecordWakeSpansAsync(slow bool) {
	in := c.instance()
	if in == nil {
		return
	}
	finish, ok := in.TryStartWakeSpanRecord(slow)
	if !ok {
		in.ClearPreWake()
		return
	}
	workCh := make(chan struct{}, 1)
	c.workDone.Store(&workCh)
	go func() {
		recorded := false
		lastGen := in.GoldenWorkingSetGen()
		defer func() {
			c.workDone.Store(nil)
			if recorded {
				in.MarkTrafficLearned()
			}
			finish()
		}()
		sample := func() {
			if in.RecordWakeSpans(vm.DefaultWorkingSetMaxBytes) {
				recorded = true
				if afterGen := in.GoldenWorkingSetGen(); afterGen > lastGen {
					lastGen = afterGen
					c.rt.notifyWorkingSetReady(c.team, c.template, afterGen)
				}
			}
		}
		// Sample 1: 250 ms post-resume, or earlier if the first port request or exec already completed.
		t1 := time.NewTimer(250 * time.Millisecond)
		select {
		case <-t1.C:
		case <-workCh:
			t1.Stop()
		case <-in.Proc.Exited():
			t1.Stop()
			in.ClearPreWake()
			return
		}
		sample()

		// Sample 2: capture right after the next port response or exec finishes (for short-lived sandboxes that
		// delete immediately afterward), or at 5 s if no work completes first.
		t2 := time.NewTimer(5 * time.Second)
		select {
		case <-workCh:
			t2.Stop()
			sample()
			// Also take a 5 s sample if the sandbox stays alive (multi-request dev servers: HTML + bundle).
			t3 := time.NewTimer(5 * time.Second)
			select {
			case <-t3.C:
				sample()
			case <-in.Proc.Exited():
				t3.Stop()
			}
		case <-t2.C:
			sample()
		case <-in.Proc.Exited():
			t2.Stop()
		}
		in.ClearPreWake()
	}()
}
