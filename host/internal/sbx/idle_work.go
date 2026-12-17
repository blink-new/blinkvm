package sbx

import (
	"context"
	"errors"
	"log"
	"sync"
	"sync/atomic"
	"time"
)

// The idle loop decides; it never waits on a slow step (design audit #11, Dec 15 2026). Each tick it looks at every
// sandbox under its lock, as before, and queues what one needs on a lane of its own:
//
//   - quick lane (idleQuickWorkers at once): a wake at the workload's timer, and a pause before going warm (the guest's
//     reclaim, then the pause, under the sandbox's lock as before). Neither ever waits behind a move.
//   - disk lane: a durable checkpoint of a paused VM, and the moves to local disk, one at a time (the disk turn).
//     Moves run in the order decided, oldest warm first, each deciding after the last one's memory is back, so they
//     stop once the host has room again.
//
// Before, one goroutine ran all of them in series under each sandbox's lock: a burst of moves (each a checkpoint with
// its fsyncs, seconds long) delayed every other sandbox's timer wake and the kernel's memory-pressure relief by the
// whole burst. A queued job decides again under the sandbox's lock when it runs: a call that came first (a resume, an
// exec) has taken the sandbox back and the job does nothing, and a host that has room again keeps the sandbox in RAM.
// A workload timer that comes due goes ahead of its sandbox's queued move. A move's and a checkpoint's disk I/O runs
// with the sandbox's lock released (sandboxlock.go).

// idleAction is the slow step an idle tick decided for one sandbox.
type idleAction uint8

const (
	idleNone             idleAction = iota
	idlePause                       // active and idle: reclaim, then pause it warm
	idleToLocal                     // paused through the API past its time in RAM: move it to local disk
	idleRelieve                     // a move to local disk because the host is short of memory or headroom
	idleCheckpointPaused            // paused through the API and kept in RAM: its one durable checkpoint
	idleTimerWake                   // warm or local with its workload's timer due: bring it back
	idleStoreLocal                  // its lease back, or recovered paused unstored, on local disk: its local checkpoint goes up
)

func (a idleAction) String() string {
	switch a {
	case idlePause:
		return "pause"
	case idleToLocal:
		return "to_local"
	case idleRelieve:
		return "relieve"
	case idleCheckpointPaused:
		return "checkpoint_paused"
	case idleTimerWake:
		return "timer_wake"
	case idleStoreLocal:
		return "store_local"
	}
	return "none"
}

// bit is the action's flag in idleState.queued.
func (a idleAction) bit() uint8 { return 1 << a }

// isMove says whether the action moves a sandbox to local disk.
func (a idleAction) isMove() bool { return a == idleToLocal || a == idleRelieve }

// How many slow idle steps run at once on a host. The disk lane's steps take the disk turn, so they write one at a
// time: two checkpoints of 8 GiB sandboxes writing side by side on one NVMe each took several times as long (lab-2,
// Dec 15: a resume that waited on its sandbox's own checkpoint took up to 40 s, against 6 s one at a time), and a call
// that needs that sandbox's VM waits for all of it. Its second worker runs a step beside the turn's holder only once
// that holder has had the turn for diskTurnWait: a checkpoint stuck on a VMM that stopped answering then holds up no
// later step (a stuck move still holds up later moves through moving, as before). The quick lane's steps are short and
// each waits on its own VM.
const (
	idleDiskWorkers  = 2
	idleQuickWorkers = 4
)

// diskTurnWait is how long a disk step may hold the turn before the next one runs beside it (a normal one takes
// seconds).
const diskTurnWait = 3 * time.Minute

// idleWork is a manager's queue of slow idle steps: the lanes' semaphores, the moves in the order decided, and a count
// of the jobs queued or running, so idleStep (the tests' tick) can wait for every job a tick queued.
type idleWork struct {
	disk, quick chan struct{}
	// turn is the disk turn (one token): the disk lane's steps write one at a time; turnWait is diskTurnWait, and
	// turnSince is when the turn's holder took it, nil while it is free (a monotonic reading, so a step of the host's
	// wall clock changes no wait).
	turn      chan struct{}
	turnWait  time.Duration
	turnSince atomic.Pointer[time.Time]
	// moving lets one move to local disk run at a time: the move queue's and the kernel's pressure relief's.
	moving  sync.Mutex
	mu      sync.Mutex
	cond    *sync.Cond
	pending int
	// moveQ is the queued moves in the order decided (oldest warm first); one goroutine runs them in that order while
	// draining is set.
	moveQ    []idleJob
	draining bool
}

// idleJob is one queued move.
type idleJob struct {
	ctx context.Context
	s   *sandbox
	act idleAction
}

func newIdleWork() *idleWork {
	w := &idleWork{disk: make(chan struct{}, idleDiskWorkers), quick: make(chan struct{}, idleQuickWorkers),
		turn: make(chan struct{}, 1), turnWait: diskTurnWait}
	w.cond = sync.NewCond(&w.mu)
	return w
}

func (w *idleWork) add() {
	w.mu.Lock()
	w.pending++
	w.mu.Unlock()
}

func (w *idleWork) done() {
	w.mu.Lock()
	w.pending--
	if w.pending == 0 {
		w.cond.Broadcast()
	}
	w.mu.Unlock()
}

// takeDiskTurn waits for the disk turn and says whether it got it (giveDiskTurn gives it back). It waits only until
// the turn's holder has had it for turnWait, far longer than any normal step: then this step runs beside it at once,
// and so does every later one while that holder keeps it.
func (w *idleWork) takeDiskTurn() bool {
	for {
		select {
		case w.turn <- struct{}{}:
			return w.tookDiskTurn()
		default:
		}
		left := w.turnWait
		if since := w.turnSince.Load(); since != nil {
			left -= time.Since(*since)
		}
		if left <= 0 {
			log.Printf("sbx: a disk step has held the disk turn for over %s: the next one runs beside it", w.turnWait)
			return false
		}
		t := time.NewTimer(left)
		select {
		case w.turn <- struct{}{}:
			t.Stop()
			return w.tookDiskTurn()
		case <-t.C:
			// The holder may have changed meanwhile: look again at how long the current one has had it.
		}
	}
}

// tookDiskTurn notes when this step took the turn.
func (w *idleWork) tookDiskTurn() bool {
	now := time.Now()
	w.turnSince.Store(&now)
	return true
}

func (w *idleWork) giveDiskTurn() {
	w.turnSince.Store(nil)
	<-w.turn
}

// wait returns once no job is queued or running.
func (w *idleWork) wait() {
	w.mu.Lock()
	for w.pending > 0 {
		w.cond.Wait()
	}
	w.mu.Unlock()
}

// idleTick is one pass of the idle loop: it decides each sandbox's next step under its lock and queues the slow ones.
// Sandboxes are visited oldest-warm first, so moves under memory pressure take the oldest paused sandboxes first.
func (m *Manager) idleTick(ctx context.Context) {
	all := m.idleOrder()
	now := m.clock()
	low, localAfter := m.idleInputs()
	for _, s := range all {
		if !s.mu.TryLock() {
			continue // a call, a slow step or a move holds it; next tick
		}
		act := idleNone
		if q := s.idle.queued; q != 0 {
			// Its last decision has not run yet. Only a workload timer goes ahead of a queued move, due now or armed
			// for its own time: the move, deciding again when it runs, then finds the sandbox running.
			if q&idleTimerWake.bit() == 0 && q&(idleToLocal.bit()|idleRelieve.bit()) != 0 {
				if m.decide(ctx, s, now, low, localAfter, true) == idleTimerWake {
					act = idleTimerWake
				} else {
					m.armTimerWake(ctx, s, now)
				}
			}
		} else if act = m.safeStep(ctx, s, now, low, localAfter); act == idleNone {
			m.armTimerWake(ctx, s, now)
		}
		if act != idleNone {
			s.idle.queued |= act.bit()
		}
		s.mu.Unlock()
		if act != idleNone {
			m.queueIdle(ctx, s, act)
		}
	}
}

// armTimerWake starts a warm or local sandbox's timer wake at its own time when that falls before the loop's next
// tick, so the workload's timer is served at its resume lead instead of up to a tick late. The caller holds s.mu. Only the
// daemon's loop arms wakes (idleTickEvery, a short real-time tick); tests drive ticks by hand.
func (m *Manager) armTimerWake(ctx context.Context, s *sandbox, now time.Time) {
	tick := time.Duration(m.idleTickEvery.Load())
	i := &s.idle
	if tick <= 0 || tick > time.Second || i.nextTimer.IsZero() || i.armedFor.Equal(i.nextTimer) || s.paused {
		return
	}
	lead := resumeLead
	switch i.state {
	case StateWarm:
	case StateLocal:
		lead = wakeLead
	default:
		return
	}
	d := i.nextTimer.Add(-lead).Sub(now)
	if d <= 0 || d >= tick {
		return // due now (a tick queues it) or after the next tick
	}
	i.armedFor = i.nextTimer
	time.AfterFunc(d, func() {
		// A call or a step holding the lock for a moment is waited out briefly; a longer hold leaves the timer to the
		// next tick.
		if !tryLockFor(&s.mu, armedWakeWait) {
			return
		}
		act := idleNone
		if s.idle.queued&idleTimerWake.bit() == 0 {
			if act = m.decide(ctx, s, m.clock(), false, 0, true); act == idleTimerWake {
				s.idle.queued |= act.bit()
			}
		}
		s.mu.Unlock()
		if act == idleTimerWake {
			m.queueIdle(ctx, s, act)
		}
	})
}

// armedWakeWait is how long an armed timer wake waits for its sandbox's lock before it leaves the wake to a tick.
const armedWakeWait = 25 * time.Millisecond

// StopIdling ends the idle policy's pauses and timer wakes for good: the host received a Spot interruption notice, and
// its final flush (MoveIdleToLocal moves the warm and paused sandboxes, then the store checkpoints the running ones)
// must find each sandbox as it is. A pause that started earlier holds the sandbox's lock until it is warm, so the flush
// waits for it and moves it; moves to local still run. A full upload ends ready clones for its room from then on
// without waiting out an earlier miss's backoff (ReserveMemMakingRoom).
func (m *Manager) StopIdling() { m.idleStopped.Store(true) }

// idleStep is one tick that also waits for every slow step it queued (and any queued before): what the tests drive.
func (m *Manager) idleStep(ctx context.Context) {
	m.idleTick(ctx)
	m.idleWork.wait()
}

// idleInputs is what every sandbox's decision in a tick shares: whether the host is short of memory or VM room, and
// how long a warm or paused sandbox stays in RAM now.
func (m *Manager) idleInputs() (low bool, localAfter time.Duration) {
	low = (m.o.MemoryLow != nil && m.o.MemoryLow()) || m.nearVMLimit()
	localAfter = m.o.LocalAfter
	if !low && m.hasWarmHeadroom() {
		localAfter = m.o.LocalAfterHeadroom
	}
	return low, localAfter
}

// headroomExtends says whether this host keeps paused and warm sandboxes in RAM past LocalAfter while it has headroom
// (hasWarmHeadroom can say yes): only then is a move at LocalAfter a relief of a host short of room.
func (m *Manager) headroomExtends() bool {
	return m.o.LocalAfter > 0 && m.o.LocalAfterHeadroom > m.o.LocalAfter &&
		(m.o.MemCapMiB > 0 || m.o.MemAvailableMiB != nil || m.o.Budget != nil)
}

// queueIdle runs act for s on its lane: a move joins the move queue, anything else gets its own goroutine once a
// worker of its lane is free.
func (m *Manager) queueIdle(ctx context.Context, s *sandbox, act idleAction) {
	w := m.idleWork
	w.add()
	if act.isMove() {
		w.mu.Lock()
		w.moveQ = append(w.moveQ, idleJob{ctx: ctx, s: s, act: act})
		start := !w.draining
		w.draining = true
		w.mu.Unlock()
		if start {
			go m.drainMoves()
		}
		return
	}
	sem := w.quick
	if act == idleCheckpointPaused || act == idleStoreLocal {
		sem = w.disk
	}
	go func() {
		defer w.done()
		sem <- struct{}{}
		defer func() { <-sem }()
		if sem == w.disk && w.takeDiskTurn() {
			defer w.giveDiskTurn()
		}
		m.runIdle(ctx, s, act)
	}()
}

// drainMoves runs the move queue in order, one move at a time, each on a disk worker.
func (m *Manager) drainMoves() {
	w := m.idleWork
	for {
		w.mu.Lock()
		if len(w.moveQ) == 0 {
			w.draining = false
			w.mu.Unlock()
			return
		}
		j := w.moveQ[0]
		w.moveQ = w.moveQ[1:]
		w.mu.Unlock()
		func() {
			defer w.done()
			w.disk <- struct{}{}
			defer func() { <-w.disk }()
			if w.takeDiskTurn() {
				defer w.giveDiskTurn()
			}
			w.moving.Lock()
			defer w.moving.Unlock()
			m.runIdle(j.ctx, j.s, j.act)
		}()
	}
}

// runIdle runs one queued slow step: under the sandbox's lock it decides again, and does the step only when the
// decision still stands.
func (m *Manager) runIdle(ctx context.Context, s *sandbox, act idleAction) {
	// What the host has now decides, as a tick's would (taken before this sandbox's lock, as a tick takes it).
	low, localAfter := m.idleInputs()
	s.mu.Lock()
	defer s.mu.Unlock()
	defer func() { s.idle.queued &^= act.bit() }()
	defer func() {
		if r := recover(); r != nil {
			log.Printf("sandbox %s: idle %s: %v", s.id, act, r)
		}
	}()
	if ctx.Err() != nil {
		return
	}
	m.mu.Lock()
	stopping := m.stopping
	m.mu.Unlock()
	if stopping {
		return
	}
	now := m.clock()
	if got := m.decide(ctx, s, now, low, localAfter, true); got != act {
		return // a call, a pause, a resume or a relief came first, or the host has room again
	}
	switch act {
	case idleToLocal, idleRelieve:
		m.toLocal(ctx, s)
	case idleCheckpointPaused:
		if err := m.checkpointPausedLocked(ctx, s, now); err != nil {
			if m.stateStore() != nil || !errors.Is(err, ErrNoDataPlane) {
				// Its durable copy failed: it moves to local now, as before, but in its turn with the other moves. The
				// turn is given back however the move ends, a panic too.
				func() {
					m.idleWork.moving.Lock()
					defer m.idleWork.moving.Unlock()
					m.toLocal(ctx, s)
				}()
			}
		}
	case idlePause:
		m.idlePause(ctx, s, now)
	case idleTimerWake:
		m.timerWake(ctx, s, now)
	case idleStoreLocal:
		// The store takes a copy of the checkpoint on disk (by reflink) and dedupes it by generation. One it did not
		// take is offered again after leaseBackStoreRetry, doubling with each refusal in a row up to
		// leaseBackStoreRetryMax, not at every tick.
		m.noteCheckpointed(s)
		if s.storeNoted {
			s.idle.storeRetry, s.idle.storeBackoff = time.Time{}, 0
		} else {
			s.idle.storeBackoff = min(max(2*s.idle.storeBackoff, leaseBackStoreRetry), leaseBackStoreRetryMax)
			s.idle.storeRetry = now.Add(s.idle.storeBackoff)
			log.Printf("sandbox %s: its local checkpoint is offered to the store again in %s", s.id, s.idle.storeBackoff)
		}
	}
}

// idlePause pauses an idle sandbox warm; the caller holds s.mu, through the guest's reclaim and the pause, as before.
// A VM whose CPU picked up since the tick sampled it (cpuBusy), or whose reclaim did not finish in time, stays running
// and backs off before retrying on a later idle tick.
func (m *Manager) idlePause(ctx context.Context, s *sandbox, now time.Time) {
	if m.sandboxHasVolumesLocked(s) {
		// Volume-backed sandboxes require explicit pause + Global single-use resumeAuth to wake, so never auto-idle-pause.
		return
	}
	if !m.cpuStillIdle(s, now) {
		return
	}
	i := &s.idle
	if dp, ok := s.clone.(DataPlane); ok {
		if err := m.reclaimVia(ctx, s.id, dp); err != nil {
			i.reclaimBackoff = min(max(2*i.reclaimBackoff, reclaimBackoffMin), reclaimBackoffMax)
			i.reclaimRetry = m.clock().Add(i.reclaimBackoff)
			log.Printf("sandbox %s: idle pause aborted (reclaim did not finish): %v (next try in %s)", s.id, err, i.reclaimBackoff)
			return
		}
	}
	i.reclaimRetry, i.reclaimBackoff = time.Time{}, 0
	if err := s.clone.Pause(ctx); err != nil {
		log.Printf("sandbox %s: idle pause: %v", s.id, err)
		return
	}
	i.state, i.warmSince = StateWarm, now
	s.warmSinceUnix.Store(now.UnixNano())
	s.pausedCheckpointed = false
	setOOM(s.clone, oomWarm)
	m.countPaused(s) // released late: after the pause, from what the VM holds
	m.pauseDisk(s)   // paused: cannot write to disk until admitted at resume (issue 586)
	m.syncMovable(s)
}

// cpuStillIdle says whether the VM stayed under idleCPUShare of its vCPUs since the tick's CPU sample (cpuBusy, which
// found it idle and started a new window), without starting another window: a window shorter than a second is judged
// against a whole second's share. The caller holds s.mu.
func (m *Manager) cpuStillIdle(s *sandbox, now time.Time) bool {
	c, ok := s.clone.(CPUClock)
	if !ok {
		return true
	}
	t, ok := c.CPUTime()
	i := &s.idle
	if !ok || i.cpuAt.IsZero() || now.Before(i.cpuAt) {
		return true
	}
	span := max(now.Sub(i.cpuAt), time.Second)
	vcpus := max(m.sizeOf(s.template).VCPUs, 1)
	return float64(t-i.cpuTime) <= idleCPUShare*float64(span)*float64(vcpus)
}

// timerWake brings a warm or local sandbox back for its workload's timer; the caller holds s.mu.
func (m *Manager) timerWake(ctx context.Context, s *sandbox, now time.Time) {
	if m.sandboxHasVolumesLocked(s) {
		// Volume-backed sandboxes may never auto-wake without Global single-use resumeAuth.
		return
	}
	i := &s.idle
	switch i.state {
	case StateWarm:
		gen := m.freedNow()
		s.movableMem.Store(0)
		if _, err := m.activate(ctx, s, "timer"); err != nil {
			m.syncMovable(s)
			// Not every tick: a host with no room for it now gets room as sandboxes pause, go local or end.
			i.wakeBackoff = min(max(2*i.wakeBackoff, wakeBackoffMin), wakeBackoffMax)
			i.wakeRetry, i.wakeRetryGen = now.Add(i.wakeBackoff), gen
			log.Printf("sandbox %s: timer resume: %v (next try in %s)", s.id, err, i.wakeBackoff)
		}
	case StateLocal:
		if _, err := m.activate(ctx, s, "timer"); err != nil {
			// Not every tick: each try may drop a ready clone or move another warm sandbox to local.
			i.wakeBackoff = min(max(2*i.wakeBackoff, wakeBackoffMin), wakeBackoffMax)
			i.wakeRetry = now.Add(i.wakeBackoff)
			log.Printf("sandbox %s: timer wake: %v (next try in %s)", s.id, err, i.wakeBackoff)
		} else {
			i.wakeRetry, i.wakeBackoff = time.Time{}, 0
		}
	}
	i.lastCall = now
}

// unlockedIO runs io with the sandbox's lock released under a slow operation of kind (sandboxlock.go) and takes the
// lock back before it returns or panics: its caller holds s.mu before and after, as for any step of the sandbox.
func unlockedIO(s *sandbox, kind string, io func() error) error {
	op := s.mu.beginOp(kind)
	defer func() {
		s.mu.endOp(op)
		s.mu.finishOp(op)
	}()
	return io()
}
