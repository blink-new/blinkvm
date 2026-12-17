package sbx

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// memOf(1000) is 1026 MiB: 1000 of guest memory and 26 of the VMM's. A cap of 3078 holds three running sandboxes.
func heldHarness(t *testing.T, o Options) *idleHarness {
	o.Idle, o.LocalAfter = 30*time.Second, time.Hour
	o.Sizes = map[string]Size{"t2": {VCPUs: 2, MemMiB: 1000}}
	o.Max = 10
	if o.MemCapMiB == 0 {
		o.MemCapMiB = 3078
	}
	return newIdleHarness(t, t.TempDir(), o)
}

func (h *idleHarness) committed() int {
	h.m.mu.Lock()
	defer h.m.mu.Unlock()
	return h.m.memUsed
}

// warmHolding makes a new sandbox warm holding held MiB; stuck keeps it from going local (so the guard cannot move it).
func (h *idleHarness) warmHolding(held int64, stuck bool) (string, *idleClone) {
	h.t.Helper()
	id, c := h.create()
	c.sid = id
	c.held.Store(held)
	c.noLocal.Store(stuck)
	h.warmUp(id, c)
	return id, c
}

// Issue 431: N warm sandboxes holding X each leave room for creates up to the cap computed from what they hold.
func TestWarmSandboxesCountWhatTheyHold(t *testing.T) {
	h := heldHarness(t, Options{})
	h.warmHolding(100, true)
	h.warmHolding(100, true)
	if got := h.committed(); got != 2*126 {
		t.Fatalf("two warm sandboxes holding 100 MiB count %d MiB, want %d", got, 2*126)
	}
	// 3078 - 252 leaves room for two more running ones (2 x 1026), not three.
	for i := 0; i < 2; i++ {
		if _, err := h.m.Create(context.Background(), me, "t2", false); err != nil {
			t.Fatalf("create %d beside two warm sandboxes: %v", i+3, err)
		}
	}
	if _, err := h.m.Create(context.Background(), me, "t2", false); !errors.Is(err, ErrHostFull) {
		t.Fatalf("a fifth sandbox: %v", err)
	}
	if r := h.m.Memory(); r.PausedMiB != 252 || r.ActiveMiB != 2052 || r.CommittedMiB != 2304 {
		t.Fatalf("memory report: %+v", r)
	}
}

// A sandbox that holds more after its pause than expected (nothing reclaimed) counts what it holds, at most its size.
func TestAPausedSandboxCountsWhatItHoldsAtMostItsSize(t *testing.T) {
	h := heldHarness(t, Options{})
	h.warmHolding(900, true)
	if got := h.committed(); got != 926 {
		t.Fatalf("holding 900 MiB counts %d, want 926", got)
	}
	h.warmHolding(5000, true)
	if got := h.committed(); got != 926+1026 {
		t.Fatalf("holding more than its size counts %d, want %d", got, 926+1026)
	}
}

// A storm of resumes never passes the cap, kills nothing, and those refused stay warm and resume later.
func TestAResumeStormNeverPassesTheCap(t *testing.T) {
	h := heldHarness(t, Options{ResumeWait: 300 * time.Millisecond})
	var warm []string
	for i := 0; i < 3; i++ {
		id, _ := h.warmHolding(100, true)
		warm = append(warm, id)
	}
	var running []string
	for i := 0; i < 2; i++ { // 378 + 2052 = 2430: no resume of 900 more fits
		c, err := h.m.Create(context.Background(), me, "t2", false)
		if err != nil {
			t.Fatal(err)
		}
		running = append(running, c.ID)
	}
	var peak atomic.Int64
	stop := make(chan struct{})
	var sampler sync.WaitGroup
	sampler.Add(1)
	go func() {
		defer sampler.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			if c := int64(h.committed()); c > peak.Load() {
				peak.Store(c)
			}
			time.Sleep(time.Millisecond)
		}
	}()
	resume := func() (admitted, refused int) {
		var wg sync.WaitGroup
		var a, r atomic.Int64
		for _, id := range warm {
			wg.Add(1)
			go func(id string) {
				defer wg.Done()
				done, _, err := h.m.Use(context.Background(), me, id)
				switch {
				case err == nil:
					done()
					a.Add(1)
				case errors.Is(err, ErrHostFull):
					r.Add(1)
				default:
					t.Errorf("resume %s: %v", id, err)
				}
			}(id)
		}
		wg.Wait()
		return int(a.Load()), int(r.Load())
	}
	if a, r := resume(); a != 0 || r != 3 {
		t.Fatalf("with no room: %d admitted, %d refused", a, r)
	}
	for _, id := range warm {
		if got := h.state(id); got != StateWarm {
			t.Fatalf("a refused resume left %s %s", id, got)
		}
	}
	// One running sandbox ends while the resumes wait: exactly one fits (2430 - 1026 + 900 = 2304; a second would
	// need 3204).
	go func() {
		time.Sleep(100 * time.Millisecond)
		if err := h.m.Destroy(me, running[0]); err != nil {
			t.Error(err)
		}
	}()
	if a, r := resume(); a != 1 || r != 2 {
		t.Fatalf("after one ended: %d admitted, %d refused", a, r)
	}
	if err := h.m.Destroy(me, running[1]); err != nil {
		t.Fatal(err)
	}
	if a, r := resume(); a != 3 || r != 0 { // the one already running answers at once
		t.Fatalf("after both ended: %d admitted, %d refused", a, r)
	}
	for _, id := range warm {
		if got := h.state(id); got != StateActive {
			t.Fatalf("%s is %s after its resume", id, got)
		}
	}
	if got := h.committed(); got != 3*1026 {
		t.Fatalf("three running sandboxes count %d", got)
	}
	close(stop)
	sampler.Wait()
	if p := peak.Load(); p > 3078 {
		t.Fatalf("committed reached %d MiB, over the cap", p)
	}
	if k := h.m.Memory().Kills; k != 0 {
		t.Fatalf("%d kills", k)
	}
	if r := h.m.Memory(); r.ResumesRefused != 5 || r.ResumeWaits == 0 {
		t.Fatalf("memory report: %+v", r)
	}
}

// Pause, resume and pause again, many times, beside concurrent creates, deletes and the refill: the counter comes back
// exact, and never passes the cap.
func TestPauseResumeCyclesLeaveTheCounterExact(t *testing.T) {
	h := heldHarness(t, Options{MemCapMiB: 8 * 1026, Ready: map[string]int{"t2": 1}, ResumeWait: time.Second})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.m.Run(ctx)
	ids := []string{}
	clones := []*idleClone{}
	for i := 0; i < 3; i++ {
		id, c := h.warmHolding(int64(50+100*i), false)
		ids, clones = append(ids, id), append(clones, c)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { // creates and deletes beside the cycles
		defer wg.Done()
		for i := 0; i < 20; i++ {
			c, err := h.m.Create(context.Background(), me, "t2", false)
			if err == nil {
				_ = h.m.Destroy(me, c.ID)
			}
		}
	}()
	for round := 0; round < 10; round++ {
		for i, id := range ids {
			done, _, err := h.m.Use(context.Background(), me, id)
			if err != nil {
				t.Fatalf("round %d resume %d: %v", round, i, err)
			}
			done()
			h.idle(clones[i], nil)
		}
		h.advance(31 * time.Second)
		h.step()
		if c := h.committed(); c > 8*1026 {
			t.Fatalf("committed %d over the cap", c)
		}
	}
	wg.Wait()
	for _, id := range ids {
		if err := h.m.Destroy(me, id); err != nil {
			t.Fatal(err)
		}
	}
	// What is left is the ready clones and any being made: each at its full size.
	waitFor(t, func() bool {
		h.m.mu.Lock()
		defer h.m.mu.Unlock()
		n := len(h.m.ready["t2"]) + h.m.filling["t2"]
		return h.m.memUsed == n*1026 && h.m.count == n && h.m.waitNeed == 0
	})
}

// A warm sandbox that goes local uncounts exactly what it counted: its held memory, not its full size.
func TestAWarmSandboxGoingLocalUncountsWhatItHeld(t *testing.T) {
	var low atomic.Bool
	h := heldHarness(t, Options{MemoryLow: low.Load})
	id, _ := h.warmHolding(100, false)
	running, err := h.m.Create(context.Background(), me, "t2", false)
	if err != nil {
		t.Fatal(err)
	}
	if got := h.committed(); got != 126+1026 {
		t.Fatalf("before: %d", got)
	}
	low.Store(true)
	h.step()
	if h.state(id) != StateLocal {
		t.Fatalf("under pressure: %s", h.state(id))
	}
	if got := h.committed(); got != 1026 {
		t.Fatalf("after the warm one went local: %d, want 1026 (the running one)", got)
	}
	if err := h.m.Destroy(me, running.ID); err != nil {
		t.Fatal(err)
	}
	if got := h.committed(); got != 0 {
		t.Fatalf("with nothing in memory: %d", got)
	}
}

// The split rule: a paused clone of a golden image counts what it holds alone, and the image is counted once for the
// host (its allocated size) while any paused clone maps it.
func TestAGoldenImageIsCountedOnceForItsPausedClones(t *testing.T) {
	h := heldHarness(t, Options{})
	h.m.imageSize = func(string) int { return 200 }
	mk := func() (string, *idleClone) {
		id, c := h.create()
		c.sid = id
		c.mu2.Lock()
		c.shared = "/golden/t2/mem"
		c.mu2.Unlock()
		c.held.Store(100)
		c.noLocal.Store(true)
		h.warmUp(id, c)
		return id, c
	}
	a, _ := mk()
	b, _ := mk()
	if got := h.committed(); got != 2*126+200 {
		t.Fatalf("two paused clones of one image count %d, want %d", got, 2*126+200)
	}
	done, _, err := h.m.Use(context.Background(), me, a)
	if err != nil {
		t.Fatal(err)
	}
	done()
	if got := h.committed(); got != 1026+126+200 {
		t.Fatalf("one resumed: %d, want %d", got, 1026+126+200)
	}
	if err := h.m.Destroy(me, b); err != nil {
		t.Fatal(err)
	}
	if got := h.committed(); got != 1026 {
		t.Fatalf("the image's last paused clone ended: %d, want 1026", got)
	}
}

// A figure that cannot be read counts the VM at its full size; so does an image whose size cannot be read, or one
// that would count more than the clone frees.
func TestAnUnreadFigureCountsTheFullSize(t *testing.T) {
	h := heldHarness(t, Options{})
	h.warmHolding(0, true) // HeldMiB says not ok
	if got := h.committed(); got != 1026 {
		t.Fatalf("an unread figure counts %d", got)
	}
	h.m.imageSize = func(string) int { return -1 }
	id, c := h.create()
	c.sid = id
	c.mu2.Lock()
	c.shared = "/golden/t2/mem"
	c.mu2.Unlock()
	c.held.Store(100)
	c.noLocal.Store(true)
	h.warmUp(id, c)
	if got := h.committed(); got != 2*1026 {
		t.Fatalf("an unread image size counts %d, want both at full size", got)
	}
}

// A sandbox that goes local and comes back maps its own checkpoint: its file pages count for it, and it no longer
// holds the golden image.
func TestASandboxBackFromLocalCountsItsOwnFilePages(t *testing.T) {
	var low atomic.Bool
	h := heldHarness(t, Options{MemoryLow: low.Load})
	h.m.imageSize = func(string) int { return 200 }
	id, c := h.create()
	c.sid = id
	c.mu2.Lock()
	c.shared = "/golden/t2/mem"
	c.mu2.Unlock()
	c.held.Store(100)
	h.warmUp(id, c)
	if got := h.committed(); got != 126+200 {
		t.Fatalf("paused clone of the image: %d", got)
	}
	low.Store(true)
	h.step()
	low.Store(false)
	if h.state(id) != StateLocal || h.committed() != 0 {
		t.Fatalf("local: %s, %d MiB counted", h.state(id), h.committed())
	}
	done, woke, err := h.m.Use(context.Background(), me, id)
	if err != nil || woke.From != StateLocal {
		t.Fatalf("wake: %v %+v", err, woke)
	}
	done()
	c.held.Store(300) // its own checkpoint's pages now count
	h.idle(c, nil)
	h.now = h.now.Add(31 * time.Second)
	h.step()
	if h.state(id) != StateWarm {
		t.Fatalf("expected warm: %s", h.state(id))
	}
	if got := h.committed(); got != 326 {
		t.Fatalf("back from local and paused: %d, want 326 (its own pages, no image)", got)
	}
}

// Review of #433, finding 2: a resume that could not fit even with every warm sandbox moved to local moves none of
// them, and is refused within its wait.
func TestAResumeThatCanNeverFitMovesNothing(t *testing.T) {
	h := heldHarness(t, Options{MemCapMiB: 3000, ResumeWait: 200 * time.Millisecond})
	sid, _ := h.warmHolding(100, true)
	var others []string
	for i := 0; i < 4; i++ {
		id, _ := h.warmHolding(140, false)
		others = append(others, id)
	}
	for i := 0; i < 2; i++ {
		if _, err := h.m.Create(context.Background(), me, "t2", false); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now()
	_, _, err := h.m.Use(context.Background(), me, sid)
	took := time.Since(start)
	local := 0
	for _, id := range others {
		if h.state(id) == StateLocal {
			local++
		}
	}
	if !errors.Is(err, ErrHostFull) || local > 0 || took > time.Second {
		t.Fatalf("err=%v, %d sandboxes moved to local for a resume that could never fit, after %s", err, local, took)
	}
}

// Review of #433, finding 1: a timer resume on the idle loop never waits for memory, and backs off after a refusal.
func TestATimerResumeNeverHoldsTheIdleLoop(t *testing.T) {
	h := heldHarness(t, Options{MemCapMiB: 3000, ResumeWait: 2 * time.Second})
	id, c := h.create()
	c.sid = id
	c.held.Store(100)
	c.noLocal.Store(true)
	timer := h.now.Add(10 * time.Minute)
	h.idle(c, &timer)
	h.now = h.now.Add(31 * time.Second)
	h.step()
	for i := 0; i < 2; i++ {
		if _, err := h.m.Create(context.Background(), me, "t2", false); err != nil {
			t.Fatal(err)
		}
	}
	h.now = timer
	start := time.Now()
	h.step()
	if took := time.Since(start); took > time.Second {
		t.Fatalf("the idle loop was held %s by one timer resume", took)
	}
	refused := h.m.Memory().ResumesRefused
	for i := 0; i < 8; i++ { // two seconds of ticks: the backoff (5 s) holds the next try
		h.now = h.now.Add(250 * time.Millisecond)
		h.step()
	}
	if r := h.m.Memory().ResumesRefused; r != refused {
		t.Fatalf("a refused timer resume was tried again %d times within its backoff", r-refused)
	}
	if h.state(id) != StateWarm {
		t.Fatalf("after refused timer resumes: %s", h.state(id))
	}
}

// Review of #433, finding 3: a resume through the API, and one through a renewed lease, are admissions too.
func TestAnAPIResumeIsAnAdmission(t *testing.T) {
	h := heldHarness(t, Options{ResumeWait: 100 * time.Millisecond})
	c, err := h.m.Create(context.Background(), me, "t2", false)
	if err != nil {
		t.Fatal(err)
	}
	h.rt.mu.Lock()
	clone := h.rt.clones[len(h.rt.clones)-1]
	h.rt.mu.Unlock()
	clone.held.Store(100)
	if err := h.m.Pause(context.Background(), me, c.ID); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ { // 126 + 2052: the resume needs 900 of the 900 left, so 100 more takes the room
		if _, err := h.m.Create(context.Background(), me, "t2", false); err != nil {
			t.Fatal(err)
		}
	}
	h.m.mu.Lock()
	h.m.memUsed += 100 // a little less room than the resume needs
	h.m.mu.Unlock()
	if err := h.m.Resume(context.Background(), me, c.ID); !errors.Is(err, ErrHostFull) {
		t.Fatalf("an API resume onto a full host: %v", err)
	}
	if got := h.committed(); got > 3078+100 {
		t.Fatalf("committed %d", got)
	}
	h.m.mu.Lock()
	h.m.memUsed -= 100
	h.m.mu.Unlock()
	if err := h.m.Resume(context.Background(), me, c.ID); err != nil {
		t.Fatalf("with room: %v", err)
	}
	if got := h.committed(); got != 3*1026 {
		t.Fatalf("after the resume: %d", got)
	}
}

func TestALeaseResumeIsAnAdmission(t *testing.T) {
	h := heldHarness(t, Options{ResumeWait: 100 * time.Millisecond})
	h.m.EnableLeases()
	c, err := h.m.Create(context.Background(), me, "t2", false)
	if err != nil {
		t.Fatal(err)
	}
	h.rt.mu.Lock()
	clone := h.rt.clones[len(h.rt.clones)-1]
	h.rt.mu.Unlock()
	clone.held.Store(100)
	h.m.Leases(h.now.Add(time.Minute), map[string]int{c.ID: 1})
	h.now = h.now.Add(2 * time.Minute)
	h.m.sweep(context.Background())
	if got := h.committed(); got != 126 {
		t.Fatalf("lease-paused: %d", got)
	}
	var others []string
	for i := 0; i < 2; i++ {
		o, err := h.m.Create(context.Background(), me, "t2", false)
		if err != nil {
			t.Fatal(err)
		}
		others = append(others, o.ID)
	}
	h.m.mu.Lock()
	h.m.memUsed += 100
	h.m.mu.Unlock()
	h.m.Leases(h.now.Add(time.Hour), map[string]int{c.ID: 1, others[0]: 1, others[1]: 1})
	if _, _, err := h.m.Use(context.Background(), me, c.ID); !errors.Is(err, ErrHostFull) {
		t.Fatalf("a lease resume onto a full host: %v", err)
	}
	h.m.mu.Lock()
	h.m.memUsed -= 100
	h.m.mu.Unlock()
	done, _, err := h.m.Use(context.Background(), me, c.ID)
	if err != nil {
		t.Fatalf("with room: %v", err)
	}
	done()
	if got := h.committed(); got != 3*1026 {
		t.Fatalf("after the resume: %d", got)
	}
}

// Review of #433, finding 4: the lease sweep, the vCPU-limit check and lease renewals never wait on a sandbox whose
// resume is waiting for memory.
func TestBackgroundWorkSkipsASandboxWaitingForMemory(t *testing.T) {
	h := heldHarness(t, Options{ResumeWait: 3 * time.Second, VMVCPULimit: 64})
	h.m.EnableLeases()
	sid, _ := h.warmHolding(100, true)
	h.m.Leases(h.now.Add(time.Hour), map[string]int{sid: 1})
	for i := 0; i < 2; i++ {
		if _, err := h.m.Create(context.Background(), me, "t2", false); err != nil {
			t.Fatal(err)
		}
	}
	h.m.mu.Lock()
	h.m.memUsed += 100
	h.m.mu.Unlock()
	go func() { _, _, _ = h.m.Use(context.Background(), me, sid) }()
	waitFor(t, func() bool {
		h.m.mu.Lock()
		defer h.m.mu.Unlock()
		return h.m.waitNeed > 0
	})
	start := time.Now()
	h.m.sweep(context.Background())
	_ = h.m.nearVMLimit()
	h.m.Leases(h.now.Add(2*time.Hour), map[string]int{sid: 2})
	if took := time.Since(start); took > time.Second {
		t.Fatalf("background work waited %s on a sandbox waiting for memory", took)
	}
}

// The architect's review of #433, item 1: a golden image is uncounted by what it was counted at, even when its file
// changed or went away in between.
func TestAnImageIsUncountedByWhatItWasCountedAt(t *testing.T) {
	for _, later := range []int{-1, 500} {
		h := heldHarness(t, Options{})
		sizes := []int{300, later}
		var mu sync.Mutex
		h.m.imageSize = func(string) int {
			mu.Lock()
			defer mu.Unlock()
			n := sizes[0]
			if len(sizes) > 1 {
				sizes = sizes[1:]
			}
			return n
		}
		start := h.committed()
		id, c := h.create()
		c.sid = id
		c.mu2.Lock()
		c.shared = "/golden/t2/mem"
		c.mu2.Unlock()
		c.held.Store(100)
		c.noLocal.Store(true)
		h.warmUp(id, c)
		if got := h.committed(); got != start+126+300 {
			t.Fatalf("paused clone of a 300 MiB image: %d", got)
		}
		if err := h.m.Destroy(me, id); err != nil {
			t.Fatal(err)
		}
		if got := h.committed(); got != start {
			t.Fatalf("image read as %d at the release: committed %d, want %d", later, got, start)
		}
	}
}

// Item 2: the head of the queue makes room for itself alone; the resumes behind it do not stop it.
func TestTheHeadOfTheQueueMakesRoomForItselfAlone(t *testing.T) {
	h := heldHarness(t, Options{MemCapMiB: 3000, ResumeWait: 2 * time.Second})
	a, _ := h.warmHolding(100, true)
	b, _ := h.warmHolding(100, true)
	var movable []string
	for i := 0; i < 2; i++ {
		id, _ := h.warmHolding(400, false)
		movable = append(movable, id)
	}
	if _, err := h.m.Create(context.Background(), me, "t2", false); err != nil {
		t.Fatal(err)
	}
	// 252 + 852 + 1026 = 2130: moving one 426 MiB sandbox makes room for one resume of 900, not two.
	h.m.mu.Lock()
	h.m.memUsed += 2000 // no room at all until both resumes wait
	h.m.mu.Unlock()
	errs := make(chan error, 2)
	go func() { _, _, err := h.m.Use(context.Background(), me, a); errs <- err }()
	waitFor(t, func() bool { h.m.mu.Lock(); defer h.m.mu.Unlock(); return h.m.waitNeed == 900 })
	go func() { _, _, err := h.m.Use(context.Background(), me, b); errs <- err }()
	waitFor(t, func() bool { h.m.mu.Lock(); defer h.m.mu.Unlock(); return h.m.waitNeed == 1800 })
	h.m.mu.Lock()
	h.m.memUsed -= 2000
	h.m.freedLocked()
	h.m.mu.Unlock()
	admitted := 0
	for i := 0; i < 2; i++ {
		if err := <-errs; err == nil {
			admitted++
		} else if !errors.Is(err, ErrHostFull) {
			t.Fatal(err)
		}
	}
	if admitted == 0 {
		t.Fatal("both resumes were refused, though moving one sandbox makes room for the first")
	}
	if got := h.committed(); got > 3000 {
		t.Fatalf("committed %d over the cap", got)
	}
}

// Should-fix: a refused timer resume tries again as soon as memory is freed, not when its backoff runs out.
func TestARefusedTimerResumeTriesAgainWhenMemoryFrees(t *testing.T) {
	h := heldHarness(t, Options{MemCapMiB: 3000})
	id, c := h.create()
	c.sid = id
	c.held.Store(100)
	c.noLocal.Store(true)
	timer := h.now.Add(10 * time.Minute)
	h.idle(c, &timer)
	h.now = h.now.Add(31 * time.Second)
	h.step()
	var running []string
	for i := 0; i < 2; i++ {
		r, err := h.m.Create(context.Background(), me, "t2", false)
		if err != nil {
			t.Fatal(err)
		}
		running = append(running, r.ID)
	}
	h.now = timer
	h.step()
	if h.state(id) != StateWarm {
		t.Fatalf("with no room: %s", h.state(id))
	}
	if err := h.m.Destroy(me, running[0]); err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(250 * time.Millisecond) // well inside the 5 s backoff
	h.step()
	if h.state(id) != StateActive {
		t.Fatalf("a timer resume waited out its backoff on a host with room: %s", h.state(id))
	}
}

// Issue 575: a resume that needs the memory of many warm sandboxes is admitted although each move to local takes a
// while: the guard moves several at once, and the resume waits on past its limit while the moves keep freeing room.
// Here 8 warm sandboxes holding 120 MiB each must go for one resume of 900 MiB, each move takes 150 ms, and the wait's
// limit is 400 ms: one at a time that is 1.2 s, refused.
func TestAResumeWaitsWhileTheGuardIsStillMakingItsRoom(t *testing.T) {
	h := heldHarness(t, Options{MemCapMiB: 8*146 + 2*1026 + 126 + 10, ResumeWait: 400 * time.Millisecond})
	target, tc := h.warmHolding(100, true) // stuck: never moved for the others
	for i := 0; i < 8; i++ {
		h.warmHolding(120, false)
	}
	for i := 0; i < 2; i++ {
		if _, err := h.m.Create(context.Background(), me, "t2", false); err != nil {
			t.Fatal(err)
		}
	}
	h.rt.moveDelay.Store(int64(150 * time.Millisecond))
	tc.noLocal.Store(false)
	t0 := time.Now()
	done, _, err := h.m.Use(context.Background(), me, target)
	took := time.Since(t0)
	if err != nil {
		t.Fatalf("the resume after %s: %v (%+v)", took, err, h.m.Memory())
	}
	done()
	if r := h.m.Memory(); r.ResumesRefused != 0 || r.ResumeWaits != 1 {
		t.Fatalf("the report: %+v", r)
	}
	// Four at once: two rounds of 150 ms, not eight in a row (1.2 s).
	if took > 900*time.Millisecond {
		t.Fatalf("admitted after %s: the moves ran one at a time", took)
	}
}

// Issue 575: the wait goes on past its limit while the guard keeps freeing room for it, and is refused only once
// nothing more frees: here each round of moves takes 500 ms, so the first ends past the 400 ms limit and only an
// extended wait starts the second.
func TestAResumeWaitIsExtendedWhileMovesKeepFreeingRoom(t *testing.T) {
	h := heldHarness(t, Options{MemCapMiB: 8*146 + 2*1026 + 126 + 10, ResumeWait: 400 * time.Millisecond})
	target, tc := h.warmHolding(100, true)
	for i := 0; i < 8; i++ {
		h.warmHolding(120, false)
	}
	for i := 0; i < 2; i++ {
		if _, err := h.m.Create(context.Background(), me, "t2", false); err != nil {
			t.Fatal(err)
		}
	}
	h.rt.moveDelay.Store(int64(500 * time.Millisecond))
	tc.noLocal.Store(false)
	t0 := time.Now()
	done, _, err := h.m.Use(context.Background(), me, target)
	if err != nil {
		t.Fatalf("the resume after %s: %v", time.Since(t0), err)
	}
	done()
	if took := time.Since(t0); took < 400*time.Millisecond {
		t.Fatalf("admitted after %s: the moves did not outlast the limit, so nothing was extended", took)
	}
}

// Regression test for PR 604 P1: when deadline.C fires while admit is blocked in select and extend() resets the timer,
// admit must loop back and keep waiting instead of falling through to ErrHostFull.
func TestAResumeContinuesWaitingWhenDeadlineExtendsInSelect(t *testing.T) {
	h := heldHarness(t, Options{MemCapMiB: 4000, ResumeWait: 120 * time.Millisecond})
	h.m.resumeProgress = 350 * time.Millisecond
	h.m.resumeWaitLimit = 2 * time.Second
	target, _ := h.warmHolding(100, true) // 126 MiB counted, 900 MiB credit
	h.warmHolding(100, true)              // 126 MiB counted
	drop, _ := h.warmHolding(100, true)   // 126 MiB counted; destroyed to record real memory progress
	h.warmHolding(450, false)             // 476 MiB counted; held mid-move by relieveOne
	if _, err := h.m.Create(context.Background(), me, "t2", false); err != nil {
		t.Fatal(err)
	}
	h.m.mu.Lock()
	h.m.o.MemCapMiB = 2178 // after drop (1754), moving the 476 MiB sandbox makes 900 MiB fit exactly
	h.m.mu.Unlock()

	h.rt.stall = make(chan struct{})
	reliefDone := make(chan bool, 1)
	go func() { reliefDone <- h.m.relieveOne(context.Background(), nil) }()
	waitFor(t, func() bool { return h.rt.stalled.Load() == 1 })

	t0 := time.Now()
	errCh := make(chan error, 1)
	go func() {
		done, _, err := h.m.Use(context.Background(), me, target)
		if err == nil {
			done()
		}
		errCh <- err
	}()
	waitFor(t, func() bool {
		h.m.mu.Lock()
		defer h.m.mu.Unlock()
		return h.m.waitNeed == 900
	})
	time.Sleep(40 * time.Millisecond)
	if err := h.m.Destroy(me, drop); err != nil {
		t.Fatal(err)
	}
	time.Sleep(140 * time.Millisecond) // past ResumeWait (120 ms), still inside drop + resumeProgress (~390 ms)
	close(h.rt.stall)

	if err := <-errCh; err != nil {
		t.Fatalf("resume returned %v after %s, want admission across select deadline extension", err, time.Since(t0))
	}
	if took := time.Since(t0); took < 120*time.Millisecond {
		t.Fatalf("admitted after %s before deadline.C fired", took)
	}
	if !<-reliefDone {
		t.Fatal("relieveOne returned false")
	}
	h.m.mu.Lock()
	moving := h.m.memMoving
	h.m.mu.Unlock()
	if moving != 0 {
		t.Fatalf("memMoving = %d after relief finished, want 0", moving)
	}
}

// Regression test for PR 604 P1: movable excludes sandboxes in localRetry backoff and relieveFor advances across
// failing batches until a candidate succeeds (both short > 0 and short == 0).
func TestRelieveForSkipsBackoffAndAdvancesPastFailingBatch(t *testing.T) {
	t.Run("short_positive", func(t *testing.T) {
		h := heldHarness(t, Options{MemCapMiB: 4000, Max: 8})
		ids := make([]string, 6)
		clones := make([]*idleClone, 6)
		for i := range ids {
			h.advance(time.Second)
			ids[i], clones[i] = h.warmHolding(100, false)
		}
		s0, err := h.m.get(me, ids[0])
		if err != nil {
			t.Fatal(err)
		}
		s0.mu.Lock()
		s0.idle.localRetry = h.now.Add(time.Minute)
		s0.mu.Unlock()
		if got, want := h.m.movableMiB(nil), 5*126; got != want {
			t.Fatalf("movableMiB with one sandbox in backoff = %d, want %d", got, want)
		}
		if got, want := h.m.Memory().WarmMiB, 5*126; got != want {
			t.Fatalf("Memory.WarmMiB with one sandbox in backoff = %d, want %d", got, want)
		}
		for i := 1; i <= 4; i++ {
			clones[i].failLocal.Store(true)
		}
		if !h.m.relieveFor(context.Background(), nil, 4*126) {
			t.Fatal("relieveFor returned false instead of advancing past the failing first batch")
		}
		if got := clones[0].tries.Load(); got != 0 {
			t.Fatalf("backoff sandbox was tried %d times, want 0", got)
		}
		for i := 1; i <= 4; i++ {
			if got := clones[i].tries.Load(); got != 1 {
				t.Fatalf("failing sandbox %d tried %d times, want 1", i, got)
			}
		}
		if got := h.state(ids[5]); got != StateLocal {
			t.Fatalf("sandbox 5 state = %s, want local", got)
		}
		if got := h.m.movableMiB(nil); got != 0 {
			t.Fatalf("movableMiB after failures entered backoff = %d, want 0", got)
		}
		h.m.mu.Lock()
		moving := h.m.memMoving
		h.m.mu.Unlock()
		if moving != 0 {
			t.Fatalf("memMoving = %d after batch failures, want 0", moving)
		}
	})

	t.Run("short_zero", func(t *testing.T) {
		h := heldHarness(t, Options{MemCapMiB: 4000, Max: 6})
		ids := make([]string, 3)
		clones := make([]*idleClone, 3)
		for i := range ids {
			h.advance(time.Second)
			ids[i], clones[i] = h.warmHolding(100, false)
		}
		s0, err := h.m.get(me, ids[0])
		if err != nil {
			t.Fatal(err)
		}
		s0.mu.Lock()
		s0.idle.localRetry = h.now.Add(time.Minute)
		s0.mu.Unlock()
		clones[1].failLocal.Store(true)
		if !h.m.relieveFor(context.Background(), nil, 0) {
			t.Fatal("relieveFor(short=0) returned false instead of advancing to the next candidate")
		}
		if got := clones[0].tries.Load(); got != 0 {
			t.Fatalf("backoff sandbox was tried %d times, want 0", got)
		}
		if got := clones[1].tries.Load(); got != 1 {
			t.Fatalf("failing sandbox was tried %d times, want 1", got)
		}
		if got := h.state(ids[2]); got != StateLocal {
			t.Fatalf("sandbox 2 state = %s, want local", got)
		}
	})

	t.Run("canceled_context", func(t *testing.T) {
		h := heldHarness(t, Options{MemCapMiB: 4000, Max: 4})
		_, c := h.warmHolding(100, false)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if h.m.relieveFor(ctx, nil, 126) {
			t.Fatal("relieveFor returned true with a canceled context")
		}
		if got := c.tries.Load(); got != 0 {
			t.Fatalf("sandbox tried %d times with canceled context, want 0", got)
		}
	})
}

// Regression test for PR 604 P2: resume wait extensions require an actual drop in memUsed since start (ignoring queue
// wakeups from leaveQueueLocked), clamp strictly to min(lastFreed+resumeProgress, start+resumeWaitLimit), and remain
// visible to queued non-head resumes.
func TestResumeWaitExtensionRequiresMemoryDropAndClampsDeadlines(t *testing.T) {
	t.Run("zero_progress_short_resume_wait", func(t *testing.T) {
		h := heldHarness(t, Options{MemCapMiB: 4000, ResumeWait: 100 * time.Millisecond})
		target, _ := h.warmHolding(100, true)
		second, _ := h.warmHolding(100, true)
		h.warmHolding(200, true)
		h.warmHolding(500, false)
		if _, err := h.m.Create(context.Background(), me, "t2", false); err != nil {
			t.Fatal(err)
		}
		h.m.mu.Lock()
		h.m.o.MemCapMiB = 2406 // roomPossible is true while the 526 MiB move is stalled (2030-526+900 = 2404)
		h.m.mu.Unlock()

		h.rt.stall = make(chan struct{})
		reliefDone := make(chan bool, 1)
		go func() { reliefDone <- h.m.relieveOne(context.Background(), nil) }()
		waitFor(t, func() bool { return h.rt.stalled.Load() == 1 })
		defer func() {
			close(h.rt.stall)
			<-reliefDone
		}()

		t0 := time.Now()
		err1 := make(chan error, 1)
		go func() {
			_, _, err := h.m.Use(context.Background(), me, target)
			err1 <- err
		}()
		waitFor(t, func() bool { h.m.mu.Lock(); defer h.m.mu.Unlock(); return h.m.waitNeed == 900 })

		ctx2, cancel2 := context.WithCancel(context.Background())
		err2 := make(chan error, 1)
		go func() {
			_, _, err := h.m.Use(ctx2, me, second)
			err2 <- err
		}()
		waitFor(t, func() bool { h.m.mu.Lock(); defer h.m.mu.Unlock(); return h.m.waitNeed == 1800 })
		time.Sleep(30 * time.Millisecond)
		cancel2() // calls leaveQueueLocked -> freedLocked without dropping memUsed
		<-err2

		err := <-err1
		took := time.Since(t0)
		if !errors.Is(err, ErrHostFull) {
			t.Fatalf("resume returned %v, want ErrHostFull", err)
		}
		if took > 600*time.Millisecond {
			t.Fatalf("resume waited %s with zero freed memory (ResumeWait 100 ms)", took)
		}
	})

	t.Run("clamped_to_last_freed_plus_progress", func(t *testing.T) {
		h := heldHarness(t, Options{MemCapMiB: 4000, ResumeWait: 300 * time.Millisecond})
		h.m.resumeProgress = 250 * time.Millisecond
		h.m.resumeWaitLimit = 2 * time.Second
		target, _ := h.warmHolding(100, true)
		drop, _ := h.warmHolding(100, true)
		h.warmHolding(500, false)
		if _, err := h.m.Create(context.Background(), me, "t2", false); err != nil {
			t.Fatal(err)
		}
		h.m.mu.Lock()
		h.m.o.MemCapMiB = 2054 // after drop (1678), 1678-526+900 = 2052 <= 2054
		h.m.mu.Unlock()

		h.rt.stall = make(chan struct{})
		reliefDone := make(chan bool, 1)
		go func() { reliefDone <- h.m.relieveOne(context.Background(), nil) }()
		waitFor(t, func() bool { return h.rt.stalled.Load() == 1 })
		defer func() {
			close(h.rt.stall)
			<-reliefDone
		}()

		t0 := time.Now()
		errCh := make(chan error, 1)
		go func() {
			_, _, err := h.m.Use(context.Background(), me, target)
			errCh <- err
		}()
		waitFor(t, func() bool { h.m.mu.Lock(); defer h.m.mu.Unlock(); return h.m.waitNeed == 900 })
		time.Sleep(100 * time.Millisecond)
		dropAt := time.Now()
		if err := h.m.Destroy(me, drop); err != nil {
			t.Fatal(err)
		}
		err := <-errCh
		took := time.Since(t0)
		sinceDrop := time.Since(dropAt)
		if !errors.Is(err, ErrHostFull) {
			t.Fatalf("resume returned %v, want ErrHostFull", err)
		}
		// Clamped deadline is dropAt + 250 ms (~350 ms total), not ResumeWait (300 ms) + 250 ms (dropAt + 450 ms).
		if took < 300*time.Millisecond || sinceDrop > 380*time.Millisecond {
			t.Fatalf("resume timed out after %s (%s after drop), want total >= 300ms and <= 380ms after drop", took, sinceDrop)
		}
	})

	t.Run("clamped_to_start_plus_wait_limit", func(t *testing.T) {
		h := heldHarness(t, Options{MemCapMiB: 4000, ResumeWait: 120 * time.Millisecond})
		h.m.resumeProgress = 400 * time.Millisecond
		h.m.resumeWaitLimit = 260 * time.Millisecond
		target, _ := h.warmHolding(100, true)
		drop1, _ := h.warmHolding(100, true)
		drop2, _ := h.warmHolding(100, true)
		h.warmHolding(500, false)
		if _, err := h.m.Create(context.Background(), me, "t2", false); err != nil {
			t.Fatal(err)
		}
		h.m.mu.Lock()
		h.m.o.MemCapMiB = 2180 // after drop1 (1804), 1804-526+900 = 2178 <= 2180
		h.m.mu.Unlock()

		h.rt.stall = make(chan struct{})
		reliefDone := make(chan bool, 1)
		go func() { reliefDone <- h.m.relieveOne(context.Background(), nil) }()
		waitFor(t, func() bool { return h.rt.stalled.Load() == 1 })
		defer func() {
			close(h.rt.stall)
			<-reliefDone
		}()

		t0 := time.Now()
		errCh := make(chan error, 1)
		go func() {
			_, _, err := h.m.Use(context.Background(), me, target)
			errCh <- err
		}()
		waitFor(t, func() bool { h.m.mu.Lock(); defer h.m.mu.Unlock(); return h.m.waitNeed == 900 })
		time.Sleep(70 * time.Millisecond)
		if err := h.m.Destroy(me, drop1); err != nil {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
		if err := h.m.Destroy(me, drop2); err != nil {
			t.Fatal(err)
		}
		err := <-errCh
		took := time.Since(t0)
		if !errors.Is(err, ErrHostFull) {
			t.Fatalf("resume returned %v, want ErrHostFull", err)
		}
		// Clamped deadline is start + 260 ms, not 170 + 400 = 570 ms.
		if took < 240*time.Millisecond || took > 420*time.Millisecond {
			t.Fatalf("resume timed out after %s, want in [240ms, 420ms]", took)
		}
	})

	t.Run("queued_non_head_sees_head_progress", func(t *testing.T) {
		h := heldHarness(t, Options{MemCapMiB: 4000, ResumeWait: 120 * time.Millisecond})
		h.m.resumeProgress = 450 * time.Millisecond
		h.m.resumeWaitLimit = 2 * time.Second
		head, _ := h.warmHolding(100, true)
		second, _ := h.warmHolding(100, true)
		for i := 0; i < 8; i++ {
			h.warmHolding(280, false) // 306 MiB counted each; 252 + 8*306 = 2700 MiB
		}
		h.m.mu.Lock()
		h.m.o.MemCapMiB = 2060 // head needs 6 moves (2 rounds of 90 ms); second needs the final 2 moves
		h.m.mu.Unlock()
		h.rt.moveDelay.Store(int64(90 * time.Millisecond))

		errHead := make(chan error, 1)
		go func() {
			done, _, err := h.m.Use(context.Background(), me, head)
			if err == nil {
				defer done()
			}
			errHead <- err
		}()
		waitFor(t, func() bool { h.m.mu.Lock(); defer h.m.mu.Unlock(); return h.m.waitNeed == 900 })

		tSecond := time.Now()
		errSecond := make(chan error, 1)
		go func() {
			done, _, err := h.m.Use(context.Background(), me, second)
			if err == nil {
				defer done()
			}
			errSecond <- err
		}()
		if err := <-errHead; err != nil {
			t.Fatalf("head resume failed: %v", err)
		}
		if err := <-errSecond; err != nil {
			t.Fatalf("queued non-head resume failed after %s: %v", time.Since(tSecond), err)
		}
		if took := time.Since(tSecond); took < 120*time.Millisecond {
			t.Fatalf("non-head resume admitted after %s before its initial ResumeWait elapsed", took)
		}
	})
}

// Regression test for PR 604 P2: closeAll wakes waiting resumes with ErrStopping immediately instead of letting them
// wait out ResumeWait or resume a VM once shutdown starts, and admitVM refuses with ErrStopping once stopping.
func TestCloseAllUnblocksWaitingResumeWithoutResuming(t *testing.T) {
	h := heldHarness(t, Options{MemCapMiB: 2278, ResumeWait: 10 * time.Second, StopBudget: 2 * time.Second})
	target, tc := h.warmHolding(100, true)
	if _, err := h.m.Create(context.Background(), me, "t2", false); err != nil {
		t.Fatal(err)
	}
	resumesBefore := tc.resumes.Load()
	h.m.mu.Lock()
	h.m.memUsed += 500
	h.m.mu.Unlock()

	errCh := make(chan error, 1)
	go func() {
		_, _, err := h.m.Use(context.Background(), me, target)
		errCh <- err
	}()
	waitFor(t, func() bool { h.m.mu.Lock(); defer h.m.mu.Unlock(); return h.m.waitNeed == 900 })

	t0 := time.Now()
	h.m.closeAll()
	if took := time.Since(t0); took > time.Second {
		t.Fatalf("closeAll took %s waiting on a queued resume", took)
	}
	if err := <-errCh; !errors.Is(err, ErrStopping) {
		t.Fatalf("waiting resume returned %v, want ErrStopping", err)
	}
	if got := tc.resumes.Load(); got != resumesBefore {
		t.Fatalf("paused sandbox resumed %d time(s) during closeAll", got-resumesBefore)
	}
	if err := h.m.admitVM(context.Background(), start{kind: startCreate, t: "t2"}, func() {
		t.Fatal("admitVM committed while stopping")
	}); !errors.Is(err, ErrStopping) {
		t.Fatalf("admitVM while stopping returned %v, want ErrStopping", err)
	}
}

// Regression test for PR 604 P2: in-flight relief moves stay visible in memMoving (without double-counting across
// dropVMLocked), so a concurrent caller waits for the move instead of spuriously receiving ErrHostFull.
func TestConcurrentCallerDoesNotFailWhileReliefIsInFlight(t *testing.T) {
	h := heldHarness(t, Options{MemCapMiB: 2 * 1026, Max: 6})
	h.warmHolding(900, false) // 926 MiB counted
	if _, err := h.m.Create(context.Background(), me, "t2", false); err != nil {
		t.Fatal(err)
	}
	h.rt.stall = make(chan struct{})
	reliefDone := make(chan bool, 1)
	go func() { reliefDone <- h.m.relieveOne(context.Background(), nil) }()
	waitFor(t, func() bool { return h.rt.stalled.Load() == 1 })

	if got := h.m.movableMiB(nil); got != 926 {
		t.Fatalf("movableMiB during relief = %d, want 926", got)
	}
	if !h.m.roomPossible(nil, 1026) {
		t.Fatal("roomPossible returned false while 926 MiB relief move was in flight")
	}

	stopSample := make(chan struct{})
	minEffective := make(chan int, 1)
	go func() {
		low := 1 << 30
		for {
			select {
			case <-stopSample:
				minEffective <- low
				return
			default:
				h.m.mu.Lock()
				if eff := h.m.memUsed - h.m.memMoving; eff < low {
					low = eff
				}
				h.m.mu.Unlock()
			}
		}
	}()

	createErr := make(chan error, 1)
	go func() {
		_, err := h.m.Create(context.Background(), me, "t2", false)
		createErr <- err
	}()
	select {
	case err := <-createErr:
		close(stopSample)
		close(h.rt.stall)
		t.Fatalf("concurrent Create exited prematurely while relief was in flight: %v", err)
	case <-time.After(60 * time.Millisecond):
	}
	close(h.rt.stall)
	if !<-reliefDone {
		t.Fatal("relieveOne returned false")
	}
	if err := <-createErr; err != nil {
		close(stopSample)
		t.Fatalf("concurrent Create returned %v, want nil", err)
	}
	close(stopSample)
	if low := <-minEffective; low < 1026 {
		t.Fatalf("memUsed - memMoving dipped to %d (below 1026), indicating double-counting", low)
	}
	h.m.mu.Lock()
	moving := h.m.memMoving
	h.m.mu.Unlock()
	if moving != 0 {
		t.Fatalf("memMoving = %d after relief finished, want 0", moving)
	}
}

type heldOnlyClone struct {
	fakeClone
	held atomic.Int64
}

func (c *heldOnlyClone) HeldMiB() (int, string, bool) {
	v := int(c.held.Load())
	return v, "", v > 0
}

type heldOnlyRuntime struct {
	fakeRuntime
	mu     sync.Mutex
	clones []*heldOnlyClone
}

func (r *heldOnlyRuntime) Restore(context.Context, string, string) (Clone, error) {
	c := &heldOnlyClone{fakeClone: fakeClone{rt: &r.fakeRuntime}}
	r.mu.Lock()
	r.clones = append(r.clones, c)
	r.mu.Unlock()
	return c, nil
}

// Regression test for PR 604 Round 2 P1: neither diskFault nor non-Localizer clones cause admit or admitVM to busy-spin
// or trigger a wakeFreedLocked / movesHeldForDisk storm.
func TestAdmitDoesNotBusySpinOnDiskFaultOrNonLocalizer(t *testing.T) {
	t.Run("disk_fault", func(t *testing.T) {
		h, d := newDiskHarness(t, 20000, Options{
			Idle:           30 * time.Second,
			LocalAfter:     time.Hour,
			DiskReserveMiB: 1000,
			MemCapMiB:      2200,
			ResumeWait:     180 * time.Millisecond,
		})
		target, _ := h.warmHolding(100, true) // 126 MiB counted, 900 MiB credit
		h.warmHolding(400, false)             // 426 MiB counted
		h.warmHolding(400, false)             // 426 MiB counted
		if _, err := h.m.Create(context.Background(), me, "t2", false); err != nil {
			t.Fatal(err)
		}
		// Total committed: 126 + 426 + 426 + 1026 = 2004; target needs 900 -> 2904 > 2200, while moving the two warm
		// sandboxes (852 MiB) would fit (2052 <= 2200). Fill the disk from outside so every diskTakesMoveLocked fails.
		d.other.Store(20000)

		errCh := make(chan error, 1)
		go func() {
			_, _, err := h.m.Use(context.Background(), me, target)
			errCh <- err
		}()
		waitFor(t, func() bool {
			h.m.mu.Lock()
			defer h.m.mu.Unlock()
			return h.m.waitNeed == 900 && h.m.movesHeldForDisk > 0
		})
		h.m.mu.Lock()
		ch := h.m.freedChanLocked()
		heldAtWait := h.m.movesHeldForDisk
		memMov, diskRel, movCnt, diskMov := h.m.memMoving, h.m.diskRelieving, h.m.movingCount, h.m.diskMoving
		h.m.mu.Unlock()
		if memMov != 0 || diskRel != 0 || movCnt != 0 || diskMov != 0 {
			t.Fatalf("in-flight counters leaked on diskFault: memMoving=%d diskRelieving=%d movingCount=%d diskMoving=%d",
				memMov, diskRel, movCnt, diskMov)
		}
		// While admit sleeps through ResumeWait, freed must not be closed by a wakeup storm and movesHeldForDisk must
		// not spin up.
		select {
		case <-ch:
			t.Fatal("freed channel closed during diskFault wait (wakeup storm)")
		case <-time.After(70 * time.Millisecond):
		}
		if got := h.m.Disk().MovesHeld; got != heldAtWait {
			t.Fatalf("movesHeldForDisk grew from %d to %d while admit waited (busy-spin)", heldAtWait, got)
		}
		err := <-errCh
		if !errors.Is(err, ErrHostFull) {
			t.Fatalf("resume during diskFault returned %v, want ErrHostFull", err)
		}
		if r := h.m.Disk(); r.Fault == "" || r.MovesHeld != 2 {
			t.Fatalf("disk report after single relieveFor attempt: %+v (want Fault set and MovesHeld == 2)", r)
		}

		// admitVM with a memory shortfall (while disk has room for a smaller template, and concurrent writing holds
		// diskTakesMoveLocked for the larger warm sandboxes) also refuses cleanly without spinning or leaking counters.
		h.m.mu.Lock()
		h.m.o.Sizes["small"] = Size{VCPUs: 1, MemMiB: 200}
		h.m.known["small"] = true
		h.m.o.DiskReserveMiB = -1
		h.m.diskMoving = 4000
		h.m.mu.Unlock()
		d.other.Store(15000) // 5000 MiB free: room 5000-4256=744 >= diskOf("small")=264, free-diskMoving=1000 < moveOf("t2")=1064
		if _, err := h.m.Create(context.Background(), me, "small", true); !errors.Is(err, ErrHostFull) {
			t.Fatalf("Create during diskFault returned %v, want ErrHostFull", err)
		}
		if got := h.m.Disk().MovesHeld; got != 4 {
			t.Fatalf("MovesHeld after Create during diskFault = %d, want 4", got)
		}
		h.m.mu.Lock()
		leaked := h.m.memMoving != 0 || h.m.diskRelieving != 0 || h.m.diskRelievingWrite != 0 || h.m.movingCount != 0 || h.m.diskMoving != 4000
		h.m.diskMoving = 0
		h.m.mu.Unlock()
		if leaked {
			t.Fatal("in-flight counters leaked after diskFault Create")
		}
	})

	t.Run("non_localizer", func(t *testing.T) {
		rt := &heldOnlyRuntime{}
		m := New(rt, Options{
			Max:        6,
			MemCapMiB:  2052,
			ResumeWait: 120 * time.Millisecond,
			Sizes:      map[string]Size{"t2": {VCPUs: 2, MemMiB: 1000}},
		}, "h1")
		createPaused := func(held int64) string {
			cr, err := m.Create(context.Background(), me, "t2", true)
			if err != nil {
				t.Fatal(err)
			}
			s, err := m.get(me, cr.ID)
			if err != nil {
				t.Fatal(err)
			}
			s.mu.Lock()
			s.clone.(*heldOnlyClone).held.Store(held)
			s.mu.Unlock()
			if err := m.Pause(context.Background(), me, cr.ID); err != nil {
				t.Fatal(err)
			}
			return cr.ID
		}
		target := createPaused(100) // 126 MiB counted, 900 MiB credit
		other := createPaused(400)  // 426 MiB counted; non-Localizer, must not count as movable
		if _, err := m.Create(context.Background(), me, "t2", true); err != nil {
			t.Fatal(err)
		}
		otherSbx, err := m.get(me, other)
		if err != nil {
			t.Fatal(err)
		}
		otherSbx.mu.Lock()
		isMovable := movable(otherSbx, m.clock())
		otherSbx.mu.Unlock()
		if isMovable {
			t.Fatal("movable returned true for a non-Localizer clone")
		}
		if got := m.movableMiB(nil); got != 0 {
			t.Fatalf("movableMiB with only non-Localizer clones = %d, want 0", got)
		}
		if got := m.Memory().WarmMiB; got != 0 {
			t.Fatalf("Memory.WarmMiB with only non-Localizer clones = %d, want 0", got)
		}
		targetSbx, _ := m.get(me, target)
		if m.roomPossible(targetSbx, 900) {
			t.Fatal("roomPossible returned true with only a non-Localizer paused sandbox")
		}
		if m.relieveFor(context.Background(), nil, 426) {
			t.Fatal("relieveFor returned true with only non-Localizer clones")
		}

		errCh := make(chan error, 1)
		go func() {
			errCh <- m.Resume(context.Background(), me, target)
		}()
		waitFor(t, func() bool {
			m.mu.Lock()
			defer m.mu.Unlock()
			return m.waitNeed == 900
		})
		m.mu.Lock()
		ch := m.freedChanLocked()
		m.mu.Unlock()
		select {
		case <-ch:
			t.Fatal("freed channel closed during non-Localizer resume wait (wakeup storm)")
		case <-time.After(50 * time.Millisecond):
		}
		if err := <-errCh; !errors.Is(err, ErrHostFull) {
			t.Fatalf("Resume with only non-Localizer clones returned %v, want ErrHostFull", err)
		}
		if _, err := m.Create(context.Background(), me, "t2", true); !errors.Is(err, ErrHostFull) {
			t.Fatalf("Create with only non-Localizer clones returned %v, want ErrHostFull", err)
		}
		m.mu.Lock()
		leaked := m.memMoving != 0 || m.movingCount != 0
		m.mu.Unlock()
		if leaked {
			t.Fatal("in-flight counters non-zero after non-Localizer refusals")
		}
	})
}

// Regression test for PR 604 Round 2 P2: in-flight relieveFor moves are tracked for disk and place shortfalls too, so
// concurrent disk-short wakes (even mid-checkpoint-write) and place-short starts wait on the move instead of failing
// spuriously with ErrDiskFull/cannotWake or ErrFull.
func TestConcurrentDiskShortWakeWaitsForInFlightRelief(t *testing.T) {
	const diskMiB = 2000
	need := diskMiB + 1000 + diskSlackMiB // 3064 MiB

	setup := func(t *testing.T) (*idleHarness, *fakeDisk, string, *idleClone) {
		t.Helper()
		// capMiB holds reserve (1000) + local checkpoint (1000) + 2 running/warm VMs (2*3064) + 1100 MiB slack:
		// waking the local sandbox needs 3064 MiB, which fits once the warm sandbox moves (1100 + 2000 = 3100 >= 3064).
		h, d := newDiskHarness(t, 1000+1000+2*need+1100, Options{
			Idle:           30 * time.Second,
			LocalAfter:     time.Hour,
			DiskReserveMiB: 1000,
			DiskMiB:        map[string]int{"t2": diskMiB},
		})
		a, ca, err := diskSandbox(t, h)
		if err != nil {
			t.Fatal(err)
		}
		h.idle(ca, nil)
		h.now = h.now.Add(31 * time.Second)
		h.step()
		sa, _ := h.m.get(me, a)
		sa.mu.Lock()
		h.m.toLocal(context.Background(), sa)
		sa.mu.Unlock()
		if h.state(a) != StateLocal {
			t.Fatalf("setup: local sandbox is %s", h.state(a))
		}
		w, cw, err := diskSandbox(t, h)
		if err != nil {
			t.Fatal(err)
		}
		h.idle(cw, nil)
		h.now = h.now.Add(31 * time.Second)
		h.step()
		// Issue 586 credits paused disk growth immediately; drop that credit here so this test drives uncredited disk relief.
		sw, _ := h.m.get(me, w)
		sw.mu.Lock()
		h.m.mu.Lock()
		h.m.clearDiskCreditLocked(sw)
		h.m.mu.Unlock()
		sw.mu.Unlock()
		if _, _, err := diskSandbox(t, h); err != nil {
			t.Fatal(err)
		}
		return h, d, a, cw
	}

	t.Run("disk_short_wake_waits_for_relief", func(t *testing.T) {
		h, _, a, _ := setup(t)
		h.rt.stall = make(chan struct{})
		reliefDone := make(chan bool, 1)
		go func() { reliefDone <- h.m.relieveOne(context.Background(), nil) }()
		waitFor(t, func() bool { return h.rt.stalled.Load() == 1 })

		movMem, movDisk := h.m.movable(nil)
		if movMem != 1026 || movDisk != diskMiB {
			t.Fatalf("movable during relief = (%d, %d), want (1026, %d)", movMem, movDisk, diskMiB)
		}

		wakeErr := make(chan error, 1)
		go func() {
			done, _, err := h.m.Use(context.Background(), me, a)
			if err == nil {
				done()
			}
			wakeErr <- err
		}()
		select {
		case err := <-wakeErr:
			close(h.rt.stall)
			t.Fatalf("concurrent disk-short wake exited prematurely while relief was in flight: %v", err)
		case <-time.After(60 * time.Millisecond):
		}
		if r := h.m.Disk(); r.WakesRefused != 0 || r.CannotWake != 0 {
			close(h.rt.stall)
			t.Fatalf("disk refusal recorded while relief was in flight: %+v", r)
		}
		close(h.rt.stall)
		if !<-reliefDone {
			t.Fatal("relieveOne returned false")
		}
		if err := <-wakeErr; err != nil {
			t.Fatalf("concurrent disk-short wake returned %v, want nil", err)
		}
		if h.state(a) != StateActive {
			t.Fatalf("woken sandbox state = %s, want active", h.state(a))
		}
		if r := h.m.Disk(); r.WakesRefused != 0 || r.CannotWake != 0 {
			t.Fatalf("disk report after successful wake: %+v", r)
		}
		h.m.mu.Lock()
		leaked := h.m.movingCount != 0 || h.m.memMoving != 0 || h.m.diskRelieving != 0 || h.m.diskRelievingWrite != 0 || h.m.diskMoving != 0
		h.m.mu.Unlock()
		if leaked {
			t.Fatal("relief counters non-zero after completion")
		}
	})

	t.Run("disk_short_wake_waits_while_checkpoint_bytes_already_written", func(t *testing.T) {
		h, d, a, _ := setup(t)
		h.rt.stall = make(chan struct{})
		reliefDone := make(chan bool, 1)
		go func() { reliefDone <- h.m.relieveOne(context.Background(), nil) }()
		waitFor(t, func() bool { return h.rt.stalled.Load() == 1 })

		// Simulate checkpoint bytes already deducted from free space before dropVMLocked uncounts the VM: room dips
		// from 1100 to 100 (100 + 2000 < 3064 without diskRelievingWrite, 100 + 2000 + 1064 >= 3064 with it).
		d.other.Add(1000)

		wakeErr := make(chan error, 1)
		go func() {
			done, _, err := h.m.Use(context.Background(), me, a)
			if err == nil {
				done()
			}
			wakeErr <- err
		}()
		select {
		case err := <-wakeErr:
			d.other.Add(-1000)
			close(h.rt.stall)
			t.Fatalf("disk-short wake failed mid-write before dropVMLocked: %v", err)
		case <-time.After(60 * time.Millisecond):
		}
		d.other.Add(-1000) // idleClone.ToLocal now writes the actual checkpoint dir into d.root
		close(h.rt.stall)
		if !<-reliefDone {
			t.Fatal("relieveOne returned false")
		}
		if err := <-wakeErr; err != nil {
			t.Fatalf("disk-short wake returned %v, want nil", err)
		}
		if r := h.m.Disk(); r.WakesRefused != 0 || r.CannotWake != 0 {
			t.Fatalf("disk report after mid-write wake: %+v", r)
		}
	})

	t.Run("place_short_waits_and_failed_move_clears_counters", func(t *testing.T) {
		h := heldHarness(t, Options{MemCapMiB: 100000})
		h.m.o.Max = 2
		h.m.o.DiskMiB = map[string]int{"t2": diskMiB}
		h.warmHolding(100, false)
		if _, err := h.m.Create(context.Background(), me, "t2", true); err != nil {
			t.Fatal(err)
		}
		h.rt.stall = make(chan struct{})
		reliefDone := make(chan bool, 1)
		go func() { reliefDone <- h.m.relieveOne(context.Background(), nil) }()
		waitFor(t, func() bool { return h.rt.stalled.Load() == 1 })

		createErr := make(chan error, 1)
		go func() {
			_, err := h.m.Create(context.Background(), me, "t2", true)
			createErr <- err
		}()
		select {
		case err := <-createErr:
			close(h.rt.stall)
			t.Fatalf("place-short Create exited prematurely while relief was in flight: %v", err)
		case <-time.After(60 * time.Millisecond):
		}
		close(h.rt.stall)
		if !<-reliefDone {
			t.Fatal("relieveOne returned false")
		}
		if err := <-createErr; err != nil {
			t.Fatalf("place-short Create returned %v, want nil", err)
		}

		// Verify a failed ToLocal inside relieveFor clears all relief and diskMoving counters cleanly.
		h2, _, _, cw := setup(t)
		cw.failStep = 1
		if h2.m.relieveOne(context.Background(), nil) {
			t.Fatal("relieveOne returned true when ToLocal failed")
		}
		h2.m.mu.Lock()
		leaked := h2.m.movingCount != 0 || h2.m.memMoving != 0 || h2.m.diskRelieving != 0 || h2.m.diskRelievingWrite != 0 || h2.m.diskMoving != 0
		h2.m.mu.Unlock()
		if leaked {
			t.Fatal("relief or diskMoving counters leaked after failed ToLocal")
		}
	})
}

// Regression test for PR 604 Round 2 P2: a canceled ctx in admitVM returns context.Canceled without recording bogus
// ErrDiskFull / disksRefused / wakesRefusedDisk / cannotWake or ErrHostFull.
func TestAdmitVMCanceledContextDoesNotRecordDiskOrMemRefusal(t *testing.T) {
	const diskMiB = 2000
	need := diskMiB + 1000 + diskSlackMiB

	t.Run("disk_short_wake_canceled_before_and_during_relief", func(t *testing.T) {
		h, _ := newDiskHarness(t, 1000+1000+2*need+1100, Options{
			Idle:           30 * time.Second,
			LocalAfter:     time.Hour,
			DiskReserveMiB: 1000,
			DiskMiB:        map[string]int{"t2": diskMiB},
		})
		a, ca, err := diskSandbox(t, h)
		if err != nil {
			t.Fatal(err)
		}
		h.idle(ca, nil)
		h.now = h.now.Add(31 * time.Second)
		h.step()
		sa, _ := h.m.get(me, a)
		sa.mu.Lock()
		h.m.toLocal(context.Background(), sa)
		sa.mu.Unlock()

		w, cw, err := diskSandbox(t, h)
		if err != nil {
			t.Fatal(err)
		}
		h.idle(cw, nil)
		h.now = h.now.Add(31 * time.Second)
		h.step()
		// Issue 586 credits paused disk growth immediately; drop that credit here so this test drives uncredited disk relief.
		sw, _ := h.m.get(me, w)
		sw.mu.Lock()
		h.m.mu.Lock()
		h.m.clearDiskCreditLocked(sw)
		h.m.mu.Unlock()
		sw.mu.Unlock()
		if _, _, err := diskSandbox(t, h); err != nil {
			t.Fatal(err)
		}

		// Pre-canceled context must return context.Canceled without moving w or recording a refusal.
		preCtx, preCancel := context.WithCancel(context.Background())
		preCancel()
		if _, _, err := h.m.Use(preCtx, me, a); !errors.Is(err, context.Canceled) {
			t.Fatalf("pre-canceled disk-short wake returned %v, want context.Canceled", err)
		}
		if h.state(w) != StateWarm {
			t.Fatalf("warm sandbox moved for pre-canceled wake: %s", h.state(w))
		}
		if r := h.m.Disk(); r.Refused != 0 || r.WakesRefused != 0 || r.CannotWake != 0 {
			t.Fatalf("pre-canceled wake recorded disk refusal: %+v", r)
		}

		// Context canceled while admitVM's own relieveFor is running a move that fails must also return
		// context.Canceled without recording cannotWake or wakesRefusedDisk.
		cw.failStep = 1
		h.rt.stall = make(chan struct{})
		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() {
			_, _, err := h.m.Use(ctx, me, a)
			errCh <- err
		}()
		waitFor(t, func() bool { return h.rt.stalled.Load() == 1 })
		cancel()
		close(h.rt.stall)
		if err := <-errCh; !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled disk-short wake during relief returned %v, want context.Canceled", err)
		}
		if r := h.m.Disk(); r.Refused != 0 || r.WakesRefused != 0 || r.CannotWake != 0 {
			t.Fatalf("canceled wake during relief recorded disk refusal: %+v", r)
		}
	})

	t.Run("disk_short_create_canceled_during_relief", func(t *testing.T) {
		h, _ := newDiskHarness(t, 1000+2*need+1100, Options{
			Idle:           30 * time.Second,
			LocalAfter:     time.Hour,
			DiskReserveMiB: 1000,
			DiskMiB:        map[string]int{"t2": diskMiB},
		})
		w, cw, err := diskSandbox(t, h)
		if err != nil {
			t.Fatal(err)
		}
		h.idle(cw, nil)
		h.now = h.now.Add(31 * time.Second)
		h.step()
		// Issue 586 credits paused disk growth immediately; drop that credit here so this test drives uncredited disk relief.
		sw, _ := h.m.get(me, w)
		sw.mu.Lock()
		h.m.mu.Lock()
		h.m.clearDiskCreditLocked(sw)
		h.m.mu.Unlock()
		sw.mu.Unlock()
		if _, _, err := diskSandbox(t, h); err != nil {
			t.Fatal(err)
		}

		cw.failStep = 1
		h.rt.stall = make(chan struct{})
		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() {
			_, err := h.m.Create(ctx, me, "t2", true)
			errCh <- err
		}()
		waitFor(t, func() bool { return h.rt.stalled.Load() == 1 })
		cancel()
		close(h.rt.stall)
		if err := <-errCh; !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled disk-short Create during relief returned %v, want context.Canceled", err)
		}
		if r := h.m.Disk(); r.Refused != 0 || r.WakesRefused != 0 || r.CannotWake != 0 {
			t.Fatalf("canceled Create during relief recorded disk refusal: %+v", r)
		}
	})

	t.Run("mem_short_create_canceled_during_relief", func(t *testing.T) {
		h := heldHarness(t, Options{MemCapMiB: 2 * 1026})
		_, cw := h.warmHolding(900, false)
		if _, err := h.m.Create(context.Background(), me, "t2", true); err != nil {
			t.Fatal(err)
		}
		cw.failStep = 1
		h.rt.stall = make(chan struct{})
		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() {
			_, err := h.m.Create(ctx, me, "t2", true)
			errCh <- err
		}()
		waitFor(t, func() bool { return h.rt.stalled.Load() == 1 })
		cancel()
		close(h.rt.stall)
		if err := <-errCh; !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled mem-short Create during relief returned %v, want context.Canceled", err)
		}
	})
}

// creditKept stays the sum of the live sandboxes' credits on every path that ends one without a resume (a move to
// local, a delete) and through timer resumes, refused and admitted (issue 1290).
func TestCreditKeptIsTheSumOfTheCredits(t *testing.T) {
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second, Max: 8,
		KeepLocalRoom: true, Sizes: map[string]Size{"t2": {VCPUs: 1, MemMiB: 1024}}})
	ctx := context.Background()
	check := func(when string) {
		t.Helper()
		h.m.mu.Lock()
		live := make([]*sandbox, 0, len(h.m.live))
		for _, s := range h.m.live {
			live = append(live, s)
		}
		kept := h.m.creditKept
		h.m.mu.Unlock()
		sum := 0
		for _, s := range live {
			s.mu.Lock()
			sum += s.credit
			s.mu.Unlock()
		}
		if kept != sum {
			t.Fatalf("%s: creditKept %d MiB, the credits sum to %d", when, kept, sum)
		}
	}
	paused := func() (string, *sandbox) {
		id, c := h.create()
		c.sid = id
		c.held.Store(100)
		h.warmUp(id, c)
		s, err := h.m.get(me, id)
		if err != nil {
			t.Fatal(err)
		}
		return id, s
	}
	a, _ := paused()
	b, sb := paused()
	d, _ := paused()
	check("three paused")
	if err := h.m.Destroy(me, d); err != nil {
		t.Fatal(err)
	}
	check("a paused sandbox deleted")
	// A timer resume refused for memory keeps its credit; admitted, it counts it again.
	h.m.mu.Lock()
	h.m.o.MemCapMiB = h.m.memUsed + 1
	h.m.mu.Unlock()
	sb.mu.Lock()
	err := h.m.admitResume(ctx, sb, false)
	sb.mu.Unlock()
	if err == nil {
		t.Fatal("a timer resume with no memory was admitted")
	}
	check("a refused timer resume")
	h.m.mu.Lock()
	h.m.o.MemCapMiB = 0
	h.m.mu.Unlock()
	sb.mu.Lock()
	err = h.m.admitResume(ctx, sb, false)
	sb.mu.Unlock()
	if err != nil {
		t.Fatalf("a timer resume with room: %v", err)
	}
	check("an admitted timer resume")
	_ = b
	// The other paused one goes local (under memory pressure): its credit ends with its VM.
	h.stepMemoryLow()
	if got := h.state(a); got != StateLocal {
		t.Fatalf("expected local: %s", got)
	}
	check("a paused sandbox moved to local")
}
