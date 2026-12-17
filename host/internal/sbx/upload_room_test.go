package sbx

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/capacity"
)

// uploadRoomHost is a host like the prod pool hosts of issue 2059: a 59,157 MiB sandbox memory cap, `ready` idle ready
// clones of a 4 vCPU / 4 GiB template in stock, and `running` sandboxes' memory counted beside them. A warm sandbox is
// there too, which a create would move to local: a full upload must never move it.
func uploadRoomHost(t *testing.T, ready, running int, o Options) (*Manager, *atomic.Int32) {
	t.Helper()
	rt := &fakeRuntime{templates: []string{"t4"}}
	o.Max, o.Idle, o.MemCapMiB = 64, -1, 59157
	o.Sizes = map[string]Size{"t4": {VCPUs: 4, MemMiB: 4096}}
	m := New(rt, o, "h1")
	var moved atomic.Int32
	warm := &sandbox{
		id: "sbx_warm", template: "t4",
		clone: &physLocalClone{fakeClone: fakeClone{rt: rt}, onLocal: func() { moved.Add(1) }},
		idle:  idleState{state: StateWarm, warmSince: time.Now().Add(-time.Hour)},
	}
	m.mu.Lock()
	for range ready {
		m.ready["t4"] = append(m.ready["t4"], &fakeClone{rt: rt})
	}
	m.addVM("t4", ready+running)
	m.live[warm.id] = warm
	m.count++
	m.memUsed += m.memOf("t4")
	m.mu.Unlock()
	return m, &moved
}

func (m *Manager) readyInStock(t string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.ready[t])
}

// A 4c box's first full upload (3 x a 13 GiB checkpoint = 39,936 MiB) on a host whose memory is taken by ready clones:
// plain ReserveMem refuses it every round, as on prod (issue 2059); ReserveMemMakingRoom ends just enough ready clones
// for it, never moves or ends a sandbox, and the refill may make them again once the hold is gone.
func TestAFullUploadEndsReadyClonesToFitOnAHostFullOfThem(t *testing.T) {
	m, moved := uploadRoomHost(t, 8, 2, Options{})
	const need = 3 * 13 * 1024
	if _, err := m.ReserveMem(need, nil); !errors.Is(err, ErrHostFull) {
		t.Fatalf("plain ReserveMem on a host full of ready clones = %v, want ErrHostFull", err)
	}
	var stopped atomic.Int32
	release, err := m.ReserveMemMakingRoom(context.Background(), need, nil, func() { stopped.Add(1) })
	if err != nil {
		t.Fatalf("a full upload that ready clones can make room for: %v", err)
	}
	// 59,157 - 11 VMs x 4,152 MiB = 13,485 MiB free: 26,451 MiB short, so 7 clones (29,064 MiB) end, and 1 stays.
	if got := m.readyInStock("t4"); got != 1 {
		t.Fatalf("%d ready clones left, want 1 (only as many ended as the upload needs)", got)
	}
	if moved.Load() != 0 {
		t.Fatal("a warm sandbox was moved to local for an upload")
	}
	m.mu.Lock()
	outside, reserving := m.memOutside, m.reserving
	_, live := m.live["sbx_warm"]
	m.mu.Unlock()
	if outside != need || reserving != 0 || !live {
		t.Fatalf("after admission: held %d MiB (want %d), reserving %d (want 0), warm sandbox live %v", outside, need, reserving, live)
	}
	release()
	m.mu.Lock()
	outside = m.memOutside
	m.mu.Unlock()
	if outside != 0 || stopped.Load() != 0 {
		t.Fatalf("after release: %d MiB held, %d stops", outside, stopped.Load())
	}
}

// Nothing ends for an upload that every idle ready clone would still leave short (the rule a create follows), and an
// upload that fits ends nothing.
func TestAFullUploadEndsNothingWhenReadyClonesCannotCoverIt(t *testing.T) {
	m, moved := uploadRoomHost(t, 2, 6, Options{})
	// 59,157 - 9 x 4,152 = 21,789 MiB free; the 2 ready clones add 8,304: 30,093 MiB at most, short of 40,000.
	if _, err := m.ReserveMemMakingRoom(context.Background(), 40000, nil, nil); !errors.Is(err, ErrHostFull) {
		t.Fatalf("an upload past every ready clone = %v, want ErrHostFull", err)
	}
	if got := m.readyInStock("t4"); got != 2 || moved.Load() != 0 {
		t.Fatalf("after a refusal: %d ready clones (want 2), %d moved (want 0)", got, moved.Load())
	}
	release, err := m.ReserveMemMakingRoom(context.Background(), 20000, nil, nil)
	if err != nil {
		t.Fatalf("an upload that fits: %v", err)
	}
	if got := m.readyInStock("t4"); got != 2 {
		t.Fatalf("an upload that fits ended %d ready clones", 2-got)
	}
	release()
}

// The host's free memory (physShort) is made room for the same way: ready clones end until it says enough.
func TestAFullUploadEndsReadyClonesForTheHostsFreeMemory(t *testing.T) {
	m, _ := uploadRoomHost(t, 4, 0, Options{})
	physShort := func() int {
		if n := m.readyInStock("t4"); n > 1 {
			return 1000 * (n - 1)
		}
		return 0
	}
	release, err := m.ReserveMemMakingRoom(context.Background(), 1024, physShort, nil)
	if err != nil {
		t.Fatalf("an upload short of free memory that ready clones cover: %v", err)
	}
	if got := m.readyInStock("t4"); got != 1 {
		t.Fatalf("%d ready clones left, want 1", got)
	}
	release()
	// Free memory short past what every ready clone holds: refused at once, nothing ends.
	if _, err := m.ReserveMemMakingRoom(context.Background(), 1024, func() int { return 1 << 20 }, nil); !errors.Is(err, ErrHostFull) {
		t.Fatalf("free memory short past every ready clone = %v, want ErrHostFull", err)
	}
	if got := m.readyInStock("t4"); got != 1 {
		t.Fatalf("a refused upload ended ready clones: %d left, want 1", got)
	}
}

// A create leaves a local sandbox's wake its memory and its place, and its vCPUs only where the room a wake may take
// past the vCPU cap does not cover every local sandbox's (issue 2059: a paused box uses no CPU, and 4 idle vCPUs per
// unstored box turned creates away). CI admission still counts them (WakeReservedVCPUs).
func TestACreateLeavesLocalSandboxesNoVCPUsWhereTheirWakesMayShareThem(t *testing.T) {
	vcpuBudget := func() *capacity.Budget {
		return capacity.NewBudget(capacity.BudgetConfig{Cap: capacity.Resources{VCPUs: 32}})
	}
	for _, c := range []struct {
		name       string
		budget     *capacity.Budget
		overcommit float64
		local      int
		wantVCPUs  int
	}{
		{"sandbox-only host (vCPU budget, no CI floor)", vcpuBudget(), 0, 1, 0},
		{"wake room (32 vCPUs) covers 8 local boxes", vcpuBudget(), 0, 8, 0},
		{"wake room short of 9 local boxes", vcpuBudget(), 0, 9, 36},
		{"wake overcommit off", vcpuBudget(), 1, 1, 4},
		{"no budget", nil, 0, 1, 4},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := New(&fakeRuntime{templates: []string{"t4"}}, Options{Max: 8, Idle: -1, KeepLocalRoom: true,
				Budget: c.budget, WakeCPUOvercommit: c.overcommit,
				Sizes: map[string]Size{"t4": {VCPUs: 4, MemMiB: 4096}}}, "h1")
			m.mu.Lock()
			for i := range c.local {
				s := &sandbox{id: fmt.Sprintf("sbx_local%d", i), template: "t4"}
				m.live[s.id] = s
				m.holdLocalLocked(s)
			}
			places, vcpus, mem := m.keptForWakesLocked(start{kind: startCreate, t: "t4"})
			m.mu.Unlock()
			if places != c.local || vcpus != c.wantVCPUs || mem != c.local*m.memOf("t4") {
				t.Fatalf("a create leaves %d places, %d vCPUs, %d MiB; want %d, %d, %d",
					places, vcpus, mem, c.local, c.wantVCPUs, c.local*m.memOf("t4"))
			}
			if got := m.WakeReservedVCPUs(); got != 4*c.local {
				t.Fatalf("CI admission counts %d vCPUs for the local wakes, want %d", got, 4*c.local)
			}
		})
	}
	// A wake whose own room was given back takes the over-cap room itself: it still leaves the held wakes their vCPUs.
	m := New(&fakeRuntime{templates: []string{"t4"}}, Options{Max: 8, Idle: -1, KeepLocalRoom: true,
		Budget: vcpuBudget(), Sizes: map[string]Size{"t4": {VCPUs: 4, MemMiB: 4096}}}, "h1")
	held, released := &sandbox{id: "sbx_held", template: "t4"}, &sandbox{id: "sbx_released", template: "t4"}
	m.mu.Lock()
	for _, s := range []*sandbox{held, released} {
		m.live[s.id] = s
		m.holdLocalLocked(s)
	}
	h := m.localHeld[released]
	h.released = true
	m.localHeld[released] = h
	_, vcpus, _ := m.keptForWakesLocked(start{kind: startWake, t: "t4", self: released})
	m.mu.Unlock()
	if vcpus != 4 {
		t.Fatalf("a released wake leaves the held wake %d vCPUs, want 4", vcpus)
	}
}

// stockReady puts n more idle ready clones of t4 in stock, as the refill makes them again.
func (m *Manager) stockReady(n int) {
	m.mu.Lock()
	for range n {
		m.ready["t4"] = append(m.ready["t4"], &fakeClone{rt: &fakeRuntime{}})
	}
	m.addVM("t4", n)
	m.mu.Unlock()
}

// uploadRoomTry is one stored full upload of mib making room on m: its hold's release (nil when it missed), whether it
// got its hold, and how many ready clones it ended.
func uploadRoomTry(t *testing.T, m *Manager, mib int, physShort func() int, cancel func()) (release func(), held bool, ended int) {
	t.Helper()
	before := m.readyInStock("t4")
	release, err := m.ReserveMemMakingRoom(context.Background(), mib, physShort, cancel)
	if err != nil && !errors.Is(err, ErrHostFull) {
		t.Fatalf("an upload of %d MiB: %v", mib, err)
	}
	return release, err == nil, before - m.readyInStock("t4")
}

// shortUntilOneLeft is free memory that one ready clone in stock leaves enough of: every clone but the last ends.
func shortUntilOneLeft(m *Manager) func() int {
	return func() int {
		if m.readyInStock("t4") > 1 {
			return 1
		}
		return 0
	}
}

// An upload that ended every ready clone and still did not fit ends none again for 10 minutes, then 20 after a second
// miss in a row (doubling up to 4 hours), and starts over only once ending clones gets an upload its hold: a host whose
// free memory the clones barely held never ends and remakes its whole stock every upload round.
func TestAFullUploadThatStillMissesWaitsLongerEachTime(t *testing.T) {
	m, _ := uploadRoomHost(t, 2, 0, Options{})
	now := time.Unix(1_800_000_000, 0)
	m.now = func() time.Time { return now }
	alwaysShort := func() int { return 1 } // free memory the clones' ends never raise
	miss := func(want int, why string) {
		t.Helper()
		if _, held, ended := uploadRoomTry(t, m, 1024, alwaysShort, nil); held || ended != want {
			t.Fatalf("%s: held %v, %d ready clones ended; want a miss that ended %d", why, held, ended, want)
		}
	}
	miss(2, "first miss")
	m.stockReady(2)
	now = now.Add(9 * time.Minute)
	miss(0, "9 minutes after the first miss")
	now = now.Add(2 * time.Minute)
	miss(2, "11 minutes after the first miss")
	m.stockReady(2)
	now = now.Add(19 * time.Minute)
	miss(0, "19 minutes after a second miss in a row")
	now = now.Add(2 * time.Minute)
	miss(2, "21 minutes after a second miss in a row")
	// An upload that fits without ending any clone says nothing of ending them: the 40-minute wait stands.
	m.stockReady(2)
	now = now.Add(time.Minute)
	release, held, ended := uploadRoomTry(t, m, 1024, nil, nil)
	if !held || ended != 0 {
		t.Fatalf("an upload that fits: held %v, ended %d; want held, 0", held, ended)
	}
	release()
	miss(0, "a minute after a third miss in a row, beside an upload that fit")
	// Past the wait, an upload that ends clones and gets its hold starts the waits over.
	now = now.Add(40 * time.Minute)
	release, held, ended = uploadRoomTry(t, m, 1024, shortUntilOneLeft(m), nil)
	if !held || ended != 1 {
		t.Fatalf("an upload that ending one clone makes room for: held %v, ended %d; want held, 1", held, ended)
	}
	release()
	miss(1, "a miss right after ending clones got an upload its hold")
	m.stockReady(2)
	now = now.Add(9 * time.Minute)
	miss(0, "9 minutes after a first miss again")
	now = now.Add(2 * time.Minute)
	miss(2, "11 minutes after a first miss again")
	if got := uploadRoomWait(20); got != uploadRoomRetryMax {
		t.Fatalf("the wait after 20 misses is %s, want the %s cap", got, uploadRoomRetryMax)
	}
}

// Issue 2076 review: the wait after a miss holds for uploads at least as large as the one that missed. A smaller one
// may still end clones, and neither its hold nor one taken without ending any starts the waits over: before, any
// upload that got its hold did, and a big upload's clones were ended and remade every round beside small ones.
func TestASmallerUploadNeverEndsALargerOnesWait(t *testing.T) {
	m, _ := uploadRoomHost(t, 2, 0, Options{})
	now := time.Unix(1_800_000_000, 0)
	m.now = func() time.Time { return now }
	alwaysShort := func() int { return 1 }
	if _, held, ended := uploadRoomTry(t, m, 8192, alwaysShort, nil); held || ended != 2 {
		t.Fatalf("a big upload's first miss: held %v, ended %d; want a miss that ended 2", held, ended)
	}
	m.stockReady(2)
	now = now.Add(time.Minute)
	// A small upload that fits as it is.
	release, held, ended := uploadRoomTry(t, m, 1024, nil, nil)
	if !held || ended != 0 {
		t.Fatalf("a small upload that fits: held %v, ended %d; want held, 0", held, ended)
	}
	release()
	// A small upload that ends a clone to fit: smaller than the one that missed, it may.
	release, held, ended = uploadRoomTry(t, m, 1024, shortUntilOneLeft(m), nil)
	if !held || ended != 1 {
		t.Fatalf("a small upload that ending one clone makes room for: held %v, ended %d; want held, 1", held, ended)
	}
	release()
	m.stockReady(1)
	// The big one again, within its wait: no clone ends for it.
	if _, held, ended := uploadRoomTry(t, m, 8192, alwaysShort, nil); held || ended != 0 {
		t.Fatalf("the big upload within its wait, after small ones got their holds: held %v, ended %d; want a miss that ended 0", held, ended)
	}
	// Past its wait it ends them again.
	now = now.Add(10 * time.Minute)
	if _, held, ended := uploadRoomTry(t, m, 8192, alwaysShort, nil); held || ended != 2 {
		t.Fatalf("the big upload past its wait: held %v, ended %d; want a miss that ended 2", held, ended)
	}
}

// Issue 2076 review: a create or a wake that takes the hold of an upload that ended ready clones makes it a miss, so
// the upload's next rounds do not end the clones the refill makes again every time. A hold that ended none is no miss.
func TestAFullUploadWhoseHoldACreateTookWaitsBeforeEndingClonesAgain(t *testing.T) {
	m, _ := uploadRoomHost(t, 2, 0, Options{})
	now := time.Unix(1_800_000_000, 0)
	m.now = func() time.Time { return now }
	takeHolds := func() { // as a create short of memory does (door.go)
		m.mu.Lock()
		after := m.preemptOutsideLocked()
		m.mu.Unlock()
		after()
	}
	var stopped atomic.Int32
	stop := func() { stopped.Add(1) }
	// A hold that ended no clone, taken by a create: no miss.
	release, held, ended := uploadRoomTry(t, m, 1024, nil, stop)
	if !held || ended != 0 {
		t.Fatalf("an upload that fits: held %v, ended %d", held, ended)
	}
	takeHolds()
	release()
	release, held, ended = uploadRoomTry(t, m, 1024, shortUntilOneLeft(m), stop)
	if !held || ended != 1 {
		t.Fatalf("after a create took a hold that ended no clone: held %v, ended %d; want held, 1", held, ended)
	}
	// This hold ended a clone: a create that takes it makes it a miss.
	takeHolds()
	release()
	if stopped.Load() != 2 {
		t.Fatalf("%d uploads stopped, want 2", stopped.Load())
	}
	m.stockReady(1)
	now = now.Add(time.Minute)
	if _, held, ended := uploadRoomTry(t, m, 1024, shortUntilOneLeft(m), stop); held || ended != 0 {
		t.Fatalf("a minute after a create took its hold: held %v, ended %d; want a miss that ended 0", held, ended)
	}
	now = now.Add(10 * time.Minute)
	release, held, ended = uploadRoomTry(t, m, 1024, shortUntilOneLeft(m), stop)
	if !held || ended != 1 {
		t.Fatalf("past the wait: held %v, ended %d; want held, 1", held, ended)
	}
	release()
}

// Issue 2076 follow-up: in a Spot interruption's final flush (StopIdling) a full upload ends ready clones within an
// earlier miss's wait: the stock ends with the host anyway, and the upload is the paused sandbox's only way off it.
// Only the wait goes: nothing ends for one that every ready clone would still leave short.
func TestAFullUploadInASpotFlushEndsReadyClonesWithinAMissesWait(t *testing.T) {
	m, _ := uploadRoomHost(t, 2, 0, Options{})
	now := time.Unix(1_800_000_000, 0)
	m.now = func() time.Time { return now }
	if _, held, ended := uploadRoomTry(t, m, 1024, func() int { return 1 }, nil); held || ended != 2 {
		t.Fatalf("the first miss: held %v, ended %d; want a miss that ended 2", held, ended)
	}
	m.stockReady(2)
	now = now.Add(time.Minute)
	if _, held, ended := uploadRoomTry(t, m, 1024, shortUntilOneLeft(m), nil); held || ended != 0 {
		t.Fatalf("a minute after the miss: held %v, ended %d; want a miss that ended 0", held, ended)
	}
	m.StopIdling()
	if _, held, ended := uploadRoomTry(t, m, 1024, func() int { return 1 << 20 }, nil); held || ended != 0 {
		t.Fatalf("in the flush, short past every ready clone: held %v, ended %d; want a miss that ended 0", held, ended)
	}
	release, held, ended := uploadRoomTry(t, m, 1024, shortUntilOneLeft(m), nil)
	if !held || ended != 1 {
		t.Fatalf("in the flush, within the wait: held %v, ended %d; want held, 1", held, ended)
	}
	release()
}
