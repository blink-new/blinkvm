package pool

import (
	"context"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/protocol"
)

func retireCount(s *sent, id int64) int {
	n := 0
	for _, r := range s.of("retire") {
		for _, c := range r.Configs {
			if c.RunnerID == id {
				n++
			}
		}
	}
	return n
}

// "keep" (issue 2071): the controller keeps an idle start-order runner as a spare instead of deleting its registration.
// The VM idles again, is proposed for retirement again after StartIdle, and goes on the controller's "retired".
func TestAKeptRunnerIdlesAgainAndIsProposedAgain(t *testing.T) {
	m, s, rt, cancel := newSharedManager(t, 8)
	defer cancel()
	m.Deliver(start("1001", 5))
	waitFor(t, "one VM", func() bool { return len(rt.all()) == 1 })
	g := rt.all()[0]
	waitFor(t, "the first retire", func() bool { return retireCount(s, 5) == 1 })
	m.Deliver(control.Msg{Type: "keep", Configs: []control.JitConfig{{RunnerID: 5, RunnerName: "odrf-x"}}})
	waitFor(t, "a second retire after the wait", func() bool { return retireCount(s, 5) == 2 })
	if g.isDestroyed() {
		t.Fatal("a kept runner's VM was destroyed")
	}
	m.Deliver(control.Msg{Type: "retired", Configs: []control.JitConfig{{RunnerID: 5, RunnerName: "odrf-x"}}})
	waitFor(t, "the VM destroyed on retired", g.isDestroyed)
}

// A "keep" that arrives after the runner took a job changes nothing: the VM runs its job and ends as any busy one.
func TestKeepLeavesABusyRunnerAlone(t *testing.T) {
	m, s, rt, cancel := newSharedManager(t, 8)
	defer cancel()
	m.Deliver(start("1001", 5))
	waitFor(t, "one VM", func() bool { return len(rt.all()) == 1 })
	g := rt.all()[0]
	waitFor(t, "the retire", func() bool { return retireCount(s, 5) == 1 })
	g.events <- protocol.Event{Kind: "job", Job: "build"}
	time.Sleep(50 * time.Millisecond)
	m.Deliver(control.Msg{Type: "keep", Configs: []control.JitConfig{{RunnerID: 5, RunnerName: "odrf-x"}}})
	time.Sleep(200 * time.Millisecond)
	if n := retireCount(s, 5); n != 1 {
		t.Fatalf("a busy runner was proposed for retirement %d times, want once", n)
	}
	g.events <- protocol.Event{Kind: "done", Job: "build", Result: "Succeeded"}
	g.events <- protocol.Event{Kind: "exit"}
	waitFor(t, "the VM destroyed after its job", g.isDestroyed)
}

// A retire the controller never answers (a link reset, a controller restart mid-answer): after RetireAnswerWait the
// runner idles again and is proposed anew, so no VM keeps a live registration unchecked until its lifetime ends.
func TestAnUnansweredRetireIsProposedAgain(t *testing.T) {
	s := &sent{}
	rt := &fakeRuntime{}
	slots := make([]*netslot.Slot, 8)
	for i := range slots {
		slots[i] = &netslot.Slot{Index: i + 1}
	}
	m := New(Config{
		Sizes:            map[string]control.SizeSpec{"linux-x64-4cpu": {VCPUs: 4, MemMiB: 8192}},
		CapVCPUs:         8,
		CapMemMiB:        1 << 20,
		Shared:           true,
		StartIdle:        60 * time.Millisecond,
		RetireAnswerWait: 400 * time.Millisecond,
	}, rt, s, slots)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)
	m.Deliver(start("1001", 5))
	waitFor(t, "one VM", func() bool { return len(rt.all()) == 1 })
	waitFor(t, "the first retire", func() bool { return retireCount(s, 5) == 1 })
	time.Sleep(200 * time.Millisecond)
	if n := retireCount(s, 5); n != 1 {
		t.Fatalf("proposed %d times before the answer wait passed, want once", n)
	}
	waitFor(t, "the retire proposed again", func() bool { return retireCount(s, 5) == 2 })
	if rt.all()[0].isDestroyed() {
		t.Fatal("the VM went with no answer from the controller")
	}
}

// After an unanswered retire the wait doubles, up to StartIdle: a runner whose delete keeps failing is not retried at
// RetireAnswerWait forever.
func TestUnansweredRetiresBackOff(t *testing.T) {
	s := &sent{}
	rt := &fakeRuntime{}
	slots := make([]*netslot.Slot, 8)
	for i := range slots {
		slots[i] = &netslot.Slot{Index: i + 1}
	}
	m := New(Config{
		Sizes:            map[string]control.SizeSpec{"linux-x64-4cpu": {VCPUs: 4, MemMiB: 8192}},
		CapVCPUs:         8,
		CapMemMiB:        1 << 20,
		Shared:           true,
		StartIdle:        3 * time.Second,
		RetireAnswerWait: 500 * time.Millisecond,
	}, rt, s, slots)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)
	m.Deliver(start("1001", 5))
	deadline0 := time.Now().Add(8 * time.Second)
	for retireCount(s, 5) < 1 && time.Now().Before(deadline0) {
		time.Sleep(5 * time.Millisecond)
	}
	t0 := time.Now()
	for retireCount(s, 5) < 2 && time.Now().Before(deadline0.Add(4*time.Second)) {
		time.Sleep(5 * time.Millisecond)
	}
	first := time.Since(t0)
	t1 := time.Now()
	deadline := time.Now().Add(8 * time.Second)
	for retireCount(s, 5) < 3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	second := time.Since(t1)
	// 500 ms then 1 s, each rounded up to the next 250 ms reconcile tick: the first comes in under 950 ms, the second not
	// before 950 ms.
	if retireCount(s, 5) < 3 || first >= 950*time.Millisecond || second < 950*time.Millisecond {
		t.Fatalf("waits %s then %s: want the second about twice the first", first, second)
	}
}

// A stale keep (one that arrives after the runner's registration was deleted and its hold began) changes nothing: the
// held runner is not re-proposed, and its VM goes at the hold's end.
func TestAStaleKeepLeavesAHeldRunnerAlone(t *testing.T) {
	m, s, rt, cancel := newStopManager(t, false, time.Minute, 300*time.Millisecond)
	defer cancel()
	g := stopVM(t, m, s, rt, RetireStopAfterHold)
	m.Deliver(retired(5))
	time.Sleep(50 * time.Millisecond)
	m.Deliver(control.Msg{Type: "keep", Configs: []control.JitConfig{{RunnerID: 5, RunnerName: "odrf-x"}}})
	waitFor(t, "the VM destroyed at the hold's end", g.isDestroyed)
	if n := retireCount(s, 5); n != 1 {
		t.Fatalf("a held runner was proposed %d times, want once", n)
	}
}
