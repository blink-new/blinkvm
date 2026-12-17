package pool

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/protocol"
)

// TestSandboxOnlyHostRefusesJobs: a host that serves only sandboxes (sandboxApi.sandboxOnly) refuses every prepare and
// start order, whatever the controller's settings came to be, and starts no VM for them.
func TestSandboxOnlyHostRefusesJobs(t *testing.T) {
	slots := []*netslot.Slot{{Index: 1}, {Index: 2}}
	rt := &fakeRuntime{}
	out := &sent{}
	m := New(Config{
		NoJobs:    true,
		Sizes:     map[string]control.SizeSpec{"s2": {VCPUs: 2, MemMiB: 2000}},
		CapVCPUs:  8,
		CapMemMiB: 16000,
		Shared:    true,
	}, rt, out, slots)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		m.Run(ctx)
		close(done)
	}()
	defer func() {
		cancel()
		<-done
	}()
	m.Deliver(control.Msg{Type: "prepare", ReqID: "r1", PoolKey: "org/*:s2", Size: "s2", AccountID: "100001"})
	m.Deliver(control.Msg{Type: "start", PoolKey: "org/*:s2", Size: "s2", AccountID: "100001",
		Configs: []control.JitConfig{{RunnerID: 7, RunnerName: "r-7"}}})
	deadline := time.Now().Add(3 * time.Second)
	refused := false
	for time.Now().Before(deadline) && !refused {
		for _, msg := range out.of("event") {
			for _, ev := range msg.Events {
				if ev.RunnerID == 7 && ev.Kind == "failed" && ev.Detail == "this host serves only sandboxes" {
					refused = true
				}
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !refused {
		t.Fatal("the start order was not refused with \"this host serves only sandboxes\"")
	}
	time.Sleep(100 * time.Millisecond)
	rt.mu.Lock()
	n := len(rt.guests)
	rt.mu.Unlock()
	if n != 0 {
		t.Fatalf("a sandbox-only host started %d job VMs, want 0", n)
	}
}

// TestDrainStartRunsOnceBeforeDraining: the drain order calls OnDrainStart once, as soon as it arrives (the host then
// takes no new sandbox), however many drain orders follow.
func TestDrainStartRunsOnceBeforeDraining(t *testing.T) {
	m := New(Config{
		Sizes:     map[string]control.SizeSpec{"s2": {VCPUs: 2, MemMiB: 2000}},
		CapVCPUs:  8,
		CapMemMiB: 16000,
		Shared:    true,
	}, &fakeRuntime{}, &sent{}, []*netslot.Slot{{Index: 1}})
	calls := make(chan struct{}, 4)
	m.OnDrainStart = func() { calls <- struct{}{} }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		m.Run(ctx)
		close(done)
	}()
	defer func() {
		cancel()
		<-done
	}()
	m.Deliver(control.Msg{Type: "drain", Reason: "test"})
	m.Deliver(control.Msg{Type: "drain", Reason: "again"})
	select {
	case <-calls:
	case <-time.After(3 * time.Second):
		t.Fatal("OnDrainStart was not called")
	}
	time.Sleep(200 * time.Millisecond)
	if n := len(calls); n != 0 {
		t.Fatalf("OnDrainStart called %d more times, want once", n)
	}
}

// TestMaxVMsCapsConcurrentCIJobs: a mixed host with MaxVMs=1 admits at most one concurrent CI VM even when CPU, memory
// and network slots have room for more, and admits a second job once the first exits.
func TestMaxVMsCapsConcurrentCIJobs(t *testing.T) {
	slots := []*netslot.Slot{{Index: 1}, {Index: 2}, {Index: 3}}
	rt := &fakeRuntime{}
	out := &sent{}
	m := New(Config{
		MaxVMs:    1,
		Sizes:     map[string]control.SizeSpec{"s4": {VCPUs: 4, MemMiB: 16384}},
		CapVCPUs:  16,
		CapMemMiB: 65536,
		Shared:    true,
	}, rt, out, slots)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		m.Run(ctx)
		close(done)
	}()
	defer func() {
		cancel()
		<-done
	}()

	// First CI job succeeds.
	m.Deliver(control.Msg{
		Type: "start", PoolKey: "a/r:s4", Size: "s4", AccountID: "1001",
		Configs: []control.JitConfig{{RunnerID: 1, RunnerName: "odrf-1"}},
	})
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		rt.mu.Lock()
		n := len(rt.guests)
		rt.mu.Unlock()
		if n == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	rt.mu.Lock()
	if len(rt.guests) != 1 {
		rt.mu.Unlock()
		t.Fatalf("first CI VM did not start (got %d)", len(rt.guests))
	}
	first := rt.guests[0]
	rt.mu.Unlock()

	// Second concurrent CI job is refused by MaxVMs=1 even though 12 vCPUs and 48 GiB are free.
	m.Deliver(control.Msg{
		Type: "start", PoolKey: "b/r:s4", Size: "s4", AccountID: "1002",
		Configs: []control.JitConfig{{RunnerID: 2, RunnerName: "odrf-2"}},
	})
	refused := false
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !refused {
		for _, msg := range out.of("event") {
			for _, ev := range msg.Events {
				if ev.RunnerID == 2 && ev.Kind == "failed" && ev.Detail == "no room on this host" {
					refused = true
				}
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !refused {
		t.Fatal("second concurrent CI job was not refused under MaxVMs=1")
	}

	// Once the first VM completes its job and exits, a new CI job is admitted.
	first.events <- protocol.Event{Kind: "done"}
	first.events <- protocol.Event{Kind: "exit"}
	close(first.events)
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if first.isDestroyed() {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !first.isDestroyed() {
		t.Fatal("first CI VM was not destroyed after done event")
	}
	// The cap counts the VM until its VMM is gone, which the manager learns just after the destroy: retry one start at
	// a time until one is admitted.
	id := int64(3)
	deliver := func() {
		m.Deliver(control.Msg{
			Type: "start", PoolKey: "b/r:s4", Size: "s4", AccountID: "1002",
			Configs: []control.JitConfig{{RunnerID: id, RunnerName: fmt.Sprintf("odrf-%d", id)}},
		})
	}
	deliver()
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		rt.mu.Lock()
		n := len(rt.guests)
		rt.mu.Unlock()
		if n >= 2 {
			break
		}
		for _, msg := range out.of("event") {
			for _, ev := range msg.Events {
				if ev.RunnerID == id && ev.Kind == "failed" {
					id++
					deliver()
				}
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	rt.mu.Lock()
	n := len(rt.guests)
	rt.mu.Unlock()
	if n < 2 {
		t.Fatalf("after first CI VM exited, next CI job did not start (guests=%d)", n)
	}
}
