package main

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
)

func exitEvent(id string) control.SandboxEvent {
	code := 0
	return control.SandboxEvent{ID: id, Team: "acme", Kind: control.SandboxEventExit, PID: 7, Name: "npm", ExitCode: &code}
}

// A noisy sandbox spends its own allowance, per kind: an OOM still goes out beside an exit flood, and what was
// dropped is counted on the next event of its kind.
func TestASandboxsEventsAreLimitedPerKindAndTheDropsCounted(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	e := &sandboxEventExporter{now: func() time.Time { return now }}
	for range sandboxEventBurst + 5 {
		e.add(exitEvent("a"))
	}
	e.add(control.SandboxEvent{ID: "a", Team: "acme", Kind: control.SandboxEventOOM, Scope: "guest", Count: 1})
	if len(e.pending) != sandboxEventBurst+1 {
		t.Fatalf("%d pending, want the burst and the OOM", len(e.pending))
	}
	if last := e.pending[len(e.pending)-1]; last.Kind != control.SandboxEventOOM || last.Dropped != 0 {
		t.Fatalf("the OOM: %+v", last)
	}
	// Half a refill later nothing more goes; a whole one lets one more, carrying the drops.
	now = now.Add(sandboxEventRefill / 2)
	e.add(exitEvent("a"))
	now = now.Add(sandboxEventRefill / 2)
	e.add(exitEvent("a"))
	if len(e.pending) != sandboxEventBurst+2 {
		t.Fatalf("%d pending after a refill", len(e.pending))
	}
	if last := e.pending[len(e.pending)-1]; last.Dropped != 6 {
		t.Fatalf("the event after the drops says %d dropped, want 6", last.Dropped)
	}
	// Another sandbox has its own allowance.
	e.add(exitEvent("b"))
	if last := e.pending[len(e.pending)-1]; last.ID != "b" || last.Dropped != 0 {
		t.Fatalf("another sandbox's event: %+v", last)
	}
}

// The host sends at most sandboxEventsPerMinute events a minute in all.
func TestTheHostsEventsAreCappedPerMinute(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	e := &sandboxEventExporter{now: func() time.Time { return now }}
	for i := range sandboxEventsPerMinute + 30 {
		e.add(exitEvent(fmt.Sprintf("sb-%d", i)))
	}
	if len(e.pending) != sandboxEventsPerMinute {
		t.Fatalf("%d pending, want %d", len(e.pending), sandboxEventsPerMinute)
	}
	now = now.Add(time.Minute)
	e.add(exitEvent("sb-late"))
	if len(e.pending) != sandboxEventsPerMinute+1 {
		t.Fatal("the next minute took nothing")
	}
}

// Pending events go in batches of sandboxEventBatch as sandbox-events; a batch whose send fails is sent again.
func TestPendingEventsAreSentInBatchesAndKeptOverAFailedSend(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var sent []control.Msg
	fail := true
	e := &sandboxEventExporter{now: func() time.Time { return now }, send: func(_ context.Context, m control.Msg) error {
		if fail {
			return errors.New("not connected")
		}
		sent = append(sent, m)
		return nil
	}}
	for i := range sandboxEventsPerMinute {
		e.add(exitEvent(fmt.Sprintf("sb-%d", i)))
	}
	if err := e.flush(context.Background()); err == nil || len(e.pending) != sandboxEventsPerMinute {
		t.Fatalf("a failed send: %v, %d pending", err, len(e.pending))
	}
	fail = false
	if err := e.flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 2 || len(sent[0].SandboxEvents) != sandboxEventBatch ||
		len(sent[1].SandboxEvents) != sandboxEventsPerMinute-sandboxEventBatch || len(e.pending) != 0 {
		t.Fatalf("sent %d messages, pending %d", len(sent), len(e.pending))
	}
	for _, m := range sent {
		if m.Type != "sandbox-events" {
			t.Fatalf("type %q", m.Type)
		}
	}
	if sent[0].SandboxEvents[0].ID != "sb-0" {
		t.Fatalf("the oldest goes first: %+v", sent[0].SandboxEvents[0])
	}
	// Full buckets are forgotten once they have been for a while.
	now = now.Add(sandboxEventForget)
	e.prune()
	if len(e.buckets) != 0 {
		t.Fatalf("%d buckets kept", len(e.buckets))
	}
}

// A bucket is forgotten once untouched for sandboxEventForget, drops and all: its drops are counted as abandoned.
func TestBucketsWithDropsAreForgottenToo(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	e := &sandboxEventExporter{now: func() time.Time { return now }}
	for range sandboxEventBurst + 5 {
		e.add(exitEvent("a"))
	}
	now = now.Add(sandboxEventForget)
	e.prune()
	if len(e.buckets) != 0 || e.abandoned != 5 {
		t.Fatalf("%d buckets kept, %d abandoned", len(e.buckets), e.abandoned)
	}
}

// Nothing goes before hello, and a backlog after an outage goes out at most sandboxEventsPerMinute a minute.
func TestEventsWaitForHelloAndABacklogIsPaced(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var sent []control.SandboxEvent
	hello := false
	e := &sandboxEventExporter{now: func() time.Time { return now }, ready: func() bool { return hello },
		send: func(_ context.Context, m control.Msg) error {
			sent = append(sent, m.SandboxEvents...)
			return nil
		}}
	for m := range 5 {
		for i := range sandboxEventsPerMinute {
			e.add(exitEvent(fmt.Sprintf("sb-%d-%d", m, i)))
		}
		now = now.Add(time.Minute)
	}
	if err := e.flush(context.Background()); err != nil || len(sent) != 0 {
		t.Fatalf("sent %d before hello (%v)", len(sent), err)
	}
	hello = true
	_ = e.flush(context.Background())
	if len(sent) != sandboxEventsPerMinute || len(e.pending) != 4*sandboxEventsPerMinute {
		t.Fatalf("first minute after the outage: sent %d, %d pending", len(sent), len(e.pending))
	}
	now = now.Add(time.Minute)
	_ = e.flush(context.Background())
	if len(sent) != 2*sandboxEventsPerMinute {
		t.Fatalf("second minute: sent %d", len(sent))
	}
}
