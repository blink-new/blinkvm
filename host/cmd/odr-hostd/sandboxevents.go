package main

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
)

// The sandbox events' export: what happened inside the host's sandboxes (sbx's guest watch, the exec API's process
// exits, VMs the kernel killed) goes to the controller within seconds, as sandbox-events messages the controller logs.
// It is rate-limited so a noisy sandbox costs a handful of log lines: each sandbox may send sandboxEventBurst events of
// one kind at once and one more every sandboxEventRefill, and the host sandboxEventsPerMinute in all. An event over
// either limit is counted, and the count rides on that sandbox's next event of its kind (Dropped).

const (
	sandboxEventBurst      = 10
	sandboxEventRefill     = time.Minute
	sandboxEventsPerMinute = 120
	// sandboxEventEvery is how often pending events are sent, and sandboxEventBatch the most in one message.
	sandboxEventEvery = 2 * time.Second
	sandboxEventBatch = 100
	// sandboxEventPending caps what waits while the controller is out of reach; beyond it the oldest events go.
	sandboxEventPending = 1000
	// sandboxEventForget: a bucket untouched this long is full again, so it is forgotten.
	sandboxEventForget = sandboxEventBurst * sandboxEventRefill
)

// sandboxEventExporter limits, batches and sends sandbox events. send delivers one message; ready says the connection
// has said hello (nil: always), since a controller drops what comes before it; now is its clock (nil for time.Now).
type sandboxEventExporter struct {
	send  func(ctx context.Context, m control.Msg) error
	ready func() bool
	now   func() time.Time

	mu      sync.Mutex
	pending []control.SandboxEvent
	buckets map[string]*eventBucket
	// minute is when the host's current minute began, and inMinute the events it took in it; sentMinute and
	// sentInMinute are the same for what it sent, so a backlog after an outage goes out at the same pace.
	minute       time.Time
	inMinute     int
	sentMinute   time.Time
	sentInMinute int
	// lost counts events dropped from a full queue while the controller was out of reach, and abandoned the drops of
	// sandboxes that sent nothing more before their bucket was forgotten.
	lost, abandoned int64
}

// eventBucket is one sandbox's allowance for one kind of event.
type eventBucket struct {
	tokens  float64
	at      time.Time
	dropped int64
}

func (e *sandboxEventExporter) clock() time.Time {
	if e.now != nil {
		return e.now()
	}
	return time.Now()
}

// add takes one event, or counts it as dropped when a limit is spent. It never blocks: it may run under a sandbox's
// lock (sbx.Manager.OnGuestEvent).
func (e *sandboxEventExporter) add(ev control.SandboxEvent) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.clock()
	if e.buckets == nil {
		e.buckets = map[string]*eventBucket{}
	}
	key := ev.ID + "\x00" + ev.Kind
	b := e.buckets[key]
	if b == nil {
		b = &eventBucket{tokens: sandboxEventBurst, at: now}
		e.buckets[key] = b
	}
	if el := now.Sub(b.at); el > 0 {
		b.tokens = min(sandboxEventBurst, b.tokens+el.Seconds()/sandboxEventRefill.Seconds())
		b.at = now
	}
	if now.Sub(e.minute) >= time.Minute {
		e.minute, e.inMinute = now, 0
	}
	if b.tokens < 1 || e.inMinute >= sandboxEventsPerMinute {
		b.dropped++
		return
	}
	b.tokens--
	e.inMinute++
	ev.Dropped, b.dropped = b.dropped, 0
	if len(e.pending) >= sandboxEventPending {
		e.pending = e.pending[1:]
		e.lost++
	}
	e.pending = append(e.pending, ev)
}

// flush sends what is pending in batches, at most sandboxEventsPerMinute a minute; the rest waits. A batch whose send
// fails goes back to the front of the queue.
func (e *sandboxEventExporter) flush(ctx context.Context) error {
	for {
		// Checked before every batch: a reconnect meanwhile puts a new connection in place before its hello.
		if e.ready != nil && !e.ready() {
			return nil
		}
		e.mu.Lock()
		now := e.clock()
		if now.Sub(e.sentMinute) >= time.Minute {
			e.sentMinute, e.sentInMinute = now, 0
		}
		n := min(len(e.pending), sandboxEventBatch, sandboxEventsPerMinute-e.sentInMinute)
		if n <= 0 {
			e.mu.Unlock()
			return nil
		}
		batch := append([]control.SandboxEvent(nil), e.pending[:n]...)
		e.pending = e.pending[n:]
		e.mu.Unlock()
		if err := e.send(ctx, control.Msg{Type: "sandbox-events", SandboxEvents: batch}); err != nil {
			e.mu.Lock()
			e.pending = append(batch, e.pending...)
			if over := len(e.pending) - sandboxEventPending; over > 0 {
				e.pending = e.pending[over:]
				e.lost += int64(over)
			}
			e.mu.Unlock()
			return err
		}
		e.mu.Lock()
		e.sentInMinute += len(batch)
		e.mu.Unlock()
		for _, ev := range batch {
			log.Printf("sandbox %s: %s", ev.ID, describeSandboxEvent(ev))
		}
	}
}

// prune forgets the buckets untouched for sandboxEventForget (full again by then); their drops are counted and logged.
func (e *sandboxEventExporter) prune() {
	e.mu.Lock()
	now := e.clock()
	var abandoned int64
	for k, b := range e.buckets {
		if now.Sub(b.at) >= sandboxEventForget {
			abandoned += b.dropped
			delete(e.buckets, k)
		}
	}
	e.abandoned += abandoned
	e.mu.Unlock()
	if abandoned > 0 {
		log.Printf("sandbox events: %d dropped by the rate limit for sandboxes that sent nothing since", abandoned)
	}
}

// run sends pending events every sandboxEventEvery until ctx ends.
func (e *sandboxEventExporter) run(ctx context.Context) {
	t := time.NewTicker(sandboxEventEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_ = e.flush(ctx)
			e.prune()
		}
	}
}

// describeSandboxEvent is one line for the daemon's log.
func describeSandboxEvent(ev control.SandboxEvent) string {
	switch ev.Kind {
	case control.SandboxEventOOM:
		return fmt.Sprintf("oom (%s): %d killed, %d in all", ev.Scope, ev.Count, ev.Total)
	case control.SandboxEventVMKilled:
		return "its VM was killed: " + ev.Detail
	case control.SandboxEventDisk:
		return fmt.Sprintf("root disk %.1f%% used (past %d%%)", ev.Percent, ev.Threshold)
	case control.SandboxEventExit:
		how := ev.Signal
		if ev.ExitCode != nil {
			how = fmt.Sprintf("exit %d", *ev.ExitCode)
		}
		return fmt.Sprintf("pid %d (%s) ended: %s after %d ms (background %t)", ev.PID, ev.Name, how, ev.RuntimeMs, ev.Background)
	}
	return ev.Kind
}
