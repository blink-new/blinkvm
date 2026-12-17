package main

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
)

const (
	runnerAccountPrefix  = "gh:"
	sandboxAccountPrefix = "sbx:"
)

// The connection log's export (architecture 4.8, rule 6; isolation check A10): every new outbound connection of a
// jailed host's VMs goes to the controller within seconds, named by the account whose VM made it, so each account
// reads its own connections and nobody else's.

const (
	// connBatch caps the records in one message.
	connBatch = 2000
	// connPending caps what waits while the controller is unreachable; beyond it the oldest records go, counted.
	connPending = 20000
	// connEvery is how often pending records are sent.
	connEvery = 10 * time.Second
)

// connEvent is one record as the host's log saw it, before its owner is known.
type connEvent struct {
	At        time.Time
	Slot      int
	Account   string
	VM        string
	Ephemeral bool
	Proto     uint8
	Dst       string
	DPort     uint16
}

// connExporter batches records by owner and sends them. owner names the account and VM that hold a slot ("" when no
// VM does: the record is counted, never guessed); send delivers one message; stats reads the log's own losses.
type connExporter struct {
	owner func(slot int) (account, vmID string)
	send  func(ctx context.Context, m control.Msg) error
	stats func() control.ConnStats
	// namespaceRunners tags bare CI runner account ids with "gh:" on mixed hosts that also serve jailed sandboxes
	// (whose trust domains already carry "sbx:") so an account running both workloads never drops connection logs.
	namespaceRunners bool

	mu      sync.Mutex
	pending []control.ConnRecord
	seq     int64
	unowned uint64
	dropped uint64
}

// add names a record's owner at once, while its VM still holds the slot, and queues it.
func (e *connExporter) add(ev connEvent) {
	account, vmID := ev.Account, ev.VM
	// Ephemeral public-ready slots always stamp their own occupant owner at read time; never fall back to e.owner(slot)
	// if Account is empty (an unclaimed clone that was destroyed), so a buffered event can never bill the next occupant.
	if account == "" && !ev.Ephemeral {
		account, vmID = e.owner(ev.Slot)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if account == "" {
		e.unowned++
		return
	}
	if e.namespaceRunners && !strings.HasPrefix(account, sandboxAccountPrefix) && !strings.HasPrefix(account, runnerAccountPrefix) {
		account = runnerAccountPrefix + account
	}
	if len(e.pending) >= connPending {
		e.pending = e.pending[1:]
		e.dropped++
	}
	e.pending = append(e.pending, control.ConnRecord{
		UnixMs: ev.At.UnixMilli(), AccountID: account, VMID: vmID, Proto: protoName(ev.Proto), Dst: ev.Dst, DPort: ev.DPort,
	})
}

// flush sends what is pending in batches. A batch leaves the queue when it is taken and goes back to its front if the
// send fails, keeping its sequence number, so the controller drops it if a retry repeats it.
func (e *connExporter) flush(ctx context.Context) error {
	for {
		e.mu.Lock()
		n := min(len(e.pending), connBatch)
		if n == 0 {
			e.mu.Unlock()
			return nil
		}
		batch := append([]control.ConnRecord(nil), e.pending[:n]...)
		e.pending = e.pending[n:]
		st := e.stats()
		st.Unowned, st.Dropped = e.unowned, e.dropped
		seq := e.seq + 1
		e.mu.Unlock()
		if err := e.send(ctx, control.Msg{Type: "connections", Connections: batch, ConnSeq: seq, ConnStats: &st}); err != nil {
			e.mu.Lock()
			e.pending = append(batch, e.pending...)
			if over := len(e.pending) - connPending; over > 0 {
				e.pending = e.pending[over:]
				e.dropped += uint64(over)
			}
			e.mu.Unlock()
			return err
		}
		e.mu.Lock()
		e.seq = seq
		e.mu.Unlock()
	}
}

// run reads records until ctx ends and sends them every connEvery.
func (e *connExporter) run(ctx context.Context, in <-chan connEvent) {
	t := time.NewTicker(connEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-in:
			e.add(ev)
		case <-t.C:
			_ = e.flush(ctx)
		}
	}
}

func protoName(p uint8) string {
	switch p {
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 1:
		return "icmp"
	}
	return "ip"
}
