package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
)

func newTestExporter(sent *[]control.Msg, fail *bool) *connExporter {
	owners := map[int][2]string{3000: {"583231", "vm1"}, 3001: {"9919", "vm2"}}
	return &connExporter{
		owner: func(slot int) (string, string) { o := owners[slot]; return o[0], o[1] },
		send: func(_ context.Context, m control.Msg) error {
			if *fail {
				return errors.New("not connected")
			}
			*sent = append(*sent, m)
			return nil
		},
		stats: func() control.ConnStats { return control.ConnStats{Delivered: 7} },
	}
}

func TestEachConnectionIsSentUnderItsOwnAccount(t *testing.T) {
	var sent []control.Msg
	fail := false
	e := newTestExporter(&sent, &fail)
	at := time.UnixMilli(1765190000123)
	e.add(connEvent{At: at, Slot: 3000, Proto: 6, Dst: "140.82.112.3", DPort: 443})
	e.add(connEvent{At: at, Slot: 3001, Proto: 17, Dst: "1.1.1.1", DPort: 53})
	e.add(connEvent{At: at, Slot: 3999, Proto: 6, Dst: "10.0.0.1", DPort: 80}) // no VM holds 3999
	if err := e.flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 1 || len(sent[0].Connections) != 2 {
		t.Fatalf("sent %+v", sent)
	}
	a, b := sent[0].Connections[0], sent[0].Connections[1]
	if a.AccountID != "583231" || a.VMID != "vm1" || a.Proto != "tcp" || a.DPort != 443 || a.UnixMs != 1765190000123 {
		t.Fatalf("first record %+v", a)
	}
	if b.AccountID != "9919" || b.Proto != "udp" {
		t.Fatalf("second record %+v", b)
	}
	if st := sent[0].ConnStats; st == nil || st.Unowned != 1 || st.Delivered != 7 || sent[0].ConnSeq != 1 {
		t.Fatalf("stats %+v seq %d", st, sent[0].ConnSeq)
	}
}

func TestAFailedSendKeepsRecordsAndBatchesAreCapped(t *testing.T) {
	var sent []control.Msg
	fail := true
	e := newTestExporter(&sent, &fail)
	for i := 0; i < connBatch+10; i++ {
		e.add(connEvent{At: time.Now(), Slot: 3000, Proto: 6, Dst: "140.82.112.3", DPort: 443})
	}
	if err := e.flush(context.Background()); err == nil {
		t.Fatal("a failed send reported success")
	}
	fail = false
	if err := e.flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 2 || len(sent[0].Connections) != connBatch || len(sent[1].Connections) != 10 {
		t.Fatalf("batches %d", len(sent))
	}
	if sent[0].ConnSeq != 1 || sent[1].ConnSeq != 2 {
		t.Fatalf("seqs %d %d", sent[0].ConnSeq, sent[1].ConnSeq)
	}
}

func TestPendingIsBoundedAndCountsWhatItDrops(t *testing.T) {
	var sent []control.Msg
	fail := false
	e := newTestExporter(&sent, &fail)
	for i := 0; i < connPending+5; i++ {
		e.add(connEvent{At: time.Now(), Slot: 3001, Proto: 6, Dst: "1.1.1.1", DPort: 443})
	}
	if len(e.pending) != connPending || e.dropped != 5 {
		t.Fatalf("pending %d dropped %d", len(e.pending), e.dropped)
	}
}

func TestConnExporterNamespacesRunnersSeparatelyOnMixedHosts(t *testing.T) {
	var sent []control.Msg
	owners := map[int][2]string{
		3000: {"583231", "ci-vm"},
		3001: {"sbx:583231", "sbx-vm"},
	}
	e := &connExporter{
		owner:            func(slot int) (string, string) { o := owners[slot]; return o[0], o[1] },
		namespaceRunners: true,
		send: func(_ context.Context, m control.Msg) error {
			sent = append(sent, m)
			return nil
		},
		stats: func() control.ConnStats { return control.ConnStats{} },
	}
	at := time.UnixMilli(1765190000123)
	e.add(connEvent{At: at, Slot: 3000, Proto: 6, Dst: "1.1.1.1", DPort: 443})
	e.add(connEvent{At: at, Slot: 3001, Proto: 6, Dst: "8.8.8.8", DPort: 443})
	if err := e.flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 1 || len(sent[0].Connections) != 2 {
		t.Fatalf("sent = %+v", sent)
	}
	if got := sent[0].Connections[0].AccountID; got != "gh:583231" {
		t.Fatalf("runner accountId = %q, want gh:583231", got)
	}
	if got := sent[0].Connections[1].AccountID; got != "sbx:583231" {
		t.Fatalf("sandbox accountId = %q, want sbx:583231", got)
	}
}
