package main

import (
	"context"
	"sync"
	"testing"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/sbx"
)

// Review repro: a restarted host whose first key request fails transiently (the controller's link not up yet, or its
// key read failing once) must keep the kept checkpoint pending and store it once the keys come. Today the first failure
// marks it kept-unstorable for good: no later resume uploads it, and a drain never reports it lost.
func TestReviewTransientKeyFailureMakesKeptUnstorableForGood(t *testing.T) {
	ctx := t.Context()
	bucket := newAESBucket(t)
	meta := sbx.KeptMetadata{ID: testKeptID, Name: "named", Team: "acme", Template: "default", Base: "z1.default-v1.4096.8192"}
	_, keyWire := wireKeyEntry(testKeptID, 1, 0x44)
	var bridge *storedBridge
	log := &sentLog{}
	var mu sync.Mutex
	asks := 0
	_, sto, b, _ := makeTestHost(t, "hA", bucket, func(m control.Msg) {
		switch m.Type {
		case "sign-image":
			bridge.HandleMessage(ctx, wireRoundTrip(t, control.Msg{Type: "image-signature", ID: m.ID, Token: "img1.signed." + m.Manifest[:16]}))
		case "stored-keys-request":
			mu.Lock()
			asks++
			first := asks == 1
			mu.Unlock()
			if first {
				// The controller's answer to a transient failure (coordinator-do.ts: "kept checkpoint keys unavailable").
				go bridge.HandleMessage(ctx, wireRoundTrip(t, control.Msg{Type: "stored-keys", ReqID: m.ReqID, ID: m.ID,
					Epoch: m.Epoch, Error: "kept checkpoint keys unavailable: storage timeout"}))
				return
			}
			go bridge.HandleMessage(ctx, wireRoundTrip(t, control.Msg{Type: "stored-keys", ReqID: m.ReqID, ID: m.ID, Team: m.Team,
				Epoch: m.Epoch, Keys: []control.KeyEntry{keyWire}}))
		}
		_ = log.send(ctx, m)
	})
	bridge = b
	bridge.HandleMessage(ctx, wireRoundTrip(t, control.Msg{Type: "image-keys",
		Keys: []control.KeyEntry{{KID: "imgkid1", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}}))
	mgr := &fakeKeptManager{t: t, meta: meta, payload: "after a restart"}
	k := newKeptStore(sto, mgr, func(ctx context.Context, m control.Msg) error { return log.send(ctx, wireRoundTrip(t, m)) })
	bridge.kept = k
	k.Resume(ctx) // first ask fails transiently
	k.wg.Wait()
	k.Resume(ctx) // link back: a later resume should store it
	k.wg.Wait()
	if got := log.ofType("kept-unstorable"); len(got) != 0 {
		t.Errorf("one transient key failure made the kept checkpoint unstorable for good: %+v", got)
	}
	if !mgr.isStored(testKeptID) {
		t.Errorf("the kept checkpoint was never stored after the keys became available (asks=%d)", asks)
	}
}
