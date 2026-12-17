package main

import (
	"bytes"
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/sbx"
	"github.com/blink-new/blinkvm/host/internal/stored"
)

// A87: a sandbox whose only copy is a host snapshot's chain (an older daemon kept it on its disk alone) moves as
// itself. The wake names the snapshot (fromKept): the new host reads its chain read-only under the snapshot's keys,
// adopts it as the sandbox, paused, at the wake's epoch, and stores it under the sandbox's own id, sealed under the
// sandbox's own key; the snapshot's head is untouched. A sandbox with a head of its own, a wake that does not keep it
// paused, and a snapshot of another sandbox are refused before anything is adopted.
func TestWakeStoredFromKeptAdoptsTheSnapshotAsItsSandboxAndStoresIt(t *testing.T) {
	ctx := t.Context()
	bucket := newAESBucket(t)
	const payload = "A87_KEPT_MOVE_PAYLOAD"
	const boxID = "hA-00000000000000aa"
	meta := sbx.KeptMetadata{ID: testKeptID, Name: "a87", Team: "acme", SourceID: boxID, Template: "default",
		Base: "z1.default-v1.4096.8192", VMM: "vmm-v1", StoredFormat: 1, VCPUs: 1, MemMiB: 1, Workdir: "/work"}
	_, keptKey := wireKeyEntry(testKeptID, 1, 0x42)
	keptKeys := control.Msg{Type: "stored-keys", ID: testKeptID, Team: "acme", Epoch: 1, Keys: []control.KeyEntry{keptKey}}
	_, boxKey := wireKeyEntry(boxID, 2, 0x43)
	bridges := map[string]*storedBridge{}
	sent := map[string]*sentLog{"hA": {}, "hB": {}}
	route := func(host string) func(control.Msg) {
		return func(m control.Msg) {
			switch m.Type {
			case "sign-image":
				bridges[host].HandleMessage(ctx, wireRoundTrip(t, control.Msg{Type: "image-signature", ID: m.ID, Token: "img1.signed." + m.Manifest[:16]}))
			case "stored-keys-request":
				// The controller answers the lease holder: the sandbox's own key of the wake's epoch.
				if m.ID == boxID && m.Epoch == 2 {
					go bridges[host].HandleMessage(ctx, control.Msg{Type: "stored-keys", ReqID: m.ReqID, ID: boxID, Team: "acme", Epoch: 2, Keys: []control.KeyEntry{boxKey}})
				} else {
					go bridges[host].HandleMessage(ctx, control.Msg{Type: "stored-keys", ReqID: m.ReqID, ID: m.ID, Epoch: m.Epoch, Error: "no keys for it"})
				}
			}
			_ = sent[host].send(ctx, m)
		}
	}
	_, stoA, bridgeA, _ := makeTestHost(t, "hA", bucket, route("hA"))
	mgrB, stoB, bridgeB, _ := makeTestHost(t, "hB", bucket, route("hB"))
	bridges["hA"], bridges["hB"] = bridgeA, bridgeB
	for _, b := range []*storedBridge{bridgeA, bridgeB} {
		b.HandleMessage(ctx, wireRoundTrip(t, control.Msg{Type: "image-keys",
			Keys: []control.KeyEntry{{KID: "imgkid1", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}}))
		b.HandleMessage(ctx, wireRoundTrip(t, keptKeys))
	}
	// Host A (the sandbox's old host) keeps the snapshot and uploads its chain.
	keptA := newKeptStore(stoA, &fakeKeptManager{t: t, meta: meta, payload: payload}, func(ctx context.Context, m control.Msg) error {
		route("hA")(wireRoundTrip(t, m))
		return nil
	})
	bridgeA.kept = keptA
	keptA.Kept(meta)
	keptA.wg.Wait()
	if r := sent["hA"].ofType("kept-stored"); len(r) != 1 {
		t.Fatalf("kept-stored: %+v", sent["hA"].msgs)
	}
	keptHead, keptTag, err := bucket.GetHead(ctx, stored.Ref{Team: "acme", ID: testKeptID})
	if err != nil || keptTag == "" {
		t.Fatalf("the snapshot's head: %v", err)
	}
	// Host B moves the sandbox from the snapshot.
	bridgeB.kept = newKeptStore(stoB, &fakeKeptManager{t: t}, sent["hB"].send)
	bridgeB.giveToStore = mgrB.GiveToStore
	// The wake names no idle time: the adopted sandbox idles after the host's own setting, never "never".
	var idleAsked atomic.Int32
	bridgeB.defaultIdle = func() time.Duration { idleAsked.Add(1); return mgrB.DefaultIdle() }
	wake := func(reqID string, edit func(*control.Msg)) control.Msg {
		t.Helper()
		m := control.Msg{Type: "wake-stored", ReqID: reqID, ID: boxID, Team: "acme", Session: "ses_1", Template: "default",
			Base: meta.Base, Epoch: 2, Nonce: "n-" + reqID, Keys: []control.KeyEntry{boxKey}, KeepPaused: true,
			FromKept: &control.KeptSource{ID: testKeptID, Base: meta.Base, StoredFormat: 1, CreatedMs: 1_800_000_000_000,
				PausedAtMs: 1_800_000_600_000, TTLSeconds: 300}}
		if edit != nil {
			edit(&m)
		}
		bridgeB.HandleMessage(ctx, wireRoundTrip(t, m))
		bridgeB.Wait()
		for _, r := range sent["hB"].ofType("woken") {
			if r.ReqID == reqID {
				return r
			}
		}
		t.Fatalf("no woken reply to %s", reqID)
		return control.Msg{}
	}
	if r := wake("not-paused", func(m *control.Msg) { m.KeepPaused = false }); r.Error == "" || mgrB.HasLive("acme", boxID) {
		t.Fatalf("a fromKept wake that does not keep the sandbox paused: %+v", r)
	}
	other := func(m *control.Msg) { m.ID, m.Nonce = "hA-00000000000000bb", "n-other" }
	if r := wake("other", other); r.Error == "" || !strings.Contains(r.Error, "kept_not_of_sandbox") || !r.NotAdmitted {
		t.Fatalf("a snapshot adopted as another sandbox: %+v", r)
	}
	// A resend of that wake gets its refusal again.
	if r := wake("other-again", other); !r.NotAdmitted || !strings.Contains(r.Error, "kept_not_of_sandbox") {
		t.Fatalf("a resend of a refused fromKept wake: %+v", r)
	}
	r := wake("move", nil)
	if r.Error != "" || r.Paused == nil || !*r.Paused || r.Epoch != 2 {
		t.Fatalf("the move from the snapshot: %+v", r)
	}
	if !mgrB.HasLive("acme", boxID) {
		t.Fatal("the sandbox is not on its new host")
	}
	if idleAsked.Load() == 0 {
		t.Fatal("the adopted sandbox did not take the host's idle setting")
	}
	// Given to the store under its own id: it goes up sealed under its own key of the wake's epoch.
	if err := stoB.Upload(ctx, boxID); err != nil {
		t.Fatalf("the sandbox's own upload: %v", err)
	}
	head, tag, err := bucket.GetHead(ctx, stored.Ref{Team: "acme", ID: boxID})
	if err != nil || tag == "" || head.Epoch != 2 || len(head.Chain) != 1 || head.Chain[0].Kid != boxKey.KID {
		t.Fatalf("the sandbox's own head: %+v (%q) %v", head, tag, err)
	}
	if !stoB.Holds(boxID, head.Chain[0].CkGen, head.Chain[0].CkN) {
		t.Fatal("the new host does not hold the sandbox's chain")
	}
	raw, err := bucket.rawBytesUnder("state/acme/" + boxID)
	if err != nil || len(raw) == 0 || bytes.Contains(raw, []byte(payload)) {
		t.Fatalf("the sandbox's own chain is not sealed: %v", err)
	}
	// The snapshot is only read: its head is as it was.
	after, afterTag, err := bucket.GetHead(ctx, stored.Ref{Team: "acme", ID: testKeptID})
	if err != nil || afterTag != keptTag || after.Epoch != keptHead.Epoch || after.Holder != keptHead.Holder {
		t.Fatalf("the snapshot's head changed: %+v -> %+v (%v)", keptHead, after, err)
	}
	// A sandbox with a head of its own is never adopted from a snapshot.
	if r := wake("again", func(m *control.Msg) { m.Epoch, m.Keys = 3, nil }); r.Error == "" || !strings.Contains(r.Error, "has a head") {
		t.Fatalf("a move from a snapshot over the sandbox's own head: %+v", r)
	}
}

// A sandbox adopted from a host snapshot idles after the wake's idle time, or the host's own setting when the wake
// names none: never 0 (it would never pause itself) unless the host never idles.
func TestKeptIdleAfterIsTheWakesOrTheHostsOwn(t *testing.T) {
	def := func() time.Duration { return 45 * time.Second }
	for _, c := range []struct {
		ms   int64
		def  func() time.Duration
		want time.Duration
	}{
		{120_000, def, 2 * time.Minute},
		{0, def, 45 * time.Second},
		{-1, def, 45 * time.Second},
		{0, nil, sbx.DefaultIdle},
		{0, func() time.Duration { return 0 }, 0},
	} {
		if got := keptIdleAfter(c.ms, c.def); got != c.want {
			t.Errorf("keptIdleAfter(%d) = %v, want %v", c.ms, got, c.want)
		}
	}
}
