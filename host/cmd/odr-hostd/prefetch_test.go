package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/sbx"
	"github.com/blink-new/blinkvm/host/internal/stored"
)

// moveHosts is host A (the sandbox's owner, whose image signing the simulated controller answers) and host B (a move's
// target, whose messages to the controller are recorded), both with the image keys installed.
func moveHosts(t *testing.T, bucket *aesBucket, onB func(control.Msg)) (mgrA *sbx.Manager, stoA *stored.Stored, bridgeA *storedBridge, mgrB *sbx.Manager, bridgeB *storedBridge) {
	t.Helper()
	ctx := t.Context()
	mgrA, stoA, bridgeA, _ = makeTestHost(t, "hA", bucket, func(m control.Msg) {
		if m.Type == "sign-image" {
			bridgeA.HandleMessage(ctx, wireRoundTrip(t, control.Msg{Type: "image-signature", ID: m.ID,
				Token: "img1.signed." + m.Manifest[:16]}))
		}
	})
	mgrB, _, bridgeB, _ = makeTestHost(t, "hB", bucket, onB)
	bridgeB.diskHeadroom = func() (int64, int64, int64, bool) {
		return int64(80) << 30, int64(100) << 30, int64(70) << 30, true
	}
	for _, b := range []*storedBridge{bridgeA, bridgeB} {
		b.HandleMessage(ctx, wireRoundTrip(t, control.Msg{Type: "image-keys",
			Keys: []control.KeyEntry{{KID: "imgkid1", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}}))
	}
	return mgrA, stoA, bridgeA, mgrB, bridgeB
}

// A move in two phases: the target builds the sandbox's stored checkpoint ahead (prefetch-stored) with nothing claimed,
// then the wake-stored with the same nonce (the cutover) uses it and downloads nothing.
func TestAMoveInTwoPhasesStagesWithoutClaimingThenTheCutoverUsesTheStagedCheckpoint(t *testing.T) {
	ctx := t.Context()
	bucket := newAESBucket(t)
	var (
		mu   sync.Mutex
		sent []control.Msg
	)
	mgrA, stoA, bridgeA, mgrB, bridgeB := moveHosts(t, bucket, func(m control.Msg) {
		mu.Lock()
		sent = append(sent, m)
		mu.Unlock()
	})
	reply := func(typ, reqID string) control.Msg {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		for i := len(sent) - 1; i >= 0; i-- {
			if sent[i].Type == typ && sent[i].ReqID == reqID {
				return sent[i]
			}
		}
		t.Fatalf("no %s reply to %s", typ, reqID)
		return control.Msg{}
	}

	// Host A holds the sandbox and stored one checkpoint at epoch 1.
	const payload = "MOVED_GUEST_MEMORY"
	id := "hA-move1"
	ref := stored.Ref{Team: "acme", ID: id, Template: "default", Base: "sandbox-default:1"}
	_, k1Wire := wireKeyEntry(id, 1, 0x11)
	seedLiveLocal(t, mgrA, "acme", id, "ses_1", 1, payload)
	bridgeA.HandleMessage(ctx, wireRoundTrip(t, control.Msg{Type: "stored-keys", ID: id, Team: "acme", Epoch: 1,
		Keys: []control.KeyEntry{k1Wire}}))
	ck := filepath.Join(t.TempDir(), "ck-a1")
	writePlainLocalCheckpoint(t, ck, "acme", id, "ses_1", 1, payload)
	if err := stoA.Checkpointed(ctx, ref, 1, 1, 100, ck); err != nil {
		t.Fatal(err)
	}
	if err := stoA.Upload(ctx, id); err != nil {
		t.Fatal(err)
	}
	before, etagBefore, err := bucket.GetHead(ctx, ref)
	if err != nil || etagBefore == "" {
		t.Fatalf("head before: %v %q", err, etagBefore)
	}

	// Phase 1 on host B: staged, answered with the head's epoch, and the head untouched.
	bridgeB.HandleMessage(ctx, wireRoundTrip(t, control.Msg{Type: "prefetch-stored", ReqID: "p1", ID: id, Team: "acme",
		Template: "default", Base: "sandbox-default:1", Epoch: 1, Nonce: "mv-1", Keys: []control.KeyEntry{k1Wire}}))
	bridgeB.Wait()
	p := reply("prefetched", "p1")
	if p.Error != "" || p.Epoch != 1 || p.Nonce != "mv-1" || p.ID != id {
		t.Fatalf("prefetched = %+v, want epoch 1 nonce mv-1 and no error", p)
	}
	after, etagAfter, _ := bucket.GetHead(ctx, ref)
	if etagAfter != etagBefore || after.Epoch != before.Epoch || after.Holder != before.Holder {
		t.Fatalf("the prefetch claimed the head: %+v -> %+v", before, after)
	}
	stage := filepath.Join(mgrB.LocalRoot(), ".prefetch-"+id+"-mv-1")
	if _, err := os.Stat(stage); err != nil {
		t.Fatalf("no staged checkpoint at %s: %v", stage, err)
	}
	if got := mgrB.All(); len(got) != 0 {
		t.Fatalf("a prefetch adopted something on host B: %+v", got)
	}

	// Phase 2, the cutover: the wake with the same nonce uses what was staged.
	_, k2Wire := wireKeyEntry(id, 2, 0x22)
	bridgeB.HandleMessage(ctx, wireRoundTrip(t, control.Msg{Type: "wake-stored", ReqID: "w1", ID: id, Team: "acme",
		Session: "ses_1", Template: "default", Base: "sandbox-default:1", Epoch: 2, Nonce: "mv-1", KeepPaused: true,
		Keys: []control.KeyEntry{k1Wire, k2Wire}}))
	bridgeB.Wait()
	w := reply("woken", "w1")
	if w.Error != "" || w.HeadEpoch != 2 {
		t.Fatalf("cutover woken = %+v", w)
	}
	if w.WakeTimings["staged"] != 1 {
		t.Fatalf("the cutover downloaded instead of using the staged checkpoint: timings %v", w.WakeTimings)
	}
	mem, err := os.ReadFile(filepath.Join(mgrB.LocalRoot(), id, "mem.bin"))
	if err != nil || string(mem) != payload {
		t.Fatalf("host B's adopted memory = %q (%v), want the staged payload", mem, err)
	}
	if _, err := os.Stat(stage); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the staging directory outlived its cutover: %v", err)
	}
}

func TestACanceledOrUnmatchedPrefetchStagesNothingForAWake(t *testing.T) {
	ctx := t.Context()
	bucket := newAESBucket(t)
	var (
		mu   sync.Mutex
		sent []control.Msg
	)
	mgrA, stoA, bridgeA, mgrB, bridgeB := moveHosts(t, bucket, func(m control.Msg) {
		mu.Lock()
		sent = append(sent, m)
		mu.Unlock()
	})
	id := "hA-move2"
	ref := stored.Ref{Team: "acme", ID: id, Template: "default", Base: "sandbox-default:1"}
	_, k1Wire := wireKeyEntry(id, 1, 0x11)
	seedLiveLocal(t, mgrA, "acme", id, "ses_1", 1, "P")
	bridgeA.HandleMessage(ctx, wireRoundTrip(t, control.Msg{Type: "stored-keys", ID: id, Team: "acme", Epoch: 1,
		Keys: []control.KeyEntry{k1Wire}}))
	ck := filepath.Join(t.TempDir(), "ck")
	writePlainLocalCheckpoint(t, ck, "acme", id, "ses_1", 1, "P")
	if err := stoA.Checkpointed(ctx, ref, 1, 1, 100, ck); err != nil {
		t.Fatal(err)
	}
	if err := stoA.Upload(ctx, id); err != nil {
		t.Fatal(err)
	}
	prefetch := func(nonce string) {
		bridgeB.HandleMessage(ctx, wireRoundTrip(t, control.Msg{Type: "prefetch-stored", ReqID: "p-" + nonce, ID: id,
			Team: "acme", Template: "default", Base: "sandbox-default:1", Epoch: 1, Nonce: nonce,
			Keys: []control.KeyEntry{k1Wire}}))
		bridgeB.Wait()
	}
	stageOf := func(nonce string) string { return filepath.Join(mgrB.LocalRoot(), ".prefetch-"+id+"-"+nonce) }

	// A resend of the same first phase builds nothing again: the staged checkpoint stays as it was, and is answered.
	prefetch("a")
	info, err := os.Stat(stageOf("a"))
	if err != nil {
		t.Fatalf("no staging after the first prefetch: %v", err)
	}
	prefetch("a")
	again, err := os.Stat(stageOf("a"))
	if err != nil || !again.ModTime().Equal(info.ModTime()) {
		t.Fatalf("a resend rebuilt the staging: %v (%v -> %v)", err, info.ModTime(), again.ModTime())
	}
	mu.Lock()
	answers := 0
	for _, m := range sent {
		if m.Type == "prefetched" && m.ReqID == "p-a" && m.Error == "" && m.Epoch == 1 {
			answers++
		}
	}
	mu.Unlock()
	if answers != 2 {
		t.Fatalf("prefetched answers to the first phase and its resend = %d, want 2", answers)
	}
	// A newer prefetch of the sandbox replaces the older one, whose staging goes.
	prefetch("b")
	if _, err := os.Stat(stageOf("a")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the replaced prefetch's staging is still there: %v", err)
	}
	// prefetch-cancel ends it.
	bridgeB.HandleMessage(ctx, wireRoundTrip(t, control.Msg{Type: "prefetch-cancel", ID: id, Nonce: "b"}))
	bridgeB.Wait()
	if _, err := os.Stat(stageOf("b")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a canceled prefetch's staging is still there: %v", err)
	}
	// A wake whose nonce names no prefetch downloads, as before.
	prefetch("c")
	_, k2Wire := wireKeyEntry(id, 2, 0x22)
	bridgeB.HandleMessage(ctx, wireRoundTrip(t, control.Msg{Type: "wake-stored", ReqID: "w", ID: id, Team: "acme",
		Session: "ses_1", Template: "default", Base: "sandbox-default:1", Epoch: 2, Nonce: "other", KeepPaused: true,
		Keys: []control.KeyEntry{k1Wire, k2Wire}}))
	bridgeB.Wait()
	mu.Lock()
	var w control.Msg
	for _, m := range sent {
		if m.Type == "woken" && m.ReqID == "w" {
			w = m
		}
	}
	mu.Unlock()
	if w.Error != "" || w.WakeTimings["staged"] != 0 {
		t.Fatalf("a wake with another nonce = %+v, want a plain download (staged 0)", w)
	}
}

func TestADaemonStartRemovesStagingItLeftBehind(t *testing.T) {
	root := t.TempDir()
	left := filepath.Join(root, ".prefetch-h1-x-n1")
	keep := filepath.Join(root, "h1-keep")
	for _, d := range []string{left, keep} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	newStoredBridge(storedBridgeOptions{HostID: "h1", LocalRoot: root, ReqTimeout: time.Second})
	if _, err := os.Stat(left); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("leftover staging survived a start: %v", err)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatalf("a start removed a sandbox's directory: %v", err)
	}
}

func seedStoredSandbox(t *testing.T, mgrA *sbx.Manager, stoA *stored.Stored, bridgeA *storedBridge, id, payload string) control.KeyEntry {
	t.Helper()
	ctx := t.Context()
	ref := stored.Ref{Team: "acme", ID: id, Template: "default", Base: "sandbox-default:1"}
	_, k1Wire := wireKeyEntry(id, 1, byte(len(id)+len(payload)))
	seedLiveLocal(t, mgrA, "acme", id, "ses_1", 1, payload)
	bridgeA.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type: "stored-keys", ID: id, Team: "acme", Epoch: 1, Keys: []control.KeyEntry{k1Wire},
	}))
	ck := filepath.Join(t.TempDir(), "ck-"+id)
	writePlainLocalCheckpoint(t, ck, "acme", id, "ses_1", 1, payload)
	if err := stoA.Checkpointed(ctx, ref, 1, 1, 100, ck); err != nil {
		t.Fatal(err)
	}
	if err := stoA.Upload(ctx, id); err != nil {
		t.Fatal(err)
	}
	return k1Wire
}

func TestForResumePrefetchSkipsRoomCheckReleasesDiskAndMatchesAnyWakeNonce(t *testing.T) {
	ctx := t.Context()
	bucket := newAESBucket(t)
	var (
		mu   sync.Mutex
		sent []control.Msg
	)
	mgrA, stoA, bridgeA, mgrB, bridgeB := moveHosts(t, bucket, func(m control.Msg) {
		mu.Lock()
		sent = append(sent, m)
		mu.Unlock()
	})
	// Simulate host B temporarily having no wake room: ForResume claims nothing and still stages, while a move prefetch
	// is refused as ErrHostFull.
	bridgeB.roomForWake = func(string, string) bool { return false }

	const payload = "EVICTED_RESUME_MEMORY"
	id := "hA-res1"
	k1Wire := seedStoredSandbox(t, mgrA, stoA, bridgeA, id, payload)

	// Move prefetch (ForResume: false) is refused when roomForWake is false.
	bridgeB.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type: "prefetch-stored", ReqID: "pm", ID: id, Team: "acme", Template: "default",
		Base: "sandbox-default:1", Epoch: 1, Nonce: "mv-denied", Keys: []control.KeyEntry{k1Wire},
	}))
	bridgeB.Wait()
	mu.Lock()
	var pm control.Msg
	for _, m := range sent {
		if m.Type == "prefetched" && m.ReqID == "pm" {
			pm = m
		}
	}
	mu.Unlock()
	if pm.Error == "" {
		t.Fatalf("move prefetch with no wake room succeeded: %+v", pm)
	}

	// ForResume prefetch stages even while roomForWake is false, with custom retention TTL.
	bridgeB.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type: "prefetch-stored", ReqID: "pr1", ID: id, Team: "acme", Template: "default",
		Base: "sandbox-default:1", Epoch: 1, Nonce: "pref-1", ForResume: true, PrefetchTTLSeconds: 7200,
		Keys: []control.KeyEntry{k1Wire},
	}))
	bridgeB.Wait()
	mu.Lock()
	var pr control.Msg
	for _, m := range sent {
		if m.Type == "prefetched" && m.ReqID == "pr1" {
			pr = m
		}
	}
	mu.Unlock()
	if pr.Error != "" || !pr.ForResume || pr.Epoch != 1 || pr.Bytes <= 0 {
		t.Fatalf("forResume prefetched = %+v, want ok with forResume=true, epoch=1, bytes>0", pr)
	}
	stage := filepath.Join(mgrB.LocalRoot(), ".prefetch-"+id+"-pref-1")
	if _, err := os.Stat(stage); err != nil {
		t.Fatalf("staged dir missing: %v", err)
	}

	// Later, room frees up and a wake arrives with a completely different nonce: it adopts the staged checkpoint.
	bridgeB.roomForWake = func(string, string) bool { return true }
	_, k2Wire := wireKeyEntry(id, 2, 0x22)
	bridgeB.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type: "wake-stored", ReqID: "w1", ID: id, Team: "acme", Session: "ses_1",
		Template: "default", Base: "sandbox-default:1", Epoch: 2, Nonce: "wake-different-nonce",
		KeepPaused: true, Keys: []control.KeyEntry{k1Wire, k2Wire},
	}))
	bridgeB.Wait()
	mu.Lock()
	var w control.Msg
	for _, m := range sent {
		if m.Type == "woken" && m.ReqID == "w1" {
			w = m
		}
	}
	mu.Unlock()
	if w.Error != "" || w.HeadEpoch != 2 || w.WakeTimings["staged"] != 1 {
		t.Fatalf("woken = %+v, want staged=1 and no error", w)
	}
	mem, err := os.ReadFile(filepath.Join(mgrB.LocalRoot(), id, "mem.bin"))
	if err != nil || string(mem) != payload {
		t.Fatalf("adopted mem = %q (%v), want %q", mem, err, payload)
	}
	if _, err := os.Stat(stage); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staging dir survived wake: %v", err)
	}
}

func TestForResumePrefetchLRUBudgetEvictsOldestAndNotifiesController(t *testing.T) {
	ctx := t.Context()
	bucket := newAESBucket(t)
	var (
		mu   sync.Mutex
		sent []control.Msg
	)
	mgrA, stoA, bridgeA, mgrB, bridgeB := moveHosts(t, bucket, func(m control.Msg) {
		mu.Lock()
		sent = append(sent, m)
		mu.Unlock()
	})
	k1 := seedStoredSandbox(t, mgrA, stoA, bridgeA, "hA-lru1", "PAYLOAD_ONE_11111111")
	k2 := seedStoredSandbox(t, mgrA, stoA, bridgeA, "hA-lru2", "PAYLOAD_TWO_22222222")
	k3 := seedStoredSandbox(t, mgrA, stoA, bridgeA, "hA-lru3", "PAYLOAD_THREE_333333")

	// Stage #1 first to measure its exact on-disk bytes, then cap budget at 2x so #3 evicts #1 (oldest).
	sendPref := func(reqID, id, nonce string, k control.KeyEntry) control.Msg {
		t.Helper()
		bridgeB.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
			Type: "prefetch-stored", ReqID: reqID, ID: id, Team: "acme", Template: "default",
			Base: "sandbox-default:1", Epoch: 1, Nonce: nonce, ForResume: true, PrefetchTTLSeconds: 3600,
			Keys: []control.KeyEntry{k},
		}))
		bridgeB.Wait()
		mu.Lock()
		defer mu.Unlock()
		for i := len(sent) - 1; i >= 0; i-- {
			if sent[i].Type == "prefetched" && sent[i].ReqID == reqID {
				return sent[i]
			}
		}
		t.Fatalf("no prefetched reply for %s", reqID)
		return control.Msg{}
	}

	p1 := sendPref("p1", "hA-lru1", "n1", k1)
	if p1.Error != "" || p1.Bytes <= 0 {
		t.Fatalf("p1 = %+v", p1)
	}
	// Cap total budget to fit at most 2 entries (2 * p1.Bytes + 1).
	bridgeB.stagingMu.Lock()
	bridgeB.resumePrefetchMaxBytes = p1.Bytes*2 + 1
	bridgeB.stagingMu.Unlock()

	p2 := sendPref("p2", "hA-lru2", "n2", k2)
	if p2.Error != "" {
		t.Fatalf("p2 = %+v", p2)
	}
	p3 := sendPref("p3", "hA-lru3", "n3", k3)
	if p3.Error != "" {
		t.Fatalf("p3 = %+v", p3)
	}

	// #1 (oldest) must be evicted and its directory deleted; #2 and #3 remain.
	if _, err := os.Stat(filepath.Join(mgrB.LocalRoot(), ".prefetch-hA-lru1-n1")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("oldest entry lru1 still on disk: %v", err)
	}
	if _, err := os.Stat(filepath.Join(mgrB.LocalRoot(), ".prefetch-hA-lru2-n2")); err != nil {
		t.Fatalf("lru2 unexpectedly evicted: %v", err)
	}
	if _, err := os.Stat(filepath.Join(mgrB.LocalRoot(), ".prefetch-hA-lru3-n3")); err != nil {
		t.Fatalf("lru3 missing: %v", err)
	}
	mu.Lock()
	evicted1 := false
	for _, m := range sent {
		if m.Type == "prefetch-evicted" && m.ID == "hA-lru1" && m.Nonce == "n1" && m.Reason == "budget" {
			evicted1 = true
		}
	}
	mu.Unlock()
	if !evicted1 {
		t.Fatalf("expected prefetch-evicted(budget) for hA-lru1, got %+v", sent)
	}

	// FreeResumePrefetches reclaims oldest (#2) under disk pressure, and DropResumePrefetches clears the rest (#3).
	if freed := bridgeB.FreeResumePrefetches(1); freed <= 0 {
		t.Fatalf("FreeResumePrefetches returned %d, want > 0", freed)
	}
	if _, err := os.Stat(filepath.Join(mgrB.LocalRoot(), ".prefetch-hA-lru2-n2")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lru2 survived disk-pressure reclaim: %v", err)
	}
	bridgeB.DropResumePrefetches("draining")
	if _, err := os.Stat(filepath.Join(mgrB.LocalRoot(), ".prefetch-hA-lru3-n3")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lru3 survived drain drop: %v", err)
	}
}

func TestForResumePrefetchStaleChainFallsBackToS3(t *testing.T) {
	ctx := t.Context()
	bucket := newAESBucket(t)
	var (
		mu   sync.Mutex
		sent []control.Msg
	)
	mgrA, stoA, bridgeA, mgrB, bridgeB := moveHosts(t, bucket, func(m control.Msg) {
		mu.Lock()
		sent = append(sent, m)
		mu.Unlock()
	})
	id := "hA-stale1"
	k1 := seedStoredSandbox(t, mgrA, stoA, bridgeA, id, "OLD_PAYLOAD")

	bridgeB.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type: "prefetch-stored", ReqID: "ps1", ID: id, Team: "acme", Template: "default",
		Base: "sandbox-default:1", Epoch: 1, Nonce: "pref-old", ForResume: true, PrefetchTTLSeconds: 3600,
		Keys: []control.KeyEntry{k1},
	}))
	bridgeB.Wait()
	mu.Lock()
	var (
		ps      control.Msg
		psFound bool
	)
	for _, m := range sent {
		if m.Type == "prefetched" && m.ReqID == "ps1" {
			ps = m
			psFound = true
		}
	}
	mu.Unlock()
	if !psFound || ps.Error != "" || !ps.ForResume || ps.Epoch != 1 || ps.Bytes <= 0 {
		t.Fatalf("prefetched = (found=%v, %+v), want ok forResume epoch=1 bytes>0", psFound, ps)
	}
	oldStage := filepath.Join(mgrB.LocalRoot(), ".prefetch-"+id+"-pref-old")
	oldMem, err := os.ReadFile(filepath.Join(oldStage, "mem.bin"))
	if err != nil || string(oldMem) != "OLD_PAYLOAD" {
		t.Fatalf("old staged mem.bin = %q (%v), want OLD_PAYLOAD before wake", oldMem, err)
	}

	// Host A uploads a newer checkpoint (simulating box resumed elsewhere & paused again).
	ref := stored.Ref{Team: "acme", ID: id, Template: "default", Base: "sandbox-default:1"}
	ck2 := filepath.Join(t.TempDir(), "ck-new")
	writePlainLocalCheckpoint(t, ck2, "acme", id, "ses_1", 1, "NEW_PAYLOAD")
	if err := stoA.Checkpointed(ctx, ref, 1, 2, 200, ck2); err != nil {
		t.Fatal(err)
	}
	if err := stoA.Upload(ctx, id); err != nil {
		t.Fatal(err)
	}

	// Wake on host B must detect chain mismatch, drop stale staging, download NEW_PAYLOAD (staged=0).
	_, k2 := wireKeyEntry(id, 2, 0x33)
	bridgeB.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type: "wake-stored", ReqID: "ws1", ID: id, Team: "acme", Session: "ses_1",
		Template: "default", Base: "sandbox-default:1", Epoch: 2, Nonce: "wake-new",
		KeepPaused: true, Keys: []control.KeyEntry{k1, k2},
	}))
	bridgeB.Wait()
	mu.Lock()
	var (
		w      control.Msg
		wFound bool
	)
	for _, m := range sent {
		if m.Type == "woken" && m.ReqID == "ws1" {
			w = m
			wFound = true
		}
	}
	mu.Unlock()
	if !wFound || w.Error != "" || w.HeadEpoch != 2 || w.WakeTimings["staged"] != 0 {
		t.Fatalf("stale chain wake = (found=%v, %+v), want headEpoch=2 staged=0 fallback with no error", wFound, w)
	}
	gotMem, err := os.ReadFile(filepath.Join(mgrB.LocalRoot(), id, "mem.bin"))
	if err != nil || string(gotMem) != "NEW_PAYLOAD" {
		t.Fatalf("adopted mem.bin = %q (%v), want NEW_PAYLOAD", gotMem, err)
	}
	if _, err := os.Stat(oldStage); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale staging directory survived wake: %v", err)
	}
}

// gatedBackend wraps aesBucket so tests can pause Fetch calls in flight, measure peak concurrency,
// and verify context cancellation releases in-flight staging promptly.
type gatedBackend struct {
	*aesBucket
	holdIDs map[string]bool
	entered chan string
	release chan struct{}
	active  atomic.Int32
	peak    atomic.Int32
}

func (g *gatedBackend) Fetch(ctx context.Context, r stored.Ref, chain []stored.Delta, keys []stored.Key, base, out string) error {
	cur := g.active.Add(1)
	defer g.active.Add(-1)
	for {
		old := g.peak.Load()
		if cur <= old || g.peak.CompareAndSwap(old, cur) {
			break
		}
	}
	if g.holdIDs == nil || g.holdIDs[r.ID] {
		select {
		case g.entered <- r.ID:
		default:
		}
		select {
		case <-g.release:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return g.aesBucket.Fetch(ctx, r, chain, keys, base, out)
}

func TestForResumePrefetchReservesBudgetBeforeDownloadCapsConcurrencyAndYieldsToForegroundWake(t *testing.T) {
	ctx := t.Context()
	bucket := newAESBucket(t)
	var bridgeA *storedBridge
	mgrA, stoA, bridgeA, _ := makeTestHost(t, "hA", bucket, func(m control.Msg) {
		if m.Type == "sign-image" {
			bridgeA.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
				Type: "image-signature", ID: m.ID, Token: "img1.signed." + m.Manifest[:16],
			}))
		}
	})
	bridgeA.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type: "image-keys", Keys: []control.KeyEntry{{KID: "imgkid1", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}},
	}))

	// Seed 4 boxes on host A.
	k1 := seedStoredSandbox(t, mgrA, stoA, bridgeA, "hA-bg1", "BG_ONE_11111111")
	k2 := seedStoredSandbox(t, mgrA, stoA, bridgeA, "hA-bg2", "BG_TWO_22222222")
	k3 := seedStoredSandbox(t, mgrA, stoA, bridgeA, "hA-bg3", "BG_THREE_333333")
	k4 := seedStoredSandbox(t, mgrA, stoA, bridgeA, "hA-bg4", "BG_FOUR_4444444")
	kFg := seedStoredSandbox(t, mgrA, stoA, bridgeA, "hA-fg1", "FOREGROUND_WAKE")

	// Build host B with a gated backend, explicit 100 MiB usable disk, 15 MiB fetch estimate per sandbox,
	// and a 25 MiB staging cap.
	gated := &gatedBackend{
		aesBucket: bucket,
		holdIDs:   map[string]bool{"hA-bg1": true, "hA-bg2": true, "hA-bg3": true, "hA-bg4": true},
		entered:   make(chan string, 16),
		release:   make(chan struct{}),
	}
	localRoot := filepath.Join(t.TempDir(), "local-b")
	if err := os.MkdirAll(localRoot, 0o750); err != nil {
		t.Fatal(err)
	}
	const (
		totalFreeMiB  = 110
		reserveMiB    = 10
		stagingCap    = int64(25) << 20
		perFetchBytes = int64(15) << 20
		fgFetchBytes  = int64(80) << 20
	)
	rt := &testLocalRuntime{root: localRoot}
	mgrB := sbx.New(rt, sbx.Options{
		Max:             8,
		LocalRootLocked: true,
		DiskReserveMiB:  reserveMiB,
		DiskFree:        func() (int64, error) { return int64(totalFreeMiB) << 20, nil },
	}, "hB")
	mgrB.EnableLeases()

	var (
		mu   sync.Mutex
		sent []control.Msg
	)
	blinkB := &stored.BlinkStore{Bin: "blink-store", Bucket: "test-bucket", Region: "us-east-1"}
	bridgeB := newStoredBridge(storedBridgeOptions{
		Blink: blinkB,
		Send: func(_ context.Context, m control.Msg) error {
			mu.Lock()
			sent = append(sent, wireRoundTrip(t, m))
			mu.Unlock()
			return nil
		},
		Adopt:        mgrB.AdoptLocal,
		DeleteLocal:  mgrB.DeleteLocal,
		Pause:        mgrB.PauseAdopted,
		Released:     mgrB.Released,
		HasLive:      mgrB.HasLive,
		DiskHeadroom: mgrB.DiskHeadroomBytes,
		LocalRoot:    localRoot,
		ReqTimeout:   3 * time.Second,
	})
	mgrB.SetOnDiskPressure(bridgeB.TriggerDiskPressure)
	stoB, err := stored.New(stored.Options{
		HostID:     "hB",
		Root:       localRoot,
		Backend:    gated,
		Controller: bridgeB,
		Manager:    sbxStoreAdapter{mgrB},
		BaseDir:    func(stored.Ref) (string, error) { return "", nil },
		FetchBytes: func(_ string, chain []stored.Delta) int64 {
			if len(chain) > 0 && filepath.Base(filepath.Dir(chain[0].Key)) == "hA-fg1" {
				return fgFetchBytes
			}
			return perFetchBytes
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	bridgeB.SetStore(stoB)
	bridgeB.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type: "image-keys", Keys: []control.KeyEntry{{KID: "imgkid1", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}},
	}))
	bridgeB.stagingMu.Lock()
	bridgeB.resumePrefetchMaxBytes = stagingCap
	bridgeB.stagingMu.Unlock()

	findReply := func(typ, reqID string) (control.Msg, bool) {
		mu.Lock()
		defer mu.Unlock()
		for i := len(sent) - 1; i >= 0; i-- {
			if sent[i].Type == typ && sent[i].ReqID == reqID {
				return sent[i], true
			}
		}
		return control.Msg{}, false
	}

	// 1) Pre-download budget reservation: bg1 reserves 15 MiB of 25 MiB cap and pauses mid-fetch.
	bridgeB.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type: "prefetch-stored", ReqID: "p-bg1", ID: "hA-bg1", Team: "acme", Template: "default",
		Base: "sandbox-default:1", Epoch: 1, Nonce: "n-bg1", ForResume: true, PrefetchTTLSeconds: 3600,
		Keys: []control.KeyEntry{k1},
	}))
	select {
	case <-gated.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("bg1 did not enter Fetch")
	}

	// bg2 needs another 15 MiB (15 + 15 = 30 > 25 MiB cap): MUST be refused BEFORE entering Fetch/ReserveDisk.
	bridgeB.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type: "prefetch-stored", ReqID: "p-bg2", ID: "hA-bg2", Team: "acme", Template: "default",
		Base: "sandbox-default:1", Epoch: 1, Nonce: "n-bg2", ForResume: true, PrefetchTTLSeconds: 3600,
		Keys: []control.KeyEntry{k2},
	}))
	deadline := time.Now().Add(3 * time.Second)
	for {
		if rep, ok := findReply("prefetched", "p-bg2"); ok {
			if rep.Error == "" {
				t.Fatalf("bg2 succeeded despite 15+15 > 25 MiB staging cap: %+v", rep)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("bg2 did not fail fast on staging budget while bg1 was in flight")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if gated.peak.Load() > 1 {
		t.Fatalf("bg2 entered Fetch despite exceeding in-flight staging budget (peak=%d)", gated.peak.Load())
	}

	// 2) Foreground wake priority: host has 100 MiB free above reserve, bg1 holds 15 MiB in ReserveDisk, and
	// foreground wake hA-fg1 needs 80 MiB (15 + 80 <= 100 MiB, no over-commit). Foreground wake cancels in-flight bg1
	// and succeeds immediately while bg1 exits canceled.
	_, kFg2 := wireKeyEntry("hA-fg1", 2, 0x77)
	bridgeB.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type: "wake-stored", ReqID: "w-fg1", ID: "hA-fg1", Team: "acme", Session: "ses_1",
		Template: "default", Base: "sandbox-default:1", Epoch: 2, Nonce: "wake-fg1", KeepPaused: true,
		Keys: []control.KeyEntry{kFg, kFg2},
	}))
	bridgeB.Wait()
	wFg, ok := findReply("woken", "w-fg1")
	if !ok || wFg.Error != "" || wFg.HeadEpoch != 2 {
		t.Fatalf("foreground wake failed while in-flight staging ran: found=%v %+v", ok, wFg)
	}
	if pBg1, ok := findReply("prefetched", "p-bg1"); !ok || pBg1.Error == "" {
		t.Fatalf("in-flight bg1 was not canceled by foreground wake: found=%v %+v", ok, pBg1)
	}

	// 3) Concurrency cap: with spacious budget (80 MiB), 4 concurrent staging downloads run at most 2 simultaneously.
	bridgeB.stagingMu.Lock()
	bridgeB.resumePrefetchMaxBytes = int64(80) << 20
	bridgeB.stagingMu.Unlock()
	gated.peak.Store(0)
	gated.release = make(chan struct{})
	for i, pair := range []struct {
		id string
		k  control.KeyEntry
	}{{"hA-bg1", k1}, {"hA-bg2", k2}, {"hA-bg3", k3}, {"hA-bg4", k4}} {
		bridgeB.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
			Type: "prefetch-stored", ReqID: "p-cap-" + pair.id, ID: pair.id, Team: "acme", Template: "default",
			Base: "sandbox-default:1", Epoch: 1, Nonce: "n-cap-" + string(rune('a'+i)), ForResume: true,
			PrefetchTTLSeconds: 3600, Keys: []control.KeyEntry{pair.k},
		}))
	}
	// Wait briefly for first 2 slots to enter Fetch, verify peak stays <= 2, then release all.
	for range 2 {
		select {
		case <-gated.entered:
		case <-time.After(3 * time.Second):
			t.Fatal("expected at least 2 concurrent staging fetches to enter")
		}
	}
	time.Sleep(50 * time.Millisecond)
	if peak := gated.peak.Load(); peak > 2 {
		close(gated.release)
		bridgeB.Wait()
		t.Fatalf("concurrent staging fetches peaked at %d, want <= 2", peak)
	}
	close(gated.release)
	bridgeB.Wait()
	if peak := gated.peak.Load(); peak > 2 {
		t.Fatalf("concurrent staging fetches peaked at %d across full wave, want <= 2", peak)
	}
}

// keptUsageLocalRuntime wraps testLocalRuntime to expose per-team KeptPerDomain usage through sbx.Manager.TeamKeptUsage.
type keptUsageLocalRuntime struct {
	*testLocalRuntime
	usage func(team string) (used, limit int64)
}

func (r *keptUsageLocalRuntime) KeptUsage(team string) (int64, int64) {
	if r.usage == nil {
		return 0, 0
	}
	return r.usage(team)
}

func TestForResumePrefetchEnforcesTeamKeptQuotaAndWatermarkHeadroom(t *testing.T) {
	ctx := t.Context()
	bucket := newAESBucket(t)
	var (
		mu      sync.Mutex
		sent    []control.Msg
		bridgeA *storedBridge
	)
	mgrA, stoA, bridgeA, _ := makeTestHost(t, "hA", bucket, func(m control.Msg) {
		if m.Type == "sign-image" {
			bridgeA.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
				Type: "image-signature", ID: m.ID, Token: "img1.signed." + m.Manifest[:16],
			}))
		}
	})
	bridgeA.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type: "image-keys", Keys: []control.KeyEntry{{KID: "imgkid1", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}},
	}))

	seedTeam := func(team, id, payload string) control.KeyEntry {
		t.Helper()
		ref := stored.Ref{Team: team, ID: id, Template: "default", Base: "sandbox-default:1"}
		_, k1 := wireKeyEntry(id, 1, byte(len(id)+len(team)))
		seedLiveLocal(t, mgrA, team, id, "ses_1", 1, payload)
		bridgeA.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
			Type: "stored-keys", ID: id, Team: team, Epoch: 1, Keys: []control.KeyEntry{k1},
		}))
		ck := filepath.Join(t.TempDir(), "ck-"+id)
		writePlainLocalCheckpoint(t, ck, team, id, "ses_1", 1, payload)
		if err := stoA.Checkpointed(ctx, ref, 1, 1, 100, ck); err != nil {
			t.Fatal(err)
		}
		if err := stoA.Upload(ctx, id); err != nil {
			t.Fatal(err)
		}
		return k1
	}

	kA1 := seedTeam("team-a", "hA-ta1", "TEAM_A_ONE")
	kA2 := seedTeam("team-a", "hA-ta2", "TEAM_A_TWO")
	kB1 := seedTeam("team-b", "hA-tb1", "TEAM_B_ONE")

	// Build host B through sbx.Manager's DiskStatsBytes and TeamKeptUsage plumbing (matching setupStored).
	localRoot := filepath.Join(t.TempDir(), "local-b")
	if err := os.MkdirAll(localRoot, 0o750); err != nil {
		t.Fatal(err)
	}
	const totalDisk = int64(100) << 30
	var usedDisk atomic.Int64
	usedDisk.Store(int64(40) << 30) // 40% used (< 70% watermark)
	var teamUsageMu sync.Mutex
	teamUsageFn := func(string) (int64, int64) { return 0, 0 }
	rtB := &keptUsageLocalRuntime{
		testLocalRuntime: &testLocalRuntime{root: localRoot},
		usage: func(team string) (int64, int64) {
			teamUsageMu.Lock()
			fn := teamUsageFn
			teamUsageMu.Unlock()
			return fn(team)
		},
	}
	mgrB := sbx.New(rtB, sbx.Options{
		Max:             8,
		LocalRootLocked: true,
		DiskFree:        func() (int64, error) { return totalDisk - usedDisk.Load(), nil },
		DiskStats:       func() (int64, int64, error) { return totalDisk - usedDisk.Load(), totalDisk, nil },
		EvictPaused:     &sbx.EvictPausedOptions{},
	}, "hB")
	mgrB.EnableLeases()
	blinkB := &stored.BlinkStore{Bin: "blink-store", Bucket: "test-bucket", Region: "us-east-1"}
	bridgeB := newStoredBridge(storedBridgeOptions{
		Blink: blinkB,
		Send: func(_ context.Context, m control.Msg) error {
			mu.Lock()
			sent = append(sent, wireRoundTrip(t, m))
			mu.Unlock()
			return nil
		},
		Adopt:         mgrB.AdoptLocal,
		DeleteLocal:   mgrB.DeleteLocal,
		Pause:         mgrB.PauseAdopted,
		Released:      mgrB.Released,
		HasLive:       mgrB.HasLive,
		DiskHeadroom:  mgrB.DiskHeadroomBytes,
		TeamKeptUsage: mgrB.TeamKeptUsage,
		LocalRoot:     localRoot,
		ReqTimeout:    3 * time.Second,
	})
	mgrB.SetOnDiskPressure(bridgeB.TriggerDiskPressure)
	stoB, err := stored.New(stored.Options{
		HostID:     "hB",
		Root:       localRoot,
		Backend:    bucket,
		Controller: bridgeB,
		Manager:    sbxStoreAdapter{mgrB},
		BaseDir:    func(stored.Ref) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	bridgeB.SetStore(stoB)
	bridgeB.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type: "image-keys", Keys: []control.KeyEntry{{KID: "imgkid1", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}},
	}))

	sendPref := func(reqID, team, id, nonce string, k control.KeyEntry) control.Msg {
		t.Helper()
		bridgeB.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
			Type: "prefetch-stored", ReqID: reqID, ID: id, Team: team, Template: "default",
			Base: "sandbox-default:1", Epoch: 1, Nonce: nonce, ForResume: true, PrefetchTTLSeconds: 3600,
			Keys: []control.KeyEntry{k},
		}))
		bridgeB.Wait()
		mu.Lock()
		defer mu.Unlock()
		for i := len(sent) - 1; i >= 0; i-- {
			if sent[i].Type == "prefetched" && sent[i].ReqID == reqID {
				return sent[i]
			}
		}
		t.Fatalf("no prefetched reply for %s", reqID)
		return control.Msg{}
	}

	// Stage one entry for team-b first to measure its exact on-disk size.
	pB1 := sendPref("pb1", "team-b", "hA-tb1", "nb1", kB1)
	if pB1.Error != "" || pB1.Bytes <= 0 {
		t.Fatalf("pB1 = %+v", pB1)
	}
	unit := pB1.Bytes

	// Give team-a a KeptPerDomain limit where kept usage leaves room for ONLY 1 staged entry, while team-b has
	// ample headroom.
	teamUsageMu.Lock()
	teamUsageFn = func(team string) (used, limit int64) {
		limit = 100 * unit
		if team == "team-a" {
			return 99*unit - 1, limit
		}
		return 0, limit
	}
	teamUsageMu.Unlock()

	pA1 := sendPref("pa1", "team-a", "hA-ta1", "na1", kA1)
	if pA1.Error != "" {
		t.Fatalf("pA1 = %+v, want ok within team-a remaining quota", pA1)
	}
	// Second staged entry for team-a must evict ONLY team-a's own older staging (ta1), NEVER team-b's (tb1).
	pA2 := sendPref("pa2", "team-a", "hA-ta2", "na2", kA2)
	if pA2.Error != "" {
		t.Fatalf("pA2 = %+v, want ok after evicting team-a's own staging", pA2)
	}
	if _, err := os.Stat(filepath.Join(mgrB.LocalRoot(), ".prefetch-hA-ta1-na1")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("team-a's older staging ta1 survived team quota eviction: %v", err)
	}
	if _, err := os.Stat(filepath.Join(mgrB.LocalRoot(), ".prefetch-hA-tb1-nb1")); err != nil {
		t.Fatalf("team-b's staging tb1 was evicted by team-a's quota: %v", err)
	}

	// If team-a is already at its KeptPerDomain limit, staging is refused without disturbing team-b.
	teamUsageMu.Lock()
	teamUsageFn = func(team string) (used, limit int64) {
		limit = 100 * unit
		if team == "team-a" {
			return limit, limit
		}
		return 0, limit
	}
	teamUsageMu.Unlock()
	pA3 := sendPref("pa3", "team-a", "hA-ta1", "na3", kA1)
	if pA3.Error == "" {
		t.Fatalf("pA3 succeeded despite team-a being at KeptPerDomain limit: %+v", pA3)
	}
	if _, err := os.Stat(filepath.Join(mgrB.LocalRoot(), ".prefetch-hA-tb1-nb1")); err != nil {
		t.Fatalf("team-b's staging tb1 disappeared when team-a was refused: %v", err)
	}

	// On a host at 50% disk usage (the lowest eviction watermark), staging is refused so it never crosses any eviction tier.
	usedDisk.Store(int64(50) << 30)
	pB2 := sendPref("pb2", "team-b", "hA-tb1", "nb2", kB1)
	if pB2.Error == "" {
		t.Fatalf("pB2 succeeded despite host at 50%% disk usage: %+v", pB2)
	}

	// TriggerDiskPressure drops existing completed staging asynchronously without blocking the caller.
	bridgeB.TriggerDiskPressure()
	bridgeB.Wait()
	if _, err := os.Stat(filepath.Join(mgrB.LocalRoot(), ".prefetch-hA-tb1-nb1")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("tb1 survived async TriggerDiskPressure: %v", err)
	}
	if _, err := os.Stat(filepath.Join(mgrB.LocalRoot(), ".prefetch-hA-ta2-na2")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ta2 survived async TriggerDiskPressure: %v", err)
	}
}

// hungCancelBackend blocks inside Fetch even after ctx is canceled until unblock is closed, simulating a stalled S3
// unwind that never finishes within an admission's latency budget.
type hungCancelBackend struct {
	*aesBucket
	entered chan struct{}
	unblock chan struct{}
}

func (h *hungCancelBackend) Fetch(ctx context.Context, r stored.Ref, chain []stored.Delta, keys []stored.Key, base, out string) error {
	select {
	case h.entered <- struct{}{}:
	default:
	}
	<-h.unblock
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return h.aesBucket.Fetch(ctx, r, chain, keys, base, out)
}

// Fail-first test for round-3 P1 #1: a stalled ForResume cancellation must NEVER stall foreground VM admission
// or block it from succeeding, FreeResumePrefetches must never wait on or credit an un-deleted download, and its
// staging reservation must remain charged until the download actually exits and deletes its files.
func TestStalledPrefetchCancelNeverStallsAdmissionAndReleasesOnlyAfterDelete(t *testing.T) {
	ctx := t.Context()
	bucket := newAESBucket(t)
	var bridgeA *storedBridge
	mgrA, stoA, bridgeA, _ := makeTestHost(t, "hA", bucket, func(m control.Msg) {
		if m.Type == "sign-image" {
			bridgeA.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
				Type: "image-signature", ID: m.ID, Token: "img1.signed." + m.Manifest[:16],
			}))
		}
	})
	bridgeA.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type: "image-keys", Keys: []control.KeyEntry{{KID: "imgkid1", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}},
	}))
	kHung := seedStoredSandbox(t, mgrA, stoA, bridgeA, "hA-hung1", "HUNG_PAYLOAD")

	hung := &hungCancelBackend{
		aesBucket: bucket,
		entered:   make(chan struct{}, 2),
		unblock:   make(chan struct{}),
	}
	unblocked := false
	defer func() {
		if !unblocked {
			close(hung.unblock)
		}
	}()

	localRoot := filepath.Join(t.TempDir(), "local-hung")
	if err := os.MkdirAll(localRoot, 0o750); err != nil {
		t.Fatal(err)
	}
	const (
		reserveMiB = 10 << 10
		diskMiB    = 8 << 10
		freeMiB    = 20 << 10 // 10 GiB above reserve (> 8 GiB needed for resume)
		totalBytes = int64(100) << 30
		perFetch   = int64(4) << 30 // 4 GiB in-flight staging download
	)
	rt := &testLocalRuntime{root: localRoot}
	mgrB := sbx.New(rt, sbx.Options{
		Max:             8,
		LocalRootLocked: true,
		DiskReserveMiB:  reserveMiB,
		DiskMiB:         map[string]int{"default": diskMiB},
		DiskFree:        func() (int64, error) { return int64(freeMiB) << 20, nil },
		DiskStats:       func() (int64, int64, error) { return int64(freeMiB) << 20, totalBytes, nil },
	}, "hB")
	mgrB.EnableLeases()
	blinkB := &stored.BlinkStore{Bin: "blink-store", Bucket: "test-bucket", Region: "us-east-1"}
	bridgeB := newStoredBridge(storedBridgeOptions{
		Blink:        blinkB,
		Send:         func(context.Context, control.Msg) error { return nil },
		Adopt:        mgrB.AdoptLocal,
		DeleteLocal:  mgrB.DeleteLocal,
		Pause:        mgrB.PauseAdopted,
		Released:     mgrB.Released,
		HasLive:      mgrB.HasLive,
		DiskHeadroom: mgrB.DiskHeadroomBytes,
		LocalRoot:    localRoot,
		ReqTimeout:   3 * time.Second,
	})
	mgrB.SetOnDiskPressure(bridgeB.TriggerDiskPressure)
	stoB, err := stored.New(stored.Options{
		HostID:     "hB",
		Root:       localRoot,
		Backend:    hung,
		Controller: bridgeB,
		Manager:    sbxStoreAdapter{mgrB},
		BaseDir:    func(stored.Ref) (string, error) { return "", nil },
		FetchBytes: func(string, []stored.Delta) int64 { return perFetch },
	})
	if err != nil {
		t.Fatal(err)
	}
	bridgeB.SetStore(stoB)
	bridgeB.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type: "image-keys", Keys: []control.KeyEntry{{KID: "imgkid1", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}},
	}))
	bridgeB.stagingMu.Lock()
	bridgeB.resumePrefetchMaxBytes = int64(10) << 30
	bridgeB.stagingMu.Unlock()

	// Start a ForResume prefetch that stalls in Fetch even after ctx cancel.
	bridgeB.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type: "prefetch-stored", ReqID: "p-hung", ID: "hA-hung1", Team: "acme", Template: "default",
		Base: "sandbox-default:1", Epoch: 1, Nonce: "n-hung", ForResume: true, PrefetchTTLSeconds: 3600,
		Keys: []control.KeyEntry{kHung},
	}))
	select {
	case <-hung.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("hung prefetch did not enter Fetch")
	}

	// 1) Foreground AdmitJob needing 8 GiB while 10 GiB is free above reserve and 4 GiB is reserved in-flight by
	// hA-hung1 (4 + 8 > 10) MUST refuse immediately with ErrDiskFull (< 200 ms, never stalling on the hung cancel and
	// never over-committing), while a 5 GiB job (4 + 5 <= 10) MUST succeed immediately.
	admCtx, cancelAdm := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancelAdm()
	t0 := time.Now()
	if rel, admErr := mgrB.AdmitJob(admCtx, diskMiB); admErr == nil {
		rel()
		t.Fatalf("AdmitJob(8 GiB) over-committed while 4 GiB staging held ReserveDisk")
	} else if !errors.Is(admErr, sbx.ErrDiskFull) {
		t.Fatalf("AdmitJob(8 GiB) = %v (elapsed=%v), want immediate ErrDiskFull", admErr, time.Since(t0))
	}
	if elapsed := time.Since(t0); elapsed > 200*time.Millisecond {
		t.Fatalf("AdmitJob(8 GiB) waited %v on hung prefetch, want immediate refusal (<200ms)", elapsed)
	}
	tSmall := time.Now()
	relSmall, smallErr := mgrB.AdmitJob(admCtx, 5<<10)
	if smallErr != nil {
		t.Fatalf("AdmitJob(5 GiB) failed within remaining 6 GiB headroom: %v", smallErr)
	}
	relSmall()
	if elapsed := time.Since(tSmall); elapsed > 200*time.Millisecond {
		t.Fatalf("AdmitJob(5 GiB) waited %v on hung prefetch, want immediate (<200ms)", elapsed)
	}

	// 2) Reclaim cancels the hung download non-blockingly (returns immediately with freed==0) and does NOT drop the
	// reservation until the hung download exits and deletes its files.
	t1 := time.Now()
	freed := bridgeB.FreeResumePrefetches(1 << 30)
	reclaimElapsed := time.Since(t1)
	if reclaimElapsed > 100*time.Millisecond {
		t.Fatalf("FreeResumePrefetches blocked %v on hung cancel, want non-blocking (<100ms)", reclaimElapsed)
	}
	if freed != 0 {
		t.Fatalf("FreeResumePrefetches credited %d bytes for un-deleted hung download, want 0", freed)
	}
	bridgeB.stagingMu.Lock()
	stillReserved := bridgeB.resumePrefetchReservedBytes
	bridgeB.stagingMu.Unlock()
	if stillReserved != perFetch {
		t.Fatalf("resumePrefetchReservedBytes while download still hung = %d, want %d (must not release before delete)", stillReserved, perFetch)
	}

	// 3) Once Fetch unblocks and PrefetchFromWithAdmit finishes os.RemoveAll + ReserveDisk release, the reservation
	// drops to 0 and AdmitJob(8 GiB) now succeeds.
	unblocked = true
	close(hung.unblock)
	bridgeB.Wait()
	bridgeB.stagingMu.Lock()
	afterReserved := bridgeB.resumePrefetchReservedBytes
	bridgeB.stagingMu.Unlock()
	if afterReserved != 0 {
		t.Fatalf("resumePrefetchReservedBytes after hung download exited and deleted files = %d, want 0", afterReserved)
	}
	relAfter, errAfter := mgrB.AdmitJob(ctx, diskMiB)
	if errAfter != nil {
		t.Fatalf("AdmitJob(8 GiB) after hung download exited and released ReserveDisk: %v", errAfter)
	}
	relAfter()
}

// Fail-first test for round-3 P1 #2: concurrent reclaims serialize on stagingMu, delete files BEFORE reducing byte
// counters and BEFORE sending notifications, and never double-count.
func TestConcurrentReclaimsSerializeDeleteBeforeReducingCountersAndBeforeNotify(t *testing.T) {
	ctx := t.Context()
	bucket := newAESBucket(t)
	var (
		mu          sync.Mutex
		sent        []control.Msg
		notifyBlock = make(chan struct{})
		notifyHit   = make(chan struct{}, 4)
		blockOnce   sync.Once
		bridgeA     *storedBridge
	)
	mgrA, stoA, bridgeA, _ := makeTestHost(t, "hA", bucket, func(m control.Msg) {
		if m.Type == "sign-image" {
			bridgeA.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
				Type: "image-signature", ID: m.ID, Token: "img1.signed." + m.Manifest[:16],
			}))
		}
	})
	bridgeA.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type: "image-keys", Keys: []control.KeyEntry{{KID: "imgkid1", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}},
	}))
	k1 := seedStoredSandbox(t, mgrA, stoA, bridgeA, "hA-cr1", "CONC_RECLAIM_1")
	k2 := seedStoredSandbox(t, mgrA, stoA, bridgeA, "hA-cr2", "CONC_RECLAIM_2")

	mgrB, _, bridgeB, _ := makeTestHost(t, "hB", bucket, func(m control.Msg) {
		if m.Type == "prefetch-evicted" {
			blockOnce.Do(func() {
				notifyHit <- struct{}{}
				<-notifyBlock
			})
		}
		mu.Lock()
		sent = append(sent, m)
		mu.Unlock()
	})
	bridgeB.diskHeadroom = func() (int64, int64, int64, bool) {
		return int64(80) << 30, int64(100) << 30, int64(70) << 30, true
	}
	bridgeB.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type: "image-keys", Keys: []control.KeyEntry{{KID: "imgkid1", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}},
	}))

	for _, pair := range []struct {
		id, nonce string
		k         control.KeyEntry
	}{{"hA-cr1", "nc1", k1}, {"hA-cr2", "nc2", k2}} {
		bridgeB.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
			Type: "prefetch-stored", ReqID: "p-" + pair.id, ID: pair.id, Team: "acme", Template: "default",
			Base: "sandbox-default:1", Epoch: 1, Nonce: pair.nonce, ForResume: true, PrefetchTTLSeconds: 3600,
			Keys: []control.KeyEntry{pair.k},
		}))
		bridgeB.Wait()
	}

	bridgeB.stagingMu.Lock()
	totalStaged := bridgeB.resumePrefetchBytes
	bridgeB.stagingMu.Unlock()
	if totalStaged <= 0 {
		t.Fatalf("expected positive staged bytes before reclaim, got %d", totalStaged)
	}

	dir1 := filepath.Join(mgrB.LocalRoot(), ".prefetch-hA-cr1-nc1")
	dir2 := filepath.Join(mgrB.LocalRoot(), ".prefetch-hA-cr2-nc2")
	if _, err := os.Stat(dir1); err != nil {
		t.Fatalf("dir1 missing before reclaim: %v", err)
	}
	if _, err := os.Stat(dir2); err != nil {
		t.Fatalf("dir2 missing before reclaim: %v", err)
	}

	// Start Caller A and Caller B concurrently reclaiming both entries; Caller A's first notification blocks.
	doneA := make(chan int64, 1)
	go func() {
		doneA <- bridgeB.FreeResumePrefetches(1 << 30)
	}()
	select {
	case <-notifyHit:
	case <-time.After(3 * time.Second):
		t.Fatal("Caller A did not reach first prefetch-evicted notification")
	}

	// While Caller A is blocked inside notification #1, BOTH staging directories MUST ALREADY be deleted on disk
	// and Caller B must observe 0 remaining bytes (no double-count, no early return while files exist).
	_, err1 := os.Stat(dir1)
	_, err2 := os.Stat(dir2)
	freedB := bridgeB.FreeResumePrefetches(1 << 30)
	close(notifyBlock)
	freedA := <-doneA
	if !errors.Is(err1, os.ErrNotExist) || !errors.Is(err2, os.ErrNotExist) {
		t.Fatalf("staging files still existed while Caller A blocked on notify #1: err1=%v err2=%v (freedA=%d)", err1, err2, freedA)
	}
	if freedA+freedB != totalStaged || freedB != 0 {
		t.Fatalf("concurrent reclaims freedA=%d freedB=%d, want freedA=%d freedB=0 (exact total, no double-count)", freedA, freedB, totalStaged)
	}
}

// An in-flight ForResume download must be counted by the sbx disk guard (ReserveDisk) so VM admission cannot promise
// a VM the same bytes the staging download is about to write.
func TestReview2542InFlightResumeStagingIsCountedByVMAdmission(t *testing.T) {
	ctx := t.Context()
	bucket := newAESBucket(t)
	var bridgeA *storedBridge
	mgrA, stoA, bridgeA, _ := makeTestHost(t, "hA", bucket, func(m control.Msg) {
		if m.Type == "sign-image" {
			bridgeA.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
				Type: "image-signature", ID: m.ID, Token: "img1.signed." + m.Manifest[:16],
			}))
		}
	})
	bridgeA.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type: "image-keys", Keys: []control.KeyEntry{{KID: "imgkid1", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}},
	}))
	k := seedStoredSandbox(t, mgrA, stoA, bridgeA, "hA-big1", "BIG_PAYLOAD")

	gated := &gatedBackend{aesBucket: bucket, entered: make(chan string, 4), release: make(chan struct{})}
	var releaseOnce sync.Once
	releaseGated := func() { releaseOnce.Do(func() { close(gated.release) }) }
	defer releaseGated()

	localRoot := filepath.Join(t.TempDir(), "local-b")
	if err := os.MkdirAll(localRoot, 0o750); err != nil {
		t.Fatal(err)
	}
	const (
		reserveMiB = 10 << 10
		freeBytes  = int64(150) << 30
		totalBytes = int64(200) << 30
		stageWant  = int64(16) << 30
		jobMiB     = 140 << 10
	)
	rt := &testLocalRuntime{root: localRoot}
	mgrB := sbx.New(rt, sbx.Options{
		Max: 8, LocalRootLocked: true, DiskReserveMiB: reserveMiB,
		DiskFree:  func() (int64, error) { return freeBytes, nil },
		DiskStats: func() (int64, int64, error) { return freeBytes, totalBytes, nil },
	}, "hB")
	mgrB.EnableLeases()
	bridgeB := newStoredBridge(storedBridgeOptions{
		Blink:        &stored.BlinkStore{Bin: "blink-store", Bucket: "test-bucket", Region: "us-east-1"},
		Send:         func(context.Context, control.Msg) error { return nil },
		Adopt:        mgrB.AdoptLocal,
		DeleteLocal:  mgrB.DeleteLocal,
		Pause:        mgrB.PauseAdopted,
		Released:     mgrB.Released,
		HasLive:      mgrB.HasLive,
		DiskHeadroom: mgrB.DiskHeadroomBytes,
		LocalRoot:    localRoot,
		ReqTimeout:   3 * time.Second,
	})
	// Stop all staging and pressure-drop goroutines before t.TempDir() cleanup runs RemoveAll on localRoot.
	defer func() {
		bridgeB.DropResumePrefetches("test_done")
		releaseGated()
		bridgeB.Wait()
	}()
	mgrB.SetOnDiskPressure(bridgeB.TriggerDiskPressure)
	stoB, err := stored.New(stored.Options{
		HostID: "hB", Root: localRoot, Backend: gated, Controller: bridgeB, Manager: sbxStoreAdapter{mgrB},
		BaseDir:    func(stored.Ref) (string, error) { return "", nil },
		FetchBytes: func(string, []stored.Delta) int64 { return stageWant },
	})
	if err != nil {
		t.Fatal(err)
	}
	bridgeB.SetStore(stoB)
	bridgeB.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type: "image-keys", Keys: []control.KeyEntry{{KID: "imgkid1", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}},
	}))

	bridgeB.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type: "prefetch-stored", ReqID: "p-big", ID: "hA-big1", Team: "acme", Template: "default",
		Base: "sandbox-default:1", Epoch: 1, Nonce: "n-big", ForResume: true, PrefetchTTLSeconds: 3600,
		Keys: []control.KeyEntry{k},
	}))
	select {
	case <-gated.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("staging download never reached Fetch (budget refused it?)")
	}
	bridgeB.stagingMu.Lock()
	inflight := bridgeB.resumePrefetchReservedBytes
	bridgeB.stagingMu.Unlock()
	if inflight != stageWant {
		t.Fatalf("in-flight staging reserved = %d, want %d", inflight, stageWant)
	}

	// The download is about to write 16 GiB. The disk guard must count it: 150 - 10 reserve - 16 staging = 124 GiB
	// is all a VM may be promised, so a 140 GiB job must be refused.
	admCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	rel, err := mgrB.AdmitJob(admCtx, jobMiB)
	if err == nil {
		rel()
		t.Fatalf("AdmitJob(140 GiB) admitted while a 16 GiB ForResume download is in flight: obligations 156 GiB > 150 GiB free (reserve 10 GiB); a live VM can hit ENOSPC")
	}
	if !errors.Is(err, sbx.ErrDiskFull) {
		t.Fatalf("AdmitJob: got %v, want ErrDiskFull", err)
	}
}

// Fail-first test for round-4 #3: a non-emergency eviction tick must signal the async staging drop and skip victim
// selection when staging holds bytes (without latching tier 1), while an emergency tick (>=85%) may still evict.
func TestEvictPausedSkipsNonEmergencyTickWhenStagingHoldsBytesAndEvictsOnEmergency(t *testing.T) {
	ctx := t.Context()
	bucket := newAESBucket(t)
	var bridgeA *storedBridge
	mgrA, stoA, bridgeA, _ := makeTestHost(t, "hA", bucket, func(m control.Msg) {
		if m.Type == "sign-image" {
			bridgeA.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
				Type: "image-signature", ID: m.ID, Token: "img1.signed." + m.Manifest[:16],
			}))
		}
	})
	bridgeA.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type: "image-keys", Keys: []control.KeyEntry{{KID: "imgkid1", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}},
	}))
	kStage1 := seedStoredSandbox(t, mgrA, stoA, bridgeA, "hA-evst1", "STAGED_ONE")
	kStage2 := seedStoredSandbox(t, mgrA, stoA, bridgeA, "hA-evst2", "STAGED_TWO")

	localRoot := filepath.Join(t.TempDir(), "local-ev")
	if err := os.MkdirAll(localRoot, 0o750); err != nil {
		t.Fatal(err)
	}
	const totalDisk = int64(100) << 30
	var usedPct atomic.Int64
	usedPct.Store(40)
	rt := &testLocalRuntime{root: localRoot}
	mgrB := sbx.New(rt, sbx.Options{
		Max:             8,
		LocalRootLocked: true,
		DiskFree:        func() (int64, error) { return totalDisk * (100 - usedPct.Load()) / 100, nil },
		DiskStats:       func() (int64, int64, error) { return totalDisk * (100 - usedPct.Load()) / 100, totalDisk, nil },
		EvictPaused:     &sbx.EvictPausedOptions{HotWindow: -1, MaxWindow: 48 * time.Hour},
	}, "hB")
	mgrB.EnableLeases()
	bridgeB := newStoredBridge(storedBridgeOptions{
		Blink:        &stored.BlinkStore{Bin: "blink-store", Bucket: "test-bucket", Region: "us-east-1"},
		Send:         func(context.Context, control.Msg) error { return nil },
		Adopt:        mgrB.AdoptLocal,
		DeleteLocal:  mgrB.DeleteLocal,
		Pause:        mgrB.PauseAdopted,
		Released:     mgrB.Released,
		HasLive:      mgrB.HasLive,
		DiskHeadroom: mgrB.DiskHeadroomBytes,
		LocalRoot:    localRoot,
		ReqTimeout:   3 * time.Second,
	})
	mgrB.SetOnDiskPressure(bridgeB.TriggerDiskPressure)
	stoB, err := stored.New(stored.Options{
		HostID: "hB", Root: localRoot, Backend: bucket, Controller: bridgeB, Manager: sbxStoreAdapter{mgrB},
		BaseDir: func(stored.Ref) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	bridgeB.SetStore(stoB)
	mgrB.SetStore(stoB, func(string) string { return "sandbox-default:1" })
	bridgeB.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type: "image-keys", Keys: []control.KeyEntry{{KID: "imgkid1", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}},
	}))

	// Seed one real paused local sandbox on host B.
	const realID = "hB-real1"
	seedLiveLocal(t, mgrB, "acme", realID, "ses_1", 1, "REAL_PAUSED")
	if err := mgrB.PauseAdopted(ctx, sbx.Owner{Team: "acme", Session: "ses_1"}, realID); err != nil {
		t.Fatalf("PauseAdopted: %v", err)
	}

	// Stage one ForResume checkpoint at 40% disk.
	bridgeB.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type: "prefetch-stored", ReqID: "p-ev1", ID: "hA-evst1", Team: "acme", Template: "default",
		Base: "sandbox-default:1", Epoch: 1, Nonce: "n-ev1", ForResume: true, PrefetchTTLSeconds: 3600,
		Keys: []control.KeyEntry{kStage1},
	}))
	bridgeB.Wait()
	stage1Dir := filepath.Join(localRoot, ".prefetch-hA-evst1-n-ev1")
	if _, err := os.Stat(stage1Dir); err != nil {
		t.Fatalf("stage1 missing before eviction tick: %v", err)
	}

	// Non-emergency tick at 72% while staging holds bytes: MUST drop staging asynchronously and skip victim selection.
	usedPct.Store(72)
	if ev := mgrB.EvictPausedLocal(func(sbx.Info) bool { return true }); len(ev) != 0 {
		t.Fatalf("non-emergency eviction tick evicted %+v before staging drop freed disk, want 0", ev)
	}
	bridgeB.Wait()
	if _, err := os.Stat(stage1Dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stage1 survived non-emergency eviction tick pressure signal: %v", err)
	}
	// Next tick after staging drop freed disk to 62% (<70% high): must NOT have latched tier 1, so realID stays!
	usedPct.Store(62)
	if ev := mgrB.EvictPausedLocal(func(sbx.Info) bool { return true }); len(ev) != 0 {
		t.Fatalf("next tick at 62%% evicted %+v (tier 1 was falsely latched while skipping for staging)", ev)
	}

	// Re-stage at 40%, then hit emergency watermark (86% >= 85%): emergency tick drops staging AND evicts realID.
	usedPct.Store(40)
	bridgeB.HandleMessage(ctx, wireRoundTrip(t, control.Msg{
		Type: "prefetch-stored", ReqID: "p-ev2", ID: "hA-evst2", Team: "acme", Template: "default",
		Base: "sandbox-default:1", Epoch: 1, Nonce: "n-ev2", ForResume: true, PrefetchTTLSeconds: 3600,
		Keys: []control.KeyEntry{kStage2},
	}))
	bridgeB.Wait()
	usedPct.Store(86)
	ev := mgrB.EvictPausedLocal(func(sbx.Info) bool { return true })
	bridgeB.Wait()
	if len(ev) != 1 || ev[0].ID != realID {
		t.Fatalf("emergency tick (>=85%%) evicted %+v, want [%s]", ev, realID)
	}
}
