package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/sbx"
	"github.com/blink-new/blinkvm/host/internal/stored"
)

const testKeptID = "hA-k0000000000000001"

// FetchChain is the in-memory store's read-only fetch (stored.ChainFetcher).
func (b *aesBucket) FetchChain(ctx context.Context, r stored.Ref, chain []stored.Delta, keys []stored.Key, base, out string) error {
	return b.Fetch(ctx, r, chain, keys, base, out)
}

// fakeKeptManager is the sandbox manager's kept half: one kept checkpoint, staged from payload.
type fakeKeptManager struct {
	t           *testing.T
	meta        sbx.KeptMetadata
	payload     string
	mu          sync.Mutex
	stored      map[string]bool
	storedBytes int64
	unstorable  map[string]string
	// lost are copies a restart removed (TakeLostKept).
	lost []control.KeptReport
}

func (f *fakeKeptManager) KeptUploadDir(id string) (sbx.KeptMetadata, string, func(), error) {
	if id != f.meta.ID {
		return sbx.KeptMetadata{}, "", nil, sbx.ErrKeptNotFound
	}
	dir := filepath.Join(f.t.TempDir(), "ck")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return sbx.KeptMetadata{}, "", nil, err
	}
	body, _ := json.Marshal(f.meta)
	for name, data := range map[string][]byte{"mem.bin": []byte(f.payload), "kept.json": body} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			return sbx.KeptMetadata{}, "", nil, err
		}
	}
	return f.meta, dir, func() { _ = os.RemoveAll(dir) }, nil
}

func (f *fakeKeptManager) MarkKeptStored(_, id string, storedBytes int64) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.stored == nil {
		f.stored = map[string]bool{}
	}
	f.stored[id] = true
	f.storedBytes = storedBytes
	return true
}

func (f *fakeKeptManager) MarkKeptUnstorable(_, id, reason string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.unstorable == nil {
		f.unstorable = map[string]string{}
	}
	if f.stored[id] || f.unstorable[id] != "" {
		return false
	}
	f.unstorable[id] = reason
	return true
}

func (f *fakeKeptManager) UnstoredKept() []control.KeptReport {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.stored[f.meta.ID] || f.unstorable[f.meta.ID] != "" || f.meta.ID == "" {
		return nil
	}
	return []control.KeptReport{{ID: f.meta.ID, Team: f.meta.Team}}
}

func (f *fakeKeptManager) TakeLostKept() []control.KeptReport {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.lost
	f.lost = nil
	return out
}

// onlyHere is every copy the store does not hold (given up or not), and givenUp whether one was given up.
func (f *fakeKeptManager) onlyHere() []control.KeptReport {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.stored[f.meta.ID] || f.meta.ID == "" {
		return nil
	}
	return []control.KeptReport{{ID: f.meta.ID, Team: f.meta.Team}}
}

func (f *fakeKeptManager) givenUp(id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.unstorable[id] != ""
}

func (f *fakeKeptManager) isStored(id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.stored[id]
}

// sentLog is what a host sent the controller.
type sentLog struct {
	mu   sync.Mutex
	msgs []control.Msg
	fail bool
}

func (l *sentLog) send(_ context.Context, m control.Msg) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fail {
		return errors.New("not connected")
	}
	l.msgs = append(l.msgs, m)
	return nil
}

func (l *sentLog) ofType(typ string) []control.Msg {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []control.Msg
	for _, m := range l.msgs {
		if m.Type == typ {
			out = append(out, m)
		}
	}
	return out
}

// A kept checkpoint goes up sealed under its own key, which stored-keys brought before the keep with no sandbox of it
// on the host: the controller hears kept-stored with its chain at epoch 1 over the base it was kept over, the local
// copy becomes a cache, and nothing of it stays pending. Another host builds it read-only once its keys arrive (a
// restore waits for them, then answers stored_unavailable), with the metadata it carries. A host without its keys
// reports it kept-unstorable, once.
func TestKeptCheckpointIsStoredAndBuiltOnAnotherHost(t *testing.T) {
	ctx := t.Context()
	bucket := newAESBucket(t)
	const payload = "SECRET_KEPT_MEMORY_PAYLOAD"
	meta := sbx.KeptMetadata{ID: testKeptID, Name: "named", Team: "acme", Template: "default", Base: "z1.default-v1.4096.8192",
		VMM: "vmm-v1", StoredFormat: 1, VCPUs: 1, MemMiB: 1}
	_, keyWire := wireKeyEntry(testKeptID, 1, 0x42)
	keysMsg := control.Msg{Type: "stored-keys", ID: testKeptID, Team: "acme", Epoch: 1, Keys: []control.KeyEntry{keyWire}}
	bridges := map[string]*storedBridge{}
	sent := map[string]*sentLog{"hA": {}, "hB": {}, "hC": {}}
	route := func(host string) func(control.Msg) {
		return func(m control.Msg) {
			switch m.Type {
			case "sign-image":
				bridges[host].HandleMessage(ctx, wireRoundTrip(t, control.Msg{Type: "image-signature", ID: m.ID, Token: "img1.signed." + m.Manifest[:16]}))
			case "stored-keys-request":
				go bridges[host].HandleMessage(ctx, control.Msg{Type: "stored-keys", ReqID: m.ReqID, ID: m.ID, Epoch: m.Epoch, Error: "no keys for it"})
			}
			_ = sent[host].send(ctx, m)
		}
	}
	_, stoA, bridgeA, _ := makeTestHost(t, "hA", bucket, route("hA"))
	_, stoB, bridgeB, _ := makeTestHost(t, "hB", bucket, route("hB"))
	// Host C keeps into a store that holds nothing of it yet.
	_, stoC, bridgeC, _ := makeTestHost(t, "hC", newAESBucket(t), route("hC"))
	bridges["hA"], bridges["hB"], bridges["hC"] = bridgeA, bridgeB, bridgeC
	for _, b := range []*storedBridge{bridgeA, bridgeB, bridgeC} {
		b.HandleMessage(ctx, wireRoundTrip(t, control.Msg{Type: "image-keys",
			Keys: []control.KeyEntry{{KID: "imgkid1", PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}}))
	}
	mgrA := &fakeKeptManager{t: t, meta: meta, payload: payload}
	keptA := newKeptStore(stoA, mgrA, func(ctx context.Context, m control.Msg) error { route("hA")(wireRoundTrip(t, m)); return nil })
	bridgeA.kept = keptA

	bridgeA.HandleMessage(ctx, wireRoundTrip(t, keysMsg))
	if !stoA.HoldsKeptKeys(testKeptID) {
		t.Fatal("stored-keys for a kept checkpoint with no sandbox here were dropped")
	}
	keptA.Kept(meta)
	keptA.wg.Wait()
	reports := sent["hA"].ofType("kept-stored")
	if len(reports) != 1 {
		t.Fatalf("kept-stored reports: %+v", sent["hA"].msgs)
	}
	r := reports[0]
	if r.ID != testKeptID || r.Team != "acme" || r.Epoch != 1 || r.Base != meta.Base || len(r.Chain) != 1 || r.Bytes <= 0 {
		t.Fatalf("kept-stored: %+v", r)
	}
	if len(sent["hA"].ofType("stored")) != 0 {
		t.Fatal("a kept checkpoint was reported as a sandbox's stored chain")
	}
	if !mgrA.isStored(testKeptID) {
		t.Fatal("the local copy was not made a cache")
	}
	if p := stoA.Pending(); len(p) != 0 {
		t.Fatalf("pending after kept-stored: %v", p)
	}
	raw, err := bucket.rawBytesUnder("state/acme/" + testKeptID)
	if err != nil || len(raw) == 0 || bytes.Contains(raw, []byte(payload)) {
		t.Fatalf("the stored kept checkpoint is not sealed: %v", err)
	}

	// Host B: a restore before the keys comes back stored_unavailable; once they arrive it builds the chain.
	keptB := newKeptStore(stoB, &fakeKeptManager{t: t}, sent["hB"].send)
	keptB.keysWait = 100 * time.Millisecond
	src := sbx.StoredKept{KeptID: testKeptID, Team: "acme", Template: meta.Template, Base: meta.Base, Epoch: 1}
	if _, _, err := keptB.Fetch(ctx, src, filepath.Join(t.TempDir(), "early")); !errors.Is(err, sbx.ErrStoredUnavailable) {
		t.Fatalf("a restore before its keys: %v", err)
	}
	go func() {
		time.Sleep(30 * time.Millisecond)
		bridgeB.HandleMessage(ctx, wireRoundTrip(t, keysMsg))
	}()
	keptB.keysWait = 5 * time.Second
	out := filepath.Join(t.TempDir(), "scratch")
	release, storedBytes, err := keptB.Fetch(ctx, src, out)
	if err != nil {
		t.Fatal(err)
	}
	release()
	if storedBytes != r.Bytes {
		t.Fatalf("the restore's stored bytes %d, kept-stored's %d", storedBytes, r.Bytes)
	}
	if got, err := os.ReadFile(filepath.Join(out, "mem.bin")); err != nil || string(got) != payload {
		t.Fatalf("the restored checkpoint: %q, %v", got, err)
	}
	var carried sbx.KeptMetadata
	if body, err := os.ReadFile(filepath.Join(out, "kept.json")); err != nil || json.Unmarshal(body, &carried) != nil || carried.ID != testKeptID {
		t.Fatalf("the restored checkpoint's metadata: %v", err)
	}
	if p := stoB.Pending(); len(p) != 0 {
		t.Fatalf("a read-only fetch left stored state: %v", p)
	}
	// No head for it: kept_not_found. A store whose head cannot be read: stored_unavailable.
	const headless = "hA-k00000000000000ff"
	_, headlessWire := wireKeyEntry(headless, 1, 0x43)
	bridgeB.HandleMessage(ctx, wireRoundTrip(t, control.Msg{Type: "stored-keys", ID: headless, Team: "acme", Epoch: 1,
		Keys: []control.KeyEntry{headlessWire}}))
	missing := src
	missing.KeptID = headless
	if _, _, err := keptB.Fetch(ctx, missing, filepath.Join(t.TempDir(), "missing")); !errors.Is(err, sbx.ErrKeptNotFound) {
		t.Fatalf("a kept checkpoint with no head: %v", err)
	}
	bucket.setGetHeadErr(errors.New("connection reset"))
	if _, _, err := keptB.Fetch(ctx, src, filepath.Join(t.TempDir(), "unreadable")); !errors.Is(err, sbx.ErrStoredUnavailable) {
		t.Fatalf("an unreadable head: %v", err)
	}
	bucket.setGetHeadErr(nil)

	// Host C never got the keys: the controller hears kept-unstorable, once, and nothing stays pending.
	mgrC := &fakeKeptManager{t: t, meta: meta, payload: payload}
	keptC := newKeptStore(stoC, mgrC, sent["hC"].send)
	bridgeC.kept = keptC
	for range 2 {
		keptC.upload(ctx, testKeptID)
	}
	if got := sent["hC"].ofType("kept-unstorable"); len(got) != 1 || got[0].ID != testKeptID || got[0].Team != "acme" || got[0].Reason != "no_keys" {
		t.Fatalf("kept-unstorable: %+v", got)
	}
	if p := stoC.Pending(); len(p) != 0 || len(mgrC.UnstoredKept()) != 0 {
		t.Fatalf("pending without keys: %v", p)
	}
	// Given up once: a restart's resume says nothing more of it, and a drain, without waiting for it, reports it lost
	// with the host (the controller answers snapshot_lost, never "retry").
	keptC.Resume(ctx)
	keptC.wg.Wait()
	start := time.Now()
	if lost := waitKeptStored(ctx, start.Add(5*time.Second), 10*time.Millisecond, mgrC.onlyHere, mgrC.givenUp, func(context.Context) {}, sent["hC"].send); len(lost) != 1 || time.Since(start) > time.Second {
		t.Fatalf("a drain of a given-up copy: %v, %+v", time.Since(start), lost)
	}
	if got := sent["hC"].ofType("kept-unstorable"); len(got) != 1 || len(sent["hC"].ofType("kept-lost")) != 1 {
		t.Fatalf("words after a resume and a drain: %+v", sent["hC"].msgs)
	}
}

// The inventory says stored as soon as the head holds a kept checkpoint, sent or not (the controller's readiness follows
// it); a kept-stored report a disconnect kept from the controller goes on the next connect, once. An interruption's
// report of incomplete uploads names no kept checkpoint.
func TestKeptStoredReportsSurviveADisconnect(t *testing.T) {
	ctx := context.Background()
	log := &sentLog{fail: true}
	mgr := &fakeKeptManager{t: t, meta: sbx.KeptMetadata{ID: testKeptID, Team: "acme"}}
	k := newKeptStore(nil, mgr, log.send)
	b := newStoredBridge(storedBridgeOptions{Send: log.send})
	b.kept = k
	ref := stored.Ref{Team: "acme", ID: testKeptID, Base: "z1.default-v1.1.1"}
	if err := b.Stored(ctx, ref, 1, []stored.Delta{{Seq: 1, Key: "k", Digest: "d", Bytes: 5, CkGen: 1, CkN: 1}}, 5); err == nil {
		t.Fatal("a report that could not be sent succeeded")
	}
	if !mgr.isStored(testKeptID) {
		t.Fatal("the inventory does not say stored once the head holds it")
	}
	log.mu.Lock()
	log.fail = false
	log.mu.Unlock()
	k.Connected(ctx)
	if got := log.ofType("kept-stored"); len(got) != 1 || got[0].Epoch != 1 || got[0].Team != "acme" || len(got[0].Chain) != 1 || got[0].Bytes != 5 {
		t.Fatalf("after the connect: %+v", got)
	}
	k.Connected(ctx)
	if got := log.ofType("kept-stored"); len(got) != 1 {
		t.Fatalf("sent again: %d", len(got))
	}
	b.Incomplete(ctx, []stored.Ref{{ID: testKeptID}, {ID: "hA-0000000000000001"}})
	if got := log.ofType("stored-incomplete"); len(got) != 1 || len(got[0].IDs) != 1 || got[0].IDs[0] != "hA-0000000000000001" {
		t.Fatalf("stored-incomplete: %+v", got)
	}
}

// P1-8: a drained host holds its power-off, until the flush deadline, while a kept checkpoint whose local copy is the
// only one may still be stored; each still unstored then is reported kept-lost. One that can never be stored holds
// nothing up, and is reported lost too. A host that cannot store any reports them all at once.
func TestADrainedHostWaitsForKeptCopiesAndReportsTheLost(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	unstored := map[string]bool{"h-k0000000000000001": true, "h-k0000000000000002": true}
	list := func() []control.KeptReport {
		mu.Lock()
		defer mu.Unlock()
		var out []control.KeptReport
		for id := range unstored {
			out = append(out, control.KeptReport{ID: id, Team: "acme"})
		}
		return out
	}
	rounds := 0
	round := func(context.Context) {
		mu.Lock()
		defer mu.Unlock()
		rounds++
		if rounds == 2 {
			delete(unstored, "h-k0000000000000001") // stored on the second round
		}
	}
	log := &sentLog{}
	start := time.Now()
	lost := waitKeptStored(ctx, start.Add(300*time.Millisecond), 10*time.Millisecond, list, nil, round, log.send)
	if len(lost) != 1 || lost[0].ID != "h-k0000000000000002" {
		t.Fatalf("lost: %+v", lost)
	}
	if time.Since(start) < 250*time.Millisecond {
		t.Fatalf("the power-off was not held until the deadline: %v", time.Since(start))
	}
	if got := log.ofType("kept-lost"); len(got) != 1 || got[0].ID != "h-k0000000000000002" || got[0].Team != "acme" {
		t.Fatalf("kept-lost: %+v", got)
	}

	// Every one left can never be stored: nothing holds the power-off.
	start = time.Now()
	lost = waitKeptStored(ctx, start.Add(5*time.Second), 10*time.Millisecond, list, func(string) bool { return true }, round, log.send)
	if len(lost) != 1 || time.Since(start) > time.Second {
		t.Fatalf("an unstorable copy held the power-off: %v, %+v", time.Since(start), lost)
	}
	// All stored in time: nothing is lost and the wait ends at once.
	mu.Lock()
	unstored = map[string]bool{"h-k0000000000000003": true}
	mu.Unlock()
	start = time.Now()
	lost = waitKeptStored(ctx, start.Add(5*time.Second), time.Second, list, nil, func(context.Context) {
		mu.Lock()
		delete(unstored, "h-k0000000000000003")
		mu.Unlock()
	}, log.send)
	if len(lost) != 0 || time.Since(start) > 500*time.Millisecond {
		t.Fatalf("a stored copy: %v, %+v", time.Since(start), lost)
	}
	// No store: every unstored copy is lost at once.
	mu.Lock()
	unstored = map[string]bool{"h-k0000000000000004": true}
	mu.Unlock()
	if lost := waitKeptStored(ctx, time.Now().Add(5*time.Second), time.Second, list, nil, nil, log.send); len(lost) != 1 {
		t.Fatalf("without a store: %+v", lost)
	}
	if got := log.ofType("kept-lost"); len(got) != 3 {
		t.Fatalf("kept-lost reports: %d", len(got))
	}
}

// A failed fetch of a stored kept checkpoint reaches the controller as the code that says where to go next.
func TestKeptFetchErrorsNameTheirCode(t *testing.T) {
	for err, want := range map[error]error{
		fmt.Errorf("%w: x", stored.ErrBaseNotServed):  sbx.ErrKeptIncompatible,
		fmt.Errorf("x: %w", stored.ErrBaseMismatch):   sbx.ErrKeptIncompatible,
		stored.ErrNothingStored:                       sbx.ErrKeptNotFound,
		errors.New("blink-store: NoSuchKey: state/x"): sbx.ErrKeptNotFound,
		sbx.ErrDiskFull:                               sbx.ErrDiskFull,
		errors.New("connection reset"):                sbx.ErrStoredUnavailable,
		context.DeadlineExceeded:                      sbx.ErrStoredUnavailable,
	} {
		if got := keptFetchError(err); !errors.Is(got, want) {
			t.Errorf("%v: %v, want %v", err, got, want)
		}
	}
}

// Keep, restart mid-upload: a restarted host asks for an unstored kept checkpoint's keys (stored-keys-request {id: keptId,
// team, epoch: 1}) and, given them, uploads it and says kept-stored.
func TestARestartedHostAsksForAKeptCheckpointsKeys(t *testing.T) {
	ctx := t.Context()
	bucket := newAESBucket(t)
	meta := sbx.KeptMetadata{ID: testKeptID, Name: "named", Team: "acme", Template: "default", Base: "z1.default-v1.4096.8192"}
	_, keyWire := wireKeyEntry(testKeptID, 1, 0x44)
	var bridge *storedBridge
	log := &sentLog{}
	var asked []control.Msg
	var mu sync.Mutex
	_, sto, b, _ := makeTestHost(t, "hA", bucket, func(m control.Msg) {
		switch m.Type {
		case "sign-image":
			bridge.HandleMessage(ctx, wireRoundTrip(t, control.Msg{Type: "image-signature", ID: m.ID, Token: "img1.signed." + m.Manifest[:16]}))
		case "stored-keys-request":
			mu.Lock()
			asked = append(asked, m)
			mu.Unlock()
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
	k.Resume(ctx)
	k.wg.Wait()
	mu.Lock()
	defer mu.Unlock()
	if len(asked) != 1 || asked[0].ID != testKeptID || asked[0].Team != "acme" || asked[0].Epoch != 1 {
		t.Fatalf("keys asked: %+v", asked)
	}
	if got := log.ofType("kept-stored"); len(got) != 1 || got[0].ID != testKeptID || !mgr.isStored(testKeptID) {
		t.Fatalf("kept-stored: %+v", log.msgs)
	}
}

// Capability: a host says keptStored only with stored state on and sandboxes to keep.
func TestKeptStoredIsSaidOnlyWithStoredStateAndSandboxes(t *testing.T) {
	m := sbx.New(&testLocalRuntime{root: t.TempDir()}, sbx.Options{Max: 1, LocalRootLocked: true}, "h1")
	if !keptStoredOf(true, m) || keptStoredOf(false, m) || keptStoredOf(true, nil) {
		t.Fatal("keptStored")
	}
}

// P2-3: the unstored copies a restart removed are reported kept-lost when the host resumes, once.
func TestAResumeReportsTheCopiesARestartLost(t *testing.T) {
	ctx := context.Background()
	log := &sentLog{}
	mgr := &fakeKeptManager{t: t, lost: []control.KeptReport{{ID: testKeptID, Team: "acme"}}}
	k := newKeptStore(nil, mgr, log.send)
	k.resumeLost(ctx)
	k.resumeLost(ctx)
	if got := log.ofType("kept-lost"); len(got) != 1 || got[0].ID != testKeptID || got[0].Team != "acme" {
		t.Fatalf("kept-lost: %+v", log.msgs)
	}
}

// A host sent a kept checkpoint's keys for a restore that made no copy here keeps them only until the checkpoint's
// delete reaches it (sbx DeleteKept → ForgetKeys): another team's delete leaves them, the owner's ends them, and the
// owner's keys that come after the delete are dropped.
func TestKeptKeysWithNoCopyGoWithTheDelete(t *testing.T) {
	ctx := t.Context()
	_, keyWire := wireKeyEntry(testKeptID, 1, 0x42)
	_, sto, bridge, _ := makeTestHost(t, "hB", newAESBucket(t), func(control.Msg) {})
	bridge.HandleMessage(ctx, wireRoundTrip(t, control.Msg{Type: "stored-keys", ID: testKeptID, Team: "acme", Epoch: 1,
		Keys: []control.KeyEntry{keyWire}}))
	if !sto.HoldsKeptKeys(testKeptID) {
		t.Fatal("the restore's keys were not taken")
	}
	ks := newKeptStore(sto, &fakeKeptManager{t: t}, func(context.Context, control.Msg) error { return nil })
	ks.ForgetKeys("other", testKeptID)
	if !sto.HoldsKeptKeys(testKeptID) {
		t.Fatal("another team's delete forgot the keys")
	}
	ks.ForgetKeys("acme", testKeptID)
	if sto.HoldsKeptKeys(testKeptID) {
		t.Fatal("the owner's delete left the keys")
	}
	if sto.ForgetKeptKeys("acme", testKeptID) {
		t.Fatal("keys already gone were forgotten again")
	}
	// Keys that come after the delete (stored-keys outrun by it) are dropped; another team's are not.
	bridge.HandleMessage(ctx, wireRoundTrip(t, control.Msg{Type: "stored-keys", ID: testKeptID, Team: "acme", Epoch: 1,
		Keys: []control.KeyEntry{keyWire}}))
	if sto.HoldsKeptKeys(testKeptID) {
		t.Fatal("keys that came after the delete were taken")
	}
	const otherKept = "hA-k0000000000000002"
	_, otherWire := wireKeyEntry(otherKept, 1, 0x43)
	ks.ForgetKeys("other", otherKept)
	bridge.HandleMessage(ctx, wireRoundTrip(t, control.Msg{Type: "stored-keys", ID: otherKept, Team: "acme", Epoch: 1,
		Keys: []control.KeyEntry{otherWire}}))
	if !sto.HoldsKeptKeys(otherKept) {
		t.Fatal("another team's delete made this team's keys be dropped")
	}
}
