package sbx

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// knowingStore is a fakeStore that says which checkpoints it has in hand (storeKnower): those it was given, and any
// named in known; and which sandboxes it keeps state of: those it was given, those in known, and those in state.
type knowingStore struct {
	*fakeStore
	kmu   sync.Mutex
	known map[string][2]int64 // id to the newest (gen, n) it holds without being given it here
	state map[string]bool     // ids it keeps an older chain of
}

func (k *knowingStore) HasState(id string) bool {
	k.kmu.Lock()
	_, known := k.known[id]
	st := k.state[id]
	k.kmu.Unlock()
	return known || st || len(k.calls(id)) > 0
}

func (k *knowingStore) Knows(id string, gen, n int64) bool {
	atOrAfter := func(g, m int64) bool { return g > gen || (g == gen && m >= n) }
	k.kmu.Lock()
	c, ok := k.known[id]
	k.kmu.Unlock()
	if ok && atOrAfter(c[0], c[1]) {
		return true
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, c := range k.got {
		if c.ref.ID == id && atOrAfter(c.gen, c.n) {
			return true
		}
	}
	return false
}

func (k *knowingStore) calls(id string) []storedCall {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out []storedCall
	for _, c := range k.got {
		if c.ref.ID == id {
			out = append(out, c)
		}
	}
	return out
}

// roll14RecordFields are the fields of a local checkpoint's record (sandbox.json) as odr-hostd wrote them up to roll 14
// (release ac7e8669), the daemons that kept shaped sandboxes out of the store. A record keeps only these here, so the
// test reads the layout those daemons left on disk.
var roll14RecordFields = []string{
	"allowPublicTraffic", "allowVpc", "autoRecover", "checkpointBase", "checkpointRev", "checkpointSeconds",
	"checkpointUnixNano", "checkpointVMM", "created", "createdByToken", "env", "epoch", "events", "expires",
	"extendedWakeBoost", "forkedFrom", "gen", "hadAgent", "hadSecrets", "id", "idleAfterMs", "imageDiskMiB",
	"interrupted", "interruptedAtUnixNano", "interruptedReason", "ipRules", "lastCheckpointUnixNano", "lifeRev",
	"memMiB", "netNone", "nextTimerUnixNano", "pauseOnTimeout", "paused", "pausedAt", "secretPolicyRequired",
	"session", "team", "template", "ttlSeconds", "vcpus", "workdir",
}

// asRoll14Record rewrites a checkpoint's record with only the fields a roll-14 daemon wrote.
func asRoll14Record(t *testing.T, dir string) {
	t.Helper()
	p := filepath.Join(dir, recordName)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var all map[string]json.RawMessage
	if err := json.Unmarshal(b, &all); err != nil {
		t.Fatal(err)
	}
	old := map[string]json.RawMessage{}
	for _, f := range roll14RecordFields {
		if v, ok := all[f]; ok {
			old[f] = v
		}
	}
	if b, err = json.Marshal(old); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o640); err != nil {
		t.Fatal(err)
	}
}

// A87: daemons before issue 2059 kept shaped sandboxes out of the store, so a shaped sandbox they paused to disk had
// that disk as its only copy. A daemon started over that disk serves it paused as before and, once its store is there
// (the daemon attaches it after the recovery), gives the store each checkpoint it does not know in its turn of the
// spread: a shaped one, and one whose older chain the store keeps. A checkpoint the store knows goes up no second time,
// nothing goes up before its turn, and an unshaped one the store keeps nothing of stays as it was: a first upload of it
// could meet a head this host cannot see, whose fence would end it as moved.
func TestAPausedCheckpointAnOlderDaemonNeverStoredGoesUpAfterARestart(t *testing.T) {
	ctx := context.Background()
	// The older daemon: nothing it paused at a shape went to the store.
	old, rt := newShapedTestManager(t, Options{})
	shaped := "default~4c4096m"
	if err := old.EnsureShapedTemplate(ctx, me.Team, shaped, nil); err != nil {
		t.Fatal(err)
	}
	unstored, err := old.Create(ctx, me, shaped, true)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := old.Create(ctx, me, "default", true)
	if err != nil {
		t.Fatal(err)
	}
	older, err := old.Create(ctx, me, "default", true)
	if err != nil {
		t.Fatal(err)
	}
	stateless, err := old.Create(ctx, me, "default", true)
	if err != nil {
		t.Fatal(err)
	}
	dirs := map[string]string{}
	for _, id := range []string{unstored.ID, stored.ID, older.ID, stateless.ID} {
		if err := old.Pause(ctx, me, id); err != nil {
			t.Fatal(err)
		}
		s, err := old.get(me, id)
		if err != nil {
			t.Fatal(err)
		}
		s.mu.Lock()
		if err := old.toLocal(ctx, s); err != nil {
			s.mu.Unlock()
			t.Fatal(err)
		}
		dirs[id] = checkpointDirOf(s)
		s.mu.Unlock()
	}
	old.closeAll()
	for _, dir := range dirs {
		asRoll14Record(t, dir)
	}
	recOf := func(id string) localRecord {
		rec, err := readRecord(dirs[id])
		if err != nil {
			t.Fatal(err)
		}
		return rec
	}
	// The store holds one unshaped checkpoint already (an earlier daemon gave it), keeps an older chain of another, and
	// nothing of the third; the shaped one it never saw.
	plain := recOf(stored.ID)
	store := &knowingStore{
		fakeStore: &fakeStore{},
		known:     map[string][2]int64{stored.ID: {plain.Gen, plain.CheckpointN}},
		state:     map[string]bool{older.ID: true},
	}

	// As odr-hostd starts: the recovery first, with no store yet, then the store.
	cfg := old.o
	cfg.Shapes = nil
	cfg.Store = nil
	now := time.Unix(1_800_000_000, 0)
	var clock sync.Mutex
	restarted := New(rt, cfg, "h1")
	restarted.now = func() time.Time {
		clock.Lock()
		defer clock.Unlock()
		return now
	}
	if n := restarted.Recover(); n != 4 {
		t.Fatalf("recovered %d sandboxes, want 4", n)
	}
	// The daemon's loop ticks before the store is attached: nothing is asked or given yet.
	restarted.idleStep(ctx)
	if _, _, n := store.last(); n != 0 {
		t.Fatalf("the store was given %d checkpoints before it was attached", n)
	}
	restarted.SetStore(store, nil)
	for _, i := range restarted.All() {
		if i.State != StatePaused {
			t.Fatalf("recovered sandbox %s is %s, want paused", i.ID, i.State)
		}
	}
	// The first tick with the store asks it; a checkpoint goes up only in its turn of the spread.
	restarted.idleStep(ctx)
	if delay := leaseBackUploadDelay(unstored.ID); delay > 0 {
		if got := store.calls(unstored.ID); len(got) != 0 {
			t.Fatalf("the shaped checkpoint went up before its turn (%s after the start): %+v", delay, got)
		}
	}
	clock.Lock()
	now = now.Add(leaseBackUploadSpread)
	clock.Unlock()
	restarted.idleStep(ctx)

	want := recOf(unstored.ID)
	got := store.calls(unstored.ID)
	if len(got) != 1 || got[0].ref.Template != shaped || got[0].ref.Team != me.Team || got[0].gen != want.Gen ||
		got[0].n != want.CheckpointN || got[0].epoch != 1 {
		t.Fatalf("the store was given %+v, want the shaped sandbox's checkpoint gen %d n %d once", got, want.Gen, want.CheckpointN)
	}
	if got := store.calls(stored.ID); len(got) != 0 {
		t.Fatalf("a checkpoint the store holds went up again: %+v", got)
	}
	if got, want := store.calls(older.ID), recOf(older.ID); len(got) != 1 || got[0].gen != want.Gen || got[0].n != want.CheckpointN {
		t.Fatalf("the checkpoint over an older chain the store keeps went up as %+v, want once at gen %d", got, want.Gen)
	}
	if got := store.calls(stateless.ID); len(got) != 0 {
		t.Fatalf("an unshaped checkpoint the store keeps nothing of went up: %+v", got)
	}
	s, err := restarted.get(me, unstored.ID)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	noted := s.storeNoted
	s.mu.Unlock()
	if !noted {
		t.Fatal("the shaped sandbox is not marked given to the store")
	}
	// Later ticks, and the next restart, give it no second time: the store knows it now.
	restarted.idleStep(ctx)
	restarted.closeAll()
	again := New(rt, cfg, "h1")
	again.now = restarted.now
	if n := again.Recover(); n != 4 {
		t.Fatalf("second restart recovered %d sandboxes, want 4", n)
	}
	again.SetStore(store, nil)
	clock.Lock()
	now = now.Add(leaseBackUploadSpread)
	clock.Unlock()
	again.idleStep(ctx)
	if got := store.calls(unstored.ID); len(got) != 1 {
		t.Fatalf("after a second restart the shaped checkpoint went up %d times, want once", len(got))
	}
	if got := store.calls(stored.ID); len(got) != 0 {
		t.Fatalf("after a second restart a checkpoint the store holds went up: %+v", got)
	}
	if got := store.calls(older.ID); len(got) != 1 {
		t.Fatalf("after a second restart the older chain's checkpoint went up %d times, want once", len(got))
	}
	again.closeAll()
}

// A store that cannot say what it holds keeps the rule from before: a recovered paused sandbox was given to it, and
// nothing goes up at a restart.
func TestARestartWithAStoreThatCannotSayUploadsNothing(t *testing.T) {
	ctx := context.Background()
	old, rt := newShapedTestManager(t, Options{})
	c, err := old.Create(ctx, me, "default", true)
	if err != nil {
		t.Fatal(err)
	}
	if err := old.Pause(ctx, me, c.ID); err != nil {
		t.Fatal(err)
	}
	s, err := old.get(me, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	err = old.toLocal(ctx, s)
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	old.closeAll()
	store := &fakeStore{}
	cfg := old.o
	cfg.Shapes = nil
	now := time.Unix(1_800_000_000, 0)
	restarted := New(rt, cfg, "h1")
	restarted.now = func() time.Time { return now }
	if n := restarted.Recover(); n != 1 {
		t.Fatalf("recovered %d sandboxes, want 1", n)
	}
	restarted.SetStore(store, nil)
	restarted.now = func() time.Time { return now.Add(leaseBackUploadSpread) }
	restarted.idleStep(ctx)
	if _, _, n := store.last(); n != 0 {
		t.Fatalf("a store that cannot say what it holds was given %d checkpoints at a restart", n)
	}
	restarted.closeAll()
}
