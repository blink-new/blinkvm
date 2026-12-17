package stored

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

const eastBucket = "east-bucket"

// bucketController records each chain report and the bucket it named ("" for the host's own, through Stored).
type bucketController struct {
	orderController
	bmu     sync.Mutex
	buckets []string
	lose    bool
}

func (c *bucketController) Stored(ctx context.Context, r Ref, epoch int64, chain []Delta, bytes int64) error {
	c.bmu.Lock()
	c.buckets = append(c.buckets, "")
	c.bmu.Unlock()
	return c.orderController.Stored(ctx, r, epoch, chain, bytes)
}

func (c *bucketController) StoredIn(_ context.Context, _ Ref, _ int64, _ []Delta, _ int64, bucket string) error {
	c.bmu.Lock()
	defer c.bmu.Unlock()
	if c.lose {
		return errors.New("the report was lost")
	}
	c.buckets = append(c.buckets, bucket)
	return nil
}

func (c *bucketController) reported() []string {
	c.bmu.Lock()
	defer c.bmu.Unlock()
	return append([]string(nil), c.buckets...)
}

// crossHost is a Stored writing to own and reading east (as a host of another region than the east bucket's).
func crossHost(t *testing.T, id string, own, east Backend, root string, ctl Controller) *Stored {
	t.Helper()
	if ctl == nil {
		ctl = &bucketController{}
	}
	o := Options{
		HostID: id, Root: root, Backend: own, Controller: ctl, Manager: &cadenceManager{},
		BaseDir: func(Ref) (string, error) { return "", nil },
	}
	if east != nil {
		o.Readers = map[string]Backend{eastBucket: east}
	}
	s, err := newStoredT(t, o)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// storedOn uploads checkpoint (1, 1) of r at epoch 1 from a host writing to be, and returns that checkpoint's key.
func storedOn(t *testing.T, be Backend, r Ref) Key {
	t.Helper()
	ctx := context.Background()
	a := crossHost(t, "host-a", be, nil, t.TempDir(), nil)
	k1 := bgTestKey(r.ID, 1)
	if err := a.SetKeys(r, 1, []Key{k1}); err != nil {
		t.Fatal(err)
	}
	if err := a.Checkpointed(ctx, r, 1, 1, 1, writeCheckpoint(t, t.TempDir(), r.ID, 1)); err != nil {
		t.Fatal(err)
	}
	if err := a.Upload(ctx, r.ID); err != nil {
		t.Fatal(err)
	}
	return k1
}

func readData(t *testing.T, dir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "data.txt"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func wakeFromEast(t *testing.T, s *Stored, r Ref, epoch int64, nonce string, keys []Key) (Head, string) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "fetched")
	h, release, _, err := s.FetchHeldTimedFrom(context.Background(), eastBucket, r, epoch, nonce, keys, out)
	if err != nil {
		t.Fatalf("FetchHeldTimedFrom: %v", err)
	}
	release()
	s.WaitBackgroundSync()
	return h, out
}

// A host wakes a chain from one of its read buckets and keeps it there for good: the wake raises that bucket's head,
// its uploads grow the same chain in the same bucket, every report names that bucket, and nothing is written to the
// host's own bucket. A third host reading the bucket wakes the newest checkpoint.
func TestAChainWokenFromAReadBucketStaysInThatBucket(t *testing.T) {
	ctx := context.Background()
	east, west := newMemBackend(), newMemBackend()
	r := Ref{Team: "acme", ID: "sb-cross-1", Template: "default", Base: "z1.v1"}
	k1 := storedOn(t, east, r)
	before, _, _ := east.GetHead(ctx, r)

	ctl := &bucketController{}
	b := crossHost(t, "host-b", west, east, t.TempDir(), ctl)
	k2 := bgTestKey(r.ID, 2)
	h, out := wakeFromEast(t, b, r, 2, "nonce-2", []Key{k1, k2})
	if !sameChain(h.Chain, before.Chain) || readData(t, out) == "" {
		t.Fatalf("woken chain %+v, want the east chain %+v with its data", h.Chain, before.Chain)
	}
	if eh, _, _ := east.GetHead(ctx, r); eh.Epoch != 2 || eh.Holder != "host-b" || eh.Nonce != "nonce-2" {
		t.Fatalf("east head after the wake = %+v, want epoch 2 held by host-b", eh)
	}
	if b.ChainBucket(r.ID) != eastBucket || !b.Holds(r.ID, 1, 1) {
		t.Fatalf("after the wake: ChainBucket %q, Holds %v; want east-bucket and true", b.ChainBucket(r.ID), b.Holds(r.ID, 1, 1))
	}
	// The pre-evict check reads east's head and reports the chain as east's.
	if _, _, _, _, ok := b.ReportCommitted(ctx, r.ID, 1, 1); !ok {
		t.Fatal("ReportCommitted refused a chain held in its read bucket")
	}
	// The next upload grows the east chain under the same epoch, never the own bucket.
	if err := b.Checkpointed(ctx, r, 2, 2, 1, writeCheckpoint(t, t.TempDir(), r.ID, 2)); err != nil {
		t.Fatal(err)
	}
	if err := b.Upload(ctx, r.ID); err != nil {
		t.Fatalf("upload after a cross-bucket wake: %v", err)
	}
	eh, _, _ := east.GetHead(ctx, r)
	if eh.Epoch != 2 || eh.Holder != "host-b" || len(eh.Chain) != 2 || !sameChain(eh.Chain[:1], before.Chain) {
		t.Fatalf("east head after the upload = %+v, want epoch 2, host-b, the old delta plus one", eh)
	}
	if _, etag, _ := west.GetHead(ctx, r); etag != "" {
		t.Fatal("the host wrote a head to its own bucket for a chain it keeps in a read bucket")
	}
	if got := ctl.reported(); len(got) != 2 || got[0] != eastBucket || got[1] != eastBucket {
		t.Fatalf("reports named buckets %q, want [east-bucket east-bucket]", got)
	}
	// A host reading east wakes the newest checkpoint from it.
	c := crossHost(t, "host-c", west, east, t.TempDir(), nil)
	_, out3 := wakeFromEast(t, c, r, 3, "nonce-3", []Key{k1, k2, bgTestKey(r.ID, 3)})
	if got := readData(t, out3); filepath.Base(got) != string(rune('a'+2)) {
		t.Fatalf("the next wake restored %q, want checkpoint 2", got)
	}
}

// The review's stale-holder case: B woke the chain at epoch 2, then C raised it to epoch 3. B's late upload is fenced by
// the one head they share, and B's copy goes, exactly as within one bucket; nothing reaches either own bucket.
func TestACrossBucketHolderIsFencedByTheChainsOneHead(t *testing.T) {
	ctx := context.Background()
	east, west := newMemBackend(), newMemBackend()
	r := Ref{Team: "acme", ID: "sb-cross-2", Template: "default", Base: "z1.v1"}
	k1 := storedOn(t, east, r)
	b := crossHost(t, "host-b", west, east, t.TempDir(), nil)
	wakeFromEast(t, b, r, 2, "nonce-2", []Key{k1, bgTestKey(r.ID, 2)})
	c := crossHost(t, "host-c", west, east, t.TempDir(), nil)
	wakeFromEast(t, c, r, 3, "nonce-3", []Key{k1, bgTestKey(r.ID, 3)})
	if err := b.Checkpointed(ctx, r, 2, 2, 1, writeCheckpoint(t, t.TempDir(), r.ID, 2)); err != nil {
		t.Fatal(err)
	}
	if err := b.Upload(ctx, r.ID); !errors.Is(err, ErrFenced) {
		t.Fatalf("the stale holder's upload = %v, want ErrFenced", err)
	}
	if eh, _, _ := east.GetHead(ctx, r); eh.Epoch != 3 || eh.Holder != "host-c" || len(eh.Chain) != 1 {
		t.Fatalf("east head = %+v, want C's epoch 3 over the original chain", eh)
	}
	if _, etag, _ := west.GetHead(ctx, r); etag != "" {
		t.Fatal("the stale holder wrote a head to the own bucket")
	}
	if st, _, _ := b.load(r.ID); st != nil {
		t.Fatalf("the fenced copy kept its stored state %+v", st)
	}
}

// The review's lost-report case: B's report of its upload is lost, so the controller still names the chain's bucket
// with an older chain. The next wake reads that same bucket's head, which names B's newest checkpoint: nothing older is
// restored.
func TestALostReportStillWakesTheNewestCheckpoint(t *testing.T) {
	ctx := context.Background()
	east, west := newMemBackend(), newMemBackend()
	r := Ref{Team: "acme", ID: "sb-cross-3", Template: "default", Base: "z1.v1"}
	k1 := storedOn(t, east, r)
	ctl := &bucketController{lose: true}
	b := crossHost(t, "host-b", west, east, t.TempDir(), ctl)
	k2 := bgTestKey(r.ID, 2)
	wakeFromEast(t, b, r, 2, "nonce-2", []Key{k1, k2})
	if err := b.Checkpointed(ctx, r, 2, 2, 1, writeCheckpoint(t, t.TempDir(), r.ID, 2)); err != nil {
		t.Fatal(err)
	}
	if err := b.Upload(ctx, r.ID); err != nil {
		t.Fatalf("upload: %v", err)
	}
	c := crossHost(t, "host-c", west, east, t.TempDir(), nil)
	_, out := wakeFromEast(t, c, r, 3, "nonce-3", []Key{k1, k2, bgTestKey(r.ID, 3)})
	if got := readData(t, out); filepath.Base(got) != string(rune('a'+2)) {
		t.Fatalf("a wake after a lost report restored %q, want the newest checkpoint 2", got)
	}
}

// The review's expiry case: a host ending a sandbox it keeps in a read bucket marks that bucket's head deleted, at the
// epoch it was given, and never leaves a head (a tombstone) in its own bucket.
func TestEndingACrossBucketSandboxMarksTheChainsHeadOnly(t *testing.T) {
	ctx := context.Background()
	east, west := newMemBackend(), newMemBackend()
	r := Ref{Team: "acme", ID: "sb-cross-4", Template: "default", Base: "z1.v1"}
	k1 := storedOn(t, east, r)
	b := crossHost(t, "host-b", west, east, t.TempDir(), nil)
	wakeFromEast(t, b, r, 2, "nonce-2", []Key{k1, bgTestKey(r.ID, 2)})
	if err := b.Delete(ctx, r, 3); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if eh, _, _ := east.GetHead(ctx, r); !eh.Deleted || eh.Epoch != 3 {
		t.Fatalf("east head = %+v, want deleted at epoch 3", eh)
	}
	if _, etag, _ := west.GetHead(ctx, r); etag != "" {
		t.Fatal("ending the sandbox left a head in the host's own bucket")
	}
}

// A bucket the host does not read is refused before anything is read or claimed, and a chain whose bucket the host no
// longer reads (a daemon started without it) is never uploaded to the host's own bucket instead.
func TestAChainInABucketTheHostDoesNotReadIsNeverReadOrWrittenElsewhere(t *testing.T) {
	ctx := context.Background()
	east, west := newMemBackend(), newMemBackend()
	r := Ref{Team: "acme", ID: "sb-cross-5", Template: "default", Base: "z1.v1"}
	k1 := storedOn(t, east, r)
	plain := crossHost(t, "host-p", west, nil, t.TempDir(), nil)
	if _, _, _, err := plain.FetchHeldTimedFrom(ctx, eastBucket, r, 2, "nonce-2", []Key{k1}, filepath.Join(t.TempDir(), "f")); !errors.Is(err, ErrNotAdmitted) {
		t.Fatalf("a wake from an unread bucket = %v, want ErrNotAdmitted", err)
	}
	if eh, _, _ := east.GetHead(ctx, r); eh.Epoch != 1 {
		t.Fatalf("the refused wake raised the head to %d", eh.Epoch)
	}
	root := t.TempDir()
	b := crossHost(t, "host-b", west, east, root, nil)
	wakeFromEast(t, b, r, 2, "nonce-2", []Key{k1, bgTestKey(r.ID, 2)})
	// The daemon restarts without the read bucket.
	b2 := crossHost(t, "host-b", west, nil, root, nil)
	if err := b2.SetKeys(r, 2, []Key{k1, bgTestKey(r.ID, 2)}); err != nil {
		t.Fatal(err)
	}
	if err := b2.Checkpointed(ctx, r, 2, 2, 1, writeCheckpoint(t, t.TempDir(), r.ID, 2)); err != nil {
		t.Fatal(err)
	}
	if err := b2.Upload(ctx, r.ID); err == nil {
		t.Fatal("a chain in an unread bucket was uploaded")
	}
	if _, etag, _ := west.GetHead(ctx, r); etag != "" {
		t.Fatal("a chain in an unread bucket was committed to the own bucket")
	}
}

// A wake from a read bucket that has no head for the sandbox never creates one, in either bucket, and restores nothing.
func TestACrossBucketWakeWithNoHeadCreatesNone(t *testing.T) {
	ctx := context.Background()
	east, west := newMemBackend(), newMemBackend()
	r := Ref{Team: "acme", ID: "sb-cross-6", Template: "default", Base: "z1.v1"}
	b := crossHost(t, "host-b", west, east, t.TempDir(), nil)
	_, _, _, err := b.FetchHeldTimedFrom(ctx, eastBucket, r, 2, "nonce-2", []Key{bgTestKey(r.ID, 2)}, filepath.Join(t.TempDir(), "f"))
	if !errors.Is(err, ErrNothingStored) {
		t.Fatalf("wake with no head = %v, want ErrNothingStored", err)
	}
	if _, etag, _ := east.GetHead(ctx, r); etag != "" {
		t.Fatal("the wake created a head in the read bucket")
	}
	if _, etag, _ := west.GetHead(ctx, r); etag != "" {
		t.Fatal("the wake created a head in the host's own bucket")
	}
	if st, _, _ := b.load(r.ID); st != nil {
		t.Fatalf("the failed wake left state %+v", st)
	}
}

// The review's teardown case: a west host woke an east chain, an east host then marked its head deleted, so the west
// upload was refused and its state went. The owner delete still reaching the west host ends the sandbox on east's head
// (the bucket hint outlives the state), never with a tombstone in the west bucket.
func TestEndingAfterARefusedUploadStillUsesTheChainsBucket(t *testing.T) {
	ctx := context.Background()
	east, west := newMemBackend(), newMemBackend()
	r := Ref{Team: "acme", ID: "sb-cross-7", Template: "default", Base: "z1.v1"}
	k1 := storedOn(t, east, r)
	b := crossHost(t, "host-b", west, east, t.TempDir(), nil)
	wakeFromEast(t, b, r, 2, "nonce-2", []Key{k1, bgTestKey(r.ID, 2)})
	// An east host marks the head deleted at epoch 3 (the owner's delete, sent to a host of the chain's bucket).
	a := crossHost(t, "host-a2", east, nil, t.TempDir(), nil)
	if err := a.Delete(ctx, r, 3); err != nil {
		t.Fatalf("east delete: %v", err)
	}
	if err := b.Checkpointed(ctx, r, 2, 2, 1, writeCheckpoint(t, t.TempDir(), r.ID, 2)); err != nil {
		t.Fatal(err)
	}
	if err := b.Upload(ctx, r.ID); !errors.Is(err, ErrDeleted) {
		t.Fatalf("upload after the delete = %v, want ErrDeleted", err)
	}
	if st, _, _ := b.load(r.ID); st != nil {
		t.Fatal("the refused upload kept its state")
	}
	if err := b.Delete(ctx, r, 3); err != nil {
		t.Fatalf("the local end after the refused upload: %v", err)
	}
	if _, etag, _ := west.GetHead(ctx, r); etag != "" {
		t.Fatal("ending the sandbox wrote a tombstone in the west bucket")
	}
	if eh, _, _ := east.GetHead(ctx, r); !eh.Deleted || eh.Epoch != 3 {
		t.Fatalf("east head = %+v, want deleted at epoch 3", eh)
	}
	// The hint stays for a repeat of the end (the manager's own after the controller's): it still names east.
	if h, err := b.chainBucketHint(r.ID); err != nil || h != eastBucket {
		t.Fatalf("hint after the end = (%q, %v), want east-bucket", h, err)
	}
}

// The controller's head delete, then the sandbox manager's own end of the same sandbox: both mark east's head (the
// second finds it deleted), never a tombstone in the west bucket.
func TestTheControllersDeleteThenTheLocalEndStayInTheChainsBucket(t *testing.T) {
	ctx := context.Background()
	east, west := newMemBackend(), newMemBackend()
	r := Ref{Team: "acme", ID: "sb-cross-9", Template: "default", Base: "z1.v1"}
	k1 := storedOn(t, east, r)
	b := crossHost(t, "host-b", west, east, t.TempDir(), nil)
	wakeFromEast(t, b, r, 2, "nonce-2", []Key{k1, bgTestKey(r.ID, 2)})
	if err := b.DeleteDirected(ctx, r, 3); err != nil {
		t.Fatalf("DeleteDirected: %v", err)
	}
	err := b.Delete(ctx, r, 3)
	if err != nil && !errors.Is(err, ErrDeleted) {
		t.Fatalf("the local end after the controller's delete = %v, want nil or ErrDeleted", err)
	}
	if _, etag, _ := west.GetHead(ctx, r); etag != "" {
		t.Fatal("the second end wrote a tombstone in the west bucket")
	}
	if eh, _, _ := east.GetHead(ctx, r); !eh.Deleted || eh.Epoch != 3 {
		t.Fatalf("east head = %+v, want deleted at epoch 3", eh)
	}
}

// A cross-bucket state goes only once its bucket hint is on disk: when the hint cannot be written, the state stays.
func TestACrossBucketStateStaysWhenItsBucketHintCannotBeWritten(t *testing.T) {
	east, west := newMemBackend(), newMemBackend()
	r := Ref{Team: "acme", ID: "sb-cross-10", Template: "default", Base: "z1.v1"}
	k1 := storedOn(t, east, r)
	root := t.TempDir()
	b := crossHost(t, "host-b", west, east, root, nil)
	wakeFromEast(t, b, r, 2, "nonce-2", []Key{k1, bgTestKey(r.ID, 2)})
	// A file where the hint directory goes: the hint cannot be written.
	if err := os.WriteFile(filepath.Join(root, ".stored", ".chain-bucket"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := b.drop(r.ID); err == nil {
		t.Fatal("drop went ahead without its bucket hint")
	}
	if st, _, err := b.load(r.ID); err != nil || st == nil || st.ChainBucket != eastBucket {
		t.Fatalf("state after the refused drop = %+v (%v), want it kept with ChainBucket east-bucket", st, err)
	}
}

// With its local state unreadable: the controller's head delete still marks this host's own bucket's head (a host
// with no read buckets, as before them), and a local end on a host that reads other buckets marks no head anywhere.
func TestAnUnreadableStateNeitherBlocksTheControllersDeleteNorGuessesABucket(t *testing.T) {
	ctx := context.Background()
	east, west := newMemBackend(), newMemBackend()
	r := Ref{Team: "acme", ID: "sb-own-11", Template: "default", Base: "z1.v1"}
	storedOn(t, west, r)
	root := t.TempDir()
	plain := crossHost(t, "host-p", west, nil, root, nil)
	if err := os.MkdirAll(filepath.Join(root, ".stored", r.ID), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".stored", r.ID, "state.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := plain.DeleteDirected(ctx, r, 2); err != nil {
		t.Fatalf("DeleteDirected with an unreadable state: %v", err)
	}
	if wh, _, _ := west.GetHead(ctx, r); !wh.Deleted || wh.Epoch != 2 {
		t.Fatalf("west head = %+v, want deleted at epoch 2", wh)
	}
	r2 := Ref{Team: "acme", ID: "sb-cross-11", Template: "default", Base: "z1.v1"}
	storedOn(t, east, r2)
	root2 := t.TempDir()
	reader := crossHost(t, "host-r", west, east, root2, nil)
	if err := os.MkdirAll(filepath.Join(root2, ".stored", r2.ID), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root2, ".stored", r2.ID, "state.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := reader.Delete(ctx, r2, 2); err == nil {
		t.Fatal("a local end with an unreadable state on a reading host guessed a bucket")
	}
	if err := reader.DeleteDirected(ctx, r2, 2); err == nil {
		t.Fatal("a controller delete with an unreadable state on a reading host guessed a bucket")
	}
	if eh, _, _ := east.GetHead(ctx, r2); eh.Deleted {
		t.Fatal("the local end marked east's head")
	}
	if _, etag, _ := west.GetHead(ctx, r2); etag != "" {
		t.Fatal("the local end wrote a tombstone in the west bucket")
	}
}

// The pre-evict check takes the chain's bucket from the same state as the chain, and returns it for the eviction notice.
func TestReportCommittedInNamesTheBucketItChecked(t *testing.T) {
	ctx := context.Background()
	east, west := newMemBackend(), newMemBackend()
	r := Ref{Team: "acme", ID: "sb-cross-8", Template: "default", Base: "z1.v1"}
	k1 := storedOn(t, east, r)
	b := crossHost(t, "host-b", west, east, t.TempDir(), nil)
	wakeFromEast(t, b, r, 2, "nonce-2", []Key{k1, bgTestKey(r.ID, 2)})
	if _, _, _, _, bucket, ok := b.ReportCommittedIn(ctx, r.ID, 1, 1); !ok || bucket != eastBucket {
		t.Fatalf("ReportCommittedIn = (%q, %v), want (east-bucket, true)", bucket, ok)
	}
	own := Ref{Team: "acme", ID: "sb-own-8", Template: "default", Base: "z1.v1"}
	c := crossHost(t, "host-c", west, east, t.TempDir(), nil)
	if err := c.SetKeys(own, 1, []Key{bgTestKey(own.ID, 1)}); err != nil {
		t.Fatal(err)
	}
	if err := c.Checkpointed(ctx, own, 1, 1, 1, writeCheckpoint(t, t.TempDir(), own.ID, 1)); err != nil {
		t.Fatal(err)
	}
	if err := c.Upload(ctx, own.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, bucket, ok := c.ReportCommittedIn(ctx, own.ID, 1, 1); !ok || bucket != "" {
		t.Fatalf("own-bucket ReportCommittedIn = (%q, %v), want (\"\", true)", bucket, ok)
	}
}

// On a host that reads other buckets, a state that cannot be read is never dropped (nothing else could say where its
// chain is later), and the report flag and its bucket come from one read: unreadable says neither.
func TestAnUnreadableStateIsKeptAndReportsNoBucket(t *testing.T) {
	east, west := newMemBackend(), newMemBackend()
	r := Ref{Team: "acme", ID: "sb-cross-12", Template: "default", Base: "z1.v1"}
	k1 := storedOn(t, east, r)
	root := t.TempDir()
	b := crossHost(t, "host-b", west, east, root, nil)
	wakeFromEast(t, b, r, 2, "nonce-2", []Key{k1, bgTestKey(r.ID, 2)})
	if holds, bucket, readable := b.HoldsIn(r.ID, 1, 1); !holds || bucket != eastBucket || !readable {
		t.Fatalf("HoldsIn = (%v, %q, %v), want (true, east-bucket, true)", holds, bucket, readable)
	}
	if err := os.WriteFile(filepath.Join(root, ".stored", r.ID, "state.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if holds, bucket, readable := b.HoldsIn(r.ID, 1, 1); holds || bucket != "" || readable {
		t.Fatalf("HoldsIn on an unreadable state = (%v, %q, %v), want (false, \"\", false)", holds, bucket, readable)
	}
	if err := b.drop(r.ID); err == nil {
		t.Fatal("an unreadable state was dropped on a host that reads other buckets")
	}
	if _, err := os.Stat(filepath.Join(root, ".stored", r.ID, "state.json")); err != nil {
		t.Fatalf("the unreadable state is gone: %v", err)
	}
}

// A move's first phase stages a chain from the read bucket it is in (PrefetchFrom), claiming nothing, and the cutover
// uses that staged checkpoint only when it wakes the chain from that same bucket. One built from another bucket is
// dropped and the wake downloads instead. A bucket the host does not read is refused before anything is read.
func TestAPrefetchFromAReadBucketIsUsedOnlyByAWakeFromThatBucket(t *testing.T) {
	ctx := context.Background()
	east, west := newMemBackend(), newMemBackend()
	r := Ref{Team: "acme", ID: "sb-cross-pf", Template: "default", Base: "z1.v1"}
	k1 := storedOn(t, east, r)
	b := crossHost(t, "host-b", west, east, t.TempDir(), nil)
	if _, err := b.PrefetchFrom(ctx, "other-bucket", r, []Key{k1}, filepath.Join(t.TempDir(), "x")); !errors.Is(err, ErrNotAdmitted) {
		t.Fatalf("PrefetchFrom an unread bucket: %v, want ErrNotAdmitted", err)
	}
	staged, err := b.PrefetchFrom(ctx, eastBucket, r, []Key{k1}, filepath.Join(t.TempDir(), "staged"))
	if err != nil {
		t.Fatalf("PrefetchFrom east: %v", err)
	}
	if staged.Bucket != eastBucket || readData(t, staged.Dir) == "" {
		t.Fatalf("staged %+v, want one built from east with its data", staged)
	}
	if eh, _, _ := east.GetHead(ctx, r); eh.Epoch != 1 {
		t.Fatalf("east head after the prefetch = %+v, want epoch 1 (nothing claimed)", eh)
	}
	out := filepath.Join(t.TempDir(), "woken")
	_, release, ft, err := b.FetchStagedTimedFrom(ctx, eastBucket, r, 2, "nonce-2", []Key{k1, bgTestKey(r.ID, 2)}, out, staged)
	if err != nil {
		t.Fatalf("FetchStagedTimedFrom east: %v", err)
	}
	release()
	b.WaitBackgroundSync()
	if !ft.Staged || readData(t, out) == "" || b.ChainBucket(r.ID) != eastBucket {
		t.Fatalf("staged %v, ChainBucket %q; want the staged checkpoint used and the chain kept in east", ft.Staged, b.ChainBucket(r.ID))
	}

	// One staged from another bucket than the wake's: not used, removed, and the wake downloads from east.
	r2 := Ref{Team: "acme", ID: "sb-cross-pf2", Template: "default", Base: "z1.v1"}
	k21 := storedOn(t, east, r2)
	other, err := b.PrefetchFrom(ctx, eastBucket, r2, []Key{k21}, filepath.Join(t.TempDir(), "staged2"))
	if err != nil {
		t.Fatal(err)
	}
	otherDir := other.Dir
	other.Bucket = ""
	out2 := filepath.Join(t.TempDir(), "woken2")
	_, release2, ft2, err := b.FetchStagedTimedFrom(ctx, eastBucket, r2, 2, "nonce-3", []Key{k21, bgTestKey(r2.ID, 2)}, out2, other)
	if err != nil {
		t.Fatalf("FetchStagedTimedFrom with a mismatched staged checkpoint: %v", err)
	}
	release2()
	b.WaitBackgroundSync()
	if ft2.Staged || readData(t, out2) == "" {
		t.Fatalf("staged %v; want a download from east, not a checkpoint staged from another bucket", ft2.Staged)
	}
	if _, err := os.Stat(otherDir); !os.IsNotExist(err) {
		t.Fatalf("the unused staged checkpoint is still at %s (%v)", otherDir, err)
	}
}
