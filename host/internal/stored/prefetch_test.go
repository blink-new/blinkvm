package stored

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

// countingBackend counts the downloads (Fetch) a wake makes.
type countingBackend struct {
	*memBackend
	fetches atomic.Int64
}

func (b *countingBackend) Fetch(ctx context.Context, r Ref, chain []Delta, keys []Key, base, out string) error {
	b.fetches.Add(1)
	return b.memBackend.Fetch(ctx, r, chain, keys, base, out)
}

// prefetchHosts is an owner (host-a) that stored one checkpoint of r, and a move's target (host-b) on the same bucket.
func prefetchHosts(t *testing.T, be Backend, r Ref) (owner, target *Stored, k1 Key) {
	t.Helper()
	ctx := context.Background()
	var err error
	owner, err = newStoredT(t, Options{
		HostID: "host-a", Root: t.TempDir(), Backend: be, Controller: &orderController{}, Manager: &cadenceManager{},
		BaseDir: func(Ref) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	k1 = bgTestKey(r.ID, 1)
	if err := owner.SetKeys(r, 1, []Key{k1}); err != nil {
		t.Fatal(err)
	}
	if err := owner.Checkpointed(ctx, r, 1, 1, 1, writeCheckpoint(t, t.TempDir(), r.ID, 1)); err != nil {
		t.Fatal(err)
	}
	if err := owner.Upload(ctx, r.ID); err != nil {
		t.Fatal(err)
	}
	target, err = newStoredT(t, Options{
		HostID: "host-b", Root: t.TempDir(), Backend: be, Controller: &orderController{}, Manager: &cadenceManager{},
		BaseDir: func(Ref) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return owner, target, k1
}

func TestPrefetchClaimsNothingAndTheCutoverUsesItWithoutDownloading(t *testing.T) {
	ctx := context.Background()
	be := &countingBackend{memBackend: newMemBackend()}
	r := Ref{Team: "acme", ID: "sb-move-1", Template: "default", Base: "z1.v1"}
	_, target, k1 := prefetchHosts(t, be, r)
	before, etagBefore, err := be.GetHead(ctx, r)
	if err != nil {
		t.Fatal(err)
	}

	stage := filepath.Join(t.TempDir(), ".prefetch-sb-move-1-n1")
	staged, err := target.Prefetch(ctx, r, []Key{k1}, stage)
	if err != nil {
		t.Fatalf("Prefetch: %v", err)
	}
	if be.fetches.Load() != 1 {
		t.Fatalf("prefetch downloads = %d, want 1", be.fetches.Load())
	}
	// Nothing is claimed: the head is the owner's, unchanged.
	after, etagAfter, err := be.GetHead(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if etagAfter != etagBefore || after.Epoch != before.Epoch || after.Holder != before.Holder || after.Nonce != before.Nonce {
		t.Fatalf("prefetch wrote the head: before %+v (%s), after %+v (%s)", before, etagBefore, after, etagAfter)
	}
	if _, err := os.Stat(stage); err != nil {
		t.Fatalf("staged checkpoint missing: %v", err)
	}

	// The cutover claims the head at epoch 2 and moves the staged checkpoint in: no second download.
	out := filepath.Join(t.TempDir(), ".waking-sb-move-1-n1")
	k2 := bgTestKey(r.ID, 2)
	h, release, timings, err := target.FetchStagedTimed(ctx, r, 2, "n1", []Key{k1, k2}, out, staged)
	if err != nil {
		t.Fatalf("FetchStagedTimed: %v", err)
	}
	release()
	if !timings.Staged {
		t.Fatal("the cutover downloaded instead of using the staged checkpoint")
	}
	if be.fetches.Load() != 1 {
		t.Fatalf("downloads after the cutover = %d, want 1 (the prefetch's only)", be.fetches.Load())
	}
	if h.Epoch != 2 || h.Holder != "host-b" || h.Nonce != "n1" {
		t.Fatalf("claimed head = %+v, want epoch 2 held by host-b with nonce n1", h)
	}
	if _, err := os.Stat(stage); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staging directory should have moved into the wake's: %v", err)
	}
	if _, err := os.Stat(out); err != nil {
		t.Fatalf("the wake's checkpoint is missing: %v", err)
	}
	// The target took the stored state over at epoch 2: its next upload is its own.
	st, _, err := target.load(r.ID)
	if err != nil || st == nil || st.Epoch != 2 || len(st.Chain) != 1 {
		t.Fatalf("target state after the cutover = %+v, %v", st, err)
	}
}

func TestACutoverAfterTheOwnerRanTheSandboxDownloadsItsNewChain(t *testing.T) {
	ctx := context.Background()
	be := &countingBackend{memBackend: newMemBackend()}
	r := Ref{Team: "acme", ID: "sb-move-2", Template: "default", Base: "z1.v1"}
	owner, target, k1 := prefetchHosts(t, be, r)

	stage := filepath.Join(t.TempDir(), ".prefetch-sb-move-2-n1")
	staged, err := target.Prefetch(ctx, r, []Key{k1}, stage)
	if err != nil {
		t.Fatalf("Prefetch: %v", err)
	}
	// The owner resumed it where it is and stored again: the head's chain grew past what was staged.
	if err := owner.Checkpointed(ctx, r, 1, 2, 1, writeCheckpoint(t, t.TempDir(), r.ID, 2)); err != nil {
		t.Fatal(err)
	}
	if err := owner.Upload(ctx, r.ID); err != nil {
		t.Fatal(err)
	}

	out := filepath.Join(t.TempDir(), ".waking-sb-move-2-n1")
	k2 := bgTestKey(r.ID, 2)
	h, release, timings, err := target.FetchStagedTimed(ctx, r, 2, "n1", []Key{k1, k2}, out, staged)
	if err != nil {
		t.Fatalf("FetchStagedTimed: %v", err)
	}
	release()
	if timings.Staged {
		t.Fatal("the cutover used a staged checkpoint of an older chain")
	}
	if len(h.Chain) != 2 {
		t.Fatalf("claimed chain length = %d, want 2 (the owner's newer chain)", len(h.Chain))
	}
	if be.fetches.Load() != 2 {
		t.Fatalf("downloads = %d, want 2 (prefetch, then the new chain)", be.fetches.Load())
	}
	if _, err := os.Stat(stage); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the stale staged checkpoint should be removed: %v", err)
	}
}

func TestPrefetchRefusesADeletedOrMissingHeadAndLeavesNothing(t *testing.T) {
	ctx := context.Background()
	be := &countingBackend{memBackend: newMemBackend()}
	r := Ref{Team: "acme", ID: "sb-move-3", Template: "default", Base: "z1.v1"}
	target, err := newStoredT(t, Options{
		HostID: "host-b", Root: t.TempDir(), Backend: be, Controller: &orderController{}, Manager: &cadenceManager{},
		BaseDir: func(Ref) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	stage := filepath.Join(t.TempDir(), ".prefetch-sb-move-3-n1")
	if _, err := target.Prefetch(ctx, r, nil, stage); !errors.Is(err, ErrNothingStored) {
		t.Fatalf("prefetch with no head: %v, want ErrNothingStored", err)
	}
	if _, err := os.Stat(stage); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused prefetch left %s: %v", stage, err)
	}

	// A sandbox whose owner deleted it.
	_, etag, _ := be.GetHead(ctx, r)
	if ok, err := be.PutHead(ctx, r, Head{Epoch: 1, Deleted: true}, etag); err != nil || !ok {
		t.Fatalf("mark deleted: %v %v", ok, err)
	}
	if _, err := target.Prefetch(ctx, r, nil, stage); !errors.Is(err, ErrDeleted) {
		t.Fatalf("prefetch of a deleted sandbox: %v, want ErrDeleted", err)
	}
	if be.fetches.Load() != 0 {
		t.Fatalf("refused prefetches downloaded %d times", be.fetches.Load())
	}
}

func TestDroppingAStagedCheckpointRemovesItAndGivesItsDiskBack(t *testing.T) {
	dir := t.TempDir()
	stage := filepath.Join(dir, "staged")
	if err := os.MkdirAll(stage, 0o750); err != nil {
		t.Fatal(err)
	}
	released := 0
	st := &Staged{Dir: stage, release: func() { released++ }}
	st.Drop()
	st.Drop()
	if released != 1 {
		t.Fatalf("release calls = %d, want 1", released)
	}
	if _, err := os.Stat(stage); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staged directory still there: %v", err)
	}
	var none *Staged
	none.Drop() // nil-safe
}
