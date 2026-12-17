package stored

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// Prod Dec 17 (A106, scoped host role): a sandbox's end asked for a write grant the controller no longer gave (it had
// heard the end, or had not heard the host since a restart), wrote with the host's own role, which S3 refused, and
// counted each refusal as a lost race on the head: four grant requests, four 403s, "the head kept changing". A refused
// write is its own error: it is never a lost race, never a newer epoch owning the sandbox (Moved), and a sandbox's own
// end leaves its head to the controller's delete.

func refusedGrants(asked *atomic.Int64) func(context.Context, string, Ref) (WriteGrant, error) {
	return func(context.Context, string, Ref) (WriteGrant, error) {
		asked.Add(1)
		return WriteGrant{}, errors.New("stored-grant refused: this host does not hold the sandbox's lease at that epoch")
	}
}

// The prod case: a sandbox never stored (no head) ends here. Its end marks nothing and asks for no grant.
func TestAnOwnEndOfASandboxNeverStoredAsksForNoGrant(t *testing.T) {
	f := newScopedS3(t)
	r := Ref{Team: "teama", ID: "h-aaaa-41ed", Template: "default", Base: "z1.v1"}
	var asked atomic.Int64
	b := &BlinkStore{Bucket: "own", Region: "us-east-2", NativeS3: true, Endpoint: f.srv.URL, Env: hostEnv,
		Grants: refusedGrants(&asked)}
	s := crossHost(t, "h1", b, nil, t.TempDir(), nil)
	if err := s.SetKeys(r, 1, []Key{bgTestKey(r.ID, 1)}); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(context.Background(), r, 2); err != nil {
		t.Fatalf("own end of a sandbox never stored = %v, want nil", err)
	}
	if n := asked.Load(); n != 0 || f.denied.Load() != 0 || len(f.objs) != 0 {
		t.Fatalf("%d grant asks, %d refused writes, objects %v; want none", n, f.denied.Load(), f.objs)
	}
	// With reads scoped too (A128), its head's read asks the controller for no read grant either.
	var readAsked atomic.Int64
	b.ReadGrant = func(context.Context, string, Ref) (WriteGrant, error) {
		readAsked.Add(1)
		return WriteGrant{}, errors.New("stored-grant refused: sandbox ended (expired)")
	}
	r2 := Ref{Team: "teama", ID: "h-aaaa-41ee", Template: "default", Base: "z1.v1"}
	if err := s.SetKeys(r2, 1, []Key{bgTestKey(r2.ID, 1)}); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(context.Background(), r2, 2); err != nil {
		t.Fatalf("own end with reads scoped = %v, want nil", err)
	}
	if n, rn := asked.Load(), readAsked.Load(); n != 0 || rn != 0 {
		t.Fatalf("own end with reads scoped: %d write and %d read grant asks; want none", n, rn)
	}
	if s.KeyEpoch(r.ID) != 0 {
		t.Fatalf("this host's keys of the ended sandbox are kept (epoch %d)", s.KeyEpoch(r.ID))
	}
}

// A stored sandbox (a head at epoch 1) ends here with no grant for its mark: one ask, no lost race, the head left to
// the controller's delete, this host's state of it gone.
func TestAnOwnEndWithoutAWriteGrantLeavesTheHeadToTheController(t *testing.T) {
	f := newScopedS3(t)
	r := Ref{Team: "teama", ID: "h-aaaa-41ed", Template: "default", Base: "z1.v1"}
	head := `{"epoch":1,"holder":"h1","nonce":"n0","chain":[{"seq":1,"key":"k","digest":"d","bytes":1}]}`
	f.mu.Lock()
	f.seq++
	f.objs["own/"+headObjectKey(r)] = fakeS3Obj{data: []byte(head), etag: `"et-1"`}
	f.mu.Unlock()
	var asked atomic.Int64
	b := &BlinkStore{Bucket: "own", Region: "us-east-2", NativeS3: true, Endpoint: f.srv.URL, Env: hostEnv,
		Grants: refusedGrants(&asked)}
	s := crossHost(t, "h1", b, nil, t.TempDir(), nil)
	if err := s.SetKeys(r, 1, []Key{bgTestKey(r.ID, 1)}); err != nil {
		t.Fatal(err)
	}
	// The lifetime's end (or an owner's delete) marks the head one epoch above the copy's.
	if err := s.Delete(context.Background(), r, 2); err != nil {
		t.Fatalf("own end without a grant = %v, want nil (the controller's delete marks the head)", err)
	}
	if n := asked.Load(); n != 1 {
		t.Fatalf("grant asked %d times, want 1 (a refusal is not a lost race to retry at once)", n)
	}
	f.mu.Lock()
	got := string(f.objs["own/"+headObjectKey(r)].data)
	f.mu.Unlock()
	if got != head || f.denied.Load() != 1 {
		t.Fatalf("head %s after %d refused writes; want it untouched after 1", got, f.denied.Load())
	}
	if s.KeyEpoch(r.ID) != 0 {
		t.Fatalf("this host's keys of the ended sandbox are kept (epoch %d)", s.KeyEpoch(r.ID))
	}
}

func TestAClaimWhoseWriteIsRefusedIsNotALostRace(t *testing.T) {
	f := newScopedS3(t)
	r := Ref{Team: "teama", ID: "h-aaaa-1"}
	f.mu.Lock()
	f.seq++
	f.objs["own/"+headObjectKey(r)] = fakeS3Obj{data: []byte(`{"epoch":1,"holder":"h0","nonce":"n0","chain":[{"seq":1,"key":"k","digest":"d","bytes":1}]}`), etag: `"et-1"`}
	f.mu.Unlock()
	var asked atomic.Int64
	b := &BlinkStore{Bucket: "own", Region: "us-east-2", NativeS3: true, Endpoint: f.srv.URL, Env: hostEnv,
		Grants: refusedGrants(&asked)}
	s := &Stored{o: Options{HostID: "h1"}}
	_, tries, err := s.raiseFrom(context.Background(), b, r, 2, "n1", Head{}, "", false)
	if err == nil || strings.Contains(err.Error(), "kept changing") {
		t.Fatalf("a refused claim = %v, want the refusal itself", err)
	}
	if !strings.Contains(err.Error(), "AccessDenied") || tries != 1 || asked.Load() != 1 {
		t.Fatalf("a refused claim: err %v after %d tries, %d grant asks; want AccessDenied after 1 try and 1 ask", err, tries, asked.Load())
	}
}

// refusingHeads is a memBackend whose head writes S3 refuses while refuse is set, as a scoped role's are without a
// grant.
type refusingHeads struct {
	*memBackend
	refuse atomic.Bool
	puts   atomic.Int64
}

func (b *refusingHeads) PutHead(ctx context.Context, r Ref, h Head, etag string) (bool, error) {
	b.puts.Add(1)
	if b.refuse.Load() {
		return false, writeRefusedf("s3 PUT %s: HTTP 403 AccessDenied", headObjectKey(r))
	}
	return b.memBackend.PutHead(ctx, r, h, etag)
}

type movedRecorder struct {
	cadenceManager
	mu    sync.Mutex
	moved []string
}

func (m *movedRecorder) Moved(_ context.Context, _, id string, _ int64) {
	m.mu.Lock()
	m.moved = append(m.moved, id)
	m.mu.Unlock()
}

// An upload whose head write is refused keeps the checkpoint pending, is never taken for a newer epoch (the sandbox
// is never ended as moved), and commits once a grant is had.
func TestAnUploadWhoseHeadWriteIsRefusedStaysPendingAndCommitsLater(t *testing.T) {
	ctx := context.Background()
	be := &refusingHeads{memBackend: newMemBackend()}
	mgr := &movedRecorder{}
	r := Ref{Team: "acme", ID: "sb-refused-1", Template: "default", Base: "z1.v1"}
	s, err := newStoredT(t, Options{HostID: "h1", Root: t.TempDir(), Backend: be, Controller: &bucketController{},
		Manager: mgr, BaseDir: func(Ref) (string, error) { return "", nil }})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetKeys(r, 1, []Key{bgTestKey(r.ID, 1)}); err != nil {
		t.Fatal(err)
	}
	if err := s.Checkpointed(ctx, r, 1, 1, 1, writeCheckpoint(t, t.TempDir(), r.ID, 1)); err != nil {
		t.Fatal(err)
	}
	be.refuse.Store(true)
	err = s.Upload(ctx, r.ID)
	if err == nil || !errors.Is(err, ErrWriteRefused) || errors.Is(err, ErrFenced) {
		t.Fatalf("upload with its head write refused = %v, want ErrWriteRefused", err)
	}
	if n := be.puts.Load(); n != 1 {
		t.Fatalf("head written %d times, want 1 (a refusal is not retried as a lost race)", n)
	}
	if !s.Knows(r.ID, 1, 1) {
		t.Fatal("the refused checkpoint was dropped from the store's state")
	}
	be.refuse.Store(false)
	if err := s.Upload(ctx, r.ID); err != nil {
		t.Fatalf("upload once the grant is back: %v", err)
	}
	if _, _, chain, _, _, ok := s.committedAtOrAfter(r.ID, 1, 1); !ok || len(chain) != 1 {
		t.Fatalf("not committed after the retry: ok=%v chain=%v", ok, chain)
	}
	mgr.mu.Lock()
	defer mgr.mu.Unlock()
	if len(mgr.moved) != 0 {
		t.Fatalf("a refused write ended the sandbox as moved: %v", mgr.moved)
	}
}
