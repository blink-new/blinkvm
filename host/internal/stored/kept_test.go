package stored

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

const testKeptID = "h1-k0000000000000001"

// FetchChain reads the in-memory store as Fetch does, without the deleted refusal.
func (b *markBackend) FetchChain(ctx context.Context, r Ref, chain []Delta, keys []Key, base, out string) error {
	return b.Fetch(ctx, r, chain, keys, base, out)
}

// noKeysController is a controller that refuses every stored-keys-request.
type noKeysController struct{ baseController }

func (*noKeysController) Keys(context.Context, Ref, int64) ([]Key, error) {
	return nil, fmt.Errorf("%w: this host does not keep that checkpoint", ErrKeysRefused)
}

// flakyKeysController cannot answer a key request until up is set (a link that is down, keys unavailable for now).
type flakyKeysController struct {
	baseController
	up atomic.Bool
}

func (c *flakyKeysController) Keys(ctx context.Context, r Ref, epoch int64) ([]Key, error) {
	if !c.up.Load() {
		return nil, errors.New("kept checkpoint keys unavailable: storage timeout")
	}
	return c.baseController.Keys(ctx, r, epoch)
}

// signRefuser is a controller that refuses to sign while fail is set.
type signRefuser struct {
	baseController
	fail atomic.Bool
}

func (c *signRefuser) Sign(ctx context.Context, r Ref, digest string) (string, error) {
	if c.fail.Load() {
		return "", errors.New("signing refused")
	}
	return c.baseController.Sign(ctx, r, digest)
}

// diskCount is a manager that counts the disk fetches hold.
type diskCount struct {
	cadenceManager
	mu      sync.Mutex
	held    int64
	refused bool
}

func (d *diskCount) ReserveDisk(n int64) (func(), error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.refused {
		return nil, errors.New("disk_full")
	}
	d.held += n
	var once sync.Once
	return func() {
		once.Do(func() {
			d.mu.Lock()
			d.held -= n
			d.mu.Unlock()
		})
	}, nil
}

func (d *diskCount) holding() int64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.held
}

func keptRef() Ref {
	return Ref{Team: "acme", ID: testKeptID, Template: "default", Base: "z1.default-v1.4096.8192"}
}

func keptKeys(t *testing.T) []Key {
	t.Helper()
	k, err := simController{}.Keys(context.Background(), Ref{ID: testKeptID}, 1)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// A kept checkpoint goes up as one full upload over the base it was kept over (never the template's StartBase), through
// the full-upload guard, at epoch 1; the controller hears it once the head holds it, and nothing of it stays in this
// host's stored state, which no round sends again.
func TestUploadDirStoresAKeptCheckpointOverItsOwnBase(t *testing.T) {
	ctx := context.Background()
	be := newMarkBackend()
	ctl := &baseController{}
	var full atomic.Int32
	root := t.TempDir()
	s, err := newStoredT(t, Options{
		HostID: "host-a", Root: root, Backend: be, Controller: ctl, Manager: &cadenceManager{},
		BaseDir:   func(Ref) (string, error) { return "", nil },
		StartBase: func(Ref, string) (string, error) { return "z1.default-v2.1.1", nil },
		KeepsBase: func(b string) bool { return strings.HasPrefix(b, EmptyBasePrefix) },
		MarkBase:  true,
		FullUpload: func(context.Context, string, bool, func()) (func(), error) {
			full.Add(1)
			return func() {}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	r := keptRef()
	if err := s.UploadDir(ctx, r, writeCheckpoint(t, t.TempDir(), testKeptID, 1), keptKeys(t)); err != nil {
		t.Fatal(err)
	}
	h, _, _ := be.GetHead(ctx, r)
	if h.Epoch != 1 || len(h.Chain) != 1 || h.Base != r.Base || h.Chain[0].CkGen != 1 || h.Chain[0].CkN != 1 {
		t.Fatalf("head: %+v", h)
	}
	if full.Load() != 1 {
		t.Fatalf("full uploads admitted: %d", full.Load())
	}
	if base, chain := ctl.last(); base != r.Base || len(chain) != 1 {
		t.Fatalf("reported %q %+v", base, chain)
	}
	if p := s.Pending(); len(p) != 0 {
		t.Fatalf("pending after the upload: %v", p)
	}
	if _, err := os.Stat(s.dir(testKeptID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stored state stayed: %v", err)
	}
	if left := s.Round(ctx, nil); len(left) != 0 {
		t.Fatalf("a round sent it again: %v", left)
	}
}

// Without the epoch's key, held or given when asked for, a kept checkpoint is not queued: it stays on the host's own
// disk only, and no round tries it.
func TestUploadDirWithoutKeysQueuesNothing(t *testing.T) {
	ctx := context.Background()
	s, err := newStoredT(t, Options{
		HostID: "host-a", Root: t.TempDir(), Backend: newMarkBackend(), Controller: &noKeysController{}, Manager: &cadenceManager{},
		BaseDir: func(Ref) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UploadDir(ctx, keptRef(), writeCheckpoint(t, t.TempDir(), testKeptID, 1), nil); !errors.Is(err, ErrNoKeys) {
		t.Fatalf("upload without keys: %v", err)
	}
	if p := s.Pending(); len(p) != 0 {
		t.Fatalf("queued without keys: %v", p)
	}
}

// A kept checkpoint too large for the host's memory says so (the permanent failure), and one that fails for a reason
// that may pass stays pending for the normal rounds, which send it over its own base.
func TestUploadDirTooLargeOrFailedStaysPending(t *testing.T) {
	ctx := context.Background()
	be := newMarkBackend()
	tooLarge := true
	ctl := &signRefuser{}
	s, err := newStoredT(t, Options{
		HostID: "host-a", Root: t.TempDir(), Backend: be, Controller: ctl, Manager: &cadenceManager{},
		BaseDir:   func(Ref) (string, error) { return "", nil },
		StartBase: func(Ref, string) (string, error) { return "z1.default-v2.1.1", nil },
		FullUpload: func(context.Context, string, bool, func()) (func(), error) {
			if tooLarge {
				return nil, fmt.Errorf("%w: it needs 19 GiB", ErrCheckpointTooLarge)
			}
			return func() {}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	r := keptRef()
	if err := s.UploadDir(ctx, r, writeCheckpoint(t, t.TempDir(), testKeptID, 1), keptKeys(t)); !errors.Is(err, ErrCheckpointTooLarge) {
		t.Fatalf("too large: %v", err)
	}
	if err := s.Forget(ctx, r, 1); err != nil {
		t.Fatal(err)
	}
	tooLarge = false
	ctl.fail.Store(true)
	if err := s.UploadDir(ctx, r, writeCheckpoint(t, t.TempDir(), testKeptID, 1), keptKeys(t)); err == nil {
		t.Fatal("an upload whose signing failed succeeded")
	}
	if p := s.Pending(); len(p) != 1 || p[0].ID != testKeptID {
		t.Fatalf("pending: %v", p)
	}
	ctl.fail.Store(false)
	if left := s.Round(ctx, nil); len(left) != 0 {
		t.Fatalf("left: %v", left)
	}
	if h, _, _ := be.GetHead(ctx, r); len(h.Chain) != 1 || h.Base != r.Base {
		t.Fatalf("head after the round: %+v", h)
	}
}

// Another host builds a kept checkpoint's chain read-only: over the base the chain was built over, with the keys it
// holds, without claiming the head or keeping any stored state; the disk it held goes with the release. A base it
// cannot make, a chain built over another base and a disk with no room refuse, and leave nothing held or written.
func TestFetchChainBuildsAKeptCheckpointReadOnly(t *testing.T) {
	ctx := context.Background()
	be := newMarkBackend()
	a, err := newStoredT(t, Options{
		HostID: "host-a", Root: t.TempDir(), Backend: be, Controller: &baseController{}, Manager: &cadenceManager{},
		BaseDir: func(Ref) (string, error) { return "", nil }, MarkBase: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	r := keptRef()
	if err := a.UploadDir(ctx, r, writeCheckpoint(t, t.TempDir(), testKeptID, 1), keptKeys(t)); err != nil {
		t.Fatal(err)
	}
	before, etag, _ := be.GetHead(ctx, r)
	disk := &diskCount{}
	served := true
	bRoot := t.TempDir()
	b, err := newStoredT(t, Options{
		HostID: "host-b", Root: bRoot, Backend: be, Controller: &noKeysController{}, Manager: disk, MarkBase: true,
		BaseDir: func(Ref) (string, error) {
			if !served {
				return "", errors.New("not this host's base")
			}
			return "", nil
		},
		FetchBytes: func(string, []Delta) int64 { return 4096 },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := b.SetKeys(r, 1, keptKeys(t)); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(bRoot, "scratch")
	release, err := b.FetchChain(ctx, r, before.Chain, nil, out)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(out, "data.txt")); err != nil {
		t.Fatalf("fetched checkpoint: %v", err)
	}
	if m := marksIn(out); len(m) != 0 {
		t.Fatalf("base marks reached the checkpoint: %v", m)
	}
	if disk.holding() != 4096 {
		t.Fatalf("held %d bytes during the restore", disk.holding())
	}
	release()
	if disk.holding() != 0 {
		t.Fatalf("held %d bytes after the release", disk.holding())
	}
	if after, now, _ := be.GetHead(ctx, r); now != etag || after.Holder != "host-a" || after.Epoch != 1 {
		t.Fatalf("the fetch wrote the head: %+v", after)
	}
	if _, err := os.Stat(b.dir(testKeptID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the fetch kept stored state: %v", err)
	}

	served = false
	if _, err := b.FetchChain(ctx, r, before.Chain, nil, filepath.Join(bRoot, "unserved")); !errors.Is(err, ErrBaseNotServed) {
		t.Fatalf("a base this host cannot make: %v", err)
	}
	served = true
	other := r
	other.Base = "z1.default-v1.2048.8192"
	if _, err := b.FetchChain(ctx, other, before.Chain, nil, filepath.Join(bRoot, "other")); !errors.Is(err, ErrBaseMismatch) {
		t.Fatalf("a chain over another base: %v", err)
	}
	if _, err := os.Stat(filepath.Join(bRoot, "other")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused fetch left its checkpoint: %v", err)
	}
	disk.refused = true
	if _, err := b.FetchChain(ctx, r, before.Chain, nil, filepath.Join(bRoot, "full")); err == nil {
		t.Fatal("a fetch with no disk succeeded")
	}
	if disk.holding() != 0 {
		t.Fatalf("refused fetches hold %d bytes", disk.holding())
	}
}

// headErrBackend is a store whose heads cannot be read.
type headErrBackend struct{ *markBackend }

func (headErrBackend) GetHead(context.Context, Ref) (Head, string, error) {
	return Head{}, "", errors.New("connection reset")
}

// A restore from the store reads the kept checkpoint's head at epoch 1 and builds the chain it holds, over the head's
// own base, read-only: the head is unchanged and no stored state stays. No head (or none at that epoch) is
// ErrNothingStored, an unreadable store ErrStoreUnreadable.
func TestFetchKeptReadsItsHead(t *testing.T) {
	ctx := context.Background()
	be := newMarkBackend()
	a, err := newStoredT(t, Options{
		HostID: "host-a", Root: t.TempDir(), Backend: be, Controller: &baseController{}, Manager: &cadenceManager{},
		BaseDir: func(Ref) (string, error) { return "", nil }, MarkBase: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	r := keptRef()
	if err := a.UploadDir(ctx, r, writeCheckpoint(t, t.TempDir(), testKeptID, 1), keptKeys(t)); err != nil {
		t.Fatal(err)
	}
	before, etag, _ := be.GetHead(ctx, r)
	newB := func(backend Backend) (*Stored, string) {
		root := t.TempDir()
		b, err := newStoredT(t, Options{
			HostID: "host-b", Root: root, Backend: backend, Controller: &noKeysController{}, Manager: &cadenceManager{},
			BaseDir: func(Ref) (string, error) { return "", nil }, MarkBase: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := b.SetKeys(r, 1, keptKeys(t)); err != nil {
			t.Fatal(err)
		}
		return b, root
	}
	b, root := newB(be)
	// The create names a base the head does not: the head's is the chain's.
	asked := r
	asked.Base = "z1.default-v1.1.1"
	release, storedBytes, err := b.FetchKept(ctx, asked, 1, nil, filepath.Join(root, "ck"))
	if err != nil {
		t.Fatal(err)
	}
	release()
	if storedBytes != ChainBytes(before.Chain) || storedBytes <= 0 {
		t.Fatalf("stored bytes %d, the chain's %d", storedBytes, ChainBytes(before.Chain))
	}
	if _, err := os.Stat(filepath.Join(root, "ck", "data.txt")); err != nil {
		t.Fatalf("the fetched checkpoint: %v", err)
	}
	if after, now, _ := be.GetHead(ctx, r); now != etag || after.Holder != before.Holder {
		t.Fatalf("the restore wrote the head: %+v", after)
	}
	if _, err := os.Stat(b.dir(testKeptID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the restore kept stored state: %v", err)
	}
	none := r
	none.ID = "h1-k00000000000000ff"
	if _, _, err := b.FetchKept(ctx, none, 1, nil, filepath.Join(root, "none")); !errors.Is(err, ErrNothingStored) {
		t.Fatalf("no head: %v", err)
	}
	if _, _, err := b.FetchKept(ctx, r, 2, nil, filepath.Join(root, "epoch")); !errors.Is(err, ErrNothingStored) {
		t.Fatalf("another epoch: %v", err)
	}
	c, cRoot := newB(headErrBackend{be})
	if _, _, err := c.FetchKept(ctx, r, 1, nil, filepath.Join(cRoot, "ck")); !errors.Is(err, ErrStoreUnreadable) || errors.Is(err, ErrNothingStored) {
		t.Fatalf("an unreadable store: %v", err)
	}
}

// An upload of a kept checkpoint whose head holds it already (its report cut short by a restart) uploads nothing and
// reports the head's chain again.
func TestUploadDirReportsAHeadThatHoldsItAlready(t *testing.T) {
	ctx := context.Background()
	be := newMarkBackend()
	ctl := &baseController{}
	var full int
	s, err := newStoredT(t, Options{
		HostID: "host-a", Root: t.TempDir(), Backend: be, Controller: ctl, Manager: &cadenceManager{},
		BaseDir: func(Ref) (string, error) { return "", nil },
		FullUpload: func(context.Context, string, bool, func()) (func(), error) {
			full++
			return func() {}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	r := keptRef()
	for range 2 {
		if err := s.UploadDir(ctx, r, writeCheckpoint(t, t.TempDir(), testKeptID, 1), keptKeys(t)); err != nil {
			t.Fatal(err)
		}
	}
	if full != 1 {
		t.Fatalf("full uploads: %d", full)
	}
	ctl.mu.Lock()
	reports := len(ctl.chains)
	ctl.mu.Unlock()
	if reports != 2 {
		t.Fatalf("reports: %d", reports)
	}
	if base, chain := ctl.last(); base != r.Base || len(chain) != 1 {
		t.Fatalf("reported again %q %+v", base, chain)
	}
}

// P2-3: a key request that may pass (no answer, the controller's keys unavailable for now) does not give a kept
// checkpoint up: it stays pending, and the normal rounds ask again and store it.
func TestUploadDirKeepsAKeptCheckpointPendingWhenItsKeysMayCome(t *testing.T) {
	ctx := context.Background()
	be := newMarkBackend()
	ctl := &flakyKeysController{}
	s, err := newStoredT(t, Options{
		HostID: "host-a", Root: t.TempDir(), Backend: be, Controller: ctl, Manager: &cadenceManager{},
		BaseDir: func(Ref) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	r := keptRef()
	err = s.UploadDir(ctx, r, writeCheckpoint(t, t.TempDir(), testKeptID, 1), nil)
	if err == nil || errors.Is(err, ErrNoKeys) {
		t.Fatalf("an upload whose keys may come: %v", err)
	}
	if p := s.Pending(); len(p) != 1 || p[0].ID != testKeptID {
		t.Fatalf("pending: %v", p)
	}
	ctl.up.Store(true)
	if left := s.Round(ctx, nil); len(left) != 0 {
		t.Fatalf("left: %v", left)
	}
	if h, _, _ := be.GetHead(ctx, r); len(h.Chain) != 1 || h.Base != r.Base {
		t.Fatalf("head: %+v", h)
	}
}
