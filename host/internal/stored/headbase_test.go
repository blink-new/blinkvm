package stored

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// reserveManager counts the disk a fetch holds.
type reserveManager struct {
	cadenceManager
	mu   sync.Mutex
	held int64
	most int64
}

func (m *reserveManager) ReserveDisk(n int64) (func(), error) {
	m.mu.Lock()
	m.held += n
	if m.held > m.most {
		m.most = m.held
	}
	m.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			m.mu.Lock()
			m.held -= n
			m.mu.Unlock()
		})
	}, nil
}

func (m *reserveManager) now() int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.held
}

// orderController records which sandbox each committed chain was reported for, in order.
type orderController struct {
	simController
	mu  sync.Mutex
	ids []string
}

func (c *orderController) Stored(_ context.Context, r Ref, _ int64, _ []Delta, _ int64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ids = append(c.ids, r.ID)
	return nil
}

func writeCheckpoint(t *testing.T, root, id string, gen int64) string {
	t.Helper()
	dir := filepath.Join(root, "ck", id, string(rune('a'+gen)))
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "data.txt"), []byte(dir), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// The head names the base its chain is built over, in the same write as the chain: a wake on another host builds the
// checkpoint over that base whatever its own ref says (the controller may have missed the report that named it), and
// a head from before it named one leaves the wake's. The fetch holds the disk it may write, the expanded checkpoint
// included, until the caller releases it after the adoption; a failed fetch holds nothing.
func TestAWakeBuildsOverTheHeadsBaseAndHoldsItsDiskUntilAdopted(t *testing.T) {
	ctx := context.Background()
	mem := newMemBackend()
	var mu sync.Mutex
	var asked []string
	baseDir := func(r Ref) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, r.Base)
		if r.Base == "unknown" {
			return "", errors.New("no such base")
		}
		return "", nil
	}
	a, err := newStoredT(t, Options{
		HostID: "host-a", Root: t.TempDir(), Backend: mem, Controller: &baseController{}, Manager: &cadenceManager{},
		BaseDir:   baseDir,
		StartBase: func(Ref, string) (string, error) { return "z1.default.sized", nil },
		KeepsBase: func(b string) bool { return strings.HasSuffix(b, ".sized") },
	})
	if err != nil {
		t.Fatal(err)
	}
	ref := Ref{Team: "acme", ID: "sb-1", Template: "default", Base: "z1.v1"}
	if err := a.Checkpointed(ctx, ref, 1, 1, 1, writeCheckpoint(t, t.TempDir(), "sb-1", 1)); err != nil {
		t.Fatal(err)
	}
	if err := a.Upload(ctx, "sb-1"); err != nil {
		t.Fatal(err)
	}
	h, _, _ := mem.GetHead(ctx, ref)
	if h.Base != "z1.default.sized" || len(h.Chain) != 1 {
		t.Fatalf("head: base %q, %d deltas", h.Base, len(h.Chain))
	}

	rm := &reserveManager{}
	bRoot := t.TempDir()
	b, err := newStoredT(t, Options{
		HostID: "host-b", Root: bRoot, Backend: mem, Controller: &baseController{}, Manager: rm,
		BaseDir:    baseDir,
		FetchBytes: func(base string, chain []Delta) int64 { return 1000 + ChainBytes(chain) },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.WaitBackgroundSync)
	keys, _ := simController{}.Keys(ctx, ref, 2)
	// The controller still names the template's base, not the chain's.
	wake := ref
	wake.Base = "z1.v1"
	_, release, err := b.FetchHeld(ctx, wake, 2, "nonce-b", keys, filepath.Join(bRoot, "out"))
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	last := asked[len(asked)-1]
	mu.Unlock()
	if last != "z1.default.sized" {
		t.Fatalf("the wake built over base %q, want the head's", last)
	}
	if want := 1000 + ChainBytes(h.Chain); rm.now() != want {
		t.Fatalf("the fetch holds %d bytes, want %d", rm.now(), want)
	}
	release()
	if rm.now() != 0 {
		t.Fatalf("%d bytes held after release", rm.now())
	}
	st, _, err := b.load("sb-1")
	if err != nil || st == nil || st.Ref.Base != "z1.default.sized" {
		t.Fatalf("the woken state's base: %+v %v", st, err)
	}

	// A head from before heads named their base: the wake's ref names it.
	legacy := Ref{Team: "acme", ID: "sb-2", Template: "default", Base: "golden-v1"}
	if ok, err := mem.PutHead(ctx, legacy, Head{Epoch: 1, Holder: "host-a", Nonce: "n", Chain: []Delta{{Seq: 1, Key: "k", Digest: "d"}}}, ""); !ok || err != nil {
		t.Fatalf("legacy head: %v %v", ok, err)
	}
	if _, release, err := b.FetchHeld(ctx, legacy, 2, "nonce-l", keys, filepath.Join(bRoot, "out2")); err != nil {
		t.Fatal(err)
	} else {
		release()
	}
	mu.Lock()
	last = asked[len(asked)-1]
	mu.Unlock()
	if last != "golden-v1" {
		t.Fatalf("a legacy head's wake built over %q, want the ref's", last)
	}

	// A fetch that fails holds nothing.
	bad := Ref{Team: "acme", ID: "sb-3", Template: "default", Base: "unknown"}
	if ok, err := mem.PutHead(ctx, bad, Head{Epoch: 1, Holder: "host-a", Nonce: "n", Chain: []Delta{{Seq: 1, Key: "k", Digest: "d"}}}, ""); !ok || err != nil {
		t.Fatalf("head: %v %v", ok, err)
	}
	if _, release, err := b.FetchHeld(ctx, bad, 2, "nonce-x", keys, filepath.Join(bRoot, "out3")); err == nil || release != nil {
		t.Fatalf("a fetch over an unknown base: %v (release %v)", err, release != nil)
	}
	if rm.now() != 0 {
		t.Fatalf("%d bytes held after a failed fetch", rm.now())
	}
}

// Uploads that start a chain run one at a time on a host (Options.FullUpload): a round passes over one that would wait
// for its turn, sends every other sandbox's delta first, then tries it again, waiting.
func TestARoundSendsIncrementalDeltasBeforeAFullUploadThatMustWait(t *testing.T) {
	ctx := context.Background()
	mem := newMemBackend()
	ctrl := &orderController{}
	root := t.TempDir()
	var mu sync.Mutex
	var gate []string
	busy := false
	s, err := newStoredT(t, Options{
		HostID: "host-a", Root: root, Backend: mem, Controller: ctrl, Manager: &cadenceManager{},
		BaseDir: func(Ref) (string, error) { return "", nil },
		FullUpload: func(_ context.Context, _ string, wait bool, _ func()) (func(), error) {
			mu.Lock()
			defer mu.Unlock()
			gate = append(gate, map[bool]string{true: "wait", false: "try"}[wait])
			if busy && !wait {
				return nil, ErrFullUploadBusy
			}
			return func() {}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ck := t.TempDir()
	b := Ref{Team: "acme", ID: "sb-b", Template: "default", Base: "z"}
	if err := s.Checkpointed(ctx, b, 1, 1, 1, writeCheckpoint(t, ck, "sb-b", 1)); err != nil {
		t.Fatal(err)
	}
	if err := s.Upload(ctx, "sb-b"); err != nil {
		t.Fatal(err)
	}
	// Another full upload holds the way: sb-a's first upload must wait; sb-b's next delta is incremental.
	mu.Lock()
	busy, gate = true, nil
	mu.Unlock()
	a := Ref{Team: "acme", ID: "sb-a", Template: "default", Base: "z"}
	if err := s.Checkpointed(ctx, a, 1, 1, 1, writeCheckpoint(t, ck, "sb-a", 1)); err != nil {
		t.Fatal(err)
	}
	if err := s.Checkpointed(ctx, b, 1, 2, 2, writeCheckpoint(t, ck, "sb-b", 2)); err != nil {
		t.Fatal(err)
	}
	if left := s.Round(ctx, []Ref{a, b}); len(left) != 0 {
		t.Fatalf("left %v", left)
	}
	ctrl.mu.Lock()
	order := strings.Join(ctrl.ids, ",")
	ctrl.mu.Unlock()
	if order != "sb-b,sb-b,sb-a" {
		t.Fatalf("committed in order %s, want sb-b's delta before sb-a's full upload", order)
	}
	if got := strings.Join(gate, ","); got != "try,wait" {
		t.Fatalf("the full upload asked %s, want try then wait", got)
	}
}

// An upload waits for the sandbox's lock only as long as its context: an interruption's flush is never held past its
// deadline behind a long upload of the same sandbox.
func TestAnUploadGivesUpWaitingForItsSandboxAtItsDeadline(t *testing.T) {
	s, err := newStoredT(t, Options{
		HostID: "host-a", Root: t.TempDir(), Backend: newMemBackend(), Controller: simController{},
		Manager: &cadenceManager{}, BaseDir: func(Ref) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	unlock := s.lock("sb-1")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	t0 := time.Now()
	if err := s.Upload(ctx, "sb-1"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("upload behind a held lock: %v", err)
	}
	if time.Since(t0) > time.Second {
		t.Fatal("the upload waited past its deadline")
	}
	unlock()
	if err := s.Upload(context.Background(), "sb-1"); err != nil {
		t.Fatalf("after the lock: %v", err)
	}
}
