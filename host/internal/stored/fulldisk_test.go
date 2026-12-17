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

// failSign is a controller that refuses to sign the first n deltas.
type failSign struct {
	simController
	mu   sync.Mutex
	fail int
}

func (c *failSign) Sign(ctx context.Context, r Ref, digest string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fail > 0 {
		c.fail--
		return "", errors.New("signing refused")
	}
	return c.simController.Sign(ctx, r, digest)
}

// heldDuring is a backend whose MakeDelta notes the disk the manager holds while it writes the delta.
type heldDuring struct {
	*memBackend
	rm   *reserveManager
	mu   sync.Mutex
	seen []int64
}

func (b *heldDuring) MakeDelta(ctx context.Context, cur, prev, out string) (string, int64, error) {
	b.mu.Lock()
	b.seen = append(b.seen, b.rm.now())
	b.mu.Unlock()
	return b.memBackend.MakeDelta(ctx, cur, prev, out)
}

// An upload that starts a chain holds the data disk its delta may take (DeltaDisk) while it builds and puts it, and
// gives it back when the upload ends; a delta that never reaches the in-flight record (here: signing refused) is removed
// on the way out, so failed first uploads leave nothing on the disk. An incremental delta holds nothing extra.
func TestAFirstUploadHoldsItsDeltaDiskAndAFailedOneLeavesNothing(t *testing.T) {
	ctx := context.Background()
	rm := &reserveManager{}
	be := &heldDuring{memBackend: newMemBackend(), rm: rm}
	ctrl := &failSign{fail: 1}
	root := t.TempDir()
	s, err := newStoredT(t, Options{
		HostID: "host-a", Root: root, Backend: be, Controller: ctrl, Manager: rm,
		BaseDir:   func(Ref) (string, error) { return "", nil },
		DeltaDisk: func(string) int64 { return 4096 },
	})
	if err != nil {
		t.Fatal(err)
	}
	ref := Ref{Team: "acme", ID: "sb-1", Template: "default", Base: "z"}
	if err := s.Checkpointed(ctx, ref, 1, 1, 1, writeCheckpoint(t, t.TempDir(), "sb-1", 1)); err != nil {
		t.Fatal(err)
	}
	if err := s.Upload(ctx, "sb-1"); err == nil || !strings.Contains(err.Error(), "signing refused") {
		t.Fatalf("first upload: %v", err)
	}
	if _, err := os.Stat(filepath.Join(s.dir("sb-1"), "delta")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a failed first upload left its delta behind: %v", err)
	}
	if rm.now() != 0 {
		t.Fatalf("%d bytes still held after a failed upload", rm.now())
	}
	// It goes up at the next try, holding the disk while it builds.
	if err := s.Upload(ctx, "sb-1"); err != nil {
		t.Fatal(err)
	}
	if rm.now() != 0 {
		t.Fatalf("%d bytes still held after the upload", rm.now())
	}
	// The next checkpoint's delta is incremental: no hold.
	if err := s.Checkpointed(ctx, ref, 1, 2, 2, writeCheckpoint(t, t.TempDir(), "sb-1", 2)); err != nil {
		t.Fatal(err)
	}
	if err := s.Upload(ctx, "sb-1"); err != nil {
		t.Fatal(err)
	}
	be.mu.Lock()
	seen := append([]int64(nil), be.seen...)
	be.mu.Unlock()
	if len(seen) != 3 || seen[0] != 4096 || seen[1] != 4096 || seen[2] != 0 {
		t.Fatalf("disk held while each delta was built: %v, want [4096 4096 0]", seen)
	}
}

// A round's first pass never waits for a sandbox another upload holds: it sends every other sandbox's delta, then
// comes back to the busy one, waiting for it within the round's deadline.
func TestARoundPassesOverASandboxWhoseUploadRunsAndComesBack(t *testing.T) {
	ctx := context.Background()
	ctrl := &orderController{}
	s, err := newStoredT(t, Options{
		HostID: "host-a", Root: t.TempDir(), Backend: newMemBackend(), Controller: ctrl, Manager: &cadenceManager{},
		BaseDir: func(Ref) (string, error) { return "", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	ck := t.TempDir()
	a := Ref{Team: "acme", ID: "sb-a", Template: "default", Base: "z"}
	b := Ref{Team: "acme", ID: "sb-b", Template: "default", Base: "z"}
	for _, r := range []Ref{a, b} {
		if err := s.Checkpointed(ctx, r, 1, 1, 1, writeCheckpoint(t, ck, r.ID, 1)); err != nil {
			t.Fatal(err)
		}
	}
	// Another upload of sb-a holds its lock until sb-b is committed.
	unlock := s.lock("sb-a")
	done := make(chan []Ref, 1)
	go func() { done <- s.Round(ctx, []Ref{a, b}) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		ctrl.mu.Lock()
		n := len(ctrl.ids)
		ctrl.mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			unlock()
			t.Fatal("the round waited for the busy sandbox before sending the other's delta")
		}
		time.Sleep(time.Millisecond)
	}
	unlock()
	if left := <-done; len(left) != 0 {
		t.Fatalf("left %v", left)
	}
	ctrl.mu.Lock()
	order := strings.Join(ctrl.ids, ",")
	ctrl.mu.Unlock()
	if order != "sb-b,sb-a" {
		t.Fatalf("committed in order %s, want sb-b before the busy sb-a", order)
	}
}
