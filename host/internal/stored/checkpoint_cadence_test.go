package stored

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"testing"
	"time"
)

type cadenceManager struct {
	mu          sync.Mutex
	items       []Checkpointable
	checkpointd map[string]int
	onCkpt      func(team, id string)
}

func (m *cadenceManager) Checkpointables() []Checkpointable {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Checkpointable, len(m.items))
	copy(out, m.items)
	return out
}

func (m *cadenceManager) Checkpoint(_ context.Context, team, id string) error {
	m.mu.Lock()
	if m.checkpointd == nil {
		m.checkpointd = map[string]int{}
	}
	m.checkpointd[id]++
	fn := m.onCkpt
	m.mu.Unlock()
	if fn != nil {
		fn(team, id)
	}
	return nil
}

func (m *cadenceManager) ReserveDisk(int64) (func(), error) { return func() {}, nil }

func (m *cadenceManager) Moved(context.Context, string, string, int64) {}

func (m *cadenceManager) count(id string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.checkpointd[id]
}

func TestPerSandboxCheckpointCadence(t *testing.T) {
	t0 := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	now := t0
	mgr := &cadenceManager{
		items: []Checkpointable{
			{Ref: Ref{Team: "acme", ID: "sb-default"}, Active: true, Written: true, CheckpointEvery: 0, Created: t0},
			{Ref: Ref{Team: "acme", ID: "sb-fast"}, Active: true, Written: true, CheckpointEvery: 15 * time.Second, Created: t0},
			{Ref: Ref{Team: "acme", ID: "sb-off"}, Active: true, Written: true, CheckpointEvery: -1, Created: t0},
		},
	}

	s, err := newStoredT(t, Options{
		HostID:  "h-cadence",
		Root:    t.TempDir(),
		Manager: mgr,
		Now:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// Periodic live checkpoints are permanently disabled: Tick must never trigger Manager.Checkpoint
	// regardless of CheckpointEvery (even for legacy 15s / 60s values).
	for _, advance := range []time.Duration{10 * time.Second, 16 * time.Second, 61 * time.Second, 10 * time.Minute} {
		now = t0.Add(advance)
		s.Tick(context.Background())
		if mgr.count("sb-default") != 0 || mgr.count("sb-fast") != 0 || mgr.count("sb-off") != 0 {
			t.Fatalf("at t+%v expected 0 periodic checkpoints, got default=%d fast=%d off=%d",
				advance, mgr.count("sb-default"), mgr.count("sb-fast"), mgr.count("sb-off"))
		}
	}
}

func TestSimulatedSpotInterruptionAndRecoveryLatency(t *testing.T) {
	const iterations = 10
	mem := newMemBackend()
	ctrl := &simController{}
	latencies := make([]time.Duration, 0, iterations)

	for i := 0; i < iterations; i++ {
		id := fmt.Sprintf("sb-spot-%02d", i)
		ref := Ref{Team: "acme", ID: id}
		hostARoot := t.TempDir()
		hostBRoot := t.TempDir()
		noopMgr := &cadenceManager{}

		hostA, err := newStoredT(t, Options{
			HostID:     "host-a",
			Root:       hostARoot,
			Backend:    mem,
			Controller: ctrl,
			Manager:    noopMgr,
			BaseDir:    func(Ref) (string, error) { return "", nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		hostB, err := newStoredT(t, Options{
			HostID:     "host-b",
			Root:       hostBRoot,
			Backend:    mem,
			Controller: ctrl,
			Manager:    noopMgr,
			BaseDir:    func(Ref) (string, error) { return "", nil },
		})
		if err != nil {
			t.Fatal(err)
		}

		// 1. Periodic checkpoint revision 1.
		ckpt1 := filepath.Join(hostARoot, "ckpt-1")
		if err := os.MkdirAll(ckpt1, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(ckpt1, "data.txt"), []byte(fmt.Sprintf("iter-%d-rev1", i)), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := hostA.Checkpointed(context.Background(), ref, 1, 1, 1, ckpt1); err != nil {
			t.Fatalf("iter %d rev1 Checkpointed: %v", i, err)
		}
		if failed := hostA.FlushWithFailed(context.Background(), time.Now().Add(5*time.Second), nil); len(failed) != 0 {
			t.Fatalf("iter %d rev1 flush failed: %+v", i, failed)
		}

		// 2. Active workload writes dirty data before Spot 2-minute notice triggers final incremental checkpoint.
		finalPayload := fmt.Sprintf("iter-%d-final-spot-flush", i)
		ckpt2 := filepath.Join(hostARoot, "ckpt-2")
		if err := os.MkdirAll(ckpt2, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(ckpt2, "data.txt"), []byte(finalPayload), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := hostA.Checkpointed(context.Background(), ref, 1, 2, 2, ckpt2); err != nil {
			t.Fatalf("iter %d final Checkpointed: %v", i, err)
		}
		if failed := hostA.FlushWithFailed(context.Background(), time.Now().Add(5*time.Second), nil); len(failed) != 0 {
			t.Fatalf("iter %d final flush failed: %+v", i, failed)
		}

		// 3. Measure simulated cross-host recovery onto Host B at epoch 2.
		keys, err := ctrl.Keys(context.Background(), ref, 2)
		if err != nil {
			t.Fatalf("iter %d Keys: %v", i, err)
		}
		start := time.Now()
		restoredDir := filepath.Join(hostBRoot, "restored")
		if _, err := hostB.Fetch(context.Background(), ref, 2, fmt.Sprintf("nonce-%d", i), keys, restoredDir); err != nil {
			t.Fatalf("iter %d Fetch on host B: %v", i, err)
		}
		latencies = append(latencies, time.Since(start))

		got, err := os.ReadFile(filepath.Join(restoredDir, "data.txt"))
		if err != nil {
			t.Fatalf("iter %d read restored data: %v", i, err)
		}
		if string(got) != finalPayload {
			t.Fatalf("iter %d restored %q, want %q (data lost!)", i, string(got), finalPayload)
		}
	}

	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	p50 := latencies[len(latencies)/2]
	p95 := latencies[(len(latencies)*95)/100]
	t.Logf("simulated cross-host recovery (%d iterations, in-memory store): p50=%v p95=%v, committed data loss=0",
		iterations, p50, p95)
}

type simController struct{}

func (simController) Sign(_ context.Context, _ Ref, digest string) (string, error) {
	return "sig-" + digest, nil
}
func (simController) Keys(_ context.Context, ref Ref, epoch int64) ([]Key, error) {
	out := make([]Key, 0, epoch)
	for e := int64(1); e <= epoch; e++ {
		var sec [32]byte
		sec[0] = byte(e)
		out = append(out, NewKey(ref.ID, e, sec))
	}
	return out, nil
}
func (simController) Stored(context.Context, Ref, int64, []Delta, int64) error { return nil }
func (simController) Incomplete(context.Context, []Ref)                        {}

type memBackend struct {
	mu      sync.Mutex
	objects map[string][]byte
	heads   map[string]struct {
		head Head
		etag string
	}
	etagN int
}

func newMemBackend() *memBackend {
	return &memBackend{
		objects: map[string][]byte{},
		heads: map[string]struct {
			head Head
			etag string
		}{},
	}
}

func (b *memBackend) MakeDelta(_ context.Context, cur, _, out string) (string, int64, error) {
	if err := os.MkdirAll(out, 0o750); err != nil {
		return "", 0, err
	}
	data, err := os.ReadFile(filepath.Join(cur, "data.txt"))
	if err != nil {
		return "", 0, err
	}
	if err := os.WriteFile(filepath.Join(out, "data.txt"), data, 0o600); err != nil {
		return "", 0, err
	}
	return fmt.Sprintf("d%x", data), int64(len(data)), nil
}

func (b *memBackend) AttachSignature(_ context.Context, _, _ string) error { return nil }

func (b *memBackend) Put(_ context.Context, r Ref, seq int64, digest, dir string, _ Key) (string, error) {
	data, err := os.ReadFile(filepath.Join(dir, "data.txt"))
	if err != nil {
		return "", err
	}
	key := fmt.Sprintf("state/%s/%s/r%d-%s", r.Team, r.ID, seq, digest)
	b.mu.Lock()
	b.objects[key] = append([]byte(nil), data...)
	b.mu.Unlock()
	return key, nil
}

func (b *memBackend) Fetch(_ context.Context, _ Ref, chain []Delta, _ []Key, _, out string) error {
	if err := os.MkdirAll(out, 0o750); err != nil {
		return err
	}
	if len(chain) == 0 {
		return nil
	}
	b.mu.Lock()
	data := append([]byte(nil), b.objects[chain[len(chain)-1].Key]...)
	b.mu.Unlock()
	return os.WriteFile(filepath.Join(out, "data.txt"), data, 0o600)
}

func (b *memBackend) GetHead(_ context.Context, r Ref) (Head, string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	cur, ok := b.heads[r.ID]
	if !ok {
		return Head{}, "", nil
	}
	cp := cur.head
	cp.Chain = append([]Delta(nil), cur.head.Chain...)
	return cp, cur.etag, nil
}

func (b *memBackend) PutHead(_ context.Context, r Ref, h Head, etag string) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	cur, ok := b.heads[r.ID]
	if etag == "" && ok {
		return false, nil
	}
	if etag != "" && (!ok || cur.etag != etag) {
		return false, nil
	}
	b.etagN++
	cp := h
	cp.Chain = append([]Delta(nil), h.Chain...)
	b.heads[r.ID] = struct {
		head Head
		etag string
	}{head: cp, etag: fmt.Sprintf("e-%d", b.etagN)}
	return true, nil
}
