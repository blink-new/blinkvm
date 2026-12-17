package sbx

import (
	"context"
	"errors"
	"sync"
	"testing"
)

// lingerClone is a clone whose VMM ignores the kill until the test lets it go (issue 486).
type lingerClone struct {
	fakeClone
	gone chan struct{}
}

func (c *lingerClone) Gone() <-chan struct{} { return c.gone }

type lingerRuntime struct {
	fakeRuntime
	mu     sync.Mutex
	clones []*lingerClone
}

func (r *lingerRuntime) Restore(context.Context, string, string) (Clone, error) {
	r.restored.Add(1)
	c := &lingerClone{fakeClone: fakeClone{rt: &r.fakeRuntime}, gone: make(chan struct{})}
	r.mu.Lock()
	r.clones = append(r.clones, c)
	r.mu.Unlock()
	return c, nil
}

// Issue 486: a deleted sandbox whose VMM outlives the kill keeps its memory and its place counted, so the guard admits
// nothing into memory the kernel still holds; once the VMM is gone they are free, and a create fits again. The same
// holds for a ready clone the host gives up.
func TestAVMMThatOutlivesItsKillKeepsItsMemoryCountedUntilItIsGone(t *testing.T) {
	ctx := context.Background()
	rt := &lingerRuntime{fakeRuntime: fakeRuntime{templates: []string{"t2"}}}
	// Room for two sandboxes of 1000 MiB (each counted at 1026 MiB).
	m := New(rt, Options{Max: 8, Sizes: map[string]Size{"t2": {VCPUs: 2, MemMiB: 1000}}, MemCapMiB: 2100}, "h1")
	a, err := m.Create(ctx, me, "t2", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Create(ctx, me, "t2", true); err != nil {
		t.Fatal(err)
	}
	if err := m.Destroy(me, a.ID); err != nil {
		t.Fatal(err)
	}
	if mem := m.Memory(); mem.Lingering != 1 || mem.CommittedMiB != 2*m.memOf("t2") {
		t.Fatalf("after deleting a sandbox whose VMM still runs: %+v", mem)
	}
	if _, err := m.Create(ctx, me, "t2", true); !errors.Is(err, ErrHostFull) {
		t.Fatalf("a create into memory a lingering VMM holds: %v", err)
	}
	close(rt.clones[0].gone)
	waitFor(t, func() bool { return m.Memory().Lingering == 0 })
	if mem := m.Memory(); mem.CommittedMiB != m.memOf("t2") {
		t.Fatalf("after the VMM is gone: %+v", mem)
	}
	if _, err := m.Create(ctx, me, "t2", true); err != nil {
		t.Fatalf("a create once the VMM is gone: %v", err)
	}
	// A ready clone the host gives up (a create that fails its agent check, a refill it drops) is held the same way.
	c := &lingerClone{fakeClone: fakeClone{rt: &rt.fakeRuntime}, gone: make(chan struct{})}
	m.mu.Lock()
	m.addVM("t2", 1)
	m.mu.Unlock()
	m.release(c, "t2")
	if mem := m.Memory(); mem.Lingering != 1 {
		t.Fatalf("a released ready clone whose VMM still runs: %+v", mem)
	}
	close(c.gone)
	waitFor(t, func() bool { return m.Memory().Lingering == 0 })
}
