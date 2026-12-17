package vm

import (
	"sync"
	"sync/atomic"
	"testing"
)

func TestInstanceDestroyIsIdempotent(t *testing.T) {
	var releases atomic.Int32
	var freeds atomic.Int32
	in := &Instance{
		ID:      "vm-idempotent",
		Dir:     t.TempDir(),
		release: func() { releases.Add(1) },
	}
	const callers = 8
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(callers)
	for i := range callers {
		go func(idx int) {
			defer wg.Done()
			<-start
			var err error
			if idx%2 == 0 {
				err = in.DestroyThen(func() { freeds.Add(1) })
			} else {
				err = in.Destroy()
			}
			if err != nil {
				t.Errorf("caller %d: Destroy returned error: %v", idx, err)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	if got := releases.Load(); got != 1 {
		t.Fatalf("release called %d times, want 1", got)
	}
	if got := freeds.Load(); got > 1 {
		t.Fatalf("freed called %d times, want at most 1", got)
	}
}
