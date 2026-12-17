//go:build linux

package sbx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/netslot"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

// Round-2 P1: vmClone guards c.in and c.mc under c.mmu and exposes cachedMux for Manager.activeMux, so concurrent
// activeMux and Mux calls never race with or dereference nil c.in during Destroy or EndVM.
func TestVMCloneMuxAndCachedMuxConcurrentWithDestroyAndEndVM(t *testing.T) {
	root := t.TempDir()
	me := Owner{Team: "acme", Session: "s1"}

	for _, mode := range []string{"Destroy", "EndVM"} {
		t.Run(mode, func(t *testing.T) {
			m := New(&fakeRuntime{}, Options{Max: 4}, "h1")
			for i := 0; i < 20; i++ {
				dir := filepath.Join(root, mode+"-"+strconv.Itoa(i))
				if err := os.MkdirAll(dir, 0o750); err != nil {
					t.Fatal(err)
				}
				vc := &vmClone{
					in:      &vm.Instance{ID: mode + "-" + strconv.Itoa(i), Dir: dir},
					release: func(*netslot.Slot) {},
				}
				if i%2 == 0 {
					vc.mc = newPipeMuxClient(t, nil)
				}
				id := "h1-" + mode + "-" + strconv.Itoa(i)
				s := &sandbox{id: id, owner: me, clone: vc, idle: idleState{state: StateActive}}
				m.mu.Lock()
				m.live[id] = s
				if mode == "Destroy" {
					m.count++
				}
				m.mu.Unlock()

				var wg sync.WaitGroup
				start := make(chan struct{})
				for g := 0; g < 2; g++ {
					wg.Add(2)
					go func() {
						defer wg.Done()
						<-start
						for j := 0; j < 20; j++ {
							_, alive := m.activeMux(id)
							if !alive {
								return
							}
						}
					}()
					go func() {
						defer wg.Done()
						<-start
						for j := 0; j < 10; j++ {
							ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
							_, _ = vc.Mux(ctx)
							cancel()
						}
					}()
				}
				close(start)
				if mode == "Destroy" {
					if err := m.Destroy(me, id); err != nil {
						t.Fatal(err)
					}
				} else {
					s.mu.Lock()
					m.endVMOnly(s, "stop test")
					s.mu.Unlock()
					m.mu.Lock()
					delete(m.live, id)
					m.mu.Unlock()
				}
				wg.Wait()

				if got := vc.cachedMux(); got != nil {
					t.Fatalf("iter %d after %s: cachedMux = %v, want nil", i, mode, got)
				}
				if _, err := vc.Mux(context.Background()); !errors.Is(err, errVMNotRunning) {
					t.Fatalf("iter %d after %s: Mux err = %v, want errVMNotRunning", i, mode, err)
				}
			}
		})
	}
}

// A VM that never went local and died, whose newest running checkpoint could not take its place (PromoteRunning
// failed, so the clone has no local checkpoint), is still ended by AbortWake: its instance is taken and its network
// slot given back (issue 2458).
func TestAbortWakeEndsANeverLocalVMWhosePromotionFailed(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "vm")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	released := make(chan struct{}, 1)
	c := &vmClone{in: &vm.Instance{Dir: dir}, release: func(*netslot.Slot) { released <- struct{}{} }}
	if c.local != nil {
		t.Fatal("the clone must have no local checkpoint")
	}
	c.AbortWake()
	if c.instance() != nil {
		t.Fatal("AbortWake left the dead VM's instance in place")
	}
	select {
	case <-released:
	case <-time.After(5 * time.Second):
		t.Fatal("AbortWake never gave the dead VM's network slot back")
	}
}
