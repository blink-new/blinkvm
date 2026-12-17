package vm

import (
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"
)

// DiskStock keeps copies of a golden disk made ahead of time, so a clone takes one with a rename instead of making a
// reflink while a request waits. Reflinks of one source file run one at a time (0.6 ms each for a rewritten golden
// disk), so a burst of 100 creates on bare metal spent up to 60 ms waiting for its disks; a rename takes microseconds.
// The stock refills in the background after every take.
type DiskStock struct {
	src, dir string
	ready    chan string
	refill   chan struct{}
	seq      atomic.Uint64
	// clone makes one copy; Clone (a reflink) unless a test replaces it.
	clone func(src, dst string) error
	done  chan struct{}
	// Taken and Missed count takes served from the stock and takes that had to make their own copy.
	Taken, Missed atomic.Uint64
}

// NewDiskStock starts a stock of want copies of src in dir. dir is emptied first: copies left by an earlier run may
// be stale.
func NewDiskStock(ctx context.Context, src, dir string, want int) (*DiskStock, error) {
	return newDiskStock(ctx, src, dir, want, Clone)
}

func newDiskStock(ctx context.Context, src, dir string, want int, clone func(src, dst string) error) (*DiskStock, error) {
	if want < 1 {
		return nil, fmt.Errorf("disk stock needs at least one copy, got %d", want)
	}
	if err := os.RemoveAll(dir); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	s := &DiskStock{src: src, dir: dir, ready: make(chan string, want), refill: make(chan struct{}, 1), clone: clone,
		done: make(chan struct{})}
	go s.run(ctx)
	return s, nil
}

func (s *DiskStock) run(ctx context.Context) {
	defer close(s.done)
	defer os.RemoveAll(s.dir)
	for {
		for len(s.ready) < cap(s.ready) {
			p := filepath.Join(s.dir, fmt.Sprintf("%d.ext4", s.seq.Add(1)))
			if err := s.clone(s.src, p); err != nil {
				log.Printf("disk stock %s: %v", s.dir, err)
				_ = os.Remove(p)
				break
			}
			select {
			case s.ready <- p:
			default:
				_ = os.Remove(p)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-s.refill:
		case <-time.After(time.Second):
		}
	}
}

// Take puts a copy of the golden disk at dst: a ready one moved into place when the stock has one, otherwise a new
// reflink made now. Either way the stock refills in the background.
func (s *DiskStock) Take(dst string) error {
	defer func() {
		select {
		case s.refill <- struct{}{}:
		default:
		}
	}()
	select {
	case p := <-s.ready:
		if err := os.Rename(p, dst); err == nil {
			s.Taken.Add(1)
			return nil
		}
		_ = os.Remove(p)
	default:
	}
	s.Missed.Add(1)
	return s.clone(s.src, dst)
}

// Done is closed when the stock has stopped (its context ended) and removed its copies.
func (s *DiskStock) Done() <-chan struct{} { return s.done }

// Ready is how many copies are waiting.
func (s *DiskStock) Ready() int { return len(s.ready) }
