package guestmux

import (
	"context"
	"errors"
	"testing"
)

func TestStreamHonorsCanceledContextBeforeReadiness(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	c := &Client{
		up:     make(chan struct{}),
		done:   make(chan struct{}),
		credit: make(chan struct{}),
	}
	close(c.up)

	if _, err := c.connected(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("connected with canceled ctx: got %v, want context.Canceled", err)
	}

	s := &Stream{
		m:       c,
		changed: make(chan struct{}),
		window:  initialWindow,
		chunks:  []Chunk{{Data: []byte("buffered-output")}},
	}
	if err := s.wait(ctx, func() bool { return true }); !errors.Is(err, context.Canceled) {
		t.Fatalf("wait with canceled ctx and ready=true: got %v, want context.Canceled", err)
	}
	if _, err := s.Next(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Next with canceled ctx and queued chunk: got %v, want context.Canceled", err)
	}
	if err := s.Write(ctx, []byte("should-not-queue"), false); !errors.Is(err, context.Canceled) {
		t.Fatalf("Write with canceled ctx and open window: got %v, want context.Canceled", err)
	}
	if len(s.out) != 0 {
		t.Fatalf("Write queued %d bytes despite canceled ctx", len(s.out))
	}
}
