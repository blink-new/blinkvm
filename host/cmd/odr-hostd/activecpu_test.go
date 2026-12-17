//go:build linux

package main

import (
	"math"
	"testing"
	"time"
)

func TestActiveVCPUSamplerWindow(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var usage int64
	s := &activeVCPUSampler{
		readUsec: func() (int64, error) { return usage, nil },
		now:      func() time.Time { return now },
		window:   3,
	}

	s.sampleOnce()
	if got := s.ActiveVCPUs(); got != 0 {
		t.Fatalf("initial active = %v, want 0", got)
	}

	// 3.5 vCPUs for 3 seconds: 3.5e6 usec/s.
	for i := 0; i < 3; i++ {
		now = now.Add(time.Second)
		usage += 3_500_000
		s.sampleOnce()
	}
	if got := s.ActiveVCPUs(); math.Abs(got-3.5) > 0.01 {
		t.Fatalf("active at 3.5 vCPU steady = %.3f, want 3.5", got)
	}

	// Drop to 0.5 vCPU for 3 seconds: sliding window replaces old samples cleanly.
	for i := 0; i < 3; i++ {
		now = now.Add(time.Second)
		usage += 500_000
		s.sampleOnce()
	}
	if got := s.ActiveVCPUs(); math.Abs(got-0.5) > 0.01 {
		t.Fatalf("active after cooling to 0.5 vCPU = %.3f, want 0.5", got)
	}
}

func TestActiveVCPUSamplerDecaysPromptlyWhenIdle(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	var usage int64
	s := &activeVCPUSampler{
		readUsec: func() (int64, error) { return usage, nil },
		now:      func() time.Time { return now },
		window:   5,
	}

	s.sampleOnce()
	for i := 0; i < 5; i++ {
		now = now.Add(time.Second)
		usage += 3_000_000
		s.sampleOnce()
	}
	if got := s.ActiveVCPUs(); math.Abs(got-3.0) > 0.01 {
		t.Fatalf("active at steady 3.0 vCPU = %.3f, want 3.0", got)
	}

	// Host goes idle (0 vCPU for 1 s): decays immediately so an empty host does not reject creates for 5 s.
	now = now.Add(time.Second)
	s.sampleOnce()
	if got := s.ActiveVCPUs(); got > 0.05 {
		t.Fatalf("active after 1 idle second = %.3f, want <= 0.05", got)
	}

	// If load immediately resumes, the 5 s window history is preserved.
	now = now.Add(time.Second)
	usage += 3_000_000
	s.sampleOnce()
	if got := s.ActiveVCPUs(); got < 1.4 {
		t.Fatalf("active after resumed load = %.3f, want >= 1.4", got)
	}
}

func TestParseProcStatBusyUsec(t *testing.T) {
	got, err := parseProcStatBusyUsec("cpu  100 10 50 9000 20 5 15 0 0 0\ncpu0 50 5 25 4500 10 2 8 0 0 0\n")
	if err != nil {
		t.Fatal(err)
	}
	// busy = 100 + 10 + 50 + 5 + 15 + 0 = 180 jiffies = 1,800,000 usec
	if got != 1_800_000 {
		t.Fatalf("busy usec = %d, want 1800000", got)
	}
}
