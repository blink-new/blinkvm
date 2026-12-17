package vm

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}

func waitReady(t *testing.T, s *DiskStock, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for s.Ready() < n {
		if time.Now().After(deadline) {
			t.Fatalf("stock has %d ready, want %d", s.Ready(), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestDiskStockTakesReadyCopiesAndRefills(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "golden.ext4")
	if err := os.WriteFile(src, []byte("golden disk"), 0o640); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s, err := newDiskStock(ctx, src, filepath.Join(dir, "spares"), 3, copyFile)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); <-s.Done() }()
	waitReady(t, s, 3)
	for i := 0; i < 5; i++ {
		dst := filepath.Join(dir, "clone"+string(rune('a'+i))+".ext4")
		if err := s.Take(dst); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(dst); string(b) != "golden disk" {
			t.Fatalf("clone %d holds %q", i, b)
		}
	}
	if got := s.Taken.Load() + s.Missed.Load(); got != 5 {
		t.Fatalf("taken %d + missed %d, want 5", s.Taken.Load(), s.Missed.Load())
	}
	if s.Taken.Load() < 3 {
		t.Fatalf("only %d of 5 takes came from the stock", s.Taken.Load())
	}
	waitReady(t, s, 3)
}

func TestDiskStockEmptyStillMakesACopy(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "golden.ext4")
	if err := os.WriteFile(src, []byte("x"), 0o640); err != nil {
		t.Fatal(err)
	}
	blocked := make(chan struct{})
	slow := func(src, dst string) error {
		if filepath.Base(filepath.Dir(dst)) == "spares" {
			<-blocked // the background refill never finishes
		}
		return copyFile(src, dst)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s, err := newDiskStock(ctx, src, filepath.Join(dir, "spares"), 2, slow)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); close(blocked); <-s.Done() }()
	dst := filepath.Join(dir, "clone.ext4")
	if err := s.Take(dst); err != nil {
		t.Fatal(err)
	}
	if s.Missed.Load() != 1 {
		t.Fatalf("missed %d, want 1", s.Missed.Load())
	}
}

func TestDiskStockRejectsZero(t *testing.T) {
	if _, err := newDiskStock(context.Background(), "a", t.TempDir(), 0, copyFile); err == nil {
		t.Fatal("want an error for a stock of 0")
	}
}
