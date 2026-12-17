//go:build linux

package vm

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A checkpoint's clock mark moves a guest's clock on by the time since the checkpoint: only a wake may load an image
// that carries one. A template with a stray mark would start every clone that far ahead.
func TestOnlyAWakeLoadsAClockMark(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{stateName, memName, AdvanceClockFile} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("1"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	work := t.TempDir()
	try := func(fromCheckpoint bool) error {
		in := &Instance{ID: "clk", Dir: filepath.Join(work, "clk"), Timings: map[string]time.Duration{}}
		_, _, err := start(context.Background(), in, RestoreOptions{ID: "clk", WorkRoot: work, NoPrepopulate: true,
			Golden: &Golden{Dir: dir, VCPUs: 1, MemMiB: 1}, fromCheckpoint: fromCheckpoint})
		return err
	}
	if err := try(false); err == nil || !strings.Contains(err.Error(), "clock mark") {
		t.Fatalf("a restore that is not a wake loaded an image with a clock mark: %v", err)
	}
	// A wake gets past the mark (and fails further on here, where the image has no disk).
	if err := try(true); err != nil && strings.Contains(err.Error(), "clock mark") {
		t.Fatalf("a wake was refused for its clock mark: %v", err)
	}
}
