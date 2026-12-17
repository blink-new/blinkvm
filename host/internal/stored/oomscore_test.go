package stored

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
)

// Every blink-store command a host runs gets its own kill preference as it starts (OOMScoreAdj): above every VM's, so
// if memory runs out the kernel ends the upload or fetch, never a VM, where it would otherwise inherit the daemon's
// score, below every VM's. A command whose preference cannot be set is ended and fails; none is set when it is 0.
func TestBlinkStoreRunsWithItsOwnKillPreference(t *testing.T) {
	var mu sync.Mutex
	var set [][2]int
	fail := false
	orig := setOOMScore
	setOOMScore = func(pid, adj int) error {
		mu.Lock()
		defer mu.Unlock()
		set = append(set, [2]int{pid, adj})
		if fail {
			return errors.New("no /proc here")
		}
		return nil
	}
	t.Cleanup(func() { setOOMScore = orig })
	ctx := context.Background()

	b := &BlinkStore{Bin: "/bin/sh", OOMScoreAdj: 1000}
	out, err := b.run(ctx, "-c", "echo ok")
	if err != nil || strings.TrimSpace(string(out)) != "ok" {
		t.Fatalf("run: %q %v", out, err)
	}
	mu.Lock()
	if len(set) != 1 || set[0][0] <= 0 || set[0][1] != 1000 {
		t.Fatalf("kill preferences set: %v", set)
	}
	fail = true
	mu.Unlock()
	if _, err := b.run(ctx, "-c", "sleep 5; echo late"); err == nil || !strings.Contains(err.Error(), "kill preference") {
		t.Fatalf("a command whose preference could not be set: %v", err)
	}

	mu.Lock()
	set, fail = nil, false
	mu.Unlock()
	plain := &BlinkStore{Bin: "/bin/sh"}
	if _, err := plain.run(ctx, "-c", "true"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(set) != 0 {
		t.Fatalf("a preference was set with OOMScoreAdj 0: %v", set)
	}
}
