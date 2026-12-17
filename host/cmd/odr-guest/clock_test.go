package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A host time moves the guest's clock forward, and back only when the guest leads by more than 1 s: a late stamp, as
// after a pause in memory, leaves it as it is (issue 576), and a real lead does not last.
func TestTheClockOnlyMovesForward(t *testing.T) {
	const s = int64(time.Second)
	now := int64(1.8e18)
	for _, c := range []struct {
		t, now int64
		want   bool
	}{{0, 100, false}, {99, 100, false}, {100, 100, false}, {101, 100, true}, {5e18, 1e18, true},
		{now - s/2, now, false},       // 0.5 s ahead: kept
		{now - s, now, false},         // 1 s ahead: kept
		{now - 3*s/2, now, true},      // 1.5 s ahead: stepped back
		{now - 30*86400*s, now, true}, // 30 days ahead: stepped back
	} {
		if got := clockForward(c.t, c.now); got != c.want {
			t.Errorf("clockForward(%d, %d) = %v, want %v", c.t, c.now, got, c.want)
		}
	}
}

// The stall and soft-lockup warnings are held from the request until its time has passed, then given back as they
// were; a second request meanwhile holds them until its own time has passed; a switch the kernel lacks is left alone
// (issue 576).
func TestStallsAreHeldOnlyAcrossThePause(t *testing.T) {
	dir := t.TempDir()
	rcu, soft, missing := filepath.Join(dir, "rcu"), filepath.Join(dir, "soft"), filepath.Join(dir, "missing")
	for f, v := range map[string]string{rcu: "0\n", soft: "1\n"} {
		if err := os.WriteFile(f, []byte(v), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	prevSw, prevSpan, prevAfter := stallSwitches, stallSpan, stallAfter
	stallSwitches = [][2]string{{rcu, "1"}, {soft, "0"}, {missing, "1"}}
	stallSpan, stallAfter = 50*time.Millisecond, 50*time.Millisecond
	defer func() { stallSwitches, stallSpan, stallAfter = prevSw, prevSpan, prevAfter }()
	read := func(f string) string { b, _ := os.ReadFile(f); return string(b) }
	a := &agent{}
	a.quietStalls()
	if read(rcu) != "1" || read(soft) != "0" {
		t.Fatalf("not held: %q %q", read(rcu), read(soft))
	}
	time.Sleep(60 * time.Millisecond)
	a.quietStalls() // a second pause before the first hold ended
	time.Sleep(60 * time.Millisecond)
	if read(rcu) != "1" || read(soft) != "0" {
		t.Fatalf("given back while a later request holds them: %q %q", read(rcu), read(soft))
	}
	deadline := time.Now().Add(2 * time.Second)
	for (read(rcu) != "0\n" || read(soft) != "1\n") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if read(rcu) != "0\n" || read(soft) != "1\n" {
		t.Fatalf("not given back as they were: %q %q", read(rcu), read(soft))
	}
	if _, err := os.Stat(missing); err == nil {
		t.Fatal("wrote a switch the kernel does not have")
	}
}
