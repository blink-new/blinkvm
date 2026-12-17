package control

import (
	"testing"
	"time"
)

// 100 sandboxes created within a second send at most 2 reports, and the last request is never lost.
func TestCoalescerBoundsABurstOfCreates(t *testing.T) {
	c := &Coalescer{Every: time.Second}
	t0 := time.Unix(1_000, 0)
	reports := 0
	for i := 0; i < 100; i++ {
		now := t0.Add(time.Duration(i) * 10 * time.Millisecond) // 100 creates over 990 ms
		c.Kick()
		if c.Due(now) {
			reports++
		}
	}
	// Run's 250 ms ticks after the burst.
	for i := 1; i <= 8; i++ {
		if c.Due(t0.Add(990*time.Millisecond + time.Duration(i)*250*time.Millisecond)) {
			reports++
		}
	}
	if reports != 2 {
		t.Fatalf("%d reports for 100 creates in a second, want 2 (one at once, one for the rest)", reports)
	}
	if c.Due(t0.Add(10 * time.Second)) {
		t.Fatal("a report with nothing asked for")
	}
	c.Kick()
	c.Sent(t0.Add(11 * time.Second))
	if c.Due(t0.Add(13 * time.Second)) {
		t.Fatal("a periodic report did not cover the pending request")
	}
}
