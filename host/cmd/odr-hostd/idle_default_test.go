package main

import (
	"testing"
	"time"
)

// A host pauses no sandbox on its own unless its config opts in (design audit #1, Dec 15 2026): unset and 0 mean
// never, as do negatives; a positive value is the idle time.
func TestTheHostNeverIdlesASandboxUnlessItsConfigOptsIn(t *testing.T) {
	n := func(v int) *int { return &v }
	for _, c := range []struct {
		name string
		in   *int
		want time.Duration
	}{
		{"unset", nil, -1},
		{"zero", n(0), -1},
		{"negative", n(-5), -1},
		{"opted in", n(45), 45 * time.Second},
	} {
		if got := idleOr(c.in); got != c.want {
			t.Errorf("%s: idleOr = %v, want %v", c.name, got, c.want)
		}
	}
}
