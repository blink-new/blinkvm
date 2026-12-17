package control

import (
	"sync"
	"time"
)

// Coalescer limits immediate reports: any number of requests (Kick) become at most one report per Every. A request
// within Every of the last report waits for the window to pass, and every request made meanwhile rides on that one.
type Coalescer struct {
	Every time.Duration

	mu      sync.Mutex
	last    time.Time
	pending bool
}

// Kick asks for a report soon.
func (c *Coalescer) Kick() {
	c.mu.Lock()
	c.pending = true
	c.mu.Unlock()
}

// Due says whether a report should go now, and if so records it as sent: true at most once per Every.
func (c *Coalescer) Due(now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.pending || (!c.last.IsZero() && now.Sub(c.last) < c.Every) {
		return false
	}
	c.pending = false
	c.last = now
	return true
}

// Sent records a report sent for another reason (the periodic one), which covers any pending request.
func (c *Coalescer) Sent(now time.Time) {
	c.mu.Lock()
	c.pending = false
	c.last = now
	c.mu.Unlock()
}
