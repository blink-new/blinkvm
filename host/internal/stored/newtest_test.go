package stored

import "testing"

// newStoredT is New for tests: it waits for the background base syncs a wake starts (startBaseSync) before the test's
// temporary directories go. Cleanups run last-registered first, so this runs before the TempDir removal registered
// before it; otherwise a sync still writing base-<seq>.synced makes that removal fail with "directory not empty".
func newStoredT(t testing.TB, o Options) (*Stored, error) {
	t.Helper()
	s, err := New(o)
	if err == nil {
		t.Cleanup(s.WaitBackgroundSync)
	}
	return s, err
}
