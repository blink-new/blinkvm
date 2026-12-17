//go:build linux

package vmnet

import (
	"net/netip"
	"testing"
)

func TestRemoveSlotAndFlushSlotConntrackPurgeHostFlows(t *testing.T) {
	var flushed []netip.Addr
	prev := flushHostConntrackFn
	flushHostConntrackFn = func(ip netip.Addr) error {
		flushed = append(flushed, ip)
		return nil
	}
	t.Cleanup(func() { flushHostConntrackFn = prev })

	_, nsEnd := SlotAddrs(7)
	ds := &Domains{
		slotEntries: map[int]*slotEntry{
			7: {name: "odrs1", nsEnd: nsEnd},
		},
	}

	nsPath, err := ds.RemoveSlot(7)
	if err != nil {
		t.Fatalf("RemoveSlot(7) err: %v", err)
	}
	if nsPath != "/var/run/netns/odrs1" {
		t.Fatalf("RemoveSlot(7) = %q, want /var/run/netns/odrs1", nsPath)
	}
	if _, still := ds.slotEntries[7]; still {
		t.Fatal("slot 7 still present in slotEntries after RemoveSlot")
	}
	if len(flushed) != 1 || flushed[0] != nsEnd {
		t.Fatalf("flushed = %v, want [%s]", flushed, nsEnd)
	}
	if again, err := ds.RemoveSlot(7); err != nil || again != "" {
		t.Fatalf("second RemoveSlot(7) = (%q, %v), want (\"\", nil)", again, err)
	}

	if err := ds.FlushSlotConntrack(7); err != nil {
		t.Fatalf("FlushSlotConntrack(7): %v", err)
	}
	if len(flushed) != 2 || flushed[1] != nsEnd {
		t.Fatalf("flushed after FlushSlotConntrack = %v, want 2x %s", flushed, nsEnd)
	}
	if err := ds.FlushSlotConntrack(-1); err == nil {
		t.Fatal("FlushSlotConntrack(-1) succeeded, want error")
	}
}
