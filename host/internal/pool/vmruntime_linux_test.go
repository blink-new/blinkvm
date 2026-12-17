//go:build linux

package pool

import "testing"

func TestSharedDiskQuotaReservesTwoCheckpointsWhenCheckpointable(t *testing.T) {
	const most int64 = 12 << 30
	if got, want := sharedDiskQuota(most, false), most+DiskHeadroomBytes; got != want {
		t.Fatalf("non-checkpointable quota = %d, want %d", got, want)
	}
	// Base VM files + previous checkpoint ckpt/<id1> + new checkpoint ckpt/<id2> + filesystem headroom.
	if got, want := sharedDiskQuota(most, true), 3*most+DiskHeadroomBytes; got != want {
		t.Fatalf("checkpointable quota = %d, want %d", got, want)
	}
}
