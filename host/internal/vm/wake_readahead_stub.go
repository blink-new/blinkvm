//go:build !linux

package vm

import (
	"context"
	"time"
)

// EnableSelfWakeReadAhead is a no-op off Linux.
func EnableSelfWakeReadAhead() {}

// RunWakeReadAhead is a no-op off Linux.
func RunWakeReadAhead(memPath, wsPath string, maxBytes int64) error { return nil }

// RunWakeReadAheadSync is a no-op off Linux.
func RunWakeReadAheadSync(memPath, wsPath string, syncBytes, adviseBytes int64, timeout time.Duration) error {
	return nil
}

func memNeedsWakeSyncReadAhead(memPath, wsPath string, syncBytes int64) bool { return false }

func startJailedWakeReadAheadSync(ctx context.Context, cgroupDir, memPath, wsPath string, syncBytes, adviseBytes int64, timeout time.Duration) (wait func() (time.Duration, bool), cancel func()) {
	return nil, nil
}

func startJailedWakeReadAhead(ctx context.Context, cgroupDir, memPath, wsPath string) (wait func() (time.Duration, bool), cancel func()) {
	return nil, nil
}

func startJailedWakeReadAheadWithCap(ctx context.Context, cgroupDir, memPath, wsPath string, maxBytes int64) (wait func() (time.Duration, bool), cancel func()) {
	return nil, nil
}

func startJailedWakeReadAheadAsync(cgroupDir, memPath, wsPath string, maxBytes int64) (tryTiming func() (time.Duration, bool), cancel func()) {
	return nil, nil
}
