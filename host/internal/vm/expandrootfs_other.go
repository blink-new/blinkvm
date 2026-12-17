//go:build !linux

package vm

import "context"

// DefaultRootfsTargetBytes is the reference sparse ext4 apparent size for optional offline rootfs expansion (off by
// default unless sandboxApi.rootfsTargetGiB > 0 is explicitly configured on jailed Linux hosts).
const DefaultRootfsTargetBytes int64 = 600 << 30

// MaxRootfsTargetBytes caps operator-configured rootfs expansion targets.
const MaxRootfsTargetBytes int64 = 2 << 40

// ExpandRootfs is a no-op on non-Linux builds.
func ExpandRootfs(context.Context, string, int64) (bool, error) { return false, nil }
