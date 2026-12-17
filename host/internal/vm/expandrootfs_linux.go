//go:build linux

package vm

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// DefaultRootfsTargetBytes is the optional reference sparse ext4 target size (600 GiB); expansion is off by default
// (sandboxApi.rootfsTargetGiB = 0) and only runs when explicitly enabled in host configuration.
const DefaultRootfsTargetBytes int64 = 600 << 30

// MaxRootfsTargetBytes caps operator-configured rootfs expansion targets well below ext4's 32-bit 16 TiB ceiling and
// the store's 4 TiB zeroBaseMaxDisk limit.
const MaxRootfsTargetBytes int64 = 2 << 40

const (
	ext4SuperblockOffset = 1024
	ext4SuperblockSize   = 1024
	ext4BlocksCountLoOff = 4
	ext4LogBlockOffset   = 24
	ext4MagicOffset      = 56
	ext4SuperMagic       = 0xEF53
	ext4RequiredBlockSz  = 4096
	expandRootfsTimeout  = 2 * time.Minute
	// expandToolMemLimit caps virtual address space of e2fsck/resize2fs on untrusted team images so a crafted
	// superblock cannot OOM the host.
	expandToolMemLimit = 2 << 30
)

// ExpandRootfs grows a sparse ext4 root filesystem offline to targetBytes before golden boot, without mounting it in
// the host kernel. Untrusted team images are checked (before truncation) and resized in an isolated network + PID
// namespace (`unshare --net --pid --fork --mount-proc`, blocking IMDS and cross-process /proc inspection), memory-
// and filesize-capped (`prlimit`), and unprivileged as nobody (`setpriv --no-new-privs`) over an inherited file
// descriptor. Non-ext4 files, files with non-4 KiB block sizes, or files already at least targetBytes are left
// untouched (expanded=false, err=nil). Any resize2fs failure or timeout fails closed by removing the partially
// modified image so callers can never boot a corrupt filesystem.
func ExpandRootfs(ctx context.Context, path string, targetBytes int64) (bool, error) {
	if targetBytes <= 0 {
		return false, nil
	}
	if targetBytes > MaxRootfsTargetBytes {
		return false, fmt.Errorf("expand rootfs: target %d exceeds maximum %d", targetBytes, MaxRootfsTargetBytes)
	}
	st, err := os.Lstat(path)
	if err != nil {
		return false, err
	}
	if !st.Mode().IsRegular() {
		return false, fmt.Errorf("expand rootfs: %s is not a regular file", path)
	}
	origSize := st.Size()
	if origSize >= targetBytes {
		return false, nil
	}
	if origSize < ext4SuperblockOffset+ext4SuperblockSize {
		return false, nil
	}
	okExt4, err := isExpandableExt4(path, origSize)
	if err != nil {
		return false, err
	}
	if !okExt4 {
		return false, nil
	}
	// Align target down to a whole 4 KiB ext4 block.
	targetBytes = (targetBytes / ext4RequiredBlockSz) * ext4RequiredBlockSz
	if targetBytes <= origSize {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, expandRootfsTimeout)
	defer cancel()
	removed := false
	if os.Getuid() == 0 {
		if err := os.Chown(path, 65534, 65534); err != nil {
			return false, err
		}
		defer func() {
			if !removed {
				_ = os.Chown(path, 0, 0)
			}
		}()
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return false, err
	}
	closed := false
	closeFile := func() {
		if !closed {
			closed = true
			_ = f.Close()
		}
	}
	defer closeFile()
	// Run e2fsck on the original verified file length before extending so a crafted image cannot write into the
	// extended range during repair. Exit 0 (clean) and 1 (corrected) are both valid; signal deaths (-1) and >= 2 fail closed.
	if out, err := runExt4Tool(ctx, f, origSize, "e2fsck", "-f", "-p", "/proc/self/fd/3"); err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() < 0 || exitErr.ExitCode() > 1 {
			closeFile()
			_ = os.Remove(path)
			removed = true
			return false, fmt.Errorf("e2fsck before resize: %w: %s", err, lastOutputLine(out))
		}
	}
	if err := f.Truncate(targetBytes); err != nil {
		return false, fmt.Errorf("expand rootfs truncate: %w", err)
	}
	if out, err := runExt4Tool(ctx, f, targetBytes, "resize2fs", "/proc/self/fd/3"); err != nil {
		// Fail closed: an interrupted or failed resize2fs can leave half-written group descriptors, so remove the
		// image rather than leaving a subtly corrupted file at path.
		closeFile()
		_ = os.Remove(path)
		removed = true
		return false, fmt.Errorf("resize2fs to %d GiB: %w: %s", targetBytes>>30, err, lastOutputLine(out))
	}
	return true, nil
}

// isExpandableExt4 checks the ext4 superblock magic, verifies a 4 KiB block size (so targets up to 2 TiB fit both
// 32-bit and 64-bit ext4 filesystems), and ensures the superblock's block count does not exceed origSize.
func isExpandableExt4(path string, origSize int64) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	var sb [ext4SuperblockSize]byte
	if _, err := f.ReadAt(sb[:], ext4SuperblockOffset); err != nil {
		return false, nil
	}
	if binary.LittleEndian.Uint16(sb[ext4MagicOffset:ext4MagicOffset+2]) != ext4SuperMagic {
		return false, nil
	}
	logBlock := binary.LittleEndian.Uint32(sb[ext4LogBlockOffset : ext4LogBlockOffset+4])
	if logBlock > 6 {
		return false, nil
	}
	blockSize := uint64(1024) << logBlock
	if blockSize != ext4RequiredBlockSz {
		return false, nil
	}
	blocksLo := uint64(binary.LittleEndian.Uint32(sb[ext4BlocksCountLoOff : ext4BlocksCountLoOff+4]))
	if blocksLo == 0 || blocksLo*blockSize > uint64(origSize) {
		return false, nil
	}
	return true, nil
}

func ext4ToolCommand(isRoot bool, fsizeBytes int64, tool string, args ...string) (string, []string) {
	prlimitArgs := []string{
		"--as=" + strconv.FormatInt(expandToolMemLimit, 10),
		"--cpu=" + strconv.Itoa(int(expandRootfsTimeout/time.Second)),
		"--fsize=" + strconv.FormatInt(fsizeBytes+(64<<20), 10),
		"--",
	}
	if isRoot {
		// Isolate network (blocks IMDS/egress) and PID/proc (blocks cross-process /proc/<pid>/fd inspection among
		// concurrent nobody helpers), propagate parent SIGKILL to the namespace child (--kill-child), cap address
		// space, CPU time and output file size, then drop to nobody with no-new-privs.
		full := append([]string{"--net", "--pid", "--fork", "--kill-child", "--mount-proc", "--", "prlimit"}, prlimitArgs...)
		full = append(full, "setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "--no-new-privs", "--", tool)
		full = append(full, args...)
		return "unshare", full
	}
	full := append(prlimitArgs, tool)
	full = append(full, args...)
	return "prlimit", full
}

func runExt4Tool(ctx context.Context, img *os.File, fsizeBytes int64, tool string, args ...string) (string, error) {
	name, full := ext4ToolCommand(os.Getuid() == 0, fsizeBytes, tool, args...)
	cmd := exec.CommandContext(ctx, name, full...)
	cmd.WaitDelay = 5 * time.Second
	cmd.ExtraFiles = []*os.File{img}
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func lastOutputLine(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	lines := strings.Split(s, "\n")
	return lines[len(lines)-1]
}
