//go:build linux

package vm

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestExpandRootfsGrowsSparseExt4PreservingBytesAndSparsity(t *testing.T) {
	for _, bin := range []string{"mkfs.ext4", "e2fsck", "resize2fs", "dumpe2fs", "debugfs"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s not installed: %v", bin, err)
		}
	}
	dir := t.TempDir()
	root := filepath.Join(dir, "root")
	if err := os.MkdirAll(filepath.Join(root, "home/user"), 0o755); err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 8<<20)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	wantSum := sha256.Sum256(payload)
	if err := os.WriteFile(filepath.Join(root, "home/user/payload.bin"), payload, 0o644); err != nil {
		t.Fatal(err)
	}
	img := filepath.Join(dir, "rootfs.ext4")
	if out, err := exec.Command("mkfs.ext4", "-q", "-E", "lazy_itable_init=0,lazy_journal_init=0", "-d", root, "-L", "root", img, "1536M").CombinedOutput(); err != nil {
		t.Fatalf("mkfs.ext4: %v: %s", err, out)
	}
	sparse := img + ".sparse"
	if out, err := exec.Command("cp", "--sparse=always", img, sparse).CombinedOutput(); err != nil {
		t.Fatalf("cp --sparse=always: %v: %s", err, out)
	}
	if err := os.Rename(sparse, img); err != nil {
		t.Fatal(err)
	}

	allocBefore, err := AllocatedBytes(img)
	if err != nil {
		t.Fatal(err)
	}

	expanded, err := ExpandRootfs(context.Background(), img, DefaultRootfsTargetBytes)
	if err != nil {
		t.Fatalf("ExpandRootfs: %v", err)
	}
	if !expanded {
		t.Fatal("ExpandRootfs reported expanded=false on a 1.5 GiB ext4 image")
	}

	st, err := os.Stat(img)
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() != DefaultRootfsTargetBytes {
		t.Fatalf("apparent size = %d, want %d", st.Size(), DefaultRootfsTargetBytes)
	}
	allocAfter, err := AllocatedBytes(img)
	if err != nil {
		t.Fatal(err)
	}
	if delta := allocAfter - allocBefore; delta > 32<<20 {
		t.Fatalf("sparse expansion allocated %d MiB extra (before %d MiB, after %d MiB), want <= 32 MiB",
			delta>>20, allocBefore>>20, allocAfter>>20)
	}
	if ext, err := Extents(img); err == nil && ext > maxGoodGoldenExtents {
		t.Fatalf("expanded rootfs has %d extents, exceeds maxGoodGoldenExtents=%d", ext, maxGoodGoldenExtents)
	}

	// Verify dumpe2fs reports > 550 GiB available to non-root users (>2x E2B's ~272 GB).
	dumpOut, err := exec.Command("dumpe2fs", "-h", img).Output()
	if err != nil {
		t.Fatalf("dumpe2fs: %v", err)
	}
	var blockSize, freeBlocks, reservedBlocks int64
	for _, line := range strings.Split(string(dumpOut), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "Block size":
			blockSize, _ = strconv.ParseInt(v, 10, 64)
		case "Free blocks":
			freeBlocks, _ = strconv.ParseInt(v, 10, 64)
		case "Reserved block count":
			reservedBlocks, _ = strconv.ParseInt(v, 10, 64)
		}
	}
	availBytes := (freeBlocks - reservedBlocks) * blockSize
	if availBytes < 550<<30 {
		t.Fatalf("non-root free space = %.2f GiB, want >= 550 GiB", float64(availBytes)/(1<<30))
	}

	// Verify file contents survived byte-identically.
	dumpFile := filepath.Join(dir, "dump.bin")
	if out, err := exec.Command("debugfs", "-R", "dump /home/user/payload.bin "+dumpFile, img).CombinedOutput(); err != nil {
		t.Fatalf("debugfs dump: %v: %s", err, out)
	}
	got, err := os.ReadFile(dumpFile)
	if err != nil {
		t.Fatal(err)
	}
	if gotSum := sha256.Sum256(got); gotSum != wantSum {
		t.Fatalf("payload sha256 = %s, want %s", hex.EncodeToString(gotSum[:]), hex.EncodeToString(wantSum[:]))
	}

	// Second call is a no-op.
	if expanded2, err := ExpandRootfs(context.Background(), img, DefaultRootfsTargetBytes); err != nil || expanded2 {
		t.Fatalf("second ExpandRootfs = (%v, %v), want (false, nil)", expanded2, err)
	}
}

func TestExpandRootfsSkipsNonExt4AndDisabledTarget(t *testing.T) {
	dir := t.TempDir()
	plain := filepath.Join(dir, "plain.bin")
	if err := os.WriteFile(plain, make([]byte, 8192), 0o600); err != nil {
		t.Fatal(err)
	}
	if expanded, err := ExpandRootfs(context.Background(), plain, DefaultRootfsTargetBytes); err != nil || expanded {
		t.Fatalf("non-ext4 ExpandRootfs = (%v, %v), want (false, nil)", expanded, err)
	}
	st, err := os.Stat(plain)
	if err != nil || st.Size() != 8192 {
		t.Fatalf("non-ext4 size mutated: size=%d err=%v", st.Size(), err)
	}
	if expanded, err := ExpandRootfs(context.Background(), plain, 0); err != nil || expanded {
		t.Fatalf("target=0 ExpandRootfs = (%v, %v), want (false, nil)", expanded, err)
	}
}

func TestExt4ToolCommandIsolatesNetworkPIDMemoryAndDropsPrivs(t *testing.T) {
	bin, args := ext4ToolCommand(true, 32<<30, "resize2fs", "/proc/self/fd/3")
	if bin != "unshare" {
		t.Fatalf("root bin = %q, want unshare", bin)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{"--net", "--pid", "--fork", "--kill-child", "--mount-proc", "prlimit", "--as=2147483648", "--cpu=120", "--fsize=", "setpriv", "--reuid=65534", "--no-new-privs", "resize2fs /proc/self/fd/3"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("root args %q missing %q", joined, want)
		}
	}
	binUser, argsUser := ext4ToolCommand(false, 32<<30, "e2fsck", "-f", "-p", "/proc/self/fd/3")
	if binUser != "prlimit" || !strings.Contains(strings.Join(argsUser, " "), "--as=2147483648") {
		t.Fatalf("non-root cmd = %s %v, want prlimit with --as cap", binUser, argsUser)
	}
}
