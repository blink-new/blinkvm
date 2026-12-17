//go:build linux

package jail

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestResolveBlockDeviceWholeDiskAndPartition(t *testing.T) {
	root := t.TempDir()
	sysBlock := filepath.Join(root, "sys", "dev", "block")
	if err := os.MkdirAll(sysBlock, 0o755); err != nil {
		t.Fatal(err)
	}

	// Whole-disk local NVMe (m8id.4xlarge /dev/nvme1n1) or unpartitioned EBS (m8i.4xlarge /dev/nvme1n1):
	// no "partition" file under the block device, and its parent is the NVMe char controller (must not step up).
	nvmeCtrl := filepath.Join(root, "devices", "nvme1")
	nvmeDisk := filepath.Join(nvmeCtrl, "nvme1n1")
	if err := os.MkdirAll(nvmeDisk, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nvmeCtrl, "dev"), []byte("242:1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nvmeDisk, "dev"), []byte("259:5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(nvmeDisk, filepath.Join(sysBlock, "259:5")); err != nil {
		t.Fatal(err)
	}
	if got := resolveBlockDevice(sysBlock, 259, 5); got != "259:5" {
		t.Fatalf("whole-disk NVMe resolved to %q, want 259:5", got)
	}

	// Partitioned EBS disk (/dev/nvme0n1p1 -> whole disk /dev/nvme0n1): has "partition" file, must step up via ../dev.
	ebsDisk := filepath.Join(root, "devices", "nvme0", "nvme0n1")
	ebsPart := filepath.Join(ebsDisk, "nvme0n1p1")
	if err := os.MkdirAll(ebsPart, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ebsDisk, "dev"), []byte("259:0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ebsPart, "partition"), []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(ebsPart, filepath.Join(sysBlock, "259:1")); err != nil {
		t.Fatal(err)
	}
	if got := resolveBlockDevice(sysBlock, 259, 1); got != "259:0" {
		t.Fatalf("partitioned EBS resolved to %q, want 259:0", got)
	}

	// Device model distinguishes EBS from local NVMe instance storage.
	if err := os.MkdirAll(filepath.Join(nvmeDisk, "device"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nvmeDisk, "device", "model"), []byte("Amazon EC2 NVMe Instance Storage\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(ebsDisk, "device"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ebsDisk, "device", "model"), []byte("Amazon Elastic Block Store\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(ebsDisk, filepath.Join(sysBlock, "259:0")); err != nil {
		t.Fatal(err)
	}
	if blockDeviceIsEBS(sysBlock, "259:5") {
		t.Fatal("local NVMe instance storage misclassified as EBS")
	}
	if !blockDeviceIsEBS(sysBlock, "259:0") {
		t.Fatal("EBS volume not classified as EBS")
	}
	if !blockDeviceIsEBS(sysBlock, "259:99") {
		t.Fatal("unknown device must conservatively default to EBS cap")
	}
	if !blockDeviceIsEBS(sysBlock, "") {
		t.Fatal("empty device must conservatively default to EBS cap")
	}
}

func TestBlockDeviceResolvesExistingPath(t *testing.T) {
	dev, err := BlockDevice(t.TempDir())
	if err != nil {
		t.Fatalf("BlockDevice(TempDir): %v", err)
	}
	parts := strings.Split(dev, ":")
	if len(parts) != 2 {
		t.Fatalf("unexpected major:minor %q", dev)
	}
	if _, err := strconv.Atoi(parts[0]); err != nil {
		t.Fatalf("bad major in %q: %v", dev, err)
	}
	if _, err := strconv.Atoi(parts[1]); err != nil {
		t.Fatalf("bad minor in %q: %v", dev, err)
	}
}
