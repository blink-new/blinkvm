//go:build linux

package jail

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeFakeExt4Superblock(t *testing.T, path, uuidStr string) {
	t.Helper()
	buf := make([]byte, blankCheckBytes)
	binary.LittleEndian.PutUint16(buf[ext4SuperblockOffset+ext4MagicOffset:], ext4Magic)
	raw, err := hex.DecodeString(strings.ReplaceAll(uuidStr, "-", ""))
	if err != nil || len(raw) != 16 {
		t.Fatalf("bad test uuid %q: %v", uuidStr, err)
	}
	copy(buf[ext4SuperblockOffset+ext4UUIDOffset:], raw)
	if err := os.WriteFile(path, buf, 0o600); err != nil {
		t.Fatalf("write fake ext4: %v", err)
	}
}

func TestWaitForEBSDeviceFindsNormalizedSerialImmediately(t *testing.T) {
	tmp := t.TempDir()
	sysBlock := filepath.Join(tmp, "sysblock")
	devRoot := filepath.Join(tmp, "dev")
	if err := os.MkdirAll(filepath.Join(sysBlock, "nvme2n1", "device"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(devRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sysBlock, "nvme2n1", "device", "serial"), []byte("vol0123456789abcdef0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(devRoot, "nvme2n1"), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	name, devPath, err := waitForEBSDeviceIn(ctx, sysBlock, devRoot, "vol-0123456789abcdef0", 10*time.Millisecond)
	if err != nil {
		t.Fatalf("waitForEBSDeviceIn: %v", err)
	}
	if name != "nvme2n1" || devPath != filepath.Join(devRoot, "nvme2n1") {
		t.Fatalf("unexpected result: name=%q path=%q", name, devPath)
	}
}

func TestVerifySysfsMatchesFDBindsDeviceNumberAndDiskSeq(t *testing.T) {
	sysBlock := t.TempDir()
	devDir := filepath.Join(sysBlock, "nvme3n1")
	if err := os.MkdirAll(filepath.Join(devDir, "device"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(devDir, "dev"), []byte("259:4\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(devDir, "diskseq"), []byte("42\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(devDir, "device", "serial"), []byte("vol0123456789abcdef0\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	serial, err := verifySysfsMatchesFD(sysBlock, "nvme3n1", 259, 4, 42)
	if err != nil || serial != "vol0123456789abcdef0" {
		t.Fatalf("expected matching dev+diskseq to succeed, serial=%q err=%v", serial, err)
	}
	if _, err := verifySysfsMatchesFD(sysBlock, "nvme3n1", 259, 5, 42); !errors.Is(err, ErrDeviceIdentityMismatch) {
		t.Fatalf("expected ErrDeviceIdentityMismatch on minor mismatch, got %v", err)
	}
	if _, err := verifySysfsMatchesFD(sysBlock, "nvme3n1", 259, 4, 43); !errors.Is(err, ErrDeviceIdentityMismatch) {
		t.Fatalf("expected ErrDeviceIdentityMismatch on diskseq mismatch, got %v", err)
	}
	if err := os.Remove(filepath.Join(devDir, "diskseq")); err != nil {
		t.Fatal(err)
	}
	if _, err := verifySysfsMatchesFD(sysBlock, "nvme3n1", 259, 4, 42); !errors.Is(err, ErrDeviceIdentityMismatch) {
		t.Fatalf("expected ErrDeviceIdentityMismatch on missing diskseq, got %v", err)
	}
}

func TestFormatVolumeFileIdempotencyAndSafety(t *testing.T) {
	wantUUID := "11223344-5566-4777-8888-99aabbccddee"
	otherUUID := "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"

	t.Run("blank volume without formatToken is refused", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "disk")
		if err := os.WriteFile(p, make([]byte, blankCheckBytes), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := formatVolumeFile(context.Background(), p, blankCheckBytes, wantUUID, "", func(context.Context, *os.File, string) error {
			t.Fatal("mkfs must not run without formatToken")
			return nil
		})
		if err == nil {
			t.Fatal("expected error without formatToken")
		}
	})

	t.Run("blank volume with formatToken formats once and verifies UUID; retry skips mkfs", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "disk")
		if err := os.WriteFile(p, make([]byte, blankCheckBytes), 0o600); err != nil {
			t.Fatal(err)
		}
		mkfsCalls := 0
		mkfs := func(_ context.Context, pinned *os.File, uuid string) error {
			mkfsCalls++
			buf := make([]byte, blankCheckBytes)
			binary.LittleEndian.PutUint16(buf[ext4SuperblockOffset+ext4MagicOffset:], ext4Magic)
			raw, err := hex.DecodeString(strings.ReplaceAll(uuid, "-", ""))
			if err != nil || len(raw) != 16 {
				t.Fatalf("bad test uuid %q: %v", uuid, err)
			}
			copy(buf[ext4SuperblockOffset+ext4UUIDOffset:], raw)
			if _, err := pinned.WriteAt(buf, 0); err != nil {
				return err
			}
			return nil
		}
		res1, err := formatVolumeFile(context.Background(), p, blankCheckBytes, wantUUID, "tok-1", mkfs)
		if err != nil {
			t.Fatalf("first format: %v", err)
		}
		if res1.AlreadyFormatted || res1.FSUUID != wantUUID || mkfsCalls != 1 {
			t.Fatalf("unexpected first format result: %+v calls=%d", res1, mkfsCalls)
		}
		// Retry after lost acknowledgement: must skip mkfs, fsync, and return AlreadyFormatted=true.
		res2, err := formatVolumeFile(context.Background(), p, blankCheckBytes, wantUUID, "tok-1", mkfs)
		if err != nil {
			t.Fatalf("idempotent retry: %v", err)
		}
		if !res2.AlreadyFormatted || res2.FSUUID != wantUUID || mkfsCalls != 1 {
			t.Fatalf("expected idempotent skip without second mkfs, got %+v calls=%d", res2, mkfsCalls)
		}
	})

	t.Run("existing ext4 with wrong UUID fails with ErrUnexpectedSignature", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "disk")
		writeFakeExt4Superblock(t, p, otherUUID)
		_, err := formatVolumeFile(context.Background(), p, blankCheckBytes, wantUUID, "tok-2", func(context.Context, *os.File, string) error {
			t.Fatal("mkfs must never overwrite another filesystem")
			return nil
		})
		if !errors.Is(err, ErrUnexpectedSignature) {
			t.Fatalf("expected ErrUnexpectedSignature, got %v", err)
		}
	})

	t.Run("non-zero unknown signature fails with ErrUnexpectedSignature", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "disk")
		buf := make([]byte, blankCheckBytes)
		copy(buf[0:4], []byte("XFSB"))
		if err := os.WriteFile(p, buf, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := formatVolumeFile(context.Background(), p, blankCheckBytes, wantUUID, "tok-3", func(context.Context, *os.File, string) error {
			t.Fatal("mkfs must never overwrite non-blank device")
			return nil
		})
		if !errors.Is(err, ErrUnexpectedSignature) {
			t.Fatalf("expected ErrUnexpectedSignature, got %v", err)
		}
	})

	t.Run("symlink target is rejected by O_NOFOLLOW", func(t *testing.T) {
		tmp := t.TempDir()
		real := filepath.Join(tmp, "real")
		link := filepath.Join(tmp, "link")
		if err := os.WriteFile(real, make([]byte, blankCheckBytes), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(real, link); err != nil {
			t.Fatal(err)
		}
		if _, err := formatVolumeFile(context.Background(), link, blankCheckBytes, wantUUID, "tok-4", nil); err == nil {
			t.Fatal("expected O_NOFOLLOW error on symlink")
		}
	})

	t.Run("zero-byte or short read is rejected rather than treated as blank", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "empty")
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := formatVolumeFile(context.Background(), p, blankCheckBytes, wantUUID, "tok-5", nil); err == nil {
			t.Fatal("expected short-read error on zero-byte file")
		}
	})

	t.Run("backup GPT signature in final 64 KiB is detected as non-blank", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "tail-gpt")
		total := uint64(blankCheckBytes + blankTailCheckBytes)
		buf := make([]byte, total)
		copy(buf[total-512:], []byte("EFI PART"))
		if err := os.WriteFile(p, buf, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := formatVolumeFile(context.Background(), p, total, wantUUID, "tok-6", func(context.Context, *os.File, string) error {
			t.Fatal("mkfs must never overwrite device with backup GPT tail signature")
			return nil
		})
		if !errors.Is(err, ErrUnexpectedSignature) {
			t.Fatalf("expected ErrUnexpectedSignature for tail backup GPT, got %v", err)
		}
	})
}

func TestPlaceAndUnlinkVolumePlaceholderAndCgroupCheck(t *testing.T) {
	tmp := t.TempDir()
	j := &Jail{
		cfg:    Config{Kind: KindRoot},
		Dir:    tmp,
		Cgroup: filepath.Join(tmp, "cg"),
	}
	if err := os.MkdirAll(j.Cgroup, 0o755); err != nil {
		t.Fatal(err)
	}
	vmmPath, err := j.PlaceVolumePlaceholder(0)
	if err != nil {
		t.Fatalf("PlaceVolumePlaceholder: %v", err)
	}
	st, err := os.Stat(vmmPath)
	if err != nil || st.Size() != VolumePlaceholderBytes {
		t.Fatalf("placeholder stat: err=%v size=%v", err, st)
	}
	if err := j.UnlinkVolumeDevice(0); err != nil {
		t.Fatalf("UnlinkVolumeDevice: %v", err)
	}
	if _, err := os.Stat(vmmPath); !os.IsNotExist(err) {
		t.Fatalf("expected placeholder removed, got err=%v", err)
	}
	// Cgroup check rejects non-empty cgroup.procs and passes once empty.
	if err := os.WriteFile(filepath.Join(j.Cgroup, "cgroup.procs"), []byte("12345\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := j.VerifyCgroupEmpty(); err == nil {
		t.Fatal("expected error for non-empty cgroup.procs")
	}
	if err := os.WriteFile(filepath.Join(j.Cgroup, "cgroup.procs"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := j.VerifyCgroupEmpty(); err != nil {
		t.Fatalf("expected empty cgroup to pass, got %v", err)
	}
}
