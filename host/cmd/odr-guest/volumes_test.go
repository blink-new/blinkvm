package main

import (
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blink-new/blinkvm/host/internal/protocol"
)

func setupFakeGuestDisk(t *testing.T, devName string, sizeBytes uint64, writeCache, uuidStr string) (sysBlock, devRoot string) {
	t.Helper()
	tmp := t.TempDir()
	sysBlock = filepath.Join(tmp, "sysblock")
	devRoot = filepath.Join(tmp, "dev")
	if err := os.MkdirAll(filepath.Join(sysBlock, devName, "queue"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(devRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sysBlock, devName, "size"), []byte(strconv.FormatUint(sizeBytes/512, 10)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sysBlock, devName, "queue", "write_cache"), []byte(writeCache+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	binary.LittleEndian.PutUint16(buf[guestExt4SBOffset+guestExt4MagicOffset:], guestExt4Magic)
	raw, err := hex.DecodeString(strings.ReplaceAll(uuidStr, "-", ""))
	if err != nil || len(raw) != 16 {
		t.Fatalf("bad uuid: %v", err)
	}
	copy(buf[guestExt4SBOffset+guestExt4UUIDOffset:], raw)
	if err := os.WriteFile(filepath.Join(devRoot, devName), buf, 0o600); err != nil {
		t.Fatal(err)
	}
	return sysBlock, devRoot
}

func TestGuestMountVolumeVerifiesWritebackUUIDSizeAndBindMounts(t *testing.T) {
	uuid := "12345678-1234-4123-8123-123456789abc"
	size := uint64(10 << 30)
	sysBlock, devRoot := setupFakeGuestDisk(t, "vdb", 4096, "write back", uuid)

	// Simulate async virtio-blk capacity update arriving after 30 ms.
	go func() {
		time.Sleep(30 * time.Millisecond)
		_ = os.WriteFile(filepath.Join(sysBlock, "vdb", "size"), []byte(strconv.FormatUint(size/512, 10)+"\n"), 0o644)
	}()

	var mounts []string
	flushed := false
	mountRoot := t.TempDir()
	primary := filepath.Join(mountRoot, "data")
	bind := filepath.Join(mountRoot, "mirror")

	vm := newVolumeManager(volumeOps{
		sysBlockRoot: sysBlock,
		devRoot:      devRoot,
		blkflsbuf: func(int) error {
			flushed = true
			return nil
		},
		mount: func(source, target, fstype string, flags uintptr, _ string) error {
			mounts = append(mounts, source+"->"+target+":"+fstype)
			return nil
		},
		unmount:     func(string, int) error { return nil },
		sizeTimeout: time.Second,
		sizePoll:    5 * time.Millisecond,
	})

	ev, err := vm.mountVolume(protocol.Request{
		Op:                "mount-volume",
		VolumeSlot:        0,
		MountPath:         primary,
		BindPaths:         []string{bind},
		ExpectedSizeBytes: size,
		ExpectedFSUUID:    uuid,
	})
	if err != nil {
		t.Fatalf("mountVolume: %v", err)
	}
	if ev.Kind != "volume-mounted" || ev.FSUUID != uuid || !flushed {
		t.Fatalf("unexpected mount event=%+v flushed=%v", ev, flushed)
	}
	if len(mounts) != 2 || !strings.HasSuffix(mounts[0], ":ext4") || !strings.Contains(mounts[1], bind) {
		t.Fatalf("unexpected mounts: %v", mounts)
	}
}

func TestGuestMountVolumeRejectsUnsafeCacheWrongUUIDAndReservedPath(t *testing.T) {
	uuid := "12345678-1234-4123-8123-123456789abc"
	size := uint64(1 << 30)
	mp := filepath.Join(t.TempDir(), "data")

	// Reject write through / unsafe cache.
	sysBlock, devRoot := setupFakeGuestDisk(t, "vdb", size, "write through", uuid)
	vm := newVolumeManager(volumeOps{
		sysBlockRoot: sysBlock,
		devRoot:      devRoot,
		mount:        func(string, string, string, uintptr, string) error { return nil },
		sizeTimeout:  100 * time.Millisecond,
	})
	if _, err := vm.mountVolume(protocol.Request{VolumeSlot: 0, MountPath: mp, ExpectedSizeBytes: size, ExpectedFSUUID: uuid}); err == nil || !strings.Contains(err.Error(), "write_cache") {
		t.Fatalf("expected write_cache rejection, got %v", err)
	}

	// Reject wrong UUID.
	sysBlock2, devRoot2 := setupFakeGuestDisk(t, "vdb", size, "write back", "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")
	vm2 := newVolumeManager(volumeOps{
		sysBlockRoot: sysBlock2,
		devRoot:      devRoot2,
		mount:        func(string, string, string, uintptr, string) error { return nil },
		sizeTimeout:  100 * time.Millisecond,
	})
	if _, err := vm2.mountVolume(protocol.Request{VolumeSlot: 0, MountPath: mp, ExpectedSizeBytes: size, ExpectedFSUUID: uuid}); err == nil || !strings.Contains(err.Error(), "uuid") {
		t.Fatalf("expected uuid rejection, got %v", err)
	}

	// Reject reserved system paths.
	if _, err := vm2.mountVolume(protocol.Request{VolumeSlot: 0, MountPath: "/etc/data", ExpectedSizeBytes: size, ExpectedFSUUID: uuid}); err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatalf("expected reserved path rejection, got %v", err)
	}
}

func TestGuestFreezeThawSerializationAndAmbiguousTimeout(t *testing.T) {
	uuid := "12345678-1234-4123-8123-123456789abc"
	size := uint64(1 << 30)
	sysBlock, devRoot := setupFakeGuestDisk(t, "vdb", size, "write back", uuid)
	mp := filepath.Join(t.TempDir(), "data")

	freezeEntered := make(chan struct{})
	releaseFreeze := make(chan struct{})
	var events []string
	var evMu sync.Mutex
	record := func(s string) {
		evMu.Lock()
		events = append(events, s)
		evMu.Unlock()
	}

	vm := newVolumeManager(volumeOps{
		sysBlockRoot: sysBlock,
		devRoot:      devRoot,
		mount:        func(string, string, string, uintptr, string) error { return nil },
		unmount:      func(string, int) error { return nil },
		fifreeze: func(string) error {
			record("freeze-start")
			close(freezeEntered)
			<-releaseFreeze
			record("freeze-end")
			return nil
		},
		fithaw: func(string) error {
			record("thaw")
			return nil
		},
		sizeTimeout: time.Second,
	})
	if _, err := vm.mountVolume(protocol.Request{VolumeSlot: 0, MountPath: mp, ExpectedSizeBytes: size, ExpectedFSUUID: uuid}); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if _, err := vm.freezeVolume(protocol.Request{VolumeSlot: 0, FreezeOpID: 1}); err != nil {
			t.Errorf("freeze: %v", err)
		}
	}()
	<-freezeEntered

	// Start thaw while freeze is still in-kernel: thaw MUST block on per-volume mutex until freeze exits.
	thawDone := make(chan error, 1)
	go func() {
		_, err := vm.thawVolume(protocol.Request{VolumeSlot: 0, FreezeOpID: 2})
		thawDone <- err
	}()
	select {
	case err := <-thawDone:
		t.Fatalf("thaw must wait for in-flight freeze mutex, returned early: %v", err)
	case <-time.After(40 * time.Millisecond):
	}

	close(releaseFreeze)
	wg.Wait()
	if err := <-thawDone; err != nil {
		t.Fatalf("thaw after freeze completed: %v", err)
	}
	evMu.Lock()
	got := strings.Join(events, ",")
	evMu.Unlock()
	if got != "freeze-start,freeze-end,thaw" {
		t.Fatalf("expected strictly serialized order, got %s", got)
	}

	// Stale freezeOpId must be rejected so a delayed late freeze cannot run after recovery.
	if _, err := vm.freezeVolume(protocol.Request{VolumeSlot: 0, FreezeOpID: 2}); err == nil || !strings.Contains(err.Error(), "stale") {
		t.Fatalf("expected stale freezeOpId rejection, got %v", err)
	}
}

func TestGuestUmountKillsHoldersAndNeverUsesLazyDetach(t *testing.T) {
	uuid := "12345678-1234-4123-8123-123456789abc"
	size := uint64(1 << 30)
	sysBlock, devRoot := setupFakeGuestDisk(t, "vdb", size, "write back", uuid)
	mp := filepath.Join(t.TempDir(), "data")

	tries := 0
	killed := false
	synced := false
	vm := newVolumeManager(volumeOps{
		sysBlockRoot: sysBlock,
		devRoot:      devRoot,
		mount:        func(string, string, string, uintptr, string) error { return nil },
		syncfs: func(string) error {
			synced = true
			return nil
		},
		unmount: func(_ string, flags int) error {
			if flags&unix.MNT_DETACH != 0 {
				t.Fatal("umount must never use lazy MNT_DETACH")
			}
			tries++
			if tries == 1 {
				return unix.EBUSY
			}
			return nil
		},
		killHolders: func(string) { killed = true },
		sizeTimeout: time.Second,
	})
	if _, err := vm.mountVolume(protocol.Request{VolumeSlot: 0, MountPath: mp, ExpectedSizeBytes: size, ExpectedFSUUID: uuid}); err != nil {
		t.Fatal(err)
	}
	ev, err := vm.umountVolume(protocol.Request{VolumeSlot: 0})
	if err != nil {
		t.Fatalf("umountVolume: %v", err)
	}
	if ev.Kind != "volume-unmounted" || !synced || !killed || tries != 2 {
		t.Fatalf("unexpected umount state: ev=%+v synced=%v killed=%v tries=%d", ev, synced, killed, tries)
	}
}
