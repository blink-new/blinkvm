package main

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/blink-new/blinkvm/host/internal/protocol"
)

const (
	maxGuestVolumeSlots = 4

	ioctlBLKFLSBUF = 0x1261
	ioctlFIFREEZE  = 0xC0045877
	ioctlFITHAW    = 0xC0045878

	guestExt4SBOffset    = 1024
	guestExt4MagicOffset = 0x38
	guestExt4UUIDOffset  = 0x68
	guestExt4Magic       = 0xEF53
)

type volumeOps struct {
	sysBlockRoot string
	devRoot      string
	mount        func(source, target, fstype string, flags uintptr, data string) error
	unmount      func(target string, flags int) error
	syncfs       func(target string) error
	blkflsbuf    func(fd int) error
	fifreeze     func(target string) error
	fithaw       func(target string) error
	killHolders  func(target string)
	sizeTimeout  time.Duration
	sizePoll     time.Duration
}

func defaultVolumeOps() volumeOps {
	return volumeOps{
		sysBlockRoot: "/sys/block",
		devRoot:      "/dev",
		mount:        unix.Mount,
		unmount:      unix.Unmount,
		syncfs: func(target string) error {
			fd, err := unix.Open(target, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			if err != nil {
				return err
			}
			defer unix.Close(fd)
			return unix.Syncfs(fd)
		},
		blkflsbuf: func(fd int) error {
			_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), ioctlBLKFLSBUF, 0)
			if errno != 0 {
				return errno
			}
			return nil
		},
		fifreeze: func(target string) error {
			fd, err := unix.Open(target, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			if err != nil {
				return err
			}
			defer unix.Close(fd)
			_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), ioctlFIFREEZE, 0)
			if errno != 0 {
				return errno
			}
			return nil
		},
		fithaw: func(target string) error {
			fd, err := unix.Open(target, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			if err != nil {
				return err
			}
			defer unix.Close(fd)
			_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), ioctlFITHAW, 0)
			if errno != 0 {
				return errno
			}
			return nil
		},
		killHolders: killMountHolders,
		sizeTimeout: 5 * time.Second,
		sizePoll:    10 * time.Millisecond,
	}
}

// guestVolumeState serializes every lifecycle operation (mount, umount, FIFREEZE, FITHAW) on one volume slot so a
// timed-out or delayed freeze request can never race a subsequent thaw or execute after recovery.
type guestVolumeState struct {
	mu          sync.Mutex
	mountedPath string
	bindPaths   []string
	lastOpID    uint64
	frozen      bool
	frozenOpID  uint64
}

type volumeManager struct {
	ops   volumeOps
	slots [maxGuestVolumeSlots]guestVolumeState
}

func newVolumeManager(ops volumeOps) *volumeManager {
	if ops.sizeTimeout <= 0 {
		ops.sizeTimeout = 5 * time.Second
	}
	if ops.sizePoll <= 0 {
		ops.sizePoll = 10 * time.Millisecond
	}
	return &volumeManager{ops: ops}
}

func (a *agent) volumeMgr() *volumeManager {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.volumes == nil {
		a.volumes = newVolumeManager(defaultVolumeOps())
	}
	return a.volumes
}

func volumeSlotDevName(slot int) (string, error) {
	if slot < 0 || slot >= maxGuestVolumeSlots {
		return "", fmt.Errorf("invalid volume slot %d (must be 0..%d)", slot, maxGuestVolumeSlots-1)
	}
	return "vd" + string(rune('b'+slot)), nil
}

var reservedMountPrefixes = []string{
	"/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/run", "/sbin", "/sys", "/usr", "/opt/actions-runner",
}

func validateGuestMountPath(raw string) (string, error) {
	if raw == "" || !strings.HasPrefix(raw, "/") {
		return "", fmt.Errorf("mount path %q must be absolute", raw)
	}
	if strings.ContainsRune(raw, 0) {
		return "", fmt.Errorf("mount path %q contains NUL", raw)
	}
	clean := filepath.Clean(raw)
	if clean != raw || clean == "/" {
		return "", fmt.Errorf("mount path %q must be canonical and non-root", raw)
	}
	for _, p := range reservedMountPrefixes {
		if clean == p || strings.HasPrefix(clean, p+"/") {
			return "", fmt.Errorf("mount path %q targets reserved system path %s", raw, p)
		}
	}
	return clean, nil
}

func (vm *volumeManager) mountVolume(req protocol.Request) (protocol.Event, error) {
	devName, err := volumeSlotDevName(req.VolumeSlot)
	if err != nil {
		return protocol.Event{}, err
	}
	mountPath, err := validateGuestMountPath(req.MountPath)
	if err != nil {
		return protocol.Event{}, err
	}
	bindPaths := make([]string, 0, len(req.BindPaths))
	for _, bp := range req.BindPaths {
		clean, err := validateGuestMountPath(bp)
		if err != nil {
			return protocol.Event{}, err
		}
		if clean != mountPath {
			bindPaths = append(bindPaths, clean)
		}
	}
	wantUUID := strings.ToLower(strings.TrimSpace(req.ExpectedFSUUID))
	if wantUUID == "" {
		return protocol.Event{}, errors.New("mount-volume: expectedFsUuid is required")
	}
	if req.ExpectedSizeBytes == 0 || req.ExpectedSizeBytes%512 != 0 {
		return protocol.Event{}, fmt.Errorf("mount-volume: invalid expectedSizeBytes %d", req.ExpectedSizeBytes)
	}

	st := &vm.slots[req.VolumeSlot]
	st.mu.Lock()
	defer st.mu.Unlock()

	if st.mountedPath != "" {
		return protocol.Event{}, fmt.Errorf("mount-volume: slot %d already mounted at %s", req.VolumeSlot, st.mountedPath)
	}

	// 1. Poll /sys/block/vdX/size until virtio-blk propagates the updated capacity asynchronously.
	wantSectors := req.ExpectedSizeBytes / 512
	sizePath := filepath.Join(vm.ops.sysBlockRoot, devName, "size")
	deadline := time.Now().Add(vm.ops.sizeTimeout)
	for {
		raw, rerr := os.ReadFile(sizePath)
		if rerr == nil {
			if sectors, perr := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64); perr == nil && sectors == wantSectors {
				break
			}
		}
		if time.Now().After(deadline) {
			return protocol.Event{}, fmt.Errorf("mount-volume: %s did not reach expected size %d sectors (last err=%v)", devName, wantSectors, rerr)
		}
		time.Sleep(vm.ops.sizePoll)
	}

	// 2. Verify VIRTIO_BLK_F_FLUSH (write back cache mode) so guest fsync() actually flushes to EBS.
	wcPath := filepath.Join(vm.ops.sysBlockRoot, devName, "queue", "write_cache")
	wcRaw, err := os.ReadFile(wcPath)
	if err != nil {
		return protocol.Event{}, fmt.Errorf("mount-volume: read %s: %w", wcPath, err)
	}
	if !strings.Contains(strings.ToLower(string(wcRaw)), "write back") {
		return protocol.Event{}, fmt.Errorf("mount-volume: %s write_cache=%q (flush/writeback support required)", devName, strings.TrimSpace(string(wcRaw)))
	}

	// 3. Flush host/guest block buffers via BLKFLSBUF and verify ext4 magic + exact 16-byte s_uuid.
	devPath := filepath.Join(vm.ops.devRoot, devName)
	f, err := os.OpenFile(devPath, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return protocol.Event{}, fmt.Errorf("mount-volume: open %s: %w", devPath, err)
	}
	if vm.ops.blkflsbuf != nil {
		if err := vm.ops.blkflsbuf(int(f.Fd())); err != nil {
			_ = f.Close()
			return protocol.Event{}, fmt.Errorf("mount-volume: BLKFLSBUF %s: %w", devPath, err)
		}
	}
	sb := make([]byte, 1024)
	n, err := f.ReadAt(sb, guestExt4SBOffset)
	_ = f.Close()
	if err != nil || n < guestExt4UUIDOffset+16 {
		return protocol.Event{}, fmt.Errorf("mount-volume: read ext4 superblock %s: %w", devPath, err)
	}
	magic := binary.LittleEndian.Uint16(sb[guestExt4MagicOffset : guestExt4MagicOffset+2])
	if magic != guestExt4Magic {
		return protocol.Event{}, fmt.Errorf("mount-volume: %s ext4 magic=%#x, want %#x", devPath, magic, guestExt4Magic)
	}
	gotUUID := formatGuestUUID(sb[guestExt4UUIDOffset : guestExt4UUIDOffset+16])
	if !strings.EqualFold(gotUUID, wantUUID) {
		return protocol.Event{}, fmt.Errorf("mount-volume: %s ext4 uuid=%s, want %s", devPath, gotUUID, wantUUID)
	}

	// 4. Mount ext4 with MS_NOATIME and bind-mount any secondary mount paths.
	if err := os.MkdirAll(mountPath, 0o755); err != nil {
		return protocol.Event{}, fmt.Errorf("mount-volume: mkdir %s: %w", mountPath, err)
	}
	if err := vm.ops.mount(devPath, mountPath, "ext4", unix.MS_NOATIME, ""); err != nil {
		return protocol.Event{}, fmt.Errorf("mount-volume: mount %s -> %s: %w", devPath, mountPath, err)
	}
	mountedBinds := make([]string, 0, len(bindPaths))
	for _, bp := range bindPaths {
		if err := os.MkdirAll(bp, 0o755); err != nil {
			vm.rollbackMount(mountPath, mountedBinds)
			return protocol.Event{}, fmt.Errorf("mount-volume: mkdir bind %s: %w", bp, err)
		}
		if err := vm.ops.mount(mountPath, bp, "", unix.MS_BIND, ""); err != nil {
			vm.rollbackMount(mountPath, mountedBinds)
			return protocol.Event{}, fmt.Errorf("mount-volume: bind %s -> %s: %w", mountPath, bp, err)
		}
		mountedBinds = append(mountedBinds, bp)
	}
	st.mountedPath = mountPath
	st.bindPaths = mountedBinds
	st.frozen = false
	return protocol.Event{Kind: "volume-mounted", FSUUID: gotUUID}, nil
}

func (vm *volumeManager) rollbackMount(primary string, binds []string) {
	for i := len(binds) - 1; i >= 0; i-- {
		_ = vm.ops.unmount(binds[i], 0)
	}
	_ = vm.ops.unmount(primary, 0)
}

func (vm *volumeManager) umountVolume(req protocol.Request) (protocol.Event, error) {
	if req.VolumeSlot < 0 || req.VolumeSlot >= maxGuestVolumeSlots {
		return protocol.Event{}, fmt.Errorf("invalid volume slot %d", req.VolumeSlot)
	}
	st := &vm.slots[req.VolumeSlot]
	st.mu.Lock()
	defer st.mu.Unlock()

	if st.mountedPath == "" {
		return protocol.Event{Kind: "volume-unmounted"}, nil
	}
	// If frozen, thaw before unmounting so syncfs/umount does not block forever.
	if st.frozen && vm.ops.fithaw != nil {
		if err := vm.ops.fithaw(st.mountedPath); err != nil && !errors.Is(err, unix.EINVAL) {
			return protocol.Event{}, fmt.Errorf("umount-volume: thaw %s: %w", st.mountedPath, err)
		}
		st.frozen = false
	}
	if vm.ops.syncfs != nil {
		if err := vm.ops.syncfs(st.mountedPath); err != nil {
			return protocol.Event{}, fmt.Errorf("umount-volume: syncfs %s: %w", st.mountedPath, err)
		}
	}
	// Never use MNT_DETACH (lazy unmount is not quiescence): if EBUSY, kill guest user processes holding files under
	// the mountpoint and retry a clean unmount.
	unmountClean := func(target string) error {
		for attempt := 0; attempt < 5; attempt++ {
			err := vm.ops.unmount(target, 0)
			if err == nil || errors.Is(err, unix.EINVAL) {
				return nil
			}
			if !errors.Is(err, unix.EBUSY) {
				return err
			}
			if vm.ops.killHolders != nil {
				vm.ops.killHolders(target)
			}
			time.Sleep(50 * time.Millisecond)
		}
		return fmt.Errorf("umount %s still EBUSY after killing holders", target)
	}
	for i := len(st.bindPaths) - 1; i >= 0; i-- {
		if err := unmountClean(st.bindPaths[i]); err != nil {
			return protocol.Event{}, err
		}
	}
	if err := unmountClean(st.mountedPath); err != nil {
		return protocol.Event{}, err
	}
	st.mountedPath = ""
	st.bindPaths = nil
	st.frozen = false
	return protocol.Event{Kind: "volume-unmounted"}, nil
}

func (vm *volumeManager) freezeVolume(req protocol.Request) (protocol.Event, error) {
	if req.VolumeSlot < 0 || req.VolumeSlot >= maxGuestVolumeSlots {
		return protocol.Event{}, fmt.Errorf("invalid volume slot %d", req.VolumeSlot)
	}
	if req.FreezeOpID == 0 {
		return protocol.Event{}, errors.New("freeze-volume: freezeOpId must be > 0")
	}
	st := &vm.slots[req.VolumeSlot]
	st.mu.Lock()
	defer st.mu.Unlock()

	if req.FreezeOpID <= st.lastOpID {
		return protocol.Event{}, fmt.Errorf("freeze-volume: stale freezeOpId %d <= %d", req.FreezeOpID, st.lastOpID)
	}
	if st.mountedPath == "" {
		return protocol.Event{}, fmt.Errorf("freeze-volume: slot %d is not mounted", req.VolumeSlot)
	}
	st.lastOpID = req.FreezeOpID
	if err := vm.ops.fifreeze(st.mountedPath); err != nil {
		return protocol.Event{}, fmt.Errorf("freeze-volume: FIFREEZE %s: %w", st.mountedPath, err)
	}
	st.frozen = true
	st.frozenOpID = req.FreezeOpID
	return protocol.Event{Kind: "volume-frozen", FreezeOpID: req.FreezeOpID}, nil
}

func (vm *volumeManager) thawVolume(req protocol.Request) (protocol.Event, error) {
	if req.VolumeSlot < 0 || req.VolumeSlot >= maxGuestVolumeSlots {
		return protocol.Event{}, fmt.Errorf("invalid volume slot %d", req.VolumeSlot)
	}
	st := &vm.slots[req.VolumeSlot]
	// Acquiring st.mu guarantees any earlier FIFREEZE syscall on this slot has exited in the kernel before FITHAW runs
	// (preventing Linux fs/super.c's in-progress-freeze EINVAL race).
	st.mu.Lock()
	defer st.mu.Unlock()

	if req.FreezeOpID > 0 {
		if req.FreezeOpID < st.lastOpID {
			return protocol.Event{}, fmt.Errorf("thaw-volume: stale freezeOpId %d < %d", req.FreezeOpID, st.lastOpID)
		}
		if req.FreezeOpID > st.lastOpID {
			st.lastOpID = req.FreezeOpID
		}
	}
	if st.mountedPath == "" {
		return protocol.Event{}, fmt.Errorf("thaw-volume: slot %d is not mounted", req.VolumeSlot)
	}
	err := vm.ops.fithaw(st.mountedPath)
	if err != nil {
		// EINVAL is accepted ONLY because st.mu proves no FIFREEZE is in flight AND !st.frozen proves no active
		// freeze succeeded on this slot (e.g., an earlier timed-out freeze failed before freezing).
		if errors.Is(err, unix.EINVAL) && !st.frozen {
			return protocol.Event{Kind: "volume-thawed", Thawed: true, FreezeOpID: req.FreezeOpID}, nil
		}
		return protocol.Event{}, fmt.Errorf("thaw-volume: FITHAW %s: %w", st.mountedPath, err)
	}
	st.frozen = false
	return protocol.Event{Kind: "volume-thawed", Thawed: true, FreezeOpID: req.FreezeOpID}, nil
}

func formatGuestUUID(b []byte) string {
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// killMountHolders sends SIGKILL to guest user processes (never PID 1 or odr-guest itself) whose cwd or open fds
// reference target, so a subsequent clean unix.Unmount(target, 0) succeeds.
func killMountHolders(target string) {
	self := os.Getpid()
	prefix := target + "/"
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return
	}
	matches := func(p string) bool {
		return p == target || strings.HasPrefix(p, prefix)
	}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 1 || pid == self {
			continue
		}
		kill := false
		if cwd, err := os.Readlink(filepath.Join("/proc", e.Name(), "cwd")); err == nil && matches(cwd) {
			kill = true
		}
		if !kill {
			if fds, err := os.ReadDir(filepath.Join("/proc", e.Name(), "fd")); err == nil {
				for _, fd := range fds {
					if link, err := os.Readlink(filepath.Join("/proc", e.Name(), "fd", fd.Name())); err == nil && matches(link) {
						kill = true
						break
					}
				}
			}
		}
		if kill {
			_ = unix.Kill(pid, unix.SIGKILL)
		}
	}
}
