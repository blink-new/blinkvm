//go:build linux

package jail

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	// MaxVolumeSlots is the fixed number of virtio-blk volume slots (vol0..vol3 -> /dev/vdb../dev/vde).
	MaxVolumeSlots = 4
	// VolumePlaceholderBytes is the size of an unused 4 KiB sparse placeholder backing file.
	VolumePlaceholderBytes = 4096

	ioctlBLKGETSIZE64  = 0x80081272
	ioctlBLKGETDISKSEQ = 0x80081280

	ext4SuperblockOffset = 1024
	ext4MagicOffset      = 0x38
	ext4UUIDOffset       = 0x68
	ext4Magic            = 0xEF53
	blankCheckBytes      = 128 * 1024
	blankTailCheckBytes  = 64 * 1024
)

var (
	// ErrUnexpectedSignature indicates a block device has existing data or a non-matching filesystem and must be
	// quarantined rather than overwritten.
	ErrUnexpectedSignature = errors.New("unexpected filesystem or partition signature on volume")
	// ErrDeviceIdentityMismatch indicates serial, size, diskseq, or VMM fd verification failed.
	ErrDeviceIdentityMismatch = errors.New("block device identity verification failed")
)

// BoundVolumeDevice describes a verified EBS block device node bound into a VM jail's vols/vol<i>.
type BoundVolumeDevice struct {
	Slot        int
	VolumeID    string
	HostDevName string // e.g. "nvme2n1"
	HostDevPath string // e.g. "/dev/nvme2n1"
	VMMPath     string // e.g. "/vols/vol0" (or host path for KindRoot)
	Major       uint32
	Minor       uint32
	DiskSeq     uint64
	SizeBytes   uint64
}

// FormatResult is returned by FormatVolumeIdempotent.
type FormatResult struct {
	FSUUID           string
	AlreadyFormatted bool
}

// VolumeSlotName returns "vol0".."vol3" for slot 0..3.
func VolumeSlotName(slot int) (string, error) {
	if slot < 0 || slot >= MaxVolumeSlots {
		return "", fmt.Errorf("invalid volume slot %d (must be 0..%d)", slot, MaxVolumeSlots-1)
	}
	return "vol" + strconv.Itoa(slot), nil
}

// NormalizeVolumeSerial strips whitespace and hyphens so "vol-0abc" and "vol0abc" compare equal.
func NormalizeVolumeSerial(s string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), "-", ""))
}

// WaitForEBSDevice polls sysBlockRoot (default "/sys/block") for an NVMe EBS device whose device/serial matches
// volumeID. Iteration 0 runs immediately so Tier 1 / blank-pool hits resolve in < 1 ms.
func WaitForEBSDevice(ctx context.Context, volumeID string, pollInterval time.Duration) (devName string, devPath string, err error) {
	return waitForEBSDeviceIn(ctx, "/sys/block", "/dev", volumeID, pollInterval)
}

func waitForEBSDeviceIn(ctx context.Context, sysBlockRoot, devRoot, volumeID string, pollInterval time.Duration) (string, string, error) {
	want := NormalizeVolumeSerial(volumeID)
	if want == "" {
		return "", "", fmt.Errorf("empty volume ID")
	}
	if pollInterval <= 0 {
		pollInterval = 20 * time.Millisecond
	}
	for {
		if name, ok := findEBSDeviceBySerial(sysBlockRoot, want); ok {
			p := filepath.Join(devRoot, name)
			if _, err := os.Lstat(p); err == nil {
				return name, p, nil
			}
		}
		select {
		case <-ctx.Done():
			return "", "", fmt.Errorf("wait for EBS device %s: %w", volumeID, ctx.Err())
		case <-time.After(pollInterval):
		}
	}
}

func findEBSDeviceBySerial(sysBlockRoot, normalizedWant string) (string, bool) {
	entries, err := os.ReadDir(sysBlockRoot)
	if err != nil {
		return "", false
	}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, "nvme") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(sysBlockRoot, name, "device", "serial"))
		if err != nil {
			continue
		}
		if NormalizeVolumeSerial(string(raw)) == normalizedWant {
			return name, true
		}
	}
	return "", false
}

// openVolsDir opens j.Dir/vols descriptor-relatively with O_NOFOLLOW and verifies root ownership when ReadOnlyRoot is set.
func (j *Jail) openVolsDir() (int, error) {
	rootFD, err := unix.Open(j.Dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("open jail root %s: %w", j.Dir, err)
	}
	defer unix.Close(rootFD)
	if j.cfg.ReadOnlyRoot && j.cfg.Kind == KindNative {
		var rst unix.Stat_t
		if err := unix.Fstat(rootFD, &rst); err != nil {
			return -1, fmt.Errorf("fstat jail root: %w", err)
		}
		if rst.Uid != 0 || rst.Mode&0o022 != 0 || rst.Mode&0o200 != 0 {
			return -1, fmt.Errorf("jail root %s is not immutable root-owned 0555 (uid=%d mode=%#o)", j.Dir, rst.Uid, rst.Mode&0o777)
		}
	}
	volsFD, err := unix.Openat(rootFD, "vols", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if j.cfg.Kind == KindRoot {
			if mkErr := os.MkdirAll(filepath.Join(j.Dir, "vols"), 0o755); mkErr != nil {
				return -1, fmt.Errorf("mkdir vols: %w", mkErr)
			}
			volsFD, err = unix.Openat(rootFD, "vols", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		}
		if err != nil {
			return -1, fmt.Errorf("open jail vols dir: %w", err)
		}
	}
	if j.cfg.ReadOnlyRoot && j.cfg.Kind == KindNative {
		var vst unix.Stat_t
		if err := unix.Fstat(volsFD, &vst); err != nil {
			unix.Close(volsFD)
			return -1, fmt.Errorf("fstat jail vols: %w", err)
		}
		if vst.Uid != 0 || vst.Mode&0o222 != 0 {
			unix.Close(volsFD)
			return -1, fmt.Errorf("jail vols dir is not immutable root-owned 0555 (uid=%d mode=%#o)", vst.Uid, vst.Mode&0o777)
		}
	}
	return volsFD, nil
}

// PlaceVolumePlaceholder creates a 4 KiB sparse placeholder file at vols/vol<slot> (owned by vmUID:teamGID, mode 0600)
// for an unused persistent volume slot. Safe to call before LoadSnapshot or during golden boot.
func (j *Jail) PlaceVolumePlaceholder(slot int) (string, error) {
	name, err := VolumeSlotName(slot)
	if err != nil {
		return "", err
	}
	volsFD, err := j.openVolsDir()
	if err != nil {
		return "", err
	}
	defer unix.Close(volsFD)
	_ = unix.Unlinkat(volsFD, name, 0)
	fd, err := unix.Openat(volsFD, name, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return "", fmt.Errorf("create placeholder vols/%s: %w", name, err)
	}
	if err := unix.Ftruncate(fd, VolumePlaceholderBytes); err != nil {
		unix.Close(fd)
		_ = unix.Unlinkat(volsFD, name, 0)
		return "", fmt.Errorf("truncate placeholder vols/%s: %w", name, err)
	}
	if j.cfg.Kind == KindNative {
		if err := unix.Fchown(fd, j.UID, j.GID); err != nil {
			unix.Close(fd)
			_ = unix.Unlinkat(volsFD, name, 0)
			return "", fmt.Errorf("chown placeholder vols/%s: %w", name, err)
		}
	}
	if err := unix.Close(fd); err != nil {
		return "", err
	}
	return j.VMMPath("vols/" + name), nil
}

// UnlinkVolumeDevice removes vols/vol<slot> descriptor-relatively inside the jail's vols/ directory.
func (j *Jail) UnlinkVolumeDevice(slot int) error {
	name, err := VolumeSlotName(slot)
	if err != nil {
		return err
	}
	volsFD, err := j.openVolsDir()
	if err != nil {
		if errors.Is(err, unix.ENOENT) || os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer unix.Close(volsFD)
	if err := unix.Unlinkat(volsFD, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("unlink vols/%s: %w", name, err)
	}
	return nil
}

// VerifyCgroupEmpty confirms zero processes remain in j.Cgroup before volume locks or host EBS attachments are released.
func (j *Jail) VerifyCgroupEmpty() error {
	if j == nil || j.Cgroup == "" {
		return nil
	}
	raw, err := os.ReadFile(filepath.Join(j.Cgroup, "cgroup.procs"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("read cgroup.procs %s: %w", j.Cgroup, err)
	}
	if fields := strings.Fields(string(raw)); len(fields) > 0 {
		return fmt.Errorf("cgroup %s still has %d live process(es): %s", j.Cgroup, len(fields), strings.Join(fields, ","))
	}
	return nil
}

type blockIdentity struct {
	major     uint32
	minor     uint32
	rdev      uint64
	sizeBytes uint64
	diskSeq   uint64
	serial    string
}

func verifySysfsMatchesFD(sysBlockRoot, devName string, major, minor uint32, diskSeq uint64) (string, error) {
	wantDev := fmt.Sprintf("%d:%d", major, minor)
	rawDev, err := os.ReadFile(filepath.Join(sysBlockRoot, devName, "dev"))
	if err != nil {
		return "", fmt.Errorf("%w: read sysfs dev %s: %v", ErrDeviceIdentityMismatch, devName, err)
	}
	if gotDev := strings.TrimSpace(string(rawDev)); gotDev != wantDev {
		return "", fmt.Errorf("%w: sysfs %s/dev=%q does not match open fd %s", ErrDeviceIdentityMismatch, devName, gotDev, wantDev)
	}
	rawSeq, err := os.ReadFile(filepath.Join(sysBlockRoot, devName, "diskseq"))
	if err != nil {
		return "", fmt.Errorf("%w: read sysfs diskseq %s: %v", ErrDeviceIdentityMismatch, devName, err)
	}
	gotSeq, err := strconv.ParseUint(strings.TrimSpace(string(rawSeq)), 10, 64)
	if err != nil {
		return "", fmt.Errorf("%w: parse sysfs diskseq %s=%q: %v", ErrDeviceIdentityMismatch, devName, strings.TrimSpace(string(rawSeq)), err)
	}
	if gotSeq != diskSeq {
		return "", fmt.Errorf("%w: sysfs %s/diskseq=%d does not match open fd diskseq=%d", ErrDeviceIdentityMismatch, devName, gotSeq, diskSeq)
	}
	serialBytes, err := os.ReadFile(filepath.Join(sysBlockRoot, devName, "device", "serial"))
	if err != nil {
		return "", fmt.Errorf("read sysfs serial %s: %w", devName, err)
	}
	return NormalizeVolumeSerial(string(serialBytes)), nil
}

func readBlockIdentityFD(fd int, sysBlockRoot, devName string) (blockIdentity, error) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return blockIdentity{}, fmt.Errorf("fstat %s: %w", devName, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFBLK {
		return blockIdentity{}, fmt.Errorf("%w: %s is not a block device", ErrDeviceIdentityMismatch, devName)
	}
	var sizeBytes uint64
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), ioctlBLKGETSIZE64, uintptr(unsafe.Pointer(&sizeBytes))); errno != 0 {
		return blockIdentity{}, fmt.Errorf("BLKGETSIZE64 %s: %w", devName, errno)
	}
	var diskSeq uint64
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), ioctlBLKGETDISKSEQ, uintptr(unsafe.Pointer(&diskSeq))); errno != 0 {
		return blockIdentity{}, fmt.Errorf("BLKGETDISKSEQ %s: %w", devName, errno)
	}
	major := unix.Major(st.Rdev)
	minor := unix.Minor(st.Rdev)
	serial, err := verifySysfsMatchesFD(sysBlockRoot, devName, major, minor, diskSeq)
	if err != nil {
		return blockIdentity{}, err
	}
	return blockIdentity{
		major:     major,
		minor:     minor,
		rdev:      st.Rdev,
		sizeBytes: sizeBytes,
		diskSeq:   diskSeq,
		serial:    serial,
	}, nil
}

func readBlockIdentity(devRoot, sysBlockRoot, devName string) (blockIdentity, error) {
	if devName == "" || strings.Contains(devName, "/") || devName == "." || devName == ".." {
		return blockIdentity{}, fmt.Errorf("%w: invalid device name %q", ErrDeviceIdentityMismatch, devName)
	}
	devDirFD, err := unix.Open(devRoot, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return blockIdentity{}, fmt.Errorf("open %s: %w", devRoot, err)
	}
	defer unix.Close(devDirFD)

	fd, err := unix.Openat(devDirFD, devName, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return blockIdentity{}, fmt.Errorf("openat %s/%s: %w", devRoot, devName, err)
	}
	defer unix.Close(fd)
	return readBlockIdentityFD(fd, sysBlockRoot, devName)
}

// BindVolumeDevice verifies the host block device's serial, BLKGETSIZE64, and BLKGETDISKSEQ via descriptor-relative
// O_NOFOLLOW, creates vols/vol<slot> (S_IFBLK|0600, owned vmUID:teamGID) inside the immutable vols/ directory, and
// re-verifies identity immediately after mknod to guard against kernel minor reuse.
func (j *Jail) BindVolumeDevice(slot int, hostDevName, expectedVolumeID string, expectedSizeBytes uint64) (BoundVolumeDevice, error) {
	return j.bindVolumeDeviceIn(slot, "/dev", "/sys/block", hostDevName, expectedVolumeID, expectedSizeBytes)
}

func (j *Jail) bindVolumeDeviceIn(slot int, devRoot, sysBlockRoot, hostDevName, expectedVolumeID string, expectedSizeBytes uint64) (BoundVolumeDevice, error) {
	slotName, err := VolumeSlotName(slot)
	if err != nil {
		return BoundVolumeDevice{}, err
	}
	wantSerial := NormalizeVolumeSerial(expectedVolumeID)
	if wantSerial == "" {
		return BoundVolumeDevice{}, fmt.Errorf("%w: empty expected volume ID", ErrDeviceIdentityMismatch)
	}
	before, err := readBlockIdentity(devRoot, sysBlockRoot, hostDevName)
	if err != nil {
		return BoundVolumeDevice{}, err
	}
	if before.serial != wantSerial {
		return BoundVolumeDevice{}, fmt.Errorf("%w: device %s serial=%s want=%s", ErrDeviceIdentityMismatch, hostDevName, before.serial, wantSerial)
	}
	if expectedSizeBytes > 0 && before.sizeBytes != expectedSizeBytes {
		return BoundVolumeDevice{}, fmt.Errorf("%w: device %s size=%d want=%d", ErrDeviceIdentityMismatch, hostDevName, before.sizeBytes, expectedSizeBytes)
	}

	volsFD, err := j.openVolsDir()
	if err != nil {
		return BoundVolumeDevice{}, err
	}
	defer unix.Close(volsFD)

	_ = unix.Unlinkat(volsFD, slotName, 0)
	if err := unix.Mknodat(volsFD, slotName, unix.S_IFBLK|0o600, int(before.rdev)); err != nil {
		return BoundVolumeDevice{}, fmt.Errorf("mknodat vols/%s: %w", slotName, err)
	}
	if j.cfg.Kind == KindNative {
		if err := unix.Fchownat(volsFD, slotName, j.UID, j.GID, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			_ = unix.Unlinkat(volsFD, slotName, 0)
			return BoundVolumeDevice{}, fmt.Errorf("fchownat vols/%s: %w", slotName, err)
		}
	}

	// Re-verify immediately after mknod that the host device did not swap/recycle its minor number mid-bind.
	after, err := readBlockIdentity(devRoot, sysBlockRoot, hostDevName)
	if err != nil || after.serial != wantSerial || after.rdev != before.rdev || after.diskSeq != before.diskSeq || after.sizeBytes != before.sizeBytes {
		_ = unix.Unlinkat(volsFD, slotName, 0)
		return BoundVolumeDevice{}, fmt.Errorf("%w: device %s changed during mknod (before=%+v after=%+v err=%v)", ErrDeviceIdentityMismatch, hostDevName, before, after, err)
	}
	return BoundVolumeDevice{
		Slot:        slot,
		VolumeID:    expectedVolumeID,
		HostDevName: hostDevName,
		HostDevPath: filepath.Join(devRoot, hostDevName),
		VMMPath:     j.VMMPath("vols/" + slotName),
		Major:       after.major,
		Minor:       after.minor,
		DiskSeq:     after.diskSeq,
		SizeBytes:   after.sizeBytes,
	}, nil
}

// VerifyVMMBoundVolume verifies AFTER LoadSnapshot / PATCH /drives/vol<i> (and BEFORE resuming vCPUs) that:
//  1. The VMM process (vmmPid) holds an open file descriptor pointing to the exact bound block device (major, minor).
//  2. The host block device's serial, size, rdev, and kernel BLKGETDISKSEQ still match bound.
func VerifyVMMBoundVolume(vmmPid int, bound BoundVolumeDevice) error {
	return verifyVMMBoundVolumeIn("/proc", "/dev", "/sys/block", vmmPid, bound)
}

func verifyVMMBoundVolumeIn(procRoot, devRoot, sysBlockRoot string, vmmPid int, bound BoundVolumeDevice) error {
	if vmmPid <= 0 {
		return fmt.Errorf("%w: invalid VMM pid %d", ErrDeviceIdentityMismatch, vmmPid)
	}
	fdDir := filepath.Join(procRoot, strconv.Itoa(vmmPid), "fd")
	entries, err := os.ReadDir(fdDir)
	if err != nil {
		return fmt.Errorf("read %s: %w", fdDir, err)
	}
	wantRdev := unix.Mkdev(bound.Major, bound.Minor)
	found := false
	for _, e := range entries {
		var st unix.Stat_t
		// Stat follows the procfs magic symlink directly to the open kernel file inode.
		if err := unix.Stat(filepath.Join(fdDir, e.Name()), &st); err != nil {
			continue
		}
		if st.Mode&unix.S_IFMT == unix.S_IFBLK && st.Rdev == wantRdev {
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("%w: VMM pid %d has no open block fd for %s (%d:%d)", ErrDeviceIdentityMismatch, vmmPid, bound.VolumeID, bound.Major, bound.Minor)
	}
	cur, err := readBlockIdentity(devRoot, sysBlockRoot, bound.HostDevName)
	if err != nil {
		return err
	}
	if cur.serial != NormalizeVolumeSerial(bound.VolumeID) || cur.rdev != wantRdev || cur.diskSeq != bound.DiskSeq || cur.sizeBytes != bound.SizeBytes {
		return fmt.Errorf("%w: device %s identity drifted before vCPU resume (want diskseq=%d rdev=%d:%d; got diskseq=%d rdev=%d:%d)",
			ErrDeviceIdentityMismatch, bound.HostDevName, bound.DiskSeq, bound.Major, bound.Minor, cur.diskSeq, cur.major, cur.minor)
	}
	return nil
}

// ParseExt4Superblock checks an ext4 superblock buffer (at least 1024 bytes starting at offset 1024 of the device) and
// returns its canonical UUID string and ok=true when the ext4 magic 0xEF53 is present.
func ParseExt4Superblock(sb []byte) (uuid string, ok bool) {
	if len(sb) < ext4UUIDOffset+16 {
		return "", false
	}
	magic := binary.LittleEndian.Uint16(sb[ext4MagicOffset : ext4MagicOffset+2])
	if magic != ext4Magic {
		return "", false
	}
	u := sb[ext4UUIDOffset : ext4UUIDOffset+16]
	return formatUUID(u), true
}

func formatUUID(b []byte) string {
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// InspectVolumeHeader classifies a block device (or regular file in tests) by reading the full first 128 KiB and
// (when sizeBytes >= 256 KiB) the final 64 KiB (to catch backup GPT / trailing signatures). Short reads are ALWAYS
// rejected as errors so a failed or zero-byte read is never mistaken for a blank disk.
func InspectVolumeHeader(r io.ReaderAt, sizeBytes uint64) (blank bool, ext4UUID string, err error) {
	headLen := int64(blankCheckBytes)
	if sizeBytes > 0 && int64(sizeBytes) < headLen {
		headLen = int64(sizeBytes)
	}
	if headLen < ext4SuperblockOffset+ext4UUIDOffset+16 {
		return false, "", fmt.Errorf("volume size %d is too small to inspect", sizeBytes)
	}
	buf := make([]byte, headLen)
	if _, err := io.ReadFull(io.NewSectionReader(r, 0, headLen), buf); err != nil {
		return false, "", fmt.Errorf("short head read (%d bytes): %w", headLen, err)
	}
	if u, ok := ParseExt4Superblock(buf[ext4SuperblockOffset:]); ok {
		return false, u, nil
	}
	if !bytes.Equal(buf, make([]byte, len(buf))) {
		return false, "", nil
	}
	if sizeBytes >= uint64(blankCheckBytes+blankTailCheckBytes) {
		tail := make([]byte, blankTailCheckBytes)
		off := int64(sizeBytes) - int64(blankTailCheckBytes)
		if _, err := io.ReadFull(io.NewSectionReader(r, off, int64(blankTailCheckBytes)), tail); err != nil {
			return false, "", fmt.Errorf("short tail read at offset %d: %w", off, err)
		}
		if !bytes.Equal(tail, make([]byte, len(tail))) {
			return false, "", nil
		}
	}
	return true, "", nil
}

// FormatVolumeIdempotent runs authoritative, idempotent host-side ext4 formatting on an EBS block device:
//  1. Verifies device serial and BLKGETSIZE64 via O_NOFOLLOW.
//  2. Inspects existing device headers:
//     - If already ext4 with s_uuid == expectedFSUUID: returns AlreadyFormatted=true without running mkfs.ext4.
//     - If any other filesystem or non-zero signature is present: returns ErrUnexpectedSignature (caller quarantines).
//     - If blank AND formatToken != "": runs mkfs.ext4 -q -F -E lazy_itable_init=1,lazy_journal_init=0 -U <expectedFSUUID>,
//     fsyncs the block device, and reads back s_uuid to confirm an exact match.
func FormatVolumeIdempotent(
	ctx context.Context,
	hostDevName, expectedVolumeID, expectedFSUUID, formatToken string,
	expectedSizeBytes uint64,
) (FormatResult, error) {
	return formatVolumeIdempotentWith(ctx, "/dev", "/sys/block", hostDevName, expectedVolumeID, expectedFSUUID, formatToken, expectedSizeBytes, runMkfsExt4)
}

func runMkfsExt4(ctx context.Context, pinned *os.File, uuid string) error {
	// Pass the already-pinned O_NOFOLLOW file descriptor as fd 3 (/proc/self/fd/3) so mkfs.ext4 writes exclusively to
	// the exact inspected block-device inode without ever reopening the pathname.
	cmd := exec.CommandContext(ctx, "mkfs.ext4", "-q", "-F", "-E", "lazy_itable_init=1,lazy_journal_init=0", "-U", uuid, "/proc/self/fd/3")
	cmd.ExtraFiles = []*os.File{pinned}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("mkfs.ext4 %s: %w: %s", pinned.Name(), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func formatVolumeIdempotentWith(
	ctx context.Context,
	devRoot, sysBlockRoot, hostDevName, expectedVolumeID, expectedFSUUID, formatToken string,
	expectedSizeBytes uint64,
	mkfs func(ctx context.Context, pinned *os.File, uuid string) error,
) (FormatResult, error) {
	wantUUID := strings.ToLower(strings.TrimSpace(expectedFSUUID))
	if wantUUID == "" {
		return FormatResult{}, errors.New("expectedFSUUID is required")
	}
	if hostDevName == "" || strings.Contains(hostDevName, "/") || hostDevName == "." || hostDevName == ".." {
		return FormatResult{}, fmt.Errorf("%w: invalid device name %q", ErrDeviceIdentityMismatch, hostDevName)
	}
	wantSerial := NormalizeVolumeSerial(expectedVolumeID)
	if wantSerial == "" {
		return FormatResult{}, fmt.Errorf("%w: empty expected volume ID", ErrDeviceIdentityMismatch)
	}

	// Open ONE pinned O_NOFOLLOW read-write descriptor descriptor-relatively under devRoot, and verify S_IFBLK,
	// BLKGETSIZE64, BLKGETDISKSEQ, and sysfs serial directly on THAT EXACT descriptor before inspecting or running
	// mkfs.ext4 (/proc/self/fd/3), fsync, and readback.
	devDirFD, err := unix.Open(devRoot, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return FormatResult{}, fmt.Errorf("open %s: %w", devRoot, err)
	}
	rawFD, err := unix.Openat(devDirFD, hostDevName, unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	_ = unix.Close(devDirFD)
	if err != nil {
		return FormatResult{}, fmt.Errorf("open pinned %s/%s: %w", devRoot, hostDevName, err)
	}
	devPath := filepath.Join(devRoot, hostDevName)
	pinned := os.NewFile(uintptr(rawFD), devPath)
	defer pinned.Close()

	id, err := readBlockIdentityFD(rawFD, sysBlockRoot, hostDevName)
	if err != nil {
		return FormatResult{}, err
	}
	if id.serial != wantSerial {
		return FormatResult{}, fmt.Errorf("%w: device %s serial=%s want=%s", ErrDeviceIdentityMismatch, hostDevName, id.serial, wantSerial)
	}
	if expectedSizeBytes > 0 && id.sizeBytes != expectedSizeBytes {
		return FormatResult{}, fmt.Errorf("%w: device %s size=%d want=%d", ErrDeviceIdentityMismatch, hostDevName, id.sizeBytes, expectedSizeBytes)
	}

	res, err := formatPinnedVolumeFile(ctx, pinned, id.sizeBytes, wantUUID, formatToken, mkfs)
	if err != nil {
		return FormatResult{}, err
	}
	// Confirm both the pinned descriptor and the live device path still carry the identical serial, size, rdev, and diskSeq.
	afterFD, err := readBlockIdentityFD(rawFD, sysBlockRoot, hostDevName)
	if err != nil || afterFD.serial != wantSerial || afterFD.diskSeq != id.diskSeq || afterFD.rdev != id.rdev || afterFD.sizeBytes != id.sizeBytes {
		return FormatResult{}, fmt.Errorf("%w: pinned device %s changed during format", ErrDeviceIdentityMismatch, hostDevName)
	}
	afterPath, err := readBlockIdentity(devRoot, sysBlockRoot, hostDevName)
	if err != nil || afterPath.serial != wantSerial || afterPath.diskSeq != id.diskSeq || afterPath.rdev != id.rdev {
		return FormatResult{}, fmt.Errorf("%w: device path %s changed during format", ErrDeviceIdentityMismatch, hostDevName)
	}
	return res, nil
}

func formatVolumeFile(
	ctx context.Context,
	devPath string,
	sizeBytes uint64,
	wantUUID, formatToken string,
	mkfs func(ctx context.Context, pinned *os.File, uuid string) error,
) (FormatResult, error) {
	rawFD, err := unix.Open(devPath, unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return FormatResult{}, fmt.Errorf("open %s: %w", devPath, err)
	}
	f := os.NewFile(uintptr(rawFD), devPath)
	defer f.Close()
	return formatPinnedVolumeFile(ctx, f, sizeBytes, wantUUID, formatToken, mkfs)
}

func formatPinnedVolumeFile(
	ctx context.Context,
	f *os.File,
	sizeBytes uint64,
	wantUUID, formatToken string,
	mkfs func(ctx context.Context, pinned *os.File, uuid string) error,
) (FormatResult, error) {
	devPath := f.Name()
	if sizeBytes == 0 {
		if st, serr := f.Stat(); serr == nil {
			sizeBytes = uint64(st.Size())
		}
	}
	blank, gotUUID, inspectErr := InspectVolumeHeader(f, sizeBytes)
	if inspectErr != nil {
		return FormatResult{}, fmt.Errorf("inspect %s: %w", devPath, inspectErr)
	}
	if gotUUID != "" {
		if strings.EqualFold(gotUUID, wantUUID) {
			// Ensure durability even on an idempotent retry whose earlier attempt may have died before fsync.
			if serr := f.Sync(); serr != nil {
				return FormatResult{}, fmt.Errorf("fsync existing %s: %w", devPath, serr)
			}
			return FormatResult{FSUUID: wantUUID, AlreadyFormatted: true}, nil
		}
		return FormatResult{}, fmt.Errorf("%w: ext4 uuid=%s want=%s", ErrUnexpectedSignature, gotUUID, wantUUID)
	}
	if !blank {
		return FormatResult{}, fmt.Errorf("%w: non-zero bytes on %s without matching ext4 superblock", ErrUnexpectedSignature, devPath)
	}
	if strings.TrimSpace(formatToken) == "" {
		return FormatResult{}, errors.New("refusing to format blank volume without durable formatToken")
	}
	if err := mkfs(ctx, f, wantUUID); err != nil {
		return FormatResult{}, err
	}

	// Flush and verify directly through the SAME pinned file descriptor (no pathname reopen).
	if err := f.Sync(); err != nil {
		return FormatResult{}, fmt.Errorf("fsync %s: %w", devPath, err)
	}
	_, verifyUUID, verifyErr := InspectVolumeHeader(f, sizeBytes)
	if verifyErr != nil {
		return FormatResult{}, fmt.Errorf("read back superblock %s: %w", devPath, verifyErr)
	}
	if !strings.EqualFold(verifyUUID, wantUUID) {
		return FormatResult{}, fmt.Errorf("%w: post-mkfs uuid=%q want=%q", ErrUnexpectedSignature, verifyUUID, wantUUID)
	}
	return FormatResult{FSUUID: wantUUID, AlreadyFormatted: false}, nil
}
