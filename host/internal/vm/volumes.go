package vm

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/blink-new/blinkvm/host/internal/fc"
	"github.com/blink-new/blinkvm/host/internal/jail"
	"github.com/blink-new/blinkvm/host/internal/protocol"
)

const (
	// GoldenLayoutFile records the golden snapshot's drive/jail layout version inside Golden.Dir.
	GoldenLayoutFile = "golden-layout"
	// CheckpointVolumesFile commits authoritative volume metadata alongside a frozen checkpoint.
	CheckpointVolumesFile = "volumes.json"
	// GoldenLayoutVolumesV1 is a volume-capable golden snapshot with 4 Writeback placeholder drives (vol0..vol3) at
	// vols/vol0..vols/vol3 and vsock at run/v.sock so the jail root and vols/ remain root-owned mode 0555.
	GoldenLayoutVolumesV1 = "volumes-v1"
	// volumeVsockName is the vsock UDS path inside a volumes-v1 jail (inside VMM-writable run/).
	volumeVsockName = "run/v.sock"
)

// CheckpointVolumeMeta records one volume's authoritative binding committed with a frozen checkpoint.
type CheckpointVolumeMeta struct {
	VolumeID         string   `json:"volumeId"`
	Slot             int      `json:"slot"`
	MountPath        string   `json:"mountPath"`
	BindPaths        []string `json:"bindPaths,omitempty"`
	SizeGb           int      `json:"sizeGb"`
	FSUUID           string   `json:"fsUuid"`
	AvailabilityZone string   `json:"availabilityZone,omitempty"`
	Frozen           bool     `json:"frozen"`
	FrozenContentGen int64    `json:"frozenContentGen"`
	FreezeOpSeq      uint64   `json:"freezeOpSeq"`
	AttachmentGen    int64    `json:"attachmentGen"`
}

// VolumeBinding describes one EBS volume to bind into a VM slot before LoadSnapshot or while paused.
type VolumeBinding struct {
	Slot        int
	VolumeID    string
	HostDevName string // e.g. "nvme2n1"
	SizeBytes   uint64
}

// HasVolumeLayout reports whether dir contains a golden or checkpoint built with the volumes-v1 layout.
func HasVolumeLayout(dir string) bool {
	if dir == "" {
		return false
	}
	b, err := os.ReadFile(filepath.Join(dir, GoldenLayoutFile))
	return err == nil && strings.TrimSpace(string(b)) == GoldenLayoutVolumesV1
}

// WriteVolumeLayout marks dir as a volumes-v1 golden or checkpoint.
func WriteVolumeLayout(dir string) error {
	return os.WriteFile(filepath.Join(dir, GoldenLayoutFile), []byte(GoldenLayoutVolumesV1+"\n"), 0o644)
}

// prepareGoldenVolumeDrives creates 4 KiB sparse placeholder files at dir/vols/vol0..vol<slots-1> and returns the
// Firecracker ExtraDrive specs configured with explicit CacheType: "Writeback" (VIRTIO_BLK_F_FLUSH).
func prepareGoldenVolumeDrives(dir string, slots int) ([]fc.ExtraDrive, error) {
	if slots <= 0 {
		return nil, nil
	}
	if slots > jail.MaxVolumeSlots {
		return nil, fmt.Errorf("volume slots %d exceeds max %d", slots, jail.MaxVolumeSlots)
	}
	volsDir := filepath.Join(dir, "vols")
	if err := os.MkdirAll(volsDir, 0o755); err != nil {
		return nil, err
	}
	drives := make([]fc.ExtraDrive, 0, slots)
	for i := 0; i < slots; i++ {
		name := "vol" + strconv.Itoa(i)
		p := filepath.Join(volsDir, name)
		f, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			return nil, err
		}
		if err := f.Truncate(jail.VolumePlaceholderBytes); err != nil {
			_ = f.Close()
			return nil, err
		}
		if err := f.Close(); err != nil {
			return nil, err
		}
		drives = append(drives, fc.ExtraDrive{
			ID:         name,
			PathOnHost: "vols/" + name,
			ReadOnly:   false,
			CacheType:  "Writeback",
			IOEngine:   "Async",
		})
	}
	return drives, nil
}

// volumeRPC opens a short-lived vsock connection to odr-guest (independent of blink-guest so Pause/Destroy work even
// when Activate only connected blink-guest) and exchanges one Request/Event pair.
func (in *Instance) volumeRPC(ctx context.Context, req protocol.Request, wantKind string) (protocol.Event, error) {
	if in == nil || in.vsock == "" {
		return protocol.Event{}, fmt.Errorf("vm %s has no vsock path", req.Op)
	}
	c, r, err := waitDialGuest(ctx, in.vsock, in.exitedChan(), 3*time.Second, newDialGuestRetry())
	if err != nil {
		return protocol.Event{}, fmt.Errorf("dial odr-guest for %s: %w", req.Op, err)
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	} else {
		_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	}
	if err := json.NewEncoder(c).Encode(req); err != nil {
		return protocol.Event{}, fmt.Errorf("send %s: %w", req.Op, err)
	}
	line, err := readGuestLine(r)
	if err != nil {
		return protocol.Event{}, fmt.Errorf("read %s reply: %w", req.Op, err)
	}
	var ev protocol.Event
	if err := json.Unmarshal(line, &ev); err != nil {
		return protocol.Event{}, fmt.Errorf("decode %s reply: %w", req.Op, err)
	}
	if ev.Kind == "error" {
		return ev, fmt.Errorf("guest %s failed: %s", req.Op, ev.Detail)
	}
	if ev.Kind != wantKind {
		return ev, fmt.Errorf("guest %s returned unexpected event %q (want %q)", req.Op, ev.Kind, wantKind)
	}
	return ev, nil
}

// MountVolume asks odr-guest to verify capacity/writeback/UUID and mount the volume bound at slot.
func (in *Instance) MountVolume(ctx context.Context, slot int, mountPath string, bindPaths []string, expectedSizeBytes uint64, expectedFSUUID string) (protocol.Event, error) {
	return in.volumeRPC(ctx, protocol.Request{
		Op:                "mount-volume",
		VolumeSlot:        slot,
		MountPath:         mountPath,
		BindPaths:         bindPaths,
		ExpectedSizeBytes: expectedSizeBytes,
		ExpectedFSUUID:    expectedFSUUID,
	}, "volume-mounted")
}

// UmountVolume asks odr-guest to syncfs and cleanly unmount the volume at slot (never lazy detach).
func (in *Instance) UmountVolume(ctx context.Context, slot int) (protocol.Event, error) {
	return in.volumeRPC(ctx, protocol.Request{
		Op:         "umount-volume",
		VolumeSlot: slot,
	}, "volume-unmounted")
}

// FreezeVolume asks odr-guest to run serialized FIFREEZE on the mounted volume at slot.
func (in *Instance) FreezeVolume(ctx context.Context, slot int, freezeOpID uint64) (protocol.Event, error) {
	return in.volumeRPC(ctx, protocol.Request{
		Op:         "freeze-volume",
		VolumeSlot: slot,
		FreezeOpID: freezeOpID,
	}, "volume-frozen")
}

// ThawVolume asks odr-guest to run serialized FITHAW on the volume at slot (waiting for any in-flight FIFREEZE).
func (in *Instance) ThawVolume(ctx context.Context, slot int, freezeOpID uint64) (protocol.Event, error) {
	return in.volumeRPC(ctx, protocol.Request{
		Op:         "thaw-volume",
		VolumeSlot: slot,
		FreezeOpID: freezeOpID,
	}, "volume-thawed")
}

// BoundVolumes returns a shallow copy of the VM's verified bound volume devices.
func (in *Instance) BoundVolumes() map[int]jail.BoundVolumeDevice {
	if in == nil || len(in.boundVolumes) == 0 {
		return nil
	}
	out := make(map[int]jail.BoundVolumeDevice, len(in.boundVolumes))
	for k, v := range in.boundVolumes {
		out[k] = v
	}
	return out
}

// SetCheckpointVolumeMeta attaches the authoritative volume metadata that will be sealed inside CheckpointVolumesFile
// during the next jailed checkpoint.
func (in *Instance) SetCheckpointVolumeMeta(meta []CheckpointVolumeMeta) {
	if in == nil {
		return
	}
	in.checkpointVolumes = append([]CheckpointVolumeMeta(nil), meta...)
}

// VolumeGateErr returns the authoritative pre-slot-reuse volume teardown gate result recorded inside Destroy().
func (in *Instance) VolumeGateErr() error {
	if in == nil {
		return nil
	}
	return in.volumeGateErr
}
