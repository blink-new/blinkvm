//go:build !linux

package jail

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	MaxVolumeSlots         = 4
	VolumePlaceholderBytes = 4096
)

var (
	ErrUnexpectedSignature    = errors.New("unexpected filesystem or partition signature on volume")
	ErrDeviceIdentityMismatch = errors.New("block device identity verification failed")
)

type BoundVolumeDevice struct {
	Slot        int
	VolumeID    string
	HostDevName string
	HostDevPath string
	VMMPath     string
	Major       uint32
	Minor       uint32
	DiskSeq     uint64
	SizeBytes   uint64
}

type FormatResult struct {
	FSUUID           string
	AlreadyFormatted bool
}

func VolumeSlotName(slot int) (string, error) {
	if slot < 0 || slot >= MaxVolumeSlots {
		return "", fmt.Errorf("invalid volume slot %d (must be 0..%d)", slot, MaxVolumeSlots-1)
	}
	return "vol" + strconv.Itoa(slot), nil
}

func NormalizeVolumeSerial(s string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), "-", ""))
}

func WaitForEBSDevice(_ context.Context, _ string, _ time.Duration) (string, string, error) {
	return "", "", errors.New("EBS volume binding requires Linux")
}

func (j *Jail) PlaceVolumePlaceholder(_ int) (string, error) {
	return "", errors.New("volume placeholders require Linux")
}

func (j *Jail) UnlinkVolumeDevice(_ int) error {
	return errors.New("volume unlink requires Linux")
}

func (j *Jail) VerifyCgroupEmpty() error {
	return nil
}

func (j *Jail) BindVolumeDevice(_ int, _, _ string, _ uint64) (BoundVolumeDevice, error) {
	return BoundVolumeDevice{}, errors.New("EBS volume binding requires Linux")
}

func VerifyVMMBoundVolume(_ int, _ BoundVolumeDevice) error {
	return errors.New("VMM volume verification requires Linux")
}

func FormatVolumeIdempotent(_ context.Context, _, _, _, _ string, _ uint64) (FormatResult, error) {
	return FormatResult{}, errors.New("EBS volume formatting requires Linux")
}
