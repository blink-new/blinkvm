//go:build !linux

package vm

import (
	"context"
	"errors"
)

func (in *Instance) prepareVolumesBeforeLoad(_ RestoreOptions, _ int) error {
	return errors.New("volumes require Linux")
}

func (in *Instance) VerifyVolumesBeforeResume(_ context.Context) error {
	return nil
}

func (in *Instance) RebindVolumesWhilePaused(_ context.Context, _ []VolumeBinding) error {
	return errors.New("volumes require Linux")
}

func (in *Instance) UnlinkAllVolumes() error {
	return nil
}
