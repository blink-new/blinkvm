//go:build !linux

package host

import (
	"errors"
	"io"
)

func writeDiffTar(io.Writer, string, []string, []string) (int, error) {
	return 0, errors.New("snapshots need Linux")
}
