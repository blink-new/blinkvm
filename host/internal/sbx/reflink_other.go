//go:build !linux

package sbx

import (
	"errors"
	"os"
)

func reflinkFile(dst, src *os.File) error { return errors.ErrUnsupported }
