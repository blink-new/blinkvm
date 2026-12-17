//go:build !linux

package host

import (
	"errors"
	"io"
)

// diskFS needs Linux; kept disks are read only on sandbox machines.
type diskFS struct{}

var errNeedsLinux = errors.New("kept disks need Linux")

func (diskFS) Lstat(string) (upperEntry, error)           { return upperEntry{}, errNeedsLinux }
func (diskFS) ReadDir(string) ([]string, error)           { return nil, errNeedsLinux }
func (diskFS) Getxattr(string, string) (string, bool)     { return "", false }
func (diskFS) Readlink(string) (string, error)            { return "", errNeedsLinux }
func (diskFS) Open(string) (io.ReadCloser, error)         { return nil, errNeedsLinux }
func (diskFS) Segments(string, int64) ([][2]int64, error) { return nil, errNeedsLinux }
func (diskFS) ReadAt(string, int64, int64) (io.ReadCloser, error) {
	return nil, errNeedsLinux
}
