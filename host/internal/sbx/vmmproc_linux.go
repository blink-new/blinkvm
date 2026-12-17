package sbx

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

// killVMM kills pid through a process handle (pidfd): the handle is opened first, then the process's start time is
// checked, so a pid the kernel gave to another process after the check is never signalled.
func killVMM(pid int, start uint64) error {
	fd, err := unix.PidfdOpen(pid, 0)
	if errors.Is(err, unix.ESRCH) {
		return nil // already gone
	}
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if st, err := procStart(pid); err != nil || st != start {
		return fmt.Errorf("pid %d is another process now", pid)
	}
	return unix.PidfdSendSignal(fd, unix.SIGKILL, nil, 0)
}
