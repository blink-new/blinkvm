package main

import (
	"context"
	"log"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// watchMemoryPressure sends on the returned channel when the kernel reports memory pressure (PSI: tasks stalled on
// memory for 100 ms in a 1 s window), so warm sandboxes go local before the kernel would kill anything. A kernel
// without PSI sends nothing; the periodic check still runs.
func watchMemoryPressure(ctx context.Context) <-chan struct{} {
	ch := make(chan struct{}, 1)
	f, err := os.OpenFile("/proc/pressure/memory", os.O_RDWR, 0)
	if err != nil {
		log.Printf("memory pressure: no PSI (%v); relying on the periodic check", err)
		return ch
	}
	if _, err := f.Write([]byte("some 100000 1000000\x00")); err != nil {
		log.Printf("memory pressure: PSI trigger refused (%v); relying on the periodic check", err)
		f.Close()
		return ch
	}
	go func() {
		defer f.Close()
		fds := []unix.PollFd{{Fd: int32(f.Fd()), Events: unix.POLLPRI}}
		for ctx.Err() == nil {
			n, err := unix.Poll(fds, 1000)
			if err != nil && err != unix.EINTR {
				log.Printf("memory pressure: poll: %v", err)
				return
			}
			if n > 0 && fds[0].Revents&unix.POLLPRI != 0 {
				select {
				case ch <- struct{}{}:
				default:
				}
			}
		}
	}()
	return ch
}

// memTotalMiB is the host's memory (MemTotal), 0 when it cannot be read.
func memTotalMiB() int {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) >= 2 && f[0] == "MemTotal:" {
			kb, _ := strconv.Atoi(f[1])
			return kb / 1024
		}
	}
	return 0
}
