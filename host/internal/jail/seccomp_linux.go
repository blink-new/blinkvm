//go:build linux

package jail

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	ptraceSeize            = 0x4206
	ptraceInterrupt        = 0x4207
	ptraceSeccompGetFilter = 0x420c
)

// ThreadFilters reads the seccomp filters every thread of pid holds, newest first, by briefly stopping each thread
// under ptrace (root, CAP_SYS_ADMIN). The threads resume when it returns.
func ThreadFilters(pid int) (map[int][][]Instruction, error) {
	runtime.LockOSThread() // every ptrace request on a tracee must come from the thread that seized it
	defer runtime.UnlockOSThread()
	tasks, err := os.ReadDir(filepath.Join("/proc", strconv.Itoa(pid), "task"))
	if err != nil {
		return nil, err
	}
	out := map[int][][]Instruction{}
	for _, t := range tasks {
		tid, err := strconv.Atoi(t.Name())
		if err != nil {
			continue
		}
		comm, _ := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "task", t.Name(), "comm"))
		if KernelWorker(strings.TrimSpace(string(comm))) {
			continue
		}
		f, err := threadFilters(tid)
		if err != nil {
			st, _ := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "task", t.Name(), "stat"))
			return out, fmt.Errorf("thread %d (%s): %w; stat %s", tid, strings.TrimSpace(string(comm)), err, strings.TrimSpace(string(st)))
		}
		out[tid] = f
	}
	return out, nil
}

func ptrace(req, tid int, addr, data uintptr) (uintptr, error) {
	r, _, e := unix.Syscall6(unix.SYS_PTRACE, uintptr(req), uintptr(tid), addr, data, 0, 0)
	if e != 0 {
		return r, e
	}
	return r, nil
}

func threadFilters(tid int) ([][]Instruction, error) {
	if _, err := ptrace(ptraceSeize, tid, 0, 0); err != nil {
		return nil, fmt.Errorf("seize: %w", err)
	}
	defer func() { _, _ = ptrace(unix.PTRACE_DETACH, tid, 0, 0) }()
	if _, err := ptrace(ptraceInterrupt, tid, 0, 0); err != nil {
		return nil, fmt.Errorf("interrupt: %w", err)
	}
	var ws unix.WaitStatus
	stopped := false
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		n, err := unix.Wait4(tid, &ws, unix.WALL|unix.WNOHANG, nil)
		if err != nil {
			return nil, fmt.Errorf("wait: %w", err)
		}
		if n == tid {
			stopped = true
			break
		}
	}
	if !stopped {
		return nil, fmt.Errorf("thread did not stop within 2 s")
	}
	var filters [][]Instruction
	for i := 0; ; i++ {
		n, err := ptrace(ptraceSeccompGetFilter, tid, uintptr(i), 0)
		if errors.Is(err, unix.ENOENT) {
			return filters, nil
		}
		if errors.Is(err, unix.EINVAL) && i == 0 {
			return nil, nil // no filter at all
		}
		if err != nil {
			return nil, fmt.Errorf("filter %d: %w", i, err)
		}
		prog := make([]Instruction, n)
		if n > 0 {
			if _, err := ptrace(ptraceSeccompGetFilter, tid, uintptr(i), uintptr(unsafe.Pointer(&prog[0]))); err != nil {
				return nil, fmt.Errorf("filter %d: %w", i, err)
			}
		}
		filters = append(filters, prog)
	}
}

// KernelWorker reports whether a thread in a VMM's task list is a kernel worker the process owns (io_uring workers,
// KVM's huge-page recovery thread): it runs only kernel code and never returns to user space, so no seccomp filter
// applies to it and it cannot be stopped under ptrace.
func KernelWorker(comm string) bool {
	return strings.HasPrefix(comm, "iou-") || strings.HasPrefix(comm, "kvm-")
}
