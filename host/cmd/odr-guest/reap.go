package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// A template VM's PID 1 reaps every process that ends as its child. The kernel hands PID 1 each orphan: a process
// whose parent ended first, such as `setsid nohup cmd &` from a command that has returned, or a daemon's double fork.
// Unreaped, each stays a zombie for the VM's life: `kill -0` and `tail --pid` take it as running, so a close that waits
// for a process to end waits out its timeout, and the zombies pile up.
//
// PID 1 also waits on processes of its own (a command, a warm-up step, the runner) through exec.Cmd, which needs the
// exit status. A plain waitpid(-1) would take that status first, and the command would end with "no child processes"
// and no exit code. So every process this agent waits on itself is started through children, which marks it owned
// under a lock the reaper also holds: the reaper reaps only zombies that are not owned, and a process is owned from
// before its first instant as a zombie until its Wait has returned.

// children is the agent's register of the child processes it waits on itself.
var children = newReaper(os.Getpid(), "/proc")

type reaper struct {
	// mu is held across a start and its registration, across each check of the register before a reap, and across
	// each batch of the kernel's first ended children; never across a whole scan of /proc.
	mu sync.Mutex
	// owned maps each pid the agent waits on to its command: a command that ends releases its pid only while the pid
	// is still its own, never one a later command was given after the kernel reused it.
	owned map[int]*exec.Cmd
	// self is the process whose zombie children the scan looks for in procDir.
	self    int
	procDir string
}

// reapRetryMin and reapRetryMax bound the pause before another pass after one that could not read /proc.
const (
	reapRetryMin = time.Second
	reapRetryMax = 30 * time.Second
)

// reapBatch is how many children one hold of mu reaps before the starts waiting on it go first.
const reapBatch = 64

func newReaper(self int, procDir string) *reaper {
	return &reaper{owned: map[int]*exec.Cmd{}, self: self, procDir: procDir}
}

// start starts cmd as an owned child: its exit status stays for wait.
func (r *reaper) start(cmd *exec.Cmd) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := cmd.Start(); err != nil {
		return err
	}
	r.owned[cmd.Process.Pid] = cmd
	return nil
}

// wait is cmd.Wait for a command start started; the reaper may reap its pid again once it returns.
func (r *reaper) wait(cmd *exec.Cmd) error {
	pid := cmd.Process.Pid
	err := cmd.Wait()
	r.release(pid, cmd)
	return err
}

// release ends cmd's hold on pid. exec.Cmd.Wait reaps the process before it waits for the process's output to close
// (a background child may hold it open), so by now the kernel may have given pid to another process: a later owned
// command keeps its registration, and an orphan that ended under the stale one, hidden from the reaper until now and
// with no SIGCHLD to come, is reaped here.
func (r *reaper) release(pid int, cmd *exec.Cmd) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.owned[pid] != cmd {
		return
	}
	delete(r.owned, pid)
	wait4NoHang(pid)
}

// claim registers, under the lock, the pid find returns (0: none) for a process the agent did not start but waits on
// itself (the init's data-plane agent), so the reaper never takes it, and its pid never goes to another process,
// before the agent's release. It returns the pid and the registration release takes.
func (r *reaper) claim(find func() int) (int, *exec.Cmd) {
	r.mu.Lock()
	defer r.mu.Unlock()
	pid := find()
	if pid <= 0 {
		return 0, nil
	}
	c := &exec.Cmd{}
	r.owned[pid] = c
	return pid, c
}

// run is cmd.Run for an owned child.
func (r *reaper) run(cmd *exec.Cmd) error {
	if err := r.start(cmd); err != nil {
		return err
	}
	return r.wait(cmd)
}

// combinedOutput is cmd.CombinedOutput for an owned child.
func (r *reaper) combinedOutput(cmd *exec.Cmd) ([]byte, error) {
	if cmd.Stdout != nil || cmd.Stderr != nil {
		return nil, errors.New("exec: Stdout or Stderr already set")
	}
	var b bytes.Buffer
	cmd.Stdout, cmd.Stderr = &b, &b
	err := r.run(cmd)
	return b.Bytes(), err
}

// reapOne reaps pid when it is a child that has ended and is not owned (the supervisor's data-plane agent, started
// and released, once its pidfd reports it ended; a zombie the /proc scan found), and says whether it did.
func (r *reaper) reapOne(pid int) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.owned[pid] != nil {
		return false
	}
	return wait4NoHang(pid)
}

// reapOrphans reaps every zombie child that is not owned and returns how many it reaped, and false when /proc could
// not be read, so zombies may be left for a retry. The kernel names the first waitable child without reaping it
// (WNOWAIT); one not owned is reaped by its pid, and the next is asked for, in batches of reapBatch between which
// starts may take the lock. When the first is owned (its Wait is about to take it), the children behind it are found
// in /proc instead.
func (r *reaper) reapOrphans() (int, bool) {
	n := 0
	for {
		got, scan, more := r.reapFirst()
		n += got
		if scan {
			m, ok := r.reapFromProc()
			return n + m, ok
		}
		if !more {
			return n, true
		}
	}
}

// reapFirst reaps up to reapBatch of the kernel's first ended children under one hold of the lock. scan says the
// first is owned (or would not reap), more that the batch ran out with children maybe left.
func (r *reaper) reapFirst() (n int, scan, more bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for n < reapBatch {
		pid, err := firstZombie()
		if err != nil || pid <= 0 {
			return n, false, false
		}
		if r.owned[pid] != nil || !wait4NoHang(pid) {
			return n, true, false
		}
		n++
	}
	return n, false, true
}

// reapFromProc reaps each zombie whose parent is self, found in procDir, that is not owned. The directory is read
// without the lock; each zombie's reap checks the register under it (a zombie's pid cannot be reused until reaped,
// and a pid reused since by an owned command is registered before it can end).
func (r *reaper) reapFromProc() (int, bool) {
	entries, err := os.ReadDir(r.procDir)
	if err != nil {
		return 0, false
	}
	n := 0
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile(r.procDir + "/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		if ppid, state, ok := parseStat(string(b)); ok && state == 'Z' && ppid == r.self && r.reapOne(pid) {
			n++
		}
	}
	return n, true
}

// wait4NoHang reaps pid if it is a child that has ended, and says whether it did.
func wait4NoHang(pid int) bool {
	var ws unix.WaitStatus
	for {
		got, err := unix.Wait4(pid, &ws, unix.WNOHANG, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return err == nil && got == pid
	}
}

// waitidInfo is the head of the kernel's siginfo_t for SIGCHLD on 64-bit Linux (amd64 and arm64): si_pid sits after
// three ints and the union's alignment.
type waitidInfo struct {
	signo, errno, code int32
	_                  int32
	pid                int32
	_                  [108]byte
}

// firstZombie names a child that has ended without reaping it, or 0 when none has.
func firstZombie() (int, error) {
	for {
		var info waitidInfo
		_, _, e := unix.Syscall6(unix.SYS_WAITID, unix.P_ALL, 0, uintptr(unsafe.Pointer(&info)),
			unix.WEXITED|unix.WNOHANG|unix.WNOWAIT, 0, 0)
		switch e {
		case 0:
			return int(info.pid), nil
		case unix.EINTR:
			continue
		case unix.ECHILD:
			return 0, nil
		default:
			return 0, e
		}
	}
}

// startReaping reaps orphans on every SIGCHLD, for good, and reaps those already waiting once now. Only PID 1 (or a
// child subreaper, in tests) is handed orphans. SIGCHLD is handled, never ignored: an ignored SIGCHLD would have the
// kernel reap owned children too, and the commands this agent starts get the default disposition.
func (r *reaper) startReaping() {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGCHLD)
	go func() {
		retry := reapRetryMin
		for {
			if _, ok := r.reapOrphans(); ok {
				retry = reapRetryMin
				<-sig
				continue
			}
			// /proc could not be read (no file descriptors left, say): again on the next SIGCHLD, or after a pause
			// that grows, since the zombies left may send none.
			select {
			case <-sig:
			case <-time.After(retry):
				retry = min(retry*2, reapRetryMax)
			}
		}
	}()
}
