package main

import (
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// The data-plane agent's supervision (issue 1299). In a template's VM this agent is PID 1: the template's init starts
// blink-guest (the data-plane agent: files, processes, ports and terminals) as its child, then becomes this agent. A
// user's sweep (`kill -9` of every process under /home/user, a `pkill -f`) once ended blink-guest for good, and the
// sandbox then served exec only. This agent waits on it and starts it again, in the directory the init gave it.

// guestAgentPath is where a template's root file system has the data-plane agent (the host installs it there; tests
// change it).
var guestAgentPath = "/usr/local/bin/blink-guest"

const (
	// agentRestartMin and agentRestartMax bound the pause before a restart of an agent that ended soon after it
	// started; one that ran agentStableFor or longer is started again at once.
	agentRestartMin = 100 * time.Millisecond
	agentRestartMax = 2 * time.Second
	agentStableFor  = 10 * time.Second
	// agentFindFor is how long a first look waits for the init's agent to finish its exec.
	agentFindFor = 2 * time.Second
)

type agentSupervisor struct {
	// start starts the agent and returns its pid.
	start func() (int, error)
	// wait blocks until pid has ended (and reaps it when it is this process's child).
	wait  func(pid int)
	sleep func(time.Duration)
	now   func() time.Time
	logf  func(format string, args ...any)
}

// run supervises the agent for good: it waits on pid, the init's agent (0: none was found), and starts a new one
// whenever the one it waits on ends. It returns only after stop closes (tests).
func (s *agentSupervisor) run(pid int, stop <-chan struct{}) {
	pause := agentRestartMin
	for {
		select {
		case <-stop:
			return
		default:
		}
		if pid == 0 {
			p, err := s.start()
			if err != nil {
				s.logf("data-plane agent: start: %v (again in %v)", err, pause)
				s.sleep(pause)
				pause = min(pause*2, agentRestartMax)
				continue
			}
			pid = p
		}
		since := s.now()
		s.wait(pid)
		if s.now().Sub(since) >= agentStableFor {
			pause = agentRestartMin
			s.logf("data-plane agent %d ended; starting it again", pid)
		} else {
			s.logf("data-plane agent %d ended soon after it started; starting it again in %v", pid, pause)
			s.sleep(pause)
			pause = min(pause*2, agentRestartMax)
		}
		pid = 0
	}
}

// superviseGuestAgent starts the supervision of a template VM's data-plane agent, when this agent is the VM's PID 1
// and the root file system has the agent. It also keeps PID 1 through a SIGTERM, SIGINT or SIGHUP a user's
// `pkill -f` sends it: the signals are handled (and logged), never a way to end the VM's init. Handled rather than
// ignored, so the commands it starts get the default dispositions.
func superviseGuestAgent() {
	if os.Getpid() != 1 {
		return
	}
	sigs := make(chan os.Signal, 8)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	go func() {
		for sig := range sigs {
			logf("PID 1 keeps running through %v", sig)
		}
	}()
	if _, err := os.Stat(guestAgentPath); err != nil {
		return
	}
	dir, err := os.Getwd()
	if err != nil {
		dir = "/"
	}
	s := &agentSupervisor{
		start: func() (int, error) {
			return startGuestAgent(dir)
		},
		wait:  waitAgent,
		sleep: time.Sleep,
		now:   time.Now,
		logf:  logf,
	}
	go func() {
		// The init started the agent just before it became this agent (with bash, through a subshell, so not
		// necessarily as this process's child): give its exec a moment to show.
		pid := 0
		for end := time.Now().Add(agentFindFor); pid == 0 && time.Now().Before(end); {
			if pid = claimInitAgent(); pid == 0 {
				time.Sleep(50 * time.Millisecond)
			}
		}
		s.run(pid, nil)
	}()
}

// agentClaims maps each agent pid the supervisor waits on to its registration with the reaper: the command it started,
// or its claim on the init's agent. Registered, an agent that ends at once keeps its pid until waitAgent has seen it
// end, so the supervisor never waits on another process given that pid.
var agentClaims sync.Map

// startGuestAgent starts the data-plane agent in "/" with dir named as the sandbox's default directory
// (BLINK_GUEST_DIR), in a session of its own, with this agent's environment (the init's). Never in dir itself: it may
// be gone, and a sweep running in a loop could end the agent there before it leaves it.
func startGuestAgent(dir string) (int, error) {
	devnull, err := os.Open(os.DevNull)
	if err != nil {
		return 0, err
	}
	defer devnull.Close()
	out := os.Stderr
	if console != nil {
		out = console
	}
	cmd := exec.Command(guestAgentPath)
	cmd.Dir = "/"
	cmd.Env = append(os.Environ(), "BLINK_GUEST_DIR="+dir)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = devnull, out, out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := children.start(cmd); err != nil {
		return 0, err
	}
	agentClaims.Store(cmd.Process.Pid, cmd)
	return cmd.Process.Pid, nil
}

// claimInitAgent finds the init's data-plane agent and claims its pid from the reaper (0: none runs).
func claimInitAgent() int {
	pid, c := children.claim(func() int { return findAgent(guestAgentPath) })
	if pid > 0 {
		agentClaims.Store(pid, c)
	}
	return pid
}

// waitAgent blocks until process pid ends, then reaps it when it is this process's child and no command the agent
// waits on itself. An agent the supervisor started is waited on as its command; the init's agent, claimed, through a
// pidfd (it need not be this process's child: bash may start it through a subshell), then released.
func waitAgent(pid int) {
	if v, ok := agentClaims.LoadAndDelete(pid); ok {
		c := v.(*exec.Cmd)
		if c.Process != nil {
			_ = children.wait(c)
			return
		}
		waitEnded(pid)
		children.release(pid, c)
		return
	}
	waitEnded(pid)
	children.reapOne(pid)
}

// waitEnded blocks until process pid ends, through a pidfd, or by looking for it on a kernel without pidfds.
func waitEnded(pid int) {
	if fd, err := unix.PidfdOpen(pid, 0); err == nil {
		for {
			fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
			if _, err := unix.Poll(fds, -1); !errors.Is(err, unix.EINTR) {
				break
			}
		}
		_ = unix.Close(fd)
	} else if !errors.Is(err, unix.ESRCH) {
		// No pidfds (a kernel before 5.3): looked for until it is gone.
		for procAlive(pid) {
			time.Sleep(250 * time.Millisecond)
		}
	}
}

// procAlive reports whether pid runs (a zombie does not).
func procAlive(pid int) bool {
	_, state, ok := procStat(pid)
	return ok && state != 'Z'
}

// findAgent is a running (not zombie) process of the data-plane agent's executable at path, run as the agent (no
// arguments: never `blink-guest awake` or `blink-guest fanout`), or 0.
func findAgent(path string) int {
	want, err := os.Stat(path)
	if err != nil {
		return 0
	}
	real := path
	if p, err := filepath.EvalSymlinks(path); err == nil {
		real = p
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == os.Getpid() || !procAlive(pid) {
			continue
		}
		if !isAgentExe("/proc/"+e.Name()+"/exe", path, real, want) {
			continue
		}
		raw, err := os.ReadFile("/proc/" + e.Name() + "/cmdline")
		if err != nil || len(strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00")) != 1 {
			continue
		}
		return pid
	}
	return 0
}

// isAgentExe reports whether a process's executable link (its /proc/<pid>/exe) is the agent's: by the path it names
// (path, or real with symlinks resolved), else by the file itself (a stat through the link can report another device
// on an overlay file system, so the path decides first).
func isAgentExe(link, path, real string, want os.FileInfo) bool {
	if target, err := os.Readlink(link); err == nil {
		target = strings.TrimSuffix(target, " (deleted)")
		if target == path || target == real {
			return true
		}
	}
	exe, err := os.Stat(link)
	return err == nil && os.SameFile(exe, want)
}

// procStat reads a process's parent and state from /proc/<pid>/stat (its command name may hold spaces and parens).
func procStat(pid int) (ppid int, state byte, ok bool) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, 0, false
	}
	return parseStat(string(b))
}

func parseStat(s string) (ppid int, state byte, ok bool) {
	i := strings.LastIndexByte(s, ')')
	if i < 0 || i+4 > len(s) {
		return 0, 0, false
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 2 || len(f[0]) != 1 {
		return 0, 0, false
	}
	ppid, err := strconv.Atoi(f[1])
	if err != nil {
		return 0, 0, false
	}
	return ppid, f[0][0], true
}
