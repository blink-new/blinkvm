package main

import (
	"bufio"
	"errors"
	"log"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

// The container's first process (issue 1299). It starts the guest agent (`odr-sandboxd guest`), reaps every process
// left to it, and starts the guest again whenever it ends: a user's sweep (`kill -9` of every process under
// /home/user, a `pkill -f`) once ended the guest, which was the container's only process under docker's init, and the
// sandbox with it. As PID 1 of the container's namespace it cannot be killed from inside, and it handles (logs) the
// SIGTERM, SIGINT and SIGHUP a `pkill` sends it. The guest's environment (env vars and secrets, PUT /_env) lives only
// in memory: the guest gives each one to this process over its init socket, and a restarted guest gets the last one
// back from it, so a restart neither drops it nor writes it to disk.

const (
	initRestartMin = 100 * time.Millisecond
	initRestartMax = 2 * time.Second
	initStableFor  = 10 * time.Second
	// initFD is the guest's end of its init socket.
	initFD = 3
)

// initEnv is the guest's last environment, as the JSON line it sent.
type initEnv struct {
	mu   sync.Mutex
	line []byte
}

func (e *initEnv) set(line []byte) {
	e.mu.Lock()
	e.line = append([]byte(nil), line...)
	e.mu.Unlock()
}

func (e *initEnv) get() []byte {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.line
}

func runInit(args []string) {
	sigs := make(chan os.Signal, 8)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	go func() {
		for sig := range sigs {
			log.Printf("init: keeps running through %v", sig)
		}
	}()
	self, err := os.Executable()
	if err != nil {
		log.Fatalf("init: %v", err)
	}
	// The container's working directory is the guest's default; this process leaves it, as the guest does.
	dir, err := os.Getwd()
	if err != nil {
		dir = "/"
	}
	_ = os.Chdir("/")
	env := &initEnv{}
	start := func() (int, error) { return startGuest(self, args, dir, env) }
	guest, err := start()
	if err != nil {
		log.Fatalf("init: start the guest agent: %v", err)
	}
	since, pause := time.Now(), initRestartMin
	for {
		var ws syscall.WaitStatus
		pid, err := syscall.Wait4(-1, &ws, 0, nil)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if errors.Is(err, syscall.ECHILD) { // no child at all: the guest is to be started again
			pid = guest
		} else if err != nil {
			log.Printf("init: wait: %v", err)
			time.Sleep(initRestartMin)
			continue
		}
		if pid != guest {
			continue // an orphan the container left to its first process
		}
		if time.Since(since) >= initStableFor {
			pause = initRestartMin
			log.Printf("init: the guest agent (%d) ended; starting it again", guest)
		} else {
			log.Printf("init: the guest agent (%d) ended soon after it started; starting it again in %v", guest, pause)
			time.Sleep(pause)
			pause = min(pause*2, initRestartMax)
		}
		for {
			if guest, err = start(); err == nil {
				break
			}
			log.Printf("init: start the guest agent: %v (again in %v)", err, pause)
			time.Sleep(pause)
			pause = min(pause*2, initRestartMax)
		}
		since = time.Now()
	}
}

// startGuest starts `self args...` in dir, in a session of its own, with its init socket on fd 3: the guest reads the
// last environment from it (one JSON line, "null" for none) and writes each new one to it.
func startGuest(self string, args []string, dir string, env *initEnv) (int, error) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	ours, theirs := os.NewFile(uintptr(fds[0]), "init"), os.NewFile(uintptr(fds[1]), "guest-init")
	pid, err := syscall.ForkExec(self, append([]string{self}, args...), &syscall.ProcAttr{
		// Started in "/", never in the sandbox's directory (a sweep running in a loop could end it there, or the
		// directory may be gone): it is named instead.
		Dir:   "/",
		Env:   append(os.Environ(), "ODR_INIT_FD=3", "ODR_GUEST_DIR="+dir),
		Files: []uintptr{os.Stdin.Fd(), os.Stdout.Fd(), os.Stderr.Fd(), theirs.Fd()},
		Sys:   &syscall.SysProcAttr{Setsid: true},
	})
	_ = theirs.Close()
	if err != nil {
		_ = ours.Close()
		return 0, err
	}
	go func() {
		defer ours.Close()
		last := env.get()
		if last == nil {
			last = []byte("null")
		}
		if _, err := ours.Write(append(append([]byte(nil), last...), '\n')); err != nil {
			return
		}
		r := bufio.NewReaderSize(ours, 64<<10)
		for {
			line, err := r.ReadBytes('\n')
			if len(line) > 1 && line[len(line)-1] == '\n' {
				env.set(line[:len(line)-1])
			}
			if err != nil {
				return
			}
		}
	}()
	return pid, nil
}
