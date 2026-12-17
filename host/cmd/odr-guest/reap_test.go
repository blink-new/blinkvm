package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The reaper's tests run in a copy of the test binary made a child subreaper, so it is handed orphans as PID 1 is,
// and its reaping never takes a child another test of this package waits on.
func TestReaper(t *testing.T) {
	if os.Getenv("ODR_REAPER_CHILD") == "1" {
		t.Skip("in the subreaper copy")
	}
	for _, name := range []string{"Orphans", "ExitCodes", "OwnedZombieFirst", "StaleRegistration", "Agent"} {
		t.Run(name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestReaperInSubreaper$", "-test.v")
			cmd.Env = append(os.Environ(), "ODR_REAPER_CHILD=1", "ODR_REAPER_CASE="+name)
			out, err := cmd.CombinedOutput()
			if err != nil || !strings.Contains(string(out), "--- PASS: TestReaperInSubreaper") {
				t.Fatalf("%s: %v\n%s", name, err, out)
			}
		})
	}
}

func TestReaperInSubreaper(t *testing.T) {
	if os.Getenv("ODR_REAPER_CHILD") != "1" {
		t.Skip("runs only as TestReaper's copy")
	}
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		t.Fatalf("subreaper: %v", err)
	}
	r := newReaper(os.Getpid(), "/proc")
	switch os.Getenv("ODR_REAPER_CASE") {
	case "Orphans":
		r.startReaping()
		reaperOrphans(t, r)
	case "ExitCodes":
		r.startReaping()
		reaperExitCodes(t, r)
	case "OwnedZombieFirst":
		reaperOwnedZombieFirst(t, r)
	case "StaleRegistration":
		reaperStaleRegistration(t, r)
	case "Agent":
		children.startReaping()
		reaperAgent(t)
	default:
		t.Fatalf("no case %q", os.Getenv("ODR_REAPER_CASE"))
	}
	waitNoZombies(t)
}

// Orphans of a command that has returned, set apart with setsid and nohup or not, are reaped once they end: none
// stays a zombie, and a wait for one (tail --pid's kill -0) ends when it does.
func reaperOrphans(t *testing.T, r *reaper) {
	out, err := r.combinedOutput(exec.Command("/bin/sh", "-c",
		`setsid nohup sleep 0.3 >/dev/null 2>&1 & echo $!; (sleep 0.3 &) ; sleep 0.3 & echo $!; exit 7`))
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 7 {
		t.Fatalf("the command's own exit: %v (%s)", err, out)
	}
	pids := strings.Fields(string(out))
	if len(pids) != 2 {
		t.Fatalf("pids: %q", out)
	}
	for _, p := range pids {
		pid, _ := strconv.Atoi(p)
		t0 := time.Now()
		for unix.Kill(pid, 0) == nil {
			if time.Since(t0) > 3*time.Second {
				ppid, state, _ := procStat(pid)
				t.Fatalf("orphan %d still there after 3 s (state %c, ppid %d)", pid, state, ppid)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
}

// Owned commands keep their exit codes and signals while orphans end and are reaped around them.
func reaperExitCodes(t *testing.T, r *reaper) {
	var wg sync.WaitGroup
	errs := make(chan error, 400)
	for i := range 400 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code := i % 256
			script := fmt.Sprintf(`(sleep 0.0%d &) ; exit %d`, i%10, code)
			if i%40 == 0 {
				script = `(sleep 0.01 &) ; kill -9 $$`
			}
			var err error
			switch i % 3 {
			case 0:
				_, err = r.combinedOutput(exec.Command("/bin/sh", "-c", script))
			case 1:
				err = r.run(exec.Command("/bin/sh", "-c", script))
			default:
				c := exec.Command("/bin/sh", "-c", script)
				if err = r.start(c); err == nil {
					err = r.wait(c)
				}
			}
			var ee *exec.ExitError
			switch {
			case i%40 == 0:
				if !errors.As(err, &ee) || ee.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
					errs <- fmt.Errorf("command %d: want SIGKILL, got %v", i, err)
				}
			case code == 0:
				if err != nil {
					errs <- fmt.Errorf("command %d: want exit 0, got %v", i, err)
				}
			default:
				if !errors.As(err, &ee) || ee.ExitCode() != code {
					errs <- fmt.Errorf("command %d: want exit %d, got %v", i, code, err)
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

// An owned child that has ended and is not yet waited on is never reaped, and the orphans behind it still are.
func reaperOwnedZombieFirst(t *testing.T, r *reaper) {
	owned := exec.Command("/bin/sh", "-c", "exit 3")
	if err := r.start(owned); err != nil {
		t.Fatal(err)
	}
	waitState(t, owned.Process.Pid, 'Z')
	out, err := r.combinedOutput(exec.Command("/bin/sh", "-c", `sleep 0.05 & echo $!`))
	if err != nil {
		t.Fatal(err)
	}
	orphan, _ := strconv.Atoi(strings.TrimSpace(string(out)))
	waitState(t, orphan, 'Z')
	if pid, _ := firstZombie(); pid != owned.Process.Pid {
		t.Logf("the kernel names %d first, not the owned %d: the fallback is not exercised", pid, owned.Process.Pid)
	}
	if n, ok := r.reapOrphans(); n != 1 || !ok {
		t.Fatalf("reaped %d, want the orphan alone", n)
	}
	if unix.Kill(orphan, 0) == nil {
		t.Fatalf("orphan %d not reaped", orphan)
	}
	if _, state, _ := procStat(owned.Process.Pid); state != 'Z' {
		t.Fatalf("the owned child was reaped: state %c", state)
	}
	var ee *exec.ExitError
	if err := r.wait(owned); !errors.As(err, &ee) || ee.ExitCode() != 3 {
		t.Fatalf("owned exit: %v", err)
	}
}

// A command that ends after the kernel gave its pid to another process (exec.Cmd.Wait reaps the process, then waits
// for its output to close) releases only its own registration: a later owned command's stays, and an orphan that
// ended under the stale one, which no SIGCHLD will report again, is reaped by the release.
func reaperStaleRegistration(t *testing.T, r *reaper) {
	out, err := r.combinedOutput(exec.Command("/bin/sh", "-c", `sleep 0.05 & echo $!`))
	if err != nil {
		t.Fatal(err)
	}
	orphan, _ := strconv.Atoi(strings.TrimSpace(string(out)))
	waitState(t, orphan, 'Z')
	stale, later := &exec.Cmd{}, &exec.Cmd{}
	// The pid as a later command's: the stale command's release leaves it, and the reaper keeps off it.
	r.mu.Lock()
	r.owned[orphan] = later
	r.mu.Unlock()
	r.release(orphan, stale)
	if n, _ := r.reapOrphans(); n != 0 || r.owned[orphan] != later {
		t.Fatal("a stale command's release took a later command's registration")
	}
	if _, state, _ := procStat(orphan); state != 'Z' {
		t.Fatalf("a registered pid was reaped: state %c", state)
	}
	// The pid as the stale command's own: its release reaps the orphan hidden under it.
	r.mu.Lock()
	r.owned[orphan] = stale
	r.mu.Unlock()
	r.release(orphan, stale)
	if unix.Kill(orphan, 0) == nil || len(r.owned) != 0 {
		t.Fatalf("the orphan under a released registration was left (owned %v)", r.owned)
	}
}

// The supervisor's agents keep their pids until waitAgent has seen them end, with the reaper running: one it started
// that ends at once, and the init's, claimed. Unregistered, the reaper could take a pid first and the kernel give it to
// another process, which the supervisor would then wait on instead.
func reaperAgent(t *testing.T) {
	guestAgentPath = "/bin/true"
	for range 10 {
		pid, err := startGuestAgent("/")
		if err != nil {
			t.Fatal(err)
		}
		waitState(t, pid, 'Z')
		time.Sleep(100 * time.Millisecond) // SIGCHLD has come and gone
		if _, state, _ := procStat(pid); state != 'Z' {
			t.Fatalf("the started agent %d was reaped before its wait (state %c)", pid, state)
		}
		waitAgent(pid)
		if unix.Kill(pid, 0) == nil {
			t.Fatalf("agent %d not reaped by its wait", pid)
		}
	}
	for range 10 {
		p, err := os.StartProcess("/bin/sh", []string{"/bin/sh", "-c", "sleep 0.05"}, &os.ProcAttr{})
		if err != nil {
			t.Fatal(err)
		}
		pid := p.Pid
		_ = p.Release()
		got, c := children.claim(func() int { return pid })
		if got != pid {
			t.Fatalf("claimed %d, want %d", got, pid)
		}
		agentClaims.Store(pid, c)
		waitState(t, pid, 'Z')
		time.Sleep(100 * time.Millisecond)
		if _, state, _ := procStat(pid); state != 'Z' {
			t.Fatalf("the claimed agent %d was reaped before its wait (state %c)", pid, state)
		}
		waitAgent(pid)
		if unix.Kill(pid, 0) == nil {
			t.Fatalf("claimed agent %d not reaped by its release", pid)
		}
	}
}

func waitState(t *testing.T, pid int, want byte) {
	t.Helper()
	for t0 := time.Now(); time.Since(t0) < 3*time.Second; time.Sleep(5 * time.Millisecond) {
		if _, state, ok := procStat(pid); ok && state == want {
			return
		}
	}
	t.Fatalf("process %d never reached state %c", pid, want)
}

// waitNoZombies fails when a zombie child of this process is left 3 s after the case ends.
func waitNoZombies(t *testing.T) {
	t.Helper()
	var left []int
	for t0 := time.Now(); time.Since(t0) < 3*time.Second; time.Sleep(20 * time.Millisecond) {
		left = left[:0]
		entries, _ := os.ReadDir("/proc")
		for _, e := range entries {
			pid, err := strconv.Atoi(e.Name())
			if err != nil {
				continue
			}
			if ppid, state, ok := procStat(pid); ok && ppid == os.Getpid() && state == 'Z' {
				left = append(left, pid)
			}
		}
		if len(left) == 0 {
			return
		}
	}
	t.Fatalf("zombie children left: %v", left)
}

// Every process the agent waits on itself goes through children: a direct Run, Output, CombinedOutput, Start or Wait
// would race the reaper for its exit status.
func TestChildProcessesGoThroughTheReaper(t *testing.T) {
	direct := regexp.MustCompile(`\.(Run|Output|CombinedOutput|Start|Wait)\(\)`)
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || f == "reap.go" {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			if direct.MatchString(line) {
				t.Errorf("%s:%d waits on a child outside the reaper's register: %s", f, i+1, strings.TrimSpace(line))
			}
		}
	}
}
