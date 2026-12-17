package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
)

// TestMain lets a copy of the test binary stand in for the agent: it runs until its input ends.
func TestMain(m *testing.M) {
	if os.Getenv("ODR_FAKE_AGENT") == "1" {
		_, _ = io.Copy(io.Discard, os.Stdin)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// The data-plane agent's supervision (issue 1299): an agent that ends is started again, at once after a long run and
// after a growing pause when it keeps ending soon after it starts; the init's agent is waited on, not started twice.
func TestTheDataPlaneAgentIsStartedAgainWhenItEnds(t *testing.T) {
	var mu sync.Mutex
	clock := time.Unix(0, 0)
	var starts, waits []int
	var pauses []time.Duration
	runFor := map[int]time.Duration{1: time.Minute, 100: time.Second, 101: time.Second, 102: time.Minute}
	next := 100
	stop := make(chan struct{})
	done := make(chan struct{})
	s := &agentSupervisor{
		start: func() (int, error) {
			mu.Lock()
			defer mu.Unlock()
			pid := next
			next++
			starts = append(starts, pid)
			return pid, nil
		},
		wait: func(pid int) {
			mu.Lock()
			waits = append(waits, pid)
			d, ok := runFor[pid]
			mu.Unlock()
			if !ok { // the last agent runs on until the test ends
				close(stop)
				<-done
				mu.Lock()
				clock = clock.Add(time.Minute)
				mu.Unlock()
				return
			}
			mu.Lock()
			clock = clock.Add(d)
			mu.Unlock()
		},
		sleep: func(d time.Duration) {
			mu.Lock()
			pauses = append(pauses, d)
			mu.Unlock()
		},
		now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return clock
		},
		logf: func(string, ...any) {},
	}
	finished := make(chan struct{})
	go func() {
		s.run(1, stop) // the init's agent, pid 1 here
		close(finished)
	}()
	<-stop
	close(done)
	<-finished
	mu.Lock()
	defer mu.Unlock()
	// The init's agent ran a minute: started again at once. 100 and 101 ended within a second: 100 ms, then 200 ms.
	// 102 ran a minute: 103 at once.
	if fmt.Sprint(waits) != "[1 100 101 102 103]" || fmt.Sprint(starts) != "[100 101 102 103]" {
		t.Fatalf("waited on %v, started %v", waits, starts)
	}
	if fmt.Sprint(pauses) != "[100ms 200ms]" {
		t.Fatalf("paused %v", pauses)
	}
}

// A failed start is tried again after a growing pause, never left for good.
func TestAFailedAgentStartIsTriedAgain(t *testing.T) {
	var pauses []time.Duration
	tries := 0
	stop := make(chan struct{})
	s := &agentSupervisor{
		start: func() (int, error) {
			tries++
			if tries < 4 {
				return 0, fmt.Errorf("no exec")
			}
			return 7, nil
		},
		wait:  func(int) { close(stop) },
		sleep: func(d time.Duration) { pauses = append(pauses, d) },
		now:   time.Now,
		logf:  func(string, ...any) {},
	}
	s.run(0, stop)
	// Three failed starts, then an agent that ends at once: the pause keeps growing until one runs a while.
	if tries != 4 || fmt.Sprint(pauses) != "[100ms 200ms 400ms 800ms]" {
		t.Fatalf("tries %d, pauses %v", tries, pauses)
	}
}

// /proc/<pid>/stat is read past a command name that holds spaces and parentheses.
func TestParseStatReadsPastTheCommandName(t *testing.T) {
	ppid, state, ok := parseStat("42 (a b) c)) S 1 42 42 0 -1 4194560 100")
	if !ok || ppid != 1 || state != 'S' {
		t.Fatalf("got %d %c %v", ppid, state, ok)
	}
	if _, _, ok := parseStat("42 (x"); ok {
		t.Fatal("a cut stat line was read")
	}
}

// findAgent finds the agent's executable run as the agent (no arguments), never the same executable run with some
// (`blink-guest awake`, `blink-guest fanout`); waitAgent returns once it ends, and reaps it.
func TestFindAgentFindsTheAgentRunWithNoArguments(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("reads /proc")
	}
	// The agent stands in as a copy of this test binary (TestMain), never a copy of a system tool: a multi-call one
	// (uutils' coreutils) picks its tool by its name and ends at once as "blink-guest".
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	agent := filepath.Join(t.TempDir(), "blink-guest")
	if err := os.WriteFile(agent, b, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ODR_FAKE_AGENT", "1")
	withArgs := exec.Command(agent, "-") // as `blink-guest awake ...` would be
	in1, _ := withArgs.StdinPipe()
	if err := withArgs.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = in1.Close(); _ = withArgs.Wait() }()
	time.Sleep(200 * time.Millisecond)
	if got := findAgent(agent); got != 0 {
		t.Fatalf("found %d: the executable run with arguments", got)
	}
	plain := exec.Command(agent)
	in2, _ := plain.StdinPipe()
	if err := plain.Start(); err != nil {
		t.Fatal(err)
	}
	got := 0
	for end := time.Now().Add(5 * time.Second); got == 0 && time.Now().Before(end); {
		if got = findAgent(agent); got == 0 {
			time.Sleep(20 * time.Millisecond)
		}
	}
	if got != plain.Process.Pid {
		t.Fatalf("found %d, want %d", got, plain.Process.Pid)
	}
	ended := make(chan struct{})
	go func() {
		waitAgent(plain.Process.Pid)
		close(ended)
	}()
	select {
	case <-ended:
		t.Fatal("waitAgent returned while the agent ran")
	case <-time.After(200 * time.Millisecond):
	}
	_ = in2.Close() // the stand-in ends at the end of its input
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("waitAgent did not return once the agent ended")
	}
	if got := findAgent(agent); got != 0 {
		t.Fatalf("found %d after it ended", got)
	}
}
