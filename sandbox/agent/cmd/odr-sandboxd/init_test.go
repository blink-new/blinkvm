package main

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestMain lets the test binary stand in for the guest the init starts: it reports the environment line and directory
// it was given, then sends a new environment, as `odr-sandboxd guest` does on PUT /_env.
func TestMain(m *testing.M) {
	if out := os.Getenv("ODR_FAKE_GUEST_OUT"); out != "" {
		f := os.NewFile(3, "init")
		line, _ := bufio.NewReader(f).ReadString('\n')
		wd, _ := os.Getwd()
		_ = os.WriteFile(out, []byte(strings.TrimSpace(line)+"\n"+os.Getenv("ODR_GUEST_DIR")+"\n"+os.Getenv("ODR_INIT_FD")+"\n"+wd), 0o600)
		_, _ = f.Write([]byte(`{"A":"2","SECRET":"s"}` + "\n"))
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// A guest the init starts gets the last environment the earlier guest gave it, over its init socket on fd 3, in the
// sandbox's directory; each environment it sets goes back to the init, so the next guest gets it in turn (issue 1299).
func TestTheInitHandsTheGuestsEnvironmentToTheNextGuest(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	out := filepath.Join(t.TempDir(), "out")
	t.Setenv("ODR_FAKE_GUEST_OUT", out)
	env := &initEnv{}
	read := func() []string {
		t.Helper()
		b, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Split(string(b), "\n")
	}
	run := func() {
		t.Helper()
		pid, err := startGuest(self, nil, dir, env)
		if err != nil {
			t.Fatal(err)
		}
		var ws syscall.WaitStatus
		if _, err := syscall.Wait4(pid, &ws, 0, nil); err != nil {
			t.Fatal(err)
		}
	}
	// The first guest: no environment yet.
	run()
	// Started in "/", with the sandbox's directory named.
	if got := read(); got[0] != "null" || got[1] != dir || got[2] != "3" || got[3] != "/" {
		t.Fatalf("the first guest got %q", got)
	}
	for end := time.Now().Add(2 * time.Second); string(env.get()) == "" && time.Now().Before(end); {
		time.Sleep(10 * time.Millisecond)
	}
	if string(env.get()) != `{"A":"2","SECRET":"s"}` {
		t.Fatalf("the init holds %q", env.get())
	}
	// The next guest: the environment the first one set.
	_ = os.Remove(out)
	run()
	if got := read(); got[0] != `{"A":"2","SECRET":"s"}` {
		t.Fatalf("the next guest got %q", got)
	}
}
