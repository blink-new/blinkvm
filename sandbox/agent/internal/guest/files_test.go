package guest

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The guest leaves the directory the container started it in (issue 1299), which stays the sandbox's working
// directory: a command with no directory, or a relative one, starts there, and a relative path is taken from it.
func TestTheSandboxsWorkingDirectoryIsTheOneTheGuestWasStartedIn(t *testing.T) {
	work := t.TempDir()
	if err := os.Mkdir(filepath.Join(work, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	old := defaultDir
	SetDefaultDir(work)
	t.Cleanup(func() { defaultDir = old })
	ps := NewProcs(os.Environ)
	for cwd, want := range map[string]string{"": work, "sub": filepath.Join(work, "sub"), "/tmp": "/tmp"} {
		c, err := ps.BuildCmd(ExecSpec{Cmd: []string{"pwd"}, Cwd: cwd})
		if err != nil {
			t.Fatal(err)
		}
		if c.Dir != want {
			t.Fatalf("cwd %q starts in %q, want %q", cwd, c.Dir, want)
		}
	}
	if p, err := resolve("a/b.txt"); err != nil || p != filepath.Join(work, "a/b.txt") {
		t.Fatalf("a relative path resolves to %q (%v)", p, err)
	}
}

// A guest with an init socket (issue 1299) takes the environment the init holds before it serves, and gives the init
// each one set after.
func TestTheGuestTakesAndGivesItsEnvironmentOverItsInitSocket(t *testing.T) {
	r, w, err := os.Pipe() // the init's line to the guest
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(`{"KEPT":"1"}` + "\n")); err != nil {
		t.Fatal(err)
	}
	s := NewServer()
	var sent bytes.Buffer
	s.UseInit(r)
	s.initMu.Lock()
	s.initW = &sent // what the guest gives the init, read back here
	s.initMu.Unlock()
	if got := s.environ(); !contains(got, "KEPT=1") {
		t.Fatalf("the guest's environment after a restart: %v", got)
	}
	srv := httptest.NewServer(s)
	defer srv.Close()
	req, _ := http.NewRequest("PUT", srv.URL+"/_env", bytes.NewReader([]byte(`{"NEW":"2"}`)))
	res, err := http.DefaultClient.Do(req)
	if err != nil || res.StatusCode != 204 {
		t.Fatalf("PUT /_env: %v %v", res, err)
	}
	s.initMu.Lock()
	got := sent.String()
	s.initMu.Unlock()
	if got != `{"NEW":"2"}`+"\n" {
		t.Fatalf("the init was given %q", got)
	}
	// With no line from the init in time, the guest serves with no environment rather than waiting for good.
	r2, _, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	NewServer().UseInit(r2)
	if time.Since(t0) > 3*time.Second {
		t.Fatalf("UseInit waited %v", time.Since(t0))
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
