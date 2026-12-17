package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// jitOf encodes files as GitHub's generate-jitconfig does: base64 of a JSON object of base64 contents.
func jitOf(t *testing.T, files map[string]string) string {
	t.Helper()
	enc := map[string]string{}
	for name, content := range files {
		enc[name] = base64.StdEncoding.EncodeToString([]byte(content))
	}
	b, err := json.Marshal(enc)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func TestTheRegistrationIsInMemoryAndEveryLinkResolvesBeforeTheRunnerStarts(t *testing.T) {
	dir, mem := t.TempDir(), filepath.Join(t.TempDir(), "mem")
	// A stale registration on the disk from an earlier boot is replaced, never reused; one the JIT config does not
	// carry is removed and gets no link, so no link ever dangles.
	for _, name := range []string{".credentials", ".credentials_rsaparams"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	jit := jitOf(t, map[string]string{".runner": `{"agentId":1}`, ".credentials": `{"scheme":"OAuth"}`})
	var mounted string
	mount := func(target string, uid, gid int) error { mounted = target; return nil }
	if err := keepRegistrationInMemory(dir, mem, jit, os.Getuid(), os.Getgid(), mount); err != nil {
		t.Fatal(err)
	}
	if mounted != mem {
		t.Fatalf("mounted %q, want %q", mounted, mem)
	}
	for name, want := range map[string]string{".runner": `{"agentId":1}`, ".credentials": `{"scheme":"OAuth"}`} {
		target, err := os.Readlink(filepath.Join(dir, name))
		if err != nil || target != filepath.Join(mem, name) {
			t.Fatalf("%s points at %q (%v), want %q", name, target, err, filepath.Join(mem, name))
		}
		// The link resolves now, before any runner runs: Runner.Listener reads it while it starts (issue 454).
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(b) != want {
			t.Fatalf("%s reads %q (%v), want %q", name, b, err, want)
		}
		st, err := os.Stat(filepath.Join(mem, name))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("%s in memory: %v %v, want mode 0600", name, st.Mode(), err)
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, ".credentials_rsaparams")); !os.IsNotExist(err) {
		t.Fatalf("the stale .credentials_rsaparams the JIT config does not carry is still there: %v", err)
	}
	// What the runner writes through the name lands in the memory copy.
	if err := os.WriteFile(filepath.Join(dir, ".runner"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(mem, ".runner")); err != nil || string(b) != "{}" {
		t.Fatalf("memory copy: %q, %v", b, err)
	}
}

func TestNoRunnerWhenTheMemoryDirectoryCannotBeMounted(t *testing.T) {
	fail := func(string, int, int) error { return os.ErrPermission }
	jit := jitOf(t, map[string]string{".runner": "{}"})
	if err := keepRegistrationInMemory(t.TempDir(), filepath.Join(t.TempDir(), "mem"), jit, 0, 0, fail); err == nil {
		t.Fatal("want an error when the tmpfs cannot be mounted")
	}
}

func TestAJitConfigThatIsNotFilesOrNamesAPathStartsNoRunner(t *testing.T) {
	ok := func(string, int, int) error { return nil }
	for name, jit := range map[string]string{
		"not base64":     "%%%",
		"not an object":  base64.StdEncoding.EncodeToString([]byte(`["x"]`)),
		"no files":       base64.StdEncoding.EncodeToString([]byte(`{}`)),
		"a path":         jitOf(t, map[string]string{"../.runner": "{}"}),
		"not a dot-file": jitOf(t, map[string]string{"runner": "{}"}),
		"bad content":    base64.StdEncoding.EncodeToString([]byte(`{".runner":"%%%"}`)),
	} {
		dir := t.TempDir()
		if err := keepRegistrationInMemory(dir, filepath.Join(t.TempDir(), "mem"), jit, os.Getuid(), os.Getgid(), ok); err == nil {
			t.Errorf("%s: want an error", name)
		}
		if ents, _ := os.ReadDir(dir); len(ents) != 0 {
			t.Errorf("%s: the runner's directory changed: %v", name, ents)
		}
	}
}

func TestTheHostGetsTheRunnersOutputWhenItExitsBeforeListening(t *testing.T) {
	var o earlyOutput
	for i := 0; i < earlyFirstLines+30; i++ {
		o.add("line " + strings.Repeat("x", i%3))
	}
	got := o.beforeListening()
	// A header, the first 50 lines, a count of the 10 dropped, the last 20.
	if len(got) != 1+earlyFirstLines+1+earlyLastLines {
		t.Fatalf("%d lines: %q", len(got), got)
	}
	if !strings.Contains(got[0], "(80 lines)") || got[1+earlyFirstLines] != "... 10 lines ..." {
		t.Fatalf("header %q, gap %q", got[0], got[1+earlyFirstLines])
	}
	if o.beforeListening() != nil {
		t.Fatal("the output goes to the host once")
	}

	var ok earlyOutput
	ok.add("√ Connected to GitHub")
	ok.listening()
	ok.add("Running job: build")
	if got := ok.beforeListening(); got != nil {
		t.Fatalf("a runner that listened sends nothing at exit: %q", got)
	}
}
