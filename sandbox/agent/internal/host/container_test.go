package host

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestPrepareAdoptsPausedContainerWithoutRemovingIt(t *testing.T) {
	oldRun := run
	oldVols := volumesDir
	t.Cleanup(func() {
		run = oldRun
		volumesDir = oldVols
	})
	dir := t.TempDir()
	runDir := filepath.Join(dir, "run")
	volumesDir = filepath.Join(dir, "volumes")
	h := New(Config{RunDir: runDir, BinDir: filepath.Join(dir, "bin")})
	if err := os.MkdirAll(h.cfg.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	wantFreeze := `{"frozeAt":1700000000000,"reason":"pause"}`
	if err := os.WriteFile(h.freezeFile(), []byte(wantFreeze), 0o600); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var calls []string
	inspects := 0
	run = func(_ context.Context, name string, args ...string) (string, error) {
		line := name + " " + strings.Join(args, " ")
		mu.Lock()
		calls = append(calls, line)
		if strings.HasPrefix(line, "docker inspect --format {{.State.Running}} {{.State.Paused}}") {
			inspects++
		}
		mu.Unlock()
		if strings.HasPrefix(line, "docker inspect --format {{.State.Running}} {{.State.Paused}}") {
			return "true true", nil
		}
		return "", nil
	}

	body, _ := json.Marshal(PrepareSpec{Image: "python:3.12"})
	rec := httptest.NewRecorder()
	h.handlePrepare(rec, httptest.NewRequest("POST", "/_host/prepare", bytes.NewReader(body)))
	if rec.Code != 200 {
		t.Fatalf("want 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["paused"] != true || resp["prepared"] != true || resp["ready"] != false {
		t.Fatalf("unexpected prepare response: %v", resp)
	}
	if inspects != 1 {
		t.Fatalf("want single container inspect during handlePrepare, got %d (calls: %v)", inspects, calls)
	}
	for _, c := range calls {
		if strings.HasPrefix(c, "docker rm") || strings.HasPrefix(c, "docker run") || strings.HasPrefix(c, "docker unpause") {
			t.Fatalf("Prepare must not remove, replace, or unpause a paused container; ran %q (all: %v)", c, calls)
		}
	}
	gotFreeze, err := os.ReadFile(h.freezeFile())
	if err != nil || string(gotFreeze) != wantFreeze {
		t.Fatalf("frozen.json changed: got %q err=%v", string(gotFreeze), err)
	}
}

func TestPrepareReturnsInspectErrorInsteadOfRemovingContainer(t *testing.T) {
	oldRun := run
	oldVols := volumesDir
	t.Cleanup(func() {
		run = oldRun
		volumesDir = oldVols
	})
	dir := t.TempDir()
	runDir := filepath.Join(dir, "run")
	volumesDir = filepath.Join(dir, "volumes")
	h := New(Config{RunDir: runDir, BinDir: filepath.Join(dir, "bin")})

	var mu sync.Mutex
	var calls []string
	run = func(_ context.Context, name string, args ...string) (string, error) {
		line := name + " " + strings.Join(args, " ")
		mu.Lock()
		calls = append(calls, line)
		mu.Unlock()
		if strings.HasPrefix(line, "docker inspect --format {{.State.Running}} {{.State.Paused}}") {
			return "", fmt.Errorf("docker inspect: exit status 1: Cannot connect to the Docker daemon")
		}
		return "", nil
	}

	body, _ := json.Marshal(PrepareSpec{Image: "python:3.12"})
	rec := httptest.NewRecorder()
	h.handlePrepare(rec, httptest.NewRequest("POST", "/_host/prepare", bytes.NewReader(body)))
	if rec.Code != 500 {
		t.Fatalf("want 500 on daemon inspect error, got %d: %s", rec.Code, rec.Body.String())
	}
	for _, c := range calls {
		if strings.HasPrefix(c, "docker rm") || strings.HasPrefix(c, "docker run") {
			t.Fatalf("Prepare must not fall through to rm/run on inspect error; ran %q (all: %v)", c, calls)
		}
	}
}

func TestNewTrimsTrailingSlashFromRunDirForStateDir(t *testing.T) {
	h := New(Config{RunDir: "/tmp/odr/run///"})
	if h.cfg.StateDir != "/tmp/odr/run-state" {
		t.Fatalf("want /tmp/odr/run-state, got %q", h.cfg.StateDir)
	}
	for _, root := range []string{"/", "///"} {
		hr := New(Config{RunDir: root})
		if hr.cfg.StateDir != "/odr-state" {
			t.Fatalf("RunDir %q: want /odr-state, got %q", root, hr.cfg.StateDir)
		}
	}
}
