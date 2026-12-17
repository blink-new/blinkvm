//go:build linux

package vm

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/fc"
)

// freezeRefusingVMM is a VMM API from before engine patch 0010, as a jail still running its copy from before an
// in-place upgrade is: it refuses the frozen pause's field and pauses plainly.
type freezeRefusingVMM struct {
	mu     sync.Mutex
	bodies []string
	state  string
	// failFrozen answers the frozen pause with Firecracker's vCPU timeout instead (a pause that may be half done).
	failFrozen bool
}

func (f *freezeRefusingVMM) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == "PATCH" && r.URL.Path == "/vm":
		b, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.bodies = append(f.bodies, string(b))
		f.mu.Unlock()
		if strings.Contains(string(b), "odr_freeze_clock") {
			f.mu.Lock()
			fail := f.failFrozen
			f.mu.Unlock()
			if fail {
				// Firecracker answers a vCPU that did not acknowledge the pause in time with a 400 too.
				http.Error(w, "{\"fault_message\":\"Failed to pause the vCPUs: vCPU event timed out\"}", http.StatusBadRequest)
				return
			}
			http.Error(w, "{\"fault_message\":\"unknown field `odr_freeze_clock`\"}", http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.state = "Paused"
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	case r.Method == "GET" && r.URL.Path == "/":
		f.mu.Lock()
		defer f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]string{"state": f.state})
	default:
		http.Error(w, "no", http.StatusNotFound)
	}
}

// freezeTestVM is a VM whose VMM API is f and whose VMM binary on the path claims the frozen pause.
func freezeTestVM(t *testing.T, f *freezeRefusingVMM) *Instance {
	t.Helper()
	dir, err := os.MkdirTemp("", "vmm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	bin := filepath.Join(dir, "firecracker")
	script := "#!/bin/sh\n[ \"$1\" = --odr-features ] && echo pause-freeze-clock\nexit 0\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	sock := filepath.Join(dir, "api.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: f}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	cg := t.TempDir()
	for _, d := range []string{"cgroup.freeze", "io.max"} {
		if err := os.Mkdir(filepath.Join(cg, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	a, _ := LoadRaiseBudgets("", 1)
	in := testRaiser(t, cg, &RaiseBudget{VM: "o/vm", Owner: "o", PerVM: time.Minute, PerOwner: 5 * time.Minute, Window: time.Hour, all: a})
	in.Proc = fc.Attach(sock)
	if !VMMFeatures(in.runningVMMBinary())[FeaturePauseFreezeClock] {
		t.Fatal("the test's VMM binary does not claim the frozen pause")
	}
	return in
}

// A VMM binary on the host claims the frozen pause, but the VM's own VMM refuses its field: the VM pauses plainly, and
// a ready-pool refill never fails for the freeze.
func TestAFrozenPauseTheVMMRefusesPausesPlainly(t *testing.T) {
	f := &freezeRefusingVMM{state: "Running"}
	in := freezeTestVM(t, f)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	frozen, err := in.PauseFreezingClock(ctx)
	if err != nil || frozen {
		t.Fatalf("frozen=%v err=%v, want a plain pause", frozen, err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.bodies) != 2 || !strings.Contains(f.bodies[0], "odr_freeze_clock") ||
		strings.Contains(f.bodies[1], "odr_freeze_clock") || f.state != "Paused" {
		t.Fatalf("PATCH /vm bodies %q, state %s; want the frozen pause refused, then a plain one", f.bodies, f.state)
	}
}

// Any other error from the frozen pause may leave a pause half done: it goes to the caller, with no second pause.
func TestAFrozenPauseThatFailsOtherwiseIsNotRetried(t *testing.T) {
	f := &freezeRefusingVMM{state: "Running", failFrozen: true}
	in := freezeTestVM(t, f)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	frozen, err := in.PauseFreezingClock(ctx)
	if err == nil || frozen {
		t.Fatalf("frozen=%v err=%v, want the error", frozen, err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.bodies) != 1 {
		t.Fatalf("PATCH /vm bodies %q, want only the frozen pause", f.bodies)
	}
}

func TestRefusedFreezeFieldMatchesOnlyTheUnknownFieldRejection(t *testing.T) {
	for msg, want := range map[string]bool{
		"PATCH /vm: 400 {\"fault_message\":\"An error occurred when deserializing the json body of a request: unknown field `odr_freeze_clock`, expected `state`\"}": true,
		"PATCH /vm: 500 {\"fault_message\":\"vCPU pause timed out\"}":  false,
		"PATCH /vm: 400 {\"fault_message\":\"unknown field `other`\"}": false,
		"context deadline exceeded":                                    false,
	} {
		if got := refusedFreezeField(errors.New(msg)); got != want {
			t.Errorf("refusedFreezeField(%q) = %v, want %v", msg, got, want)
		}
	}
}
