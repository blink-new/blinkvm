package fc

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// vmStateVMM records the bodies of PATCH /vm as a VMM receives them.
type vmStateVMM struct {
	mu     sync.Mutex
	bodies []map[string]any
}

func (f *vmStateVMM) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != "PATCH" || r.URL.Path != "/vm" {
		http.Error(w, "no", 404)
		return
	}
	var body map[string]any
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	f.mu.Lock()
	f.bodies = append(f.bodies, body)
	f.mu.Unlock()
	w.WriteHeader(204)
}

func vmStateProcess(t *testing.T, f *vmStateVMM) *Process {
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	return &Process{client: &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		},
	}}}
}

// Engine VMM patch 0010: a pause that freezes the guest's clock names it in the same PATCH /vm a plain pause sends, and
// a plain pause or a resume never carries the field (a VMM without the patch refuses unknown fields).
func TestPauseFreezingClockAsksTheVMMForAFrozenClockAndPlainCallsNeverDo(t *testing.T) {
	f := &vmStateVMM{}
	p := vmStateProcess(t, f)
	ctx := context.Background()
	if err := p.PauseFreezingClock(ctx); err != nil {
		t.Fatal(err)
	}
	if err := p.Resume(ctx); err != nil {
		t.Fatal(err)
	}
	if err := p.Pause(ctx); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.bodies) != 3 {
		t.Fatalf("%d PATCH /vm calls, want 3", len(f.bodies))
	}
	if f.bodies[0]["state"] != "Paused" || f.bodies[0]["odr_freeze_clock"] != true {
		t.Errorf("frozen pause sent %v, want state Paused with odr_freeze_clock true", f.bodies[0])
	}
	for i, want := range map[int]string{1: "Resumed", 2: "Paused"} {
		if f.bodies[i]["state"] != want {
			t.Errorf("call %d sent %v, want state %s", i, f.bodies[i], want)
		}
		if _, ok := f.bodies[i]["odr_freeze_clock"]; ok {
			t.Errorf("call %d (%s) carried odr_freeze_clock: %v", i, want, f.bodies[i])
		}
	}
}
