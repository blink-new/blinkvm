package fc

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeVMM answers GET /vm/config and PATCH /drives/<id> as the VMM does: the running configuration reports each
// drive's limiter as the device holds it. drop makes it accept a PATCH and keep the old limiter, as a VMM that lost it
// would.
type fakeVMM struct {
	mu      sync.Mutex
	drives  map[string]*rateLimiter
	patches int
	drop    bool
}

func (f *fakeVMM) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.Method == "GET" && r.URL.Path == "/vm/config":
		type drive struct {
			ID          string       `json:"drive_id"`
			RateLimiter *rateLimiter `json:"rate_limiter"`
		}
		var out struct {
			Drives []drive `json:"drives"`
		}
		for id, l := range f.drives {
			out.Drives = append(out.Drives, drive{ID: id, RateLimiter: l})
		}
		_ = json.NewEncoder(w).Encode(out)
	case r.Method == "PATCH" && strings.HasPrefix(r.URL.Path, "/drives/"):
		var body struct {
			ID          string       `json:"drive_id"`
			RateLimiter *rateLimiter `json:"rate_limiter"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		f.patches++
		if !f.drop {
			f.drives[body.ID] = body.RateLimiter
		}
		w.WriteHeader(204)
	default:
		http.Error(w, "no", 404)
	}
}

func fakeProcess(t *testing.T, f *fakeVMM) *Process {
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	return &Process{client: &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		},
	}}}
}

// A VM restored from a snapshot made without the guest's disk cap gets it on every drive before it resumes, a drive
// that already holds it is left alone, and one whose limiter the VMM does not report back is an error (the VM is not
// resumed).
func TestEnsureDriveLimit(t *testing.T) {
	ctx := context.Background()
	gp3 := DriveLimit{Bps: 131072000, IOps: 3000}
	f := &fakeVMM{drives: map[string]*rateLimiter{"rootfs": nil, "scratch": {Bandwidth: &bucket{Size: 1, RefillTime: 1000}}}}
	p := fakeProcess(t, f)
	if err := p.EnsureDriveLimit(ctx, gp3); err != nil {
		t.Fatal(err)
	}
	if f.patches != 2 {
		t.Fatalf("%d drives set, want 2", f.patches)
	}
	for id, l := range f.drives {
		if !gp3.holds(l) {
			t.Fatalf("drive %s holds %+v", id, l)
		}
		if l.Bandwidth.Size != 13107200 || l.Ops.Size != 300 || l.Bandwidth.RefillTime != 100 || l.Bandwidth.OneTimeBurst != 0 {
			t.Fatalf("drive %s: bucket %+v %+v, want a tenth of a second's worth and no burst", id, *l.Bandwidth, *l.Ops)
		}
	}
	if err := p.EnsureDriveLimit(ctx, gp3); err != nil || f.patches != 2 {
		t.Fatalf("a held limiter was set again (%d patches, %v)", f.patches, err)
	}
	f.drives["rootfs"], f.drop = nil, true
	if err := p.EnsureDriveLimit(ctx, gp3); err == nil {
		t.Fatal("a limiter the VMM does not report back was taken as confirmed")
	}
	// Bytes only (a VMM without patch 0009): an operation bucket reported empty or absent holds it.
	f.drop = false
	bytesOnly := DriveLimit{Bps: 131072000}
	f.drives = map[string]*rateLimiter{"rootfs": {Bandwidth: &bucket{Size: 13107200, RefillTime: 100}}}
	if err := p.EnsureDriveLimit(ctx, bytesOnly); err != nil || f.patches != 3 {
		t.Fatalf("a bytes-only limiter already held was set again (%d patches, %v)", f.patches, err)
	}
}
