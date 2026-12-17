package fc

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func startFakeVMM(t *testing.T, h http.Handler) *Process {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "api.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	srv := &http.Server{Handler: h}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	return Attach(sock)
}

func TestBootConfiguresWritebackVolumeDrivesAndVerifyDrivesChecksAll(t *testing.T) {
	var mu sync.Mutex
	drives := map[string]map[string]any{}

	p := startFakeVMM(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == "PUT" && strings.HasPrefix(r.URL.Path, "/drives/"):
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			id := strings.TrimPrefix(r.URL.Path, "/drives/")
			drives[id] = body
			w.WriteHeader(http.StatusNoContent)
		case r.Method == "PATCH" && strings.HasPrefix(r.URL.Path, "/drives/"):
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			id := strings.TrimPrefix(r.URL.Path, "/drives/")
			d := drives[id]
			if d == nil {
				http.Error(w, "unknown drive", http.StatusNotFound)
				return
			}
			for k, v := range body {
				d[k] = v
			}
			w.WriteHeader(http.StatusNoContent)
		case r.Method == "GET" && r.URL.Path == "/vm/config":
			list := make([]map[string]any, 0, len(drives))
			for _, d := range drives {
				list = append(list, d)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"drives": list})
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))

	err := p.Boot(context.Background(), BootConfig{
		KernelPath:   "/image/vmlinux",
		BootArgs:     "console=ttyS0",
		RootfsPath:   "rootfs.ext4",
		VCPUs:        2,
		MemMiB:       512,
		TapName:      "tap0",
		GuestMAC:     "02:00:00:00:00:01",
		VsockUDS:     "run/v.sock",
		VsockCID:     3,
		BlockIOAsync: true,
		ExtraDrives: []ExtraDrive{
			{ID: "vol0", PathOnHost: "/vols/vol0", CacheType: "Writeback", IOEngine: "Async"},
			{ID: "vol1", PathOnHost: "/vols/vol1", CacheType: "Writeback", IOEngine: "Async"},
			{ID: "vol2", PathOnHost: "/vols/vol2", CacheType: "Writeback", IOEngine: "Async"},
			{ID: "vol3", PathOnHost: "/vols/vol3", CacheType: "Writeback", IOEngine: "Async"},
		},
	})
	if err != nil {
		t.Fatalf("Boot: %v", err)
	}

	// VerifyDrives must apply and verify DriveLimit + Writeback + paths on every drive.
	limit := DriveLimit{Bps: 125 << 20, IOps: 3000}
	want := []DriveExpectation{
		{ID: "vol0", PathOnHost: "/vols/vol0", CacheType: "Writeback"},
		{ID: "vol1", PathOnHost: "/vols/vol1", CacheType: "Writeback"},
		{ID: "vol2", PathOnHost: "/vols/vol2", CacheType: "Writeback"},
		{ID: "vol3", PathOnHost: "/vols/vol3", CacheType: "Writeback"},
	}
	if err := p.VerifyDrives(context.Background(), want, limit); err != nil {
		t.Fatalf("VerifyDrives valid: %v", err)
	}

	// PatchDrive updates path_on_host; VerifyDrives rejects mismatched CacheType (e.g. Unsafe).
	if err := p.PatchDrive(context.Background(), "vol0", "/vols/vol0"); err != nil {
		t.Fatalf("PatchDrive: %v", err)
	}
	mu.Lock()
	drives["vol2"]["cache_type"] = "Unsafe"
	mu.Unlock()
	if err := p.VerifyDrives(context.Background(), want, limit); err == nil || !strings.Contains(err.Error(), "cache_type") {
		t.Fatalf("expected cache_type mismatch error, got %v", err)
	}
}
