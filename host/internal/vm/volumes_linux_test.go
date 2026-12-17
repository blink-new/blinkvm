//go:build linux

package vm

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/blink-new/blinkvm/host/internal/fc"
	"github.com/blink-new/blinkvm/host/internal/jail"
	"github.com/blink-new/blinkvm/host/internal/protocol"
)

func TestGoldenVolumeDrivesAndLayoutMarker(t *testing.T) {
	dir := t.TempDir()
	drives, err := prepareGoldenVolumeDrives(dir, jail.MaxVolumeSlots)
	if err != nil {
		t.Fatalf("prepareGoldenVolumeDrives: %v", err)
	}
	if len(drives) != jail.MaxVolumeSlots {
		t.Fatalf("expected %d drives, got %d", jail.MaxVolumeSlots, len(drives))
	}
	for i, d := range drives {
		if d.CacheType != "Writeback" || d.IOEngine != "Async" || d.ReadOnly {
			t.Fatalf("drive %d must be Writeback Async rw: %+v", i, d)
		}
	}
	if HasVolumeLayout(dir) {
		t.Fatal("layout should not be set before WriteVolumeLayout")
	}
	if err := WriteVolumeLayout(dir); err != nil {
		t.Fatal(err)
	}
	if !HasVolumeLayout(dir) {
		t.Fatal("expected HasVolumeLayout=true after WriteVolumeLayout")
	}
	// Verify GoldenLayoutFile and CheckpointVolumesFile are both in the jailed checkpoint sealing allowlist.
	hasLayout, hasVols := false, false
	for _, f := range checkpointFiles {
		if f == GoldenLayoutFile {
			hasLayout = true
		}
		if f == CheckpointVolumesFile {
			hasVols = true
		}
	}
	if !hasLayout || !hasVols {
		t.Fatalf("checkpointFiles missing volume metadata files: layout=%v vols=%v", hasLayout, hasVols)
	}
}

func TestVerifyDrivesRejectsDuplicatesAndExtraDrives(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "api.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var resp []map[string]any
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"drives": resp})
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	p := fc.Attach(sock)

	// Extra unexpected drive must fail closed.
	resp = []map[string]any{
		{"drive_id": "rootfs", "path_on_host": "rootfs.ext4", "cache_type": "Unsafe"},
		{"drive_id": "vol0", "path_on_host": "vols/vol0", "cache_type": "Writeback"},
		{"drive_id": "rogue", "path_on_host": "vols/rogue", "cache_type": "Writeback"},
	}
	if err := p.VerifyDrives(context.Background(), []fc.DriveExpectation{
		{ID: "rootfs", PathOnHost: "rootfs.ext4"},
		{ID: "vol0", PathOnHost: "vols/vol0", CacheType: "Writeback"},
	}, fc.DriveLimit{}); err == nil {
		t.Fatal("expected unexpected extra drive rejected")
	}

	// Duplicate drive_id must fail closed.
	resp = []map[string]any{
		{"drive_id": "vol0", "path_on_host": "vols/vol0", "cache_type": "Writeback"},
		{"drive_id": "vol0", "path_on_host": "vols/vol0", "cache_type": "Writeback"},
	}
	if err := p.VerifyDrives(context.Background(), []fc.DriveExpectation{
		{ID: "vol0", PathOnHost: "vols/vol0", CacheType: "Writeback"},
	}, fc.DriveLimit{}); err == nil {
		t.Fatal("expected duplicate drive_id rejected")
	}
}

func TestVerifyVolumesBeforeResumeInvalidatesCachedDriveLimitAndChecksWriteback(t *testing.T) {
	var mu sync.Mutex
	configGets := 0
	drives := map[string]map[string]any{
		"rootfs": {"drive_id": "rootfs", "path_on_host": "rootfs.ext4", "cache_type": "Unsafe"},
		"vol0":   {"drive_id": "vol0", "path_on_host": "vols/vol0", "cache_type": "Writeback"},
		"vol1":   {"drive_id": "vol1", "path_on_host": "vols/vol1", "cache_type": "Writeback"},
		"vol2":   {"drive_id": "vol2", "path_on_host": "vols/vol2", "cache_type": "Writeback"},
		"vol3":   {"drive_id": "vol3", "path_on_host": "vols/vol3", "cache_type": "Writeback"},
	}
	sock := filepath.Join(t.TempDir(), "api.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == "GET" && r.URL.Path == "/vm/config":
			configGets++
			list := make([]map[string]any, 0, len(drives))
			for _, d := range drives {
				list = append(list, d)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"drives": list})
		case r.Method == "PATCH" && strings.HasPrefix(r.URL.Path, "/drives/"):
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			id := strings.TrimPrefix(r.URL.Path, "/drives/")
			for k, v := range body {
				drives[id][k] = v
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})

	limit := fc.DriveLimit{Bps: 125 << 20, IOps: 3000}
	in := &Instance{
		Proc:                fc.Attach(sock),
		iso:                 &Isolation{DriveLimit: limit},
		driveLimitConfirmed: limit, // stale cached confirmation MUST NOT bypass VerifyVolumesBeforeResume
		volumeSlots:         4,
	}
	if err := in.VerifyVolumesBeforeResume(context.Background()); err != nil {
		t.Fatalf("VerifyVolumesBeforeResume: %v", err)
	}
	mu.Lock()
	gets := configGets
	mu.Unlock()
	if gets < 2 {
		t.Fatalf("expected live /vm/config verification + post-patch confirm (>=2 gets), got %d", gets)
	}
}

func TestInstanceVolumeRPCRoundTrip(t *testing.T) {
	uds := filepath.Join(t.TempDir(), "v.sock")
	ln, err := net.Listen("unix", uds)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				// Read Firecracker vsock CONNECT banner line, reply OK.
				buf := make([]byte, 128)
				n, err := conn.Read(buf)
				if err != nil || !strings.HasPrefix(string(buf[:n]), "CONNECT ") {
					return
				}
				_, _ = conn.Write([]byte("OK 10789\n"))
				var req protocol.Request
				if err := json.NewDecoder(conn).Decode(&req); err != nil {
					return
				}
				var ev protocol.Event
				switch req.Op {
				case "mount-volume":
					ev = protocol.Event{Kind: "volume-mounted", FSUUID: req.ExpectedFSUUID}
				case "freeze-volume":
					ev = protocol.Event{Kind: "volume-frozen", FreezeOpID: req.FreezeOpID}
				case "thaw-volume":
					ev = protocol.Event{Kind: "volume-thawed", Thawed: true, FreezeOpID: req.FreezeOpID}
				case "umount-volume":
					ev = protocol.Event{Kind: "volume-unmounted"}
				}
				b, _ := json.Marshal(ev)
				_, _ = conn.Write(append(b, '\n'))
			}(c)
		}
	}()

	in := &Instance{vsock: uds}
	ev, err := in.MountVolume(context.Background(), 0, "/data", nil, 10<<30, "11223344-5566-4777-8888-99aabbccddee")
	if err != nil || ev.FSUUID != "11223344-5566-4777-8888-99aabbccddee" {
		t.Fatalf("MountVolume: ev=%+v err=%v", ev, err)
	}
	if _, err := in.FreezeVolume(context.Background(), 0, 1); err != nil {
		t.Fatalf("FreezeVolume: %v", err)
	}
	if tev, err := in.ThawVolume(context.Background(), 0, 1); err != nil || !tev.Thawed {
		t.Fatalf("ThawVolume: ev=%+v err=%v", tev, err)
	}
	if _, err := in.UmountVolume(context.Background(), 0); err != nil {
		t.Fatalf("UmountVolume: %v", err)
	}
}
