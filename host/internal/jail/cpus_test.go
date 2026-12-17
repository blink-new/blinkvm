package jail

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestCPUList(t *testing.T) {
	for _, c := range []struct{ online, reserved, want string }{
		{"0-7", "0,4", "1-3,5-7"},
		{"0-15", "0-1", "2-15"},
		{"0-3,8-11", "8", "0-3,9-11"},
	} {
		got, err := cpusWithout(c.online, c.reserved)
		if err != nil || got != c.want {
			t.Errorf("online %s less %s: %q %v, want %q", c.online, c.reserved, got, err, c.want)
		}
	}
	for _, c := range []struct{ online, reserved string }{
		{"0-3", "0-3"}, // nothing left for VMs
		{"0-3", "7"},   // not online
		{"0-3", ""},    // nothing reserved
		{"0-3", "2-1"}, // bad range
	} {
		if got, err := cpusWithout(c.online, c.reserved); err == nil {
			t.Errorf("online %s less %q: %q, want an error", c.online, c.reserved, got)
		}
	}
	if got := FormatCPUList([]int{0, 1, 2, 5, 7, 8}); got != "0-2,5,7-8" {
		t.Errorf("format: %q", got)
	}
}

func TestPhysicalCores(t *testing.T) {
	writeTopo := func(sysfs string, cpu, pkg, core int, sibs string) {
		dir := filepath.Join(sysfs, "devices/system/cpu", fmt.Sprintf("cpu%d/topology", cpu))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if pkg >= 0 {
			_ = os.WriteFile(filepath.Join(dir, "physical_package_id"), []byte(fmt.Sprintf("%d\n", pkg)), 0o644)
		}
		if core >= 0 {
			_ = os.WriteFile(filepath.Join(dir, "core_id"), []byte(fmt.Sprintf("%d\n", core)), 0o644)
		}
		if sibs != "" {
			_ = os.WriteFile(filepath.Join(dir, "thread_siblings_list"), []byte(sibs+"\n"), 0o644)
		}
	}

	// 16-CPU SMT host (m8id.4xlarge topology: 8 physical cores, siblings i and i+8).
	smt := t.TempDir()
	_ = os.MkdirAll(filepath.Join(smt, "devices/system/cpu"), 0o755)
	_ = os.WriteFile(filepath.Join(smt, "devices/system/cpu/online"), []byte("0-15\n"), 0o644)
	for i := 0; i < 8; i++ {
		sibs := fmt.Sprintf("%d,%d", i, i+8)
		writeTopo(smt, i, 0, i, sibs)
		writeTopo(smt, i+8, 0, i, sibs)
	}
	if n, err := physicalCores(smt, ""); err != nil || n != 8 {
		t.Fatalf("SMT all online = (%d, %v), want (8, nil)", n, err)
	}
	if n, err := physicalCores(smt, "1-7,9-15"); err != nil || n != 7 {
		t.Fatalf("SMT job CPUs (core 0 reserved) = (%d, %v), want (7, nil)", n, err)
	}

	// Dual-socket host where core_id repeats across packages.
	dual := t.TempDir()
	for i := 0; i < 4; i++ {
		writeTopo(dual, i, 0, i, fmt.Sprintf("%d,%d", i, i+8))
		writeTopo(dual, i+8, 0, i, fmt.Sprintf("%d,%d", i, i+8))
		writeTopo(dual, i+4, 1, i, fmt.Sprintf("%d,%d", i+4, i+12))
		writeTopo(dual, i+12, 1, i, fmt.Sprintf("%d,%d", i+4, i+12))
	}
	if n, err := physicalCores(dual, "0-15"); err != nil || n != 8 {
		t.Fatalf("dual-socket = (%d, %v), want (8, nil)", n, err)
	}

	// Fallback to thread_siblings_list when core_id is absent, and 1:1 when no topology exists.
	noCore := t.TempDir()
	writeTopo(noCore, 0, -1, -1, "0,2")
	writeTopo(noCore, 2, -1, -1, "0,2")
	writeTopo(noCore, 1, -1, -1, "1,3")
	writeTopo(noCore, 3, -1, -1, "1,3")
	if n, err := physicalCores(noCore, "0-3"); err != nil || n != 2 {
		t.Fatalf("siblings fallback = (%d, %v), want (2, nil)", n, err)
	}
	if n, err := physicalCores(t.TempDir(), "0-3"); err != nil || n != 4 {
		t.Fatalf("no topology fallback = (%d, %v), want (4, nil)", n, err)
	}
}
