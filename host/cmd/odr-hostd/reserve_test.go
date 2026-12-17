package main

import (
	"testing"

	"github.com/blink-new/blinkvm/host/internal/control"
)

func TestJobCapacityLeavesTheReservedCoreOut(t *testing.T) {
	two := map[string]control.SizeSpec{"linux-x64-2cpu": {VCPUs: 2, MemMiB: 8192}}
	for _, c := range []struct {
		name     string
		cfg      ServeConfig
		cpus     int
		wantCPU  int
		wantFail bool
	}{
		{"m8id.xlarge: one 2-vCPU clone", ServeConfig{Sizes: two, ReserveVCPUs: -1, ReservedCPUs: "0,2"}, 4, 2, false},
		{"m8i.4xlarge: seven", ServeConfig{Sizes: two, ReserveVCPUs: -1, ReservedCPUs: "0,8"}, 16, 14, false},
		// No sibling threads (arm64): the reserved core is one CPU (jail.DefaultReservedCPUs). On a small host it
		// decides (4 CPUs, no host reserve: 3 for jobs); on a big one the host reserve of 2 is larger (96: 94).
		{"m8g.xlarge: one CPU reserved", ServeConfig{Sizes: two, ReserveVCPUs: -1, ReservedCPUs: "0"}, 4, 3, false},
		{"c8g.metal-24xl: the host reserve is larger", ServeConfig{Sizes: two, ReserveVCPUs: -1, ReservedCPUs: "0"}, 96, 94, false},
		{"no reservation", ServeConfig{Sizes: two, ReserveVCPUs: -1}, 4, 4, false},
		{"reservation leaves no job", ServeConfig{Sizes: two, ReserveVCPUs: -1, ReservedCPUs: "0-2"}, 4, 0, true},
	} {
		cpu, _, err := jobCapacity(c.cfg, c.cpus, 32768)
		if (err != nil) != c.wantFail || (!c.wantFail && cpu != c.wantCPU) {
			t.Errorf("%s: %d vCPUs, %v", c.name, cpu, err)
		}
	}
}
