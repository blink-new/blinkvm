package capacity

import "testing"

func TestOf(t *testing.T) {
	cases := []struct {
		name           string
		c              Settings
		cpus, mem      int
		wantCPU, wantM int
	}{
		{"fixed reserve", Settings{ReserveVCPUs: 2, ReserveMemMiB: 4096}, 32, 65536, 30, 61440},
		{"auto, big host", Settings{ReserveVCPUs: -1, ReserveMemMiB: -1}, 32, 65536, 30, 61440},
		{"auto, 8 vCPUs", Settings{ReserveVCPUs: -1, ReserveMemMiB: -1}, 8, 16000, 7, 14000},
		{"auto, smallest host", Settings{ReserveVCPUs: -1, ReserveMemMiB: -1}, 2, 3800, 2, 3288},
		{"overcommit", Settings{ReserveVCPUs: -1, ReserveMemMiB: -1, CPUOvercommit: 2, MemOvercommit: 2.5}, 2, 3800, 4, 8220},
		{"reserve above size", Settings{ReserveVCPUs: 4, ReserveMemMiB: 8192}, 2, 3800, 0, 0},
		// A jailed host's reserved core: an m8id.xlarge keeps 2 of 4 vCPUs (one 2-vCPU clone), an m8i.4xlarge 2 of 16
		// (seven), an arm64 host its one CPU; the larger of the reserve and the reservation is held back.
		{"reserved core, 4 vCPUs", Settings{ReserveVCPUs: -1, ReserveMemMiB: 2048, ReservedCPUs: 2}, 4, 32768, 2, 30720},
		{"reserved core, 16 vCPUs", Settings{ReserveVCPUs: -1, ReserveMemMiB: 2048, ReservedCPUs: 2}, 16, 65536, 14, 63488},
		{"reserved CPU, arm64", Settings{ReserveVCPUs: -1, ReserveMemMiB: 2048, ReservedCPUs: 1}, 4, 16384, 3, 14336},
		{"reserve above the reservation", Settings{ReserveVCPUs: 3, ReserveMemMiB: 2048, ReservedCPUs: 2}, 8, 16384, 5, 14336},
	}
	for _, tc := range cases {
		cpu, mem := Of(tc.c, tc.cpus, tc.mem)
		if cpu != tc.wantCPU || mem != tc.wantM {
			t.Errorf("%s: got %d vCPUs %d MiB, want %d %d", tc.name, cpu, mem, tc.wantCPU, tc.wantM)
		}
	}
}
