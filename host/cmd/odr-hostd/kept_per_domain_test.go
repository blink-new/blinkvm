package main

import "testing"

func TestKeptPerDomainBytesScalingAndOverride(t *testing.T) {
	const giB = int64(1) << 30
	cases := []struct {
		name  string
		cfg   *SandboxAPIConfig
		total int64
		want  int64
	}{
		{"override wins over disk", &SandboxAPIConfig{KeptPerDomainMiB: 8192}, 885 * giB, 8 * giB},
		{"m8id.4xlarge 884 GiB NVMe scales to 25% (221 GiB)", nil, 884 * giB, 221 * giB},
		{"2 TiB disk clamps to 256 GiB cap", nil, 2048 * giB, 256 * giB},
		{"100 GiB disk clamps to 32 GiB floor", nil, 100 * giB, 32 * giB},
		{"20 GiB disk never exceeds total", nil, 20 * giB, 20 * giB},
		{"0 disk falls back to 32 GiB", nil, 0, 32 * giB},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := keptPerDomainBytes(tc.cfg, tc.total); got != tc.want {
				t.Fatalf("keptPerDomainBytes(%+v, %d) = %d, want %d", tc.cfg, tc.total, got, tc.want)
			}
		})
	}
}
