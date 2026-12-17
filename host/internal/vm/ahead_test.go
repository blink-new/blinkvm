package vm

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPrepopulateListLinksOrEmpties(t *testing.T) {
	golden, dir := t.TempDir(), t.TempDir()
	if err := writePrepopulateList(dir, golden, true); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, prepopulateName)); err != nil || len(b) != 0 {
		t.Fatalf("no working set should give an empty list: %q %v", b, err)
	}
	if err := os.WriteFile(filepath.Join(golden, WorkingSetName), []byte("R 1000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePrepopulateList(dir, golden, true); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, prepopulateName)); string(b) != "R 1000\n" {
		t.Fatalf("pre-populating: %q", b)
	}
	if err := writePrepopulateList(dir, golden, false); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, prepopulateName)); len(b) != 0 {
		t.Fatalf("not pre-populating: %q", b)
	}
	if got := prepopulateEnv(dir); got != "ODR_PREPOPULATE="+filepath.Join(dir, prepopulateName) {
		t.Fatal(got)
	}
}

type stubFileInfo struct{}

func (stubFileInfo) Name() string       { return "x" }
func (stubFileInfo) Size() int64        { return 0 }
func (stubFileInfo) Mode() fs.FileMode  { return 0o444 }
func (stubFileInfo) ModTime() time.Time { return time.Time{} }
func (stubFileInfo) IsDir() bool        { return true }
func (stubFileInfo) Sys() any           { return nil }

func TestHostIsNested(t *testing.T) {
	eperm := errors.New("permission denied")
	x86Bare := "processor\t: 0\nflags\t\t: fpu vme de pse sse avx2\n"
	x86Guest := "processor\t: 0\nflags\t\t: fpu vme hypervisor avx2\n"
	armCPU := "processor\t: 0\nFeatures\t: fp asimd evtstrm aes\n"

	cases := []struct {
		name     string
		arch     string
		files    map[string]string
		readErrs map[string]error
		stats    map[string]error // nil value means path exists
		want     bool
	}{
		{
			name:  "amd64 generic bare metal",
			arch:  "amd64",
			files: map[string]string{"/proc/cpuinfo": x86Bare},
			want:  false,
		},
		{
			name:  "amd64 hypervisor flag reports nested",
			arch:  "amd64",
			files: map[string]string{"/proc/cpuinfo": x86Guest},
			want:  true,
		},
		{
			name: "amd64 hypervisor flag overrides metal DMI",
			arch: "amd64",
			files: map[string]string{
				"/proc/cpuinfo": x86Guest,
				"/sys/devices/virtual/dmi/id/product_name": "m7i.metal-24xl\n",
			},
			want: true,
		},
		{
			name:     "amd64 unreadable cpuinfo fails closed",
			arch:     "amd64",
			readErrs: map[string]error{"/proc/cpuinfo": eperm},
			want:     true,
		},
		{
			name:  "amd64 cpuinfo without flags fails closed",
			arch:  "amd64",
			files: map[string]string{"/proc/cpuinfo": "processor\t: 0\n"},
			want:  true,
		},
		{
			name:  "amd64 sys hypervisor present reports nested",
			arch:  "amd64",
			files: map[string]string{"/proc/cpuinfo": x86Bare},
			stats: map[string]error{"/sys/hypervisor": nil},
			want:  true,
		},
		{
			name:  "amd64 sys hypervisor stat error fails closed",
			arch:  "amd64",
			files: map[string]string{"/proc/cpuinfo": x86Bare},
			stats: map[string]error{"/sys/hypervisor": eperm},
			want:  true,
		},
		{
			name: "amd64 EC2 non-metal instance fails closed even without flag",
			arch: "amd64",
			files: map[string]string{
				"/proc/cpuinfo":                            x86Bare,
				"/sys/devices/virtual/dmi/id/sys_vendor":   "Amazon EC2\n",
				"/sys/devices/virtual/dmi/id/product_name": "m8id.2xlarge\n",
			},
			want: true,
		},
		{
			name: "amd64 EC2 metal instance reports bare metal",
			arch: "amd64",
			files: map[string]string{
				"/proc/cpuinfo":                            x86Bare,
				"/sys/devices/virtual/dmi/id/sys_vendor":   "Amazon EC2\n",
				"/sys/devices/virtual/dmi/id/product_name": "m8id.metal-24xl\n",
			},
			want: false,
		},
		{
			name:  "arm64 without DMI metal evidence fails closed",
			arch:  "arm64",
			files: map[string]string{"/proc/cpuinfo": armCPU},
			want:  true,
		},
		{
			name: "arm64 EC2 non-metal guest fails closed",
			arch: "arm64",
			files: map[string]string{
				"/proc/cpuinfo":                            armCPU,
				"/sys/devices/virtual/dmi/id/sys_vendor":   "Amazon EC2\n",
				"/sys/devices/virtual/dmi/id/product_name": "c8g.2xlarge\n",
			},
			want: true,
		},
		{
			name: "arm64 EC2 metal DMI confirms bare metal",
			arch: "arm64",
			files: map[string]string{
				"/proc/cpuinfo":                            armCPU,
				"/sys/devices/virtual/dmi/id/sys_vendor":   "Amazon EC2\n",
				"/sys/devices/virtual/dmi/id/product_name": "c8g.metal-24xl\n",
			},
			want: false,
		},
		{
			name: "arm64 bare metal DMI with unreadable cpuinfo fails closed",
			arch: "arm64",
			files: map[string]string{
				"/sys/devices/virtual/dmi/id/product_name": "c8g.metal-24xl\n",
			},
			readErrs: map[string]error{"/proc/cpuinfo": eperm},
			want:     true,
		},
		{
			name: "arm64 devicetree hypervisor node reports nested",
			arch: "arm64",
			files: map[string]string{
				"/proc/cpuinfo": armCPU,
				"/sys/devices/virtual/dmi/id/product_name": "c8g.metal-24xl\n",
			},
			stats: map[string]error{"/sys/firmware/devicetree/base/hypervisor/compatible": nil},
			want:  true,
		},
		{
			name: "arm64 virtual product name containing bare metal fails closed",
			arch: "arm64",
			files: map[string]string{
				"/proc/cpuinfo": armCPU,
				"/sys/devices/virtual/dmi/id/product_name": "QEMU Bare Metal\n",
			},
			want: true,
		},
		{
			name: "unknown architecture fails closed",
			arch: "riscv64",
			files: map[string]string{
				"/proc/cpuinfo": x86Bare,
				"/sys/devices/virtual/dmi/id/product_name": "c8g.metal-24xl\n",
			},
			want: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			readFile := func(p string) ([]byte, error) {
				if err, ok := tc.readErrs[p]; ok {
					return nil, err
				}
				if data, ok := tc.files[p]; ok {
					return []byte(data), nil
				}
				return nil, os.ErrNotExist
			}
			stat := func(p string) (os.FileInfo, error) {
				if err, ok := tc.stats[p]; ok {
					if err != nil {
						return nil, err
					}
					return stubFileInfo{}, nil
				}
				return nil, os.ErrNotExist
			}
			if got := hostIsNested(tc.arch, readFile, stat); got != tc.want {
				t.Fatalf("hostIsNested(%s) = %v, want %v", tc.arch, got, tc.want)
			}
		})
	}
}
