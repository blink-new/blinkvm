//go:build linux

package jail

import (
	"reflect"
	"strings"
	"testing"
)

func TestTmpfsMountsUnder(t *testing.T) {
	mi := strings.Join([]string{
		"100 1 0:50 / /sys/fs/cgroup rw,nosuid - cgroup2 cgroup2 rw",
		"101 1 259:1 / /srv/jail/firecracker/vm1/root/image/vmlinux ro - xfs /dev/nvme1n1 rw",
		"102 1 0:60 / /srv/jail/firecracker/vm1/root/ckpt/golden rw,nosuid,nodev,noexec - tmpfs tmpfs rw",
		"103 1 0:61 / /srv/jail/firecracker/vm1/root/ckpt.moved/golden/sub rw,nosuid - tmpfs tmpfs rw",
		"104 1 0:62 / /srv/jail/firecracker/vm10/root/ckpt/golden rw,nosuid - tmpfs tmpfs rw",
		"105 1 0:63 / /srv/jail/firecracker/vm1/root rw,nosuid - tmpfs tmpfs rw",
	}, "\n")
	got := tmpfsMountsUnder(mi, "/srv/jail/firecracker/vm1/root")
	want := []string{
		"/srv/jail/firecracker/vm1/root/ckpt.moved/golden/sub",
		"/srv/jail/firecracker/vm1/root/ckpt/golden",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("tmpfsMountsUnder = %v, want %v", got, want)
	}
}
