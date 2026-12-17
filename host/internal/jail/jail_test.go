package jail

import (
	"strings"
	"testing"
)

func TestJailerArgs(t *testing.T) {
	j := &Jail{
		cfg:    Config{Jailer: "/srv/bin/jailer", VMM: "/srv/bin/firecracker", Root: "/srv/jail", Cgroup: "odr", NoFile: 2048},
		ID:     "vm7",
		UID:    900007,
		GID:    800000,
		NetNS:  "/var/run/netns/odr7",
		limits: Limits{"pids.max": "64", "memory.max": "1024"},
	}
	got := strings.Join(j.JailerArgs("--api-sock", "/run/api.sock"), " ")
	want := "/srv/bin/jailer --id vm7 --exec-file /srv/bin/firecracker --uid 900007 --gid 800000 --chroot-base-dir /srv/jail " +
		"--resource-limit no-file=2048 --netns /var/run/netns/odr7 -- --api-sock /run/api.sock"
	if got != want {
		t.Fatalf("default (daemon-made cgroup):\n got %s\nwant %s", got, want)
	}
	j.cfg.JailerCgroup = true
	got = strings.Join(j.JailerArgs(), " ")
	if !strings.Contains(got, "--cgroup-version 2 --parent-cgroup odr --cgroup memory.max=1024 --cgroup pids.max=64 --") {
		t.Fatalf("jailer-made cgroup: %s", got)
	}
}

func TestPlaceNamesStayInside(t *testing.T) {
	for _, bad := range []string{"", "/", "..", "../etc/passwd", "a/../../b"} {
		if _, err := cleanName(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	for in, want := range map[string]string{"mem": "/mem", "/run/api.sock": "/run/api.sock", "dev/ublkb3": "/dev/ublkb3"} {
		if got, err := cleanName(in); err != nil || got != want {
			t.Errorf("%q: got %q %v, want %q", in, got, err, want)
		}
	}
}

func TestDirMatchesTheJailerLayout(t *testing.T) {
	if got := Dir("/srv/jail", "/srv/bin/firecracker", ID(3)); got != "/srv/jail/firecracker/vm3/root" {
		t.Fatal(got)
	}
	if _, err := ParseKind("chroot"); err == nil {
		t.Fatal("unknown kind accepted")
	}
}
