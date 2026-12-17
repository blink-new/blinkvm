package host

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestDefaultImageIsNamedOnceAndPinned(t *testing.T) {
	if got := DefaultImageRef(); !regexp.MustCompile(`^[a-z0-9-]+:[0-9]+$`).MatchString(got) {
		t.Fatalf("ref %q", got)
	}
	b, _ := defaultImageFiles.ReadFile("sandbox-image/Dockerfile")
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "FROM ") && !strings.Contains(line, "@sha256:") {
			t.Errorf("base image not pinned by digest: %s", line)
		}
	}
	if !strings.Contains(string(b), "ARG DEBIAN_SNAPSHOT=") {
		t.Error("Debian packages must come from a pinned snapshot")
	}
}

// A sandbox made on an earlier default image (its record says sandbox-default:1 or :2) prepares and resumes on the current
// one, which machine images carry; every other image, a later or malformed version among them, is itself.
func TestEarlierDefaultImagesRunTheCurrentOne(t *testing.T) {
	cur := DefaultImageRef()
	name, _, _ := strings.Cut(cur, ":")
	if cur != "sandbox-default:3" {
		t.Fatalf("the default image is %s; update this test with the version bump", cur)
	}
	for ref, want := range map[string]string{
		name + ":1":        cur,
		name + ":2":        cur,
		name + ":3":        cur,
		name + ":4":        name + ":4",
		name + ":0":        name + ":0",
		name + ":01":       name + ":01",
		name + ":latest":   name + ":latest",
		name:               name,
		"python:3.12-slim": "python:3.12-slim",
		"other:1":          "other:1",
		"":                 "",
	} {
		if got := defaultImageFor(ref); got != want {
			t.Errorf("defaultImageFor(%q) = %q, want %q", ref, got, want)
		}
	}
}

// The current default image runs where the machine has it; a machine image baked before this agent's release runs
// the newest earlier version it carries; only a machine with no default image builds the current one.
func TestTheDefaultImageRunsWhatTheMachineHasAndBuildsOnlyWhenItHasNone(t *testing.T) {
	cur := DefaultImageRef()
	name, _, _ := strings.Cut(cur, ":")
	for _, c := range []struct {
		have  []string
		want  string
		build bool
	}{
		{[]string{cur, name + ":1"}, cur, false},
		{[]string{name + ":1"}, name + ":1", false},
		// Today's machine image carries :2 only: a :3 agent runs it and never builds on the machine.
		{[]string{name + ":2"}, name + ":2", false},
		{[]string{name + ":1", name + ":2"}, name + ":2", false},
		{[]string{"python:3.12-slim", name + ":9"}, cur, true},
		{nil, cur, true},
	} {
		ref, build := defaultImageToRun(func(r string) bool { return slices.Contains(c.have, r) })
		if ref != c.want || build != c.build {
			t.Errorf("machine with %v: runs %s (build %t), want %s (build %t)", c.have, ref, build, c.want, c.build)
		}
	}
}

// A version of the default image the machine has runs exactly as asked: a deployment that pins sandbox-default:1 on
// machines that carry it keeps it. One the machine lacks runs as the machine's own version.
func TestAPinnedEarlierDefaultImageRunsWhereTheMachineHasIt(t *testing.T) {
	name, _, _ := strings.Cut(DefaultImageRef(), ":")
	v1 := name + ":1"
	if ref, build := machineDefaultImage(v1, func(r string) bool { return r == v1 }); ref != v1 || build {
		t.Fatalf("a pinned :1 on a machine with :1 runs %s (build %t)", ref, build)
	}
	if ref, build := machineDefaultImage(v1, func(r string) bool { return r == DefaultImageRef() }); ref != DefaultImageRef() || build {
		t.Fatalf("a :1 sandbox on a machine with only the current image runs %s (build %t)", ref, build)
	}
	if ref, build := machineDefaultImage(DefaultImageRef(), func(r string) bool { return r == v1 }); ref != v1 || build {
		t.Fatalf("the current image on a machine baked with :1 runs %s (build %t)", ref, build)
	}
}
