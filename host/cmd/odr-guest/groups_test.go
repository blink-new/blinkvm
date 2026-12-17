package main

import (
	"reflect"
	"testing"
)

// The groups list is taken only as template-rootfs.sh writes it, holding the primary group 0: an empty, partial or
// otherwise written list stops the agent instead of leaving it with fewer groups.
func TestImageGroupsAreTakenOnlyAsWritten(t *testing.T) {
	for _, c := range []struct {
		in   string
		want []int
	}{
		{"0\n", []int{0}},
		{"0,10,27\n", []int{0, 10, 27}},
		{"0,4294967294", []int{0, 4294967294}},
	} {
		got, ok := parseImageGroups(c.in)
		if !ok || !reflect.DeepEqual(got, c.want) {
			t.Errorf("parseImageGroups(%q) = %v, %v; want %v", c.in, got, ok, c.want)
		}
	}
	for _, in := range []string{"", "\n", "27\n", "0,,27\n", "0,27,\n", "00\n", "0,027\n", "+0\n", "0, 27\n",
		"0\r\n", "0,4294967295\n", "0,4294967296\n", "0\n\n", "-1,0\n", "0,10,10\n", "10,0\n", "0,27,10\n"} {
		if got, ok := parseImageGroups(in); ok {
			t.Errorf("parseImageGroups(%q) = %v; want no list", in, got)
		}
	}
}

// A team's image runs none of its programs before a sandbox's first command: warm-up only says ready, with no runner
// probe (which would run as root in an image that has no runner account) and no runner account looked up.
func TestATeamImageWarmsWithoutRunningAnything(t *testing.T) {
	prev := isTeamImage
	isTeamImage = true
	t.Cleanup(func() { isTeamImage = prev })
	a := &agent{}
	a.warm()
	if !a.ready || a.runnerCred != nil {
		t.Fatalf("after warm: ready %v, runner credential %v; want ready with no runner looked up", a.ready, a.runnerCred)
	}
}
