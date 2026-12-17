//go:build linux

package vm

import (
	"strings"
	"testing"

	"github.com/blink-new/blinkvm/host/internal/jail"
)

func TestWakeStaysInItsTrustDomain(t *testing.T) {
	jailed := Local{Dir: "/x", Team: 810001, held: &jail.Checkpoint{GID: 810001}}
	unjailed := Local{Dir: "/x"}
	cases := []struct {
		name string
		l    Local
		iso  *Isolation
		want string
	}{
		{"another domain", jailed, &Isolation{Team: 810002}, "trust domain 810001, not 810002"},
		// The domain comes from the handle the daemon wrote, not from the caller's copy of the Local.
		{"a Local relabelled by its caller", Local{Dir: "/x", Team: 810002, held: &jail.Checkpoint{GID: 810001}},
			&Isolation{Team: 810002}, "trust domain 810001, not 810002"},
		{"a jailed checkpoint unjailed", jailed, nil, "wakes only in a jail"},
		{"an unjailed checkpoint in a jail", unjailed, &Isolation{Team: 810001}, "wakes only in a jail"},
		// The right domain gets as far as the directory, which this checkpoint (never opened) does not have.
		{"its own domain", jailed, &Isolation{Team: 810001}, "removed with its VM"},
	}
	for _, c := range cases {
		o := RestoreOptions{Isolation: c.iso}
		_, _, err := wakeDir(c.l, &o)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want an error with %q", c.name, err, c.want)
		}
	}
	o := RestoreOptions{}
	if dir, done, err := wakeDir(unjailed, &o); err != nil || dir != "/x" {
		t.Fatalf("unjailed wake: %q %v", dir, err)
	} else {
		done()
	}
}

func TestJailRel(t *testing.T) {
	j := &jail.Jail{Dir: "/srv/jails/firecracker/vm3/root"}
	for in, want := range map[string]string{
		"/image/base.mem": "image/base.mem",
		"/srv/jails/firecracker/vm3/root/ckpt/c/mem": "ckpt/c/mem",
	} {
		if got := jailRel(j, in); got != want {
			t.Errorf("jailRel(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestValidateWakeSourceEnforcesDomainAndParent(t *testing.T) {
	fromA := Local{Team: 810001, held: &jail.Checkpoint{GID: 810001}, parentID: "parent-a"}
	cases := []struct {
		name           string
		l              Local
		gid            int
		expectedParent string
		wantErr        string
	}{
		{"matching domain and parent", fromA, 810001, "parent-a", ""},
		{"matching domain, no parent pin", fromA, 810001, "", ""},
		{"foreign trust domain", fromA, 810002, "parent-a", "another trust domain"},
		{"relabelled Team field", Local{Team: 810002, held: &jail.Checkpoint{GID: 810001}, parentID: "parent-a"}, 810002, "parent-a", "another trust domain"},
		{"missing held handle", Local{Team: 810001, parentID: "parent-a"}, 810001, "parent-a", "another trust domain"},
		{"same domain, different parent VM", fromA, 810001, "parent-a2", "belongs to VM \"parent-a\", not requesting parent \"parent-a2\""},
	}
	for _, tc := range cases {
		err := validateWakeSource(tc.l, "1001", tc.gid, tc.expectedParent)
		if tc.wantErr == "" && err != nil {
			t.Errorf("%s: unexpected error: %v", tc.name, err)
		}
		if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
			t.Errorf("%s: got %v, want substring %q", tc.name, err, tc.wantErr)
		}
	}
}
