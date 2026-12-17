package guest

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A command run as a user takes the user's own group first, then every group the group file lists the user in (E2B's
// user is in sudo, 27), each once; a user listed nowhere keeps only its own group.
func TestGroupsOfAreTheUsersOwnThenEachItIsAMemberOf(t *testing.T) {
	path := filepath.Join(t.TempDir(), "group")
	if err := os.WriteFile(path, []byte("root:x:0:\nsudo:x:27:user\nbad\nusers:x:100:other,user\nuser:x:1000:\n"+
		"docker:x:999:other\nsudo2:x:27:user\nhuge:x:4294967295:user\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := groupsOf(path, "user", 1000); !slices.Equal(got, []uint32{1000, 27, 100}) {
		t.Fatalf("user's groups: %v", got)
	}
	if got := groupsOf(path, "nobody", 65534); !slices.Equal(got, []uint32{65534}) {
		t.Fatalf("nobody's groups: %v", got)
	}
	if got := groupsOf(filepath.Join(t.TempDir(), "none"), "user", 1000); !slices.Equal(got, []uint32{1000}) {
		t.Fatalf("without a group file: %v", got)
	}
}

// A command run as a user who is in a supplementary group shows it in `id -G`, as on E2B (run as root, which may set
// groups; skipped otherwise).
func TestACommandAsAUserHasItsSupplementaryGroups(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to run a command as another user")
	}
	if _, err := exec.LookPath("id"); err != nil {
		t.Skip("no id")
	}
	path := filepath.Join(t.TempDir(), "group")
	if err := os.WriteFile(path, []byte("nogroup:x:65534:\nextra:x:4242:nobody\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := groupFile
	groupFile = path
	t.Cleanup(func() { groupFile = old })
	ps := NewProcs(os.Environ)
	c, err := ps.BuildCmd(ExecSpec{Cmd: []string{"id", "-G"}, User: "nobody"})
	if err != nil {
		t.Fatal(err)
	}
	c.Dir = "/"
	out, err := c.Output()
	if err != nil {
		t.Fatalf("id -G: %v", err)
	}
	if got := strings.Fields(string(out)); !slices.Contains(got, "4242") {
		t.Fatalf("id -G as nobody: %q, want 4242 among them", out)
	}
}
