package jail

import (
	"os"
	"path/filepath"
	"testing"
)

// sysfsWith lays out a fake /sys with the online CPUs and cpu0's thread siblings (none: no topology file).
func sysfsWith(t *testing.T, online, first, siblings string) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "devices/system/cpu")
	if err := os.MkdirAll(filepath.Join(dir, "cpu"+first, "topology"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "online"), []byte(online+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if siblings != "" {
		if err := os.WriteFile(filepath.Join(dir, "cpu"+first, "topology/thread_siblings_list"), []byte(siblings+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestDefaultReservationIsTheLowestWholeCore(t *testing.T) {
	for _, c := range []struct{ name, online, first, siblings, want string }{
		{"x86-64 with SMT, siblings apart", "0-7", "0", "0,4", "0,4"},
		{"x86-64 with SMT, siblings adjacent", "0-15", "0", "0-1", "0-1"},
		{"arm64, one thread a core", "0-95", "0", "0", "0"},
		{"lowest CPU not 0", "2-7", "2", "2,6", "2,6"},
		{"no topology", "0-3", "0", "", "0"},
	} {
		got, err := defaultReserved(sysfsWith(t, c.online, c.first, c.siblings))
		if err != nil || got != c.want {
			t.Errorf("%s: %q %v, want %q", c.name, got, err, c.want)
		}
	}
}
