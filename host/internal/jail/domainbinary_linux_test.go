//go:build linux

package jail

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// TestDomainBinaryConcurrentFirstCopies: many launches of one trust domain at once (a sandbox team's creates beside
// its ready clones) each get the domain's VMM copy, whole, and none fails on another's temporary file.
func TestDomainBinaryConcurrentFirstCopies(t *testing.T) {
	root := t.TempDir()
	vmm := filepath.Join(t.TempDir(), "firecracker")
	want := bytes.Repeat([]byte("vmm-binary-"), 1<<16)
	if err := os.WriteFile(vmm, want, 0o755); err != nil {
		t.Fatal(err)
	}
	c := Config{VMM: vmm, Root: root}
	var wg sync.WaitGroup
	errs := make([]error, 32)
	paths := make([]string, 32)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			paths[i], errs[i] = domainBinary(c, 810001)
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("launch %d: %v", i, err)
		}
		if paths[i] != paths[0] {
			t.Fatalf("launch %d got %s, launch 0 %s", i, paths[i], paths[0])
		}
	}
	got, err := os.ReadFile(paths[0])
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("the domain's VMM copy is not the VMM (%d of %d bytes, %v)", len(got), len(want), err)
	}
	if left, _ := filepath.Glob(filepath.Join(root, "bin", "810001", "*.tmp")); len(left) != 0 {
		t.Fatalf("temporary copies left behind: %v", left)
	}
}

// DomainVMM names the domain's own copy that domainBinary makes, outside the jail, never the jail's link to it.
func TestDomainVMMNamesTheDomainCopy(t *testing.T) {
	root := t.TempDir()
	vmm := filepath.Join(t.TempDir(), "firecracker")
	if err := os.WriteFile(vmm, []byte("vmm"), 0o755); err != nil {
		t.Fatal(err)
	}
	c := Config{VMM: vmm, Root: root}
	made, err := domainBinary(c, 810002)
	if err != nil {
		t.Fatal(err)
	}
	j := &Jail{cfg: c, GID: 810002, Dir: filepath.Join(root, "j1")}
	if got := j.DomainVMM(); got != made {
		t.Fatalf("DomainVMM = %s, want the domain copy %s", got, made)
	}
	if rel, err := filepath.Rel(j.Dir, j.DomainVMM()); err == nil && !filepath.IsAbs(rel) && rel != ".." && !strings.HasPrefix(rel, "../") {
		t.Fatalf("DomainVMM %s is inside the jail %s", j.DomainVMM(), j.Dir)
	}
}
