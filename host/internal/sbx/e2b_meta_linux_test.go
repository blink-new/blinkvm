//go:build linux

package sbx

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/blink-new/blinkvm/host/internal/protocol"
	"github.com/blink-new/blinkvm/host/internal/vm"
)

func TestVMRuntimeE2bMetaOfConfiguredGolden(t *testing.T) {
	orig := &protocol.E2bMeta{
		User:         "user",
		Home:         "/home/user",
		Workdir:      "/home/user",
		HasStartHook: true,
		StartReady:   true,
		HasEnvHelper: true,
	}
	rt := &VMRuntime{
		Goldens: map[string]*vm.Golden{
			"code-interpreter-v1": {Dir: t.TempDir(), VCPUs: 2, MemMiB: 2048, E2bMeta: orig},
			"runner":              {Dir: t.TempDir(), VCPUs: 2, MemMiB: 2048},
		},
	}

	got := rt.E2bMetaOf("acme", "code-interpreter-v1")
	if got == nil {
		t.Fatal("expected E2bMeta for configured code-interpreter-v1 golden, got nil")
	}
	if *got != *orig {
		t.Fatalf("unexpected E2bMeta: got %+v, want %+v", got, orig)
	}
	// Verify defensive copy: mutating the returned pointer must not alter the golden's metadata.
	got.User = "mutated"
	if again := rt.E2bMetaOf("acme", "code-interpreter-v1"); again == nil || again.User != "user" {
		t.Fatalf("golden E2bMeta mutated through returned copy: %+v", again)
	}
	if got := rt.E2bMetaOf("acme", "runner"); got != nil {
		t.Fatalf("expected nil E2bMeta for golden without metadata, got %+v", got)
	}
}

func TestVMRuntimeE2bMetaPersistedOnShapedConfiguredGolden(t *testing.T) {
	work := t.TempDir()
	name := "code-interpreter-v1~4c4096m"
	dir := filepath.Join(work, "shaped-goldens", name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"rootfs.ext4", "mem", "vmstate"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	orig := &protocol.E2bMeta{HasStartHook: true, StartReady: true, HasEnvHelper: true}
	rt := &VMRuntime{WorkRoot: work}
	if _, err := rt.sealTemplateGolden(&vm.Golden{Dir: dir, VCPUs: 4, MemMiB: 4096, E2bMeta: orig}, "", name, "v1"); err != nil {
		t.Fatalf("sealTemplateGolden: %v", err)
	}

	reloaded := &VMRuntime{WorkRoot: work}
	loaded := reloaded.LoadShapedTemplates()
	if len(loaded) != 1 || loaded[0].Name != name || loaded[0].Team != "" {
		t.Fatalf("unexpected loaded shaped templates: %+v", loaded)
	}
	got := reloaded.E2bMetaOf("acme", name)
	if got == nil || *got != *orig {
		t.Fatalf("unexpected reloaded shaped E2bMeta: got %+v, want %+v", got, orig)
	}
}
