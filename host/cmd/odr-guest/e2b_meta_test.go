package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, root, rel, content string, mode os.FileMode) {
	t.Helper()
	p := filepath.Join(root, strings.TrimPrefix(rel, "/"))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func TestReadE2bMeta(t *testing.T) {
	const passwd = "root:x:0:0:root:/root:/bin/sh\nuser:x:1000:1000::/home/user:/bin/bash\napp:x:1001:1001::/home/app:/bin/bash\n"

	t.Run("named user, workdir, golden-started hook", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, root, "/etc/passwd", passwd, 0o644)
		writeFile(t, root, "/etc/e2b/user", "app\n", 0o644)
		writeFile(t, root, "/etc/e2b/user-workdir", "/workspace\n", 0o644)
		writeFile(t, root, "/etc/e2b/start", "#!/bin/sh\n", 0o755)
		writeFile(t, root, "/run/e2b-golden-started", "", 0o644)

		got := readE2bMeta(root)
		if got.ProbeError || got.HasEnvHelper || !got.HasStartHook || !got.StartReady {
			t.Fatalf("unexpected flags: %+v", got)
		}
		if got.User != "app" || got.Home != "/home/app" || got.Workdir != "/workspace" {
			t.Fatalf("unexpected user/workdir: %+v", got)
		}
	})

	t.Run("numeric uid with leading zeros and env helper", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, root, "/etc/passwd", passwd, 0o644)
		writeFile(t, root, "/etc/e2b/user", "001001", 0o644)
		writeFile(t, root, "/usr/local/bin/e2b-envs.py", "# helper", 0o755)

		got := readE2bMeta(root)
		if got.User != "app" || got.Home != "/home/app" || !got.HasEnvHelper || got.HasStartHook {
			t.Fatalf("unexpected meta: %+v", got)
		}
	})

	t.Run("unknown account keeps workdir, no markers is empty without error", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, root, "/etc/passwd", passwd, 0o644)
		writeFile(t, root, "/etc/e2b/user", "ghost\n", 0o644)
		writeFile(t, root, "/etc/e2b/user-workdir", "/srv\n", 0o644)
		writeFile(t, root, "/etc/e2b/start", "#!/bin/sh\n", 0o644) // non-executable

		got := readE2bMeta(root)
		if got.ProbeError || got.User != "" || got.Home != "" || got.Workdir != "/srv" || got.HasStartHook {
			t.Fatalf("unexpected meta: %+v", got)
		}

		empty := readE2bMeta(t.TempDir())
		if empty.ProbeError || empty.User != "" || empty.Workdir != "" || empty.HasStartHook {
			t.Fatalf("unexpected empty meta: %+v", empty)
		}
	})

	t.Run("non-regular or oversized marker sets ProbeError", func(t *testing.T) {
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "etc/e2b/user"), 0o755); err != nil {
			t.Fatal(err)
		}
		if got := readE2bMeta(root); !got.ProbeError {
			t.Fatalf("expected ProbeError for directory marker, got %+v", got)
		}

		root2 := t.TempDir()
		writeFile(t, root2, "/etc/e2b/user-workdir", "/"+strings.Repeat("a", 2000), 0o644)
		if got := readE2bMeta(root2); !got.ProbeError {
			t.Fatalf("expected ProbeError for oversized marker, got %+v", got)
		}
	})

	t.Run("missing /etc/passwd when user marker is set sets ProbeError", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, root, "/etc/e2b/user", "app\n", 0o644)
		if got := readE2bMeta(root); !got.ProbeError {
			t.Fatalf("expected ProbeError when /etc/passwd is missing, got %+v", got)
		}
	})

	t.Run("JSON-escaping inflation and oversized passwd home cap pong size with ProbeError", func(t *testing.T) {
		root := t.TempDir()
		// 700 '<' chars is under 1024 B raw, but JSON escapes each to \u003c (4200 B > 2048 B).
		writeFile(t, root, "/etc/e2b/user-workdir", "/"+strings.Repeat("<", 700), 0o644)
		if got := readE2bMeta(root); !got.ProbeError {
			t.Fatalf("expected ProbeError for JSON-inflated workdir, got %+v", got)
		}

		root2 := t.TempDir()
		longHome := "/" + strings.Repeat("h", 3000)
		writeFile(t, root2, "/etc/passwd", "app:x:1001:1001::"+longHome+":/bin/bash\n", 0o644)
		writeFile(t, root2, "/etc/e2b/user", "app\n", 0o644)
		if got := readE2bMeta(root2); !got.ProbeError {
			t.Fatalf("expected ProbeError for oversized passwd home, got %+v", got)
		}
	})

	t.Run("executable directory at /etc/e2b/start sets ProbeError", func(t *testing.T) {
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "etc/e2b/start"), 0o755); err != nil {
			t.Fatal(err)
		}
		if got := readE2bMeta(root); !got.ProbeError {
			t.Fatalf("expected ProbeError for directory at /etc/e2b/start, got %+v", got)
		}
	})

	t.Run("symlinks on marker files: valid resolves, dangling is treated as missing", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, root, "/etc/passwd", passwd, 0o644)
		writeFile(t, root, "/etc/e2b/target-user", "app\n", 0o644)
		if err := os.Symlink(filepath.Join(root, "etc/e2b/target-user"), filepath.Join(root, "etc/e2b/user")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(root, "etc/e2b/missing"), filepath.Join(root, "etc/e2b/user-workdir")); err != nil {
			t.Fatal(err)
		}
		got := readE2bMeta(root)
		if got.ProbeError || got.User != "app" || got.Home != "/home/app" || got.Workdir != "" {
			t.Fatalf("unexpected symlink meta: %+v", got)
		}
	})
}

func TestReadConfiguredE2bMeta(t *testing.T) {
	t.Run("non-E2B template returns nil", func(t *testing.T) {
		if got := readConfiguredE2bMeta(t.TempDir()); got != nil {
			t.Fatalf("expected nil for non-E2B image, got %+v", got)
		}
	})

	t.Run("code-interpreter-v1 configured template populates flags", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, root, "/etc/e2b/start", "#!/bin/sh\n", 0o755)
		writeFile(t, root, "/run/e2b-golden-started", "", 0o644)
		writeFile(t, root, "/usr/local/bin/e2b-envs.py", "# helper", 0o755)

		got := readConfiguredE2bMeta(root)
		if got == nil {
			t.Fatal("expected non-nil E2bMeta for code-interpreter-v1 markers")
		}
		if got.ProbeError || !got.HasStartHook || !got.StartReady || !got.HasEnvHelper || got.User != "" || got.Home != "" || got.Workdir != "" {
			t.Fatalf("unexpected configured E2bMeta: %+v", got)
		}
	})

	t.Run("malformed marker returns non-nil ProbeError", func(t *testing.T) {
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "etc/e2b/start"), 0o755); err != nil {
			t.Fatal(err)
		}
		got := readConfiguredE2bMeta(root)
		if got == nil || !got.ProbeError {
			t.Fatalf("expected non-nil ProbeError, got %+v", got)
		}
	})
}
