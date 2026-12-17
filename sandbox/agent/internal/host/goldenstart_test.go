package host

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if port := os.Getenv("ODR_TEST_TCP_SERVER_PORT"); port != "" {
		ln, err := net.Listen("tcp", "127.0.0.1:"+port)
		if err != nil {
			os.Exit(2)
		}
		for {
			c, err := ln.Accept()
			if err != nil {
				os.Exit(0)
			}
			_, _ = io.WriteString(c, "ok\n")
			_ = c.Close()
		}
	}
	os.Exit(m.Run())
}

// initGoldenStart is the golden-start step of the init template-rootfs.sh writes, with its paths under root and its
// "kill every process" (the init's, as the first process) made harmless for a test.
func initGoldenStart(t *testing.T, root string) string {
	t.Helper()
	i := strings.Index(templateRootfsScript, "cat > \"$r/sbin/odr-init\" <<'INIT'\n")
	j := strings.Index(templateRootfsScript, "\nINIT\n")
	if i < 0 || j < i {
		t.Fatal("no init in template-rootfs.sh")
	}
	init := templateRootfsScript[i:j]
	a := strings.Index(init, "if [ -x /etc/e2b/start ]")
	b := strings.Index(init, "\nfi\n# The data-plane agent")
	if a < 0 || b < a {
		t.Fatal("no golden start in the init")
	}
	step := init[a : b+len("\nfi\n")]
	for _, p := range []string{"/etc/e2b/start", "/etc/odr/no-golden-start", "/run/e2b-golden-started",
		"/run/e2b-golden-boot", "/run/e2b-start.pid", "/run/e2b-start.boot", "/run/blinkvm-start.pid"} {
		step = strings.ReplaceAll(step, p, root+p)
	}
	return strings.ReplaceAll(step, "kill -9 -1", ": kill -9 -1")
}

// A public template's first-create golden (issue 1250) boots without the template's golden start: with the host's
// marker (/etc/odr/no-golden-start) the init starts no service and writes no /run/e2b-golden-started, so each sandbox's
// create starts its own, with its own environment and random state; without it (a team's own golden) the service starts
// once, as before. The init says it honours the marker, on the line the host reads, and the build strips a marker an
// image ships.
func TestTheInitSkipsTheGoldenStartOnTheHostsMarker(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the init's step reads /proc")
	}
	if _, err := exec.LookPath("setsid"); err != nil {
		t.Skip("no setsid")
	}
	if !strings.Contains(templateRootfsScript, "<<'INIT'\n#!/bin/sh\n# odr-init-features: golden-start-marker\n") {
		t.Fatal("the init does not carry its golden-start-marker feature line (the host reads it)")
	}
	if !strings.Contains(templateRootfsScript, " etc/odr/no-golden-start; do rm -rf \"$r/$f\"; done") {
		t.Fatal("the build does not strip a marker an image ships")
	}
	for _, marked := range []bool{false, true} {
		root := t.TempDir()
		for _, d := range []string{"etc/e2b", "etc/odr", "run", "usr/local/bin"} {
			if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		// The start command leaves its service running and says which process it is, as a ready one does.
		start := "#!/bin/sh\nsleep 30 &\necho $! > " + root + "/run/e2b-start.pid\n"
		if err := os.WriteFile(filepath.Join(root, "etc/e2b/start"), []byte(start), 0o755); err != nil {
			t.Fatal(err)
		}
		if marked {
			if err := os.WriteFile(filepath.Join(root, "etc/odr/no-golden-start"), []byte("1\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		out, err := exec.Command("sh", "-c", initGoldenStart(t, root)).CombinedOutput()
		if err != nil {
			t.Fatalf("the init's golden start: %v %s", err, out)
		}
		if b, err := os.ReadFile(filepath.Join(root, "run/e2b-start.pid")); err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && pid > 1 {
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
		_, err = os.Stat(filepath.Join(root, "run/e2b-golden-started"))
		started := err == nil
		if marked && started {
			t.Fatal("a golden with the host's marker started the template's service: every team would share its state")
		}
		if _, err := os.Stat(filepath.Join(root, "run/e2b-golden-boot")); err == nil {
			t.Fatal("the golden start left /run/e2b-golden-boot")
		}
		if !marked && !started {
			t.Fatal("a team's own golden did not start the template's service")
		}
	}
}

func TestTheInitCreatesDevStdioLinksBeforeGoldenStart(t *testing.T) {
	i := strings.Index(templateRootfsScript, "cat > \"$r/sbin/odr-init\" <<'INIT'\n")
	j := strings.Index(templateRootfsScript, "\nINIT\n")
	if i < 0 || j < i {
		t.Fatal("no init in template-rootfs.sh")
	}
	initScript := templateRootfsScript[i:j]
	startIdx := strings.Index(initScript, "if [ -x /etc/e2b/start ]")
	if startIdx < 0 {
		t.Fatal("no golden start in the init")
	}
	preStart := initScript[:startIdx]

	var linkLines []string
	for _, line := range strings.Split(preStart, "\n") {
		if strings.Contains(line, "ln -s /proc/self/fd") {
			linkLines = append(linkLines, line)
		}
	}
	if len(linkLines) != 4 {
		t.Fatalf("expected 4 /dev stdio/fd symlink lines before /etc/e2b/start, got %d: %v", len(linkLines), linkLines)
	}

	dev := t.TempDir()
	script := strings.ReplaceAll(strings.Join(linkLines, "\n")+"\n", "/dev/", dev+"/")
	if out, err := exec.Command("sh", "-c", script).CombinedOutput(); err != nil {
		t.Fatalf("running init /dev link lines failed: %v %s", err, out)
	}
	want := map[string]string{
		"fd":     "/proc/self/fd",
		"stdin":  "/proc/self/fd/0",
		"stdout": "/proc/self/fd/1",
		"stderr": "/proc/self/fd/2",
	}
	for name, target := range want {
		got, err := os.Readlink(filepath.Join(dev, name))
		if err != nil {
			t.Fatalf("readlink %s: %v", name, err)
		}
		if got != target {
			t.Fatalf("%s -> %q, want %q", name, got, target)
		}
	}
	// Running a second time (when links already exist, even dangling) must also succeed cleanly.
	if out, err := exec.Command("sh", "-c", script).CombinedOutput(); err != nil {
		t.Fatalf("second run of init /dev link lines failed: %v %s", err, out)
	}
}

func freeLocalPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

// Regression test: both the current SDK startHookScript (/run/e2b-start.pid + /run/e2b-start.boot + golden-started
// short-circuit) and legacy SDK templates (/run/blinkvm-start.pid) must keep their listening service alive through
// odr-init's golden boot, write /run/e2b-golden-started (which odr-guest reports as startReady=true), and answer on
// their port immediately.
func TestGoldenStartKeepsCurrentAndLegacySdkServicesAlive(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the init's step reads /proc")
	}
	if _, err := exec.LookPath("setsid"); err != nil {
		t.Skip("no setsid")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		pidFile string
		modern  bool
	}{
		{name: "current_sdk_e2b_pid", pidFile: "/run/e2b-start.pid", modern: true},
		{name: "legacy_sdk_blinkvm_pid_fallback", pidFile: "/run/blinkvm-start.pid", modern: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			port := freeLocalPort(t)
			root := t.TempDir()
			for _, d := range []string{"etc/e2b", "etc/odr", "run", "var/log"} {
				if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			pidPath := root + tc.pidFile
			bootPath := root + "/run/e2b-start.boot"
			goldenPath := root + "/run/e2b-golden-started"
			logPath := root + "/var/log/blinkvm-start.log"
			var hook string
			if tc.modern {
				hook = fmt.Sprintf(`#!/bin/sh
pidf=%s
running() { p=$(cat "$pidf" 2>/dev/null) || return 1; kill -0 "$p" 2>/dev/null || return 1; st=$(cat "/proc/$p/stat" 2>/dev/null) || return 0; st=${st##*) }; [ "${st%%%% *}" != Z ]; }
if ! running; then rm -f %s; setsid env ODR_TEST_TCP_SERVER_PORT=%d %s >%s 2>&1 </dev/null & echo $! > "$pidf"; cat /proc/sys/kernel/random/boot_id > %s 2>/dev/null || true; fi
__odr_boot=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)
if [ -e %s ] && [ -n "$__odr_boot" ] && [ "$(cat %s 2>/dev/null)" = "$__odr_boot" ]; then exit 0; fi
`, pidPath, goldenPath, port, exe, logPath, bootPath, goldenPath, bootPath)
			} else {
				hook = fmt.Sprintf(`#!/bin/sh
pidf=%s
running() { p=$(cat "$pidf" 2>/dev/null) && kill -0 "$p" 2>/dev/null; }
if ! running; then setsid env ODR_TEST_TCP_SERVER_PORT=%d %s >%s 2>&1 </dev/null & echo $! > "$pidf"; fi
`, pidPath, port, exe, logPath)
			}
			hookPath := filepath.Join(root, "etc/e2b/start")
			if err := os.WriteFile(hookPath, []byte(hook), 0o755); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if b, err := os.ReadFile(pidPath); err == nil {
					if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && pid > 1 {
						_ = syscall.Kill(pid, syscall.SIGKILL)
					}
				}
			}()

			out, err := exec.Command("sh", "-c", initGoldenStart(t, root)).CombinedOutput()
			if err != nil {
				t.Fatalf("odr-init golden start failed: %v %s", err, out)
			}
			if _, err := os.Stat(goldenPath); err != nil {
				t.Fatalf("expected /run/e2b-golden-started (startReady=true) to exist: %v", err)
			}
			// Service must still be listening and answering on its port after golden boot completes.
			var body string
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				conn, derr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 300*time.Millisecond)
				if derr == nil {
					_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
					b, _ := io.ReadAll(conn)
					_ = conn.Close()
					body = string(b)
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			if body != "ok\n" {
				t.Fatalf("expected listening service on port %d to answer \"ok\\n\", got %q", port, body)
			}
			if tc.modern {
				// Re-running /etc/e2b/start in the same boot must short-circuit cleanly without restarting the PID.
				beforePid, _ := os.ReadFile(pidPath)
				if out2, err := exec.Command("sh", hookPath).CombinedOutput(); err != nil {
					t.Fatalf("re-running start hook failed: %v %s", err, out2)
				}
				afterPid, _ := os.ReadFile(pidPath)
				if strings.TrimSpace(string(beforePid)) != strings.TrimSpace(string(afterPid)) {
					t.Fatalf("start hook restarted already-running golden service: before=%s after=%s", beforePid, afterPid)
				}
			}
		})
	}
}
