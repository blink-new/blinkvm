package host

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestImageEnvFileAssignsOnly: the init that sources the file only assigns what the image set, whatever the values
// hold; names a shell cannot assign are left out, and an image whose user is not root is refused.
func TestImageEnvFileAssignsOnly(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	env := []string{
		"PATH=/opt/tool/bin:/usr/bin",
		"QUOTE=it's $(touch " + marker + ") `touch " + marker + "`",
		"NEWLINE=a\ntouch " + marker,
		"BAD-NAME=x",
		"=nothing",
	}
	text, err := imageEnvFile(env, "/app dir/'x'", "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(text, "BAD-NAME") {
		t.Fatalf("an invalid name was kept: %q", text)
	}
	script := text + `printf '%s|%s|%s|%s' "$PATH" "$QUOTE" "$NEWLINE" "$ODR_IMAGE_WORKDIR"`
	out, err := exec.Command("sh", "-c", script).Output()
	if err != nil {
		t.Fatalf("sourcing the file: %v", err)
	}
	want := "/opt/tool/bin:/usr/bin|it's $(touch " + marker + ") `touch " + marker + "`|a\ntouch " + marker + "|/app dir/'x'"
	if string(out) != want {
		t.Fatalf("assigned %q, want %q", out, want)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a value ran a command")
	}
	for _, u := range []string{"", "root", "0", "0:0", "root:root"} {
		if _, err := imageEnvFile(nil, "", u); err != nil {
			t.Fatalf("user %q refused: %v", u, err)
		}
	}
	for _, u := range []string{"node", "1000", "app:app", "0:1234"} {
		if _, err := imageEnvFile(nil, "", u); err == nil {
			t.Fatalf("user %q accepted", u)
		}
	}
	// HOME as the runtime reads it: the last entry wins, and an empty last one leaves it to the accounts.
	if text, _ := imageEnvFile([]string{"HOME=/opt", "HOME="}, "", ""); strings.Contains(text, "HOME") {
		t.Fatalf("an emptied HOME was kept: %q", text)
	}
	if text, _ := imageEnvFile([]string{"HOME=", "HOME=/srv"}, "", ""); !strings.Contains(text, "export HOME='/srv'") {
		t.Fatalf("the last HOME was not kept: %q", text)
	}
	// A working directory the init mounts empty keeps the image on machines; its own /tmp and /run are its disk's.
	for _, w := range []string{"/dev", "/proc/x", "sys"} {
		if _, err := imageEnvFile(nil, w, ""); err == nil {
			t.Fatalf("WORKDIR %q accepted", w)
		}
	}
	for _, w := range []string{"/tmp", "/tmp/app", "run/x"} {
		if _, err := imageEnvFile(nil, w, ""); err != nil {
			t.Fatalf("WORKDIR %q refused: %v", w, err)
		}
	}
}
