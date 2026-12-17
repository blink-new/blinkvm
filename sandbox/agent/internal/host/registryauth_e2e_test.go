//go:build e2e

package host

// A private base image on a real Docker host as root: go test -tags e2e -run E2EPrivateRegistry -v ./internal/host/
// A registry that needs a password holds the base image; `docker build`, run as the build runs it, cannot pull it
// without the build's credentials and pulls it with them (writeDockerConfig), and the configuration is gone after.

import (
	"context"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func docker(ctx context.Context, env []string, stdin string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Env = append(os.Environ(), env...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestE2EPrivateRegistryBaseImage(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	if err := waitDocker(ctx); err != nil {
		t.Fatal(err)
	}
	user, pass := "builder", fmt.Sprintf("pw-%d", rand.Int63())
	htpasswd, err := docker(ctx, nil, "", "run", "--rm", "--entrypoint", "htpasswd", "httpd:2", "-Bbn", user, pass)
	if err != nil {
		t.Fatalf("htpasswd: %v %s", err, htpasswd)
	}
	auth := t.TempDir()
	if err := os.WriteFile(filepath.Join(auth, "htpasswd"), []byte(strings.TrimSpace(htpasswd)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("odr-registry-e2e-%d", rand.Intn(1e6))
	if out, err := docker(ctx, nil, "", "run", "-d", "--name", name, "-p", "127.0.0.1:5055:5000",
		"-v", auth+":/auth", "-e", "REGISTRY_AUTH=htpasswd", "-e", "REGISTRY_AUTH_HTPASSWD_REALM=e2e",
		"-e", "REGISTRY_AUTH_HTPASSWD_PATH=/auth/htpasswd", "registry:2"); err != nil {
		t.Fatalf("registry: %v %s", err, out)
	}
	defer docker(context.Background(), nil, "", "rm", "-f", name)
	time.Sleep(2 * time.Second)

	creds := []RegistryCred{{Server: "localhost:5055", Username: user, Password: pass}}
	cfg, err := writeDockerConfig(t.TempDir(), creds)
	if err != nil {
		t.Fatal(err)
	}
	withCreds := []string{"DOCKER_BUILDKIT=1", "DOCKER_CONFIG=" + cfg}
	base := "localhost:5055/private/base:1"
	if out, err := docker(ctx, nil, "", "pull", "busybox:1.36"); err != nil {
		t.Fatalf("pull busybox: %v %s", err, out)
	}
	if out, err := docker(ctx, nil, "", "tag", "busybox:1.36", base); err != nil {
		t.Fatalf("tag: %v %s", err, out)
	}
	if out, err := docker(ctx, nil, "", "push", base); err == nil {
		t.Fatalf("the registry took a push with no password: %s", out)
	}
	if out, err := docker(ctx, withCreds, "", "push", base); err != nil {
		t.Fatalf("push with the build's credentials: %v %s", err, out)
	}
	if out, err := docker(ctx, nil, "", "rmi", base); err != nil {
		t.Fatalf("rmi: %v %s", err, out)
	}
	dockerfile := "FROM " + base + "\nRUN echo built-from-private\n"
	// Without the credentials the build cannot pull its base, as `docker build` runs with no configuration of its own.
	empty := t.TempDir()
	out, err := docker(ctx, []string{"DOCKER_BUILDKIT=1", "DOCKER_CONFIG=" + empty}, dockerfile,
		"build", "--no-cache", "--progress", "plain", "-t", "odr-e2e-private:no-creds", "-")
	if err == nil {
		t.Fatalf("a build pulled a private base with no credentials:\n%s", out)
	}
	if !strings.Contains(strings.ToLower(out), "unauthorized") && !strings.Contains(strings.ToLower(out), "authorization") {
		t.Fatalf("the refused build does not say why:\n%s", out)
	}
	// With them it pulls and builds, and the log never holds the password.
	out, err = docker(ctx, withCreds, dockerfile,
		"build", "--no-cache", "--progress", "plain", "-t", "odr-e2e-private:creds", "-")
	if err != nil {
		t.Fatalf("a build with the credentials failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "built-from-private") {
		t.Fatalf("the build did not run its step:\n%s", out)
	}
	if strings.Contains(out, pass) {
		t.Fatal("the build's log holds the password")
	}
	_, _ = docker(context.Background(), nil, "", "rmi", "-f", "odr-e2e-private:creds", "busybox:1.36")
	t.Logf("a private base pulled with the build's credentials and was refused without them")
}
