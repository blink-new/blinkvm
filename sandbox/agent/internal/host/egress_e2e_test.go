//go:build e2e

package host

// The audit's tests for issue 187, on a real Docker host as root: go test -tags e2e -run E2E -v ./internal/host/
//   - a sandbox in allowlist mode cannot resolve a name off its list, while pip install from an allowed index works;
//   - a pull from a registry that resolves to a private address is refused, and a public one still pulls.

import (
	"context"
	"fmt"
	"math/rand"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func dockerRun(t *testing.T, cmd string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	args := append([]string{"run", "--rm", "--network", networkName}, containerDNS("198.18.250.0/24")...)
	args = append(args, "python:3.12-slim", "sh", "-c", cmd)
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
	return string(out), err
}

func TestE2EAllowlistDNSAndPulls(t *testing.T) {
	ctx := context.Background()
	h := New(Config{Subnet: "198.18.250.0/24", Listen: "off"})
	if err := waitDocker(ctx); err != nil {
		t.Fatal(err)
	}
	if err := ensureNetwork(ctx, h.cfg.Subnet); err != nil {
		t.Fatal(err)
	}
	// A public image pulls under the pull rules, which are lifted afterwards.
	if err := pull(ctx, "python:3.12-slim", false); err != nil {
		t.Fatalf("a public image was refused: %v", err)
	}
	// A registry on a private address is refused before any pull starts, by name and by address.
	for _, ref := range []string{"10.0.3.7:5000/team/app", "localhost:5000/app", "169.254.169.254/app"} {
		err := pull(ctx, ref, false)
		if err == nil {
			t.Errorf("%s: %v, want a refusal", ref, err)
		}
	}
	if err := h.setNetwork(ctx, NetworkPolicy{Mode: "allowlist", Allow: []string{"pypi.org", "files.pythonhosted.org"}}); err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("x%08x.example.org", rand.Uint32())
	out, err := dockerRun(t, `python3 -c "import socket,sys
try:
    print(socket.getaddrinfo(sys.argv[1], 80)); sys.exit(1)
except socket.gaierror as e:
    print('refused', e)" `+name)
	if err != nil || !strings.Contains(out, "refused") {
		t.Errorf("a name off the allowlist resolved: %v\n%s", err, out)
	}
	// A real name off the list does not resolve either, by any path the container's resolver takes (Docker's embedded
	// DNS included): a random name would fail with NXDOMAIN even if a query leaked.
	out, err = dockerRun(t, `cat /etc/resolv.conf; python3 -c "import socket,sys
try:
    print('LEAKED', socket.getaddrinfo('www.google.com', 443)[0]); sys.exit(1)
except socket.gaierror as e:
    print('refused', e)"`)
	if err != nil || !strings.Contains(out, "refused") {
		t.Errorf("www.google.com resolved in an allowlist sandbox: %v\n%s", err, out)
	}
	t.Logf("real name: %s", out)
	// The resolver itself is the only DNS: a query sent straight to a public resolver is redirected to it and refused.
	out, err = dockerRun(t, `python3 -c "import socket,struct,sys
q=struct.pack('>HHHHHH',7,256,1,0,0,0)+b''.join(bytes([len(p)])+p.encode() for p in sys.argv[1].split('.'))+b'\0'+struct.pack('>HH',1,1)
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(5); s.sendto(q,('8.8.8.8',53)); a=s.recv(512)
print('rcode', a[3]&15)" `+name)
	if err != nil || !strings.Contains(out, "rcode 5") {
		t.Errorf("a query to 8.8.8.8 was not refused by the host's resolver: %v\n%s", err, out)
	}
	out, err = dockerRun(t, "pip install --no-cache-dir --quiet six && python3 -c 'import six; print(\"six\", six.__version__)'")
	if err != nil || !strings.Contains(out, "six ") {
		t.Errorf("pip install from an allowed index failed: %v\n%s", err, out)
	}
	t.Logf("allowlist DNS refused %s, a direct query to 8.8.8.8 got REFUSED, pip install worked", name)
	// Open mode resolves every name, through the same resolver (so its queries are logged too).
	if err := h.setNetwork(ctx, NetworkPolicy{Mode: "open"}); err != nil {
		t.Fatal(err)
	}
	out, err = dockerRun(t, `python3 -c "import socket; print('resolved', socket.getaddrinfo('www.google.com', 443)[0][4][0])"`)
	if err != nil || !strings.Contains(out, "resolved") {
		t.Errorf("open mode no longer resolves: %v\n%s", err, out)
	}
}
