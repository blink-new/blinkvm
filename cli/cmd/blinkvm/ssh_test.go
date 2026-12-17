package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// fakeTunnelAPI answers GET /v1/sandboxes/{id}/tcp/{port} as the controller does: echoes each binary message with a
// prefix, says "eof" after the client's {"type":"eof"}, then closes with `closeCode`; port 9 answers 502 before any
// upgrade. It records the Authorization header.
func fakeTunnelAPI(t *testing.T, closeCode websocket.StatusCode, auth *string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*auth = r.Header.Get("Authorization")
		if strings.HasSuffix(r.URL.Path, "/tcp/9") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadGateway)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{
				"code": "port_unreachable", "message": "nothing in the sandbox accepted a connection on port 9",
				"fix": "Start a server that listens on 127.0.0.1:9 in the sandbox, then connect again."}})
			return
		}
		if r.URL.Path != "/v1/sandboxes/h-abc-0123456789abcdef/tcp/2222" {
			http.NotFound(w, r)
			return
		}
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		for {
			typ, b, err := c.Read(r.Context())
			if err != nil {
				return
			}
			if typ == websocket.MessageText && string(b) == `{"type":"eof"}` {
				_ = c.Write(r.Context(), websocket.MessageBinary, []byte("eof\n"))
				_ = c.Close(closeCode, "done")
				return
			}
			_ = c.Write(r.Context(), websocket.MessageBinary, append([]byte("echo:"), b...))
		}
	}))
}

func TestTheTunnelCopiesBothWaysHalfClosesAndSaysWhyItEnded(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var auth string
	srv := fakeTunnelAPI(t, websocket.StatusNormalClosure, &auth)
	defer srv.Close()
	var out bytes.Buffer
	if err := tunnel(ctx, srv.URL, "odr_sk_tunnel", "h-abc-0123456789abcdef", 2222, strings.NewReader("hello\n"), &out); err != nil {
		t.Fatalf("a clean end: %v", err)
	}
	if out.String() != "echo:hello\neof\n" {
		t.Fatalf("output %q", out.String())
	}
	// The key goes in a header, never the URL.
	if auth != "Bearer odr_sk_tunnel" {
		t.Fatalf("authorization %q", auth)
	}
	for code, want := range map[websocket.StatusCode]string{
		4401:                          "revoked or expired",
		websocket.StatusInternalError: "connection in the sandbox was lost",
	} {
		srv := fakeTunnelAPI(t, code, &auth)
		err := tunnel(ctx, srv.URL, "k", "h-abc-0123456789abcdef", 2222, strings.NewReader("x\n"), io.Discard)
		srv.Close()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("close %d: %v, want %q", code, err, want)
		}
	}
	// The API's refusal before the upgrade, with its fix.
	err := tunnel(ctx, srv.URL, "k", "h-abc-0123456789abcdef", 9, strings.NewReader(""), io.Discard)
	if err == nil || !strings.Contains(err.Error(), "port_unreachable") {
		t.Fatalf("a closed port: %v", err)
	}
}

func TestSshRunsWithThisLoginsKeyThePinnedHostKeyAndTheTunnelAsProxy(t *testing.T) {
	argv := sshArgv("/usr/local/bin/blinkvm", "blinkvm-h-abc-01", "h-abc-01", 2222, "user",
		[]string{"-L", "8080:localhost:8080", "uname", "-a"})
	got := strings.Join(argv, " ")
	for _, want := range []string{
		"-F none",
		"-o ControlMaster=no",
		"-o ControlPath=none",
		"-o IdentityFile=id_ed25519",
		"-o CertificateFile=id_ed25519-cert.pub",
		"-o IdentitiesOnly=yes",
		"-o IdentityAgent=none",
		"-o UserKnownHostsFile=known_hosts",
		"-o GlobalKnownHostsFile=known_hosts",
		"-o StrictHostKeyChecking=yes",
		"-o HostKeyAlias=blinkvm-h-abc-01",
		"-o ProxyCommand=/usr/local/bin/blinkvm tcp h-abc-01 2222",
		"-p 2222",
		"-l user",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("ssh argv %q lacks %q", got, want)
		}
	}
	// The sandbox, then the caller's own: a forward and a remote command.
	if !strings.HasSuffix(got, "-l user h-abc-01 -L 8080:localhost:8080 uname -a") {
		t.Fatalf("ssh argv ends %q", got)
	}
	// What OpenSSH itself makes of it (ssh -G resolves it without connecting), run where blinkvm ssh runs it.
	sshBin, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("no ssh here")
	}
	cmd := exec.Command(sshBin, append([]string{"-G"}, sshArgv("'/opt/blink vm/blinkvm'", "blinkvm-h-1", "h-1", 2222, "user", nil)...)...)
	cmd.Dir = filepath.Join(t.TempDir())
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("ssh -G: %v: %s", err, out)
	}
	for _, want := range []string{
		"identityfile id_ed25519\n",
		"certificatefile id_ed25519-cert.pub\n",
		"userknownhostsfile known_hosts\n",
		"globalknownhostsfile known_hosts\n",
		"proxycommand '/opt/blink vm/blinkvm' tcp h-1 2222\n",
		"stricthostkeychecking true\n",
		"controlmaster false\n",
	} {
		if !strings.Contains(string(out), want) {
			t.Fatalf("ssh -G lacks %q:\n%s", want, out)
		}
	}
}

func TestTheProxyCommandRunsThisBinaryWhereverItIs(t *testing.T) {
	for self, want := range map[string]string{
		"/usr/local/bin/blinkvm":  "/usr/local/bin/blinkvm",
		"/Users/a b/it's/blinkvm": `'/Users/a b/it'\''s/blinkvm'`,
		"/opt/100%/blinkvm":       "'/opt/100%%/blinkvm'",
	} {
		if got := proxyExecutable(self); got != want {
			t.Fatalf("proxyExecutable(%q) = %s, want %s", self, got, want)
		}
	}
}

func TestSshIsRefusedOnWindowsWithWhatToUseInstead(t *testing.T) {
	err := sshSupported("windows")
	if err == nil || !strings.Contains(err.Error(), "does not run on Windows") {
		t.Fatalf("windows: %v", err)
	}
	if _, _, fix := describe(err); !strings.Contains(fix, "WSL") || !strings.Contains(fix, "tcp <id> 2222") {
		t.Fatalf("fix %q", fix)
	}
	for _, goos := range []string{"linux", "darwin", "freebsd"} {
		if err := sshSupported(goos); err != nil {
			t.Fatalf("%s: %v", goos, err)
		}
	}
}

func TestOnlyAFewSshOptionsArePassedOn(t *testing.T) {
	for _, ok := range []string{
		"",
		"-L 8080:localhost:8080",
		"-L8080:localhost:8080 -N",
		"-fNL 5432:localhost:5432",
		"-fNL5432:localhost:5432",
		"-tt -v top",
		"-D 1080 -C -q",
		"uname -a -F x",
		"-- -F not-an-option",
	} {
		if err := checkSSHArgs(strings.Fields(ok)); err != nil {
			t.Fatalf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"-F /tmp/config",
		"-S /tmp/control",
		"-o KnownHostsCommand=/bin/true",
		"-oProxyCommand=x",
		"-J jump",
		"-i other_key",
		"-fNo x",
		"-L",
	} {
		if err := checkSSHArgs(strings.Fields(bad)); err == nil {
			t.Fatalf("%q passed on", bad)
		}
	}
}

func TestTheTunnelReportsALocalInputFailure(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var auth string
	srv := fakeTunnelAPI(t, websocket.StatusNormalClosure, &auth)
	defer srv.Close()
	err := tunnel(ctx, srv.URL, "k", "h-abc-0123456789abcdef", 2222, failingReader{}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "reading local input") {
		t.Fatalf("a failed input: %v", err)
	}
	// The API's refusal before the upgrade keeps its code for --json.
	err = tunnel(ctx, srv.URL, "k", "h-abc-0123456789abcdef", 9, strings.NewReader(""), io.Discard)
	var api *APIError
	if !errors.As(err, &api) || api.Code != "port_unreachable" || api.Status != 502 || api.Fix == "" {
		t.Fatalf("a closed port: %#v", err)
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("is a directory") }

func TestAHostSandboxIDIsTakenAsTheFirstArgument(t *testing.T) {
	for _, id := range []string{"h-48f32a70b21f-01501c4c5780b19b", "sbx_abcdefgh"} {
		got, rest, err := sandboxIDArg([]string{id, "2222"})
		if err != nil || got != id || len(rest) != 1 || rest[0] != "2222" {
			t.Fatalf("%s: %q %v %v", id, got, rest, err)
		}
	}
}
