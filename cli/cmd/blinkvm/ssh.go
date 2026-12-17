package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/coder/websocket"
)

// tcpTokenEnv names the token `tcp` uses in place of the login's: `ssh` sets it for its ProxyCommand to the tunnel
// token the API issued with the certificate (exec on that sandbox only), so it never goes on a command line.
const tcpTokenEnv = "BLINK_SANDBOX_TCP_TOKEN"

// sandboxIDArg is a sandbox id given as the first argument: a relay sandbox's (sbx_...) or a microVM host's
// (h-<host>-<hex>), else the last one this terminal created.
var hostSandboxID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$`)

func sandboxIDArg(pos []string) (string, []string, error) {
	if len(pos) > 0 && pos[0] != "@last" && (strings.HasPrefix(pos[0], "sbx_") ||
		(strings.Contains(pos[0], "-") && hostSandboxID.MatchString(pos[0]))) {
		return pos[0], pos[1:], nil
	}
	return takeID(pos)
}

// tcpCmd bridges stdin and stdout to a TCP connection to PORT on the sandbox's own loopback, through the API's TCP
// tunnel (GET /v1/sandboxes/{id}/tcp/{port}): what an SSH ProxyCommand, a database client or a debugger runs.
func tcpCmd(c *Client, args []string) error {
	fs := flag.NewFlagSet("tcp", flag.ContinueOnError)
	pos, _, err := parse(fs, args)
	if err != nil {
		return err
	}
	id, rest, err := sandboxIDArg(pos)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return usageErr("usage: " + cliName + " tcp [id] PORT")
	}
	port, err := strconv.Atoi(rest[0])
	if err != nil || port < 1 || port > 65535 {
		return usageErr("PORT must be a number from 1 to 65535")
	}
	token := c.Token
	if t := os.Getenv(tcpTokenEnv); t != "" {
		token = t
	}
	return tunnel(context.Background(), c.URL, token, id, port, os.Stdin, os.Stdout)
}

// tunnel copies in to the tunnel and the tunnel to out until either side ends: in's end half-closes toward the server
// ({"type":"eof"}), and the server's close ends it. A close the API made for a reason (a revoked or expired key, a
// connection lost in the sandbox) is an error that says so.
func tunnel(ctx context.Context, base, token, id string, port int, in io.Reader, out io.Writer) error {
	u := strings.Replace(base, "http", "ws", 1) + "/v1/sandboxes/" + id + "/tcp/" + strconv.Itoa(port)
	ws, res, err := websocket.Dial(ctx, u, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + token}},
	})
	if err != nil {
		if res != nil && res.Body != nil {
			var body struct {
				Error struct {
					Code    string `json:"code"`
					Message string `json:"message"`
					Fix     string `json:"fix"`
				} `json:"error"`
			}
			if json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&body) == nil && body.Error.Message != "" {
				return &APIError{Status: res.StatusCode, Code: body.Error.Code, Message: body.Error.Message, Fix: body.Error.Fix}
			}
		}
		return fmt.Errorf("tcp tunnel to %s port %d: %w", id, port, err)
	}
	defer ws.CloseNow()
	ws.SetReadLimit(16 << 20)
	// A local input that fails (not one that ends) ends the tunnel with that error, never a clean exit.
	inErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 32<<10)
		for {
			n, err := in.Read(buf)
			if n > 0 && ws.Write(ctx, websocket.MessageBinary, buf[:n]) != nil {
				return
			}
			if errors.Is(err, io.EOF) {
				// The local side is done sending: the server sees EOF and may still answer.
				_ = ws.Write(ctx, websocket.MessageText, []byte(`{"type":"eof"}`))
				return
			}
			if err != nil {
				inErr <- err
				_ = ws.Close(websocket.StatusGoingAway, "local input failed")
				return
			}
		}
	}()
	for {
		typ, data, err := ws.Read(ctx)
		if err != nil {
			select {
			case e := <-inErr:
				return fmt.Errorf("tcp tunnel: reading local input: %w", e)
			default:
			}
			switch s := websocket.CloseStatus(err); s {
			case websocket.StatusNormalClosure:
				return nil
			case websocket.StatusCode(4401):
				return withFix(errors.New("tcp tunnel closed: its key or SSH grant was revoked or expired"),
					"Use a key that may run commands in the sandbox (`"+cliName+" token self`), or run `"+cliName+" ssh` again.")
			case websocket.StatusInternalError:
				return errors.New("tcp tunnel closed: the connection in the sandbox was lost")
			case -1:
				return fmt.Errorf("tcp tunnel lost: %w", err)
			default:
				return fmt.Errorf("tcp tunnel closed (%d)", s)
			}
		}
		if typ == websocket.MessageBinary {
			if _, err := out.Write(data); err != nil {
				return err
			}
		}
	}
}

// sshGrant is what POST /v1/sandboxes/{id}/ssh answers.
type sshGrant struct {
	SandboxID   string `json:"sandboxId"`
	User        string `json:"user"`
	Port        int    `json:"port"`
	HostKey     string `json:"hostKey"`
	Certificate string `json:"certificate"`
	Token       string `json:"token"`
	Kid         string `json:"kid"`
	ExpiresAt   string `json:"expiresAt"`
}

// sshCmd logs in to a sandbox over SSH: a key pair made for this login alone (in a private directory removed after,
// on an interrupt too), a certificate for it from the team's CA (an hour at most, which also ends its grant), the
// sandbox's host key pinned (never trusted on first use), and ssh run through `tcp` as its ProxyCommand. After --, a
// few ssh options (sshArgsAllowed) and then a remote command.
func sshCmd(c *Client, args []string) error {
	if err := sshSupported(runtime.GOOS); err != nil {
		return err
	}
	fs := flag.NewFlagSet("ssh", flag.ContinueOnError)
	user := fs.String("user", "", "")
	ttl := fs.Duration("ttl", 0, "")
	pos, rest, err := parse(fs, args)
	if err != nil {
		return err
	}
	id, extra, err := sandboxIDArg(pos)
	if err != nil {
		return err
	}
	if len(extra) > 0 {
		return usageErr("usage: " + cliName + " ssh [id] [--user U] [--ttl 1h] [-- ssh arguments...]")
	}
	if !hostSandboxID.MatchString(id) {
		return usageErr("not a sandbox id: " + id)
	}
	if *ttl != 0 && (*ttl < time.Minute || *ttl > time.Hour) {
		return usageErr("--ttl must be from 1m to 1h")
	}
	if err := checkSSHArgs(rest); err != nil {
		return err
	}
	sshBin, err := exec.LookPath("ssh")
	if err != nil {
		return withFix(errors.New("ssh is not installed"), "Install an OpenSSH client (it comes with macOS, Linux and Windows 10+).")
	}
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		return withFix(errors.New("ssh-keygen is not installed"), "Install an OpenSSH client.")
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	exe := proxyExecutable(self)
	dir, err := os.MkdirTemp("", "blinkvm-ssh-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	_ = os.Chmod(dir, 0o700)
	// An interrupt before ssh starts removes the key at once; one while ssh runs is ssh's (it ends, then the key goes),
	// and a terminate or hang-up is passed to it.
	var child atomic.Pointer[os.Process]
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigs)
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			select {
			case <-done:
				return
			case sig := <-sigs:
				if p := child.Load(); p != nil {
					if sig != os.Interrupt {
						_ = p.Signal(sig)
					}
					continue
				}
				_ = os.RemoveAll(dir)
				os.Exit(130)
			}
		}
	}()
	key := filepath.Join(dir, "id_ed25519")
	if out, err := exec.Command(keygen, "-q", "-t", "ed25519", "-N", "", "-C", "blinkvm-ssh", "-f", key).CombinedOutput(); err != nil {
		return fmt.Errorf("ssh-keygen: %v: %s", err, strings.TrimSpace(string(out)))
	}
	pub, err := os.ReadFile(key + ".pub")
	if err != nil {
		return err
	}
	body := map[string]any{"publicKey": strings.TrimSpace(string(pub))}
	if *user != "" {
		body["user"] = *user
	}
	if *ttl > 0 {
		body["ttlSeconds"] = int(ttl.Seconds())
	}
	var g sshGrant
	if err := c.json("POST", "/v1/sandboxes/"+id+"/ssh", nil, body, &g); err != nil {
		return err
	}
	if g.Certificate == "" || g.HostKey == "" || g.User == "" || g.Port == 0 || g.Token == "" {
		return errors.New("the API answered no certificate for this sandbox")
	}
	if err := os.WriteFile(key+"-cert.pub", []byte(g.Certificate+"\n"), 0o600); err != nil {
		return err
	}
	// The host key the API read from the sandbox, under an alias of its own: ssh checks it, nothing else is trusted.
	alias := "blinkvm-" + id
	known := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(known, []byte(alias+" "+g.HostKey+"\n"), 0o600); err != nil {
		return err
	}
	// ssh runs in the private directory and names its files there, so no path (a space, a quote, a % in TMPDIR or a
	// Windows home) ever reaches its configuration parser.
	cmd := exec.Command(sshBin, sshArgv(exe, alias, id, g.Port, g.User, rest)...)
	cmd.Dir = dir
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	// The ProxyCommand reaches the API with the grant's own token: revoking the grant (or the key it came from) closes
	// the tunnel, and the sandbox's sshd refuses the certificate from then on.
	cmd.Env = append(os.Environ(), "BLINK_SANDBOX_URL="+c.URL, tcpTokenEnv+"="+g.Token)
	if err := cmd.Start(); err != nil {
		return err
	}
	child.Store(cmd.Process)
	if err := cmd.Wait(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return exitCode(ee.ExitCode())
		}
		return err
	}
	return nil
}

// sshArgsAllowed are the ssh options `blinkvm ssh` passes on (after --): forwards (-L, -R, -D, with their value), no
// command (-N), no or a forced terminal (-T, -t), verbose (-v), quiet (-q), compression (-C), background (-f). Any
// other option is refused: one (-F, -S, -o, -J, ...) could replace the pinned host key or skip the tunnel.
const (
	sshFlagsAllowed     = "NTtvqCf"
	sshFlagsWithValue   = "LRD"
	sshArgsAllowedUsage = "-L, -R, -D, -N, -T, -t, -v, -q, -C and -f"
)

// checkSSHArgs checks the arguments after -- : allowed ssh options (clustered or not, a value attached or next), then
// the remote command, which is passed as it is.
func checkSSHArgs(rest []string) error {
	for i := 0; i < len(rest); i++ {
		a := rest[i]
		if a == "--" || a == "-" || !strings.HasPrefix(a, "-") {
			return nil
		}
		flags := a[1:]
		for j := 0; j < len(flags); j++ {
			switch ch := flags[j]; {
			case strings.IndexByte(sshFlagsAllowed, ch) >= 0:
			case strings.IndexByte(sshFlagsWithValue, ch) >= 0:
				if j == len(flags)-1 {
					if i++; i >= len(rest) {
						return usageErr("ssh option -" + string(ch) + " needs a value")
					}
				}
				j = len(flags)
			default:
				return usageErr("ssh option -" + string(ch) + " is not passed on; " + cliName + " ssh passes " +
					sshArgsAllowedUsage + ", then a remote command")
			}
		}
	}
	return nil
}

// sshArgv is ssh's command line for a sandbox, run in the login's private directory: no ssh configuration of the
// machine's (no known-hosts command, no shared connection), this login's key and certificate only (no agent, no other
// identity), the pinned host key alone (strict checking, as both the user's and the global known hosts), `tcp` as the
// ProxyCommand, then the sandbox and the caller's own arguments (checkSSHArgs).
func sshArgv(exe, alias, id string, port int, user string, rest []string) []string {
	argv := []string{
		"-F", "none",
		"-o", "ControlMaster=no",
		"-o", "ControlPath=none",
		"-o", "IdentityFile=id_ed25519",
		"-o", "CertificateFile=id_ed25519-cert.pub",
		"-o", "IdentitiesOnly=yes",
		"-o", "IdentityAgent=none",
		"-o", "UserKnownHostsFile=known_hosts",
		"-o", "GlobalKnownHostsFile=known_hosts",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UpdateHostKeys=no",
		"-o", "HostKeyAlias=" + alias,
		"-o", "ProxyCommand=" + exe + " tcp " + id + " " + strconv.Itoa(port),
		"-p", strconv.Itoa(port),
		"-l", user,
		id,
	}
	return append(argv, rest...)
}

// sshSupported refuses Windows: its OpenSSH clients differ in how they run a ProxyCommand (Windows process creation, or
// a POSIX shell for Git for Windows' ssh), and its temp folders' access is set by ACLs the CLI does not set. There,
// `blinkvm tcp` works as any ssh client's ProxyCommand, or WSL runs `blinkvm ssh`.
func sshSupported(goos string) error {
	if goos != "windows" {
		return nil
	}
	return withFix(errors.New(cliName+" ssh does not run on Windows"),
		"Use WSL, or `"+cliName+" tcp <id> 2222` as your ssh ProxyCommand with a certificate from POST /v1/sandboxes/<id>/ssh.")
}

// proxyExecutable writes this binary's path for ssh's ProxyCommand, which /bin/sh runs after OpenSSH's %-token
// expansion: single-quoted, % doubled.
func proxyExecutable(self string) string {
	return strings.ReplaceAll(shellQuoteArg(self), "%", "%%")
}

// shellQuoteArg quotes one word for the shell ssh runs its ProxyCommand with.
func shellQuoteArg(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/._-") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
