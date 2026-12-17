package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// RunResult is what `run --json` prints; the SDKs' run() returns the same fields.
type RunResult struct {
	ExitCode  int        `json:"exitCode"`
	Stdout    string     `json:"stdout"`
	Stderr    string     `json:"stderr"`
	SandboxID string     `json:"sandboxId"`
	Size      string     `json:"size"`
	Outcome   string     `json:"outcome"` // deleted, paused or kept
	Resumed   bool       `json:"resumed,omitempty"`
	Timings   RunTimings `json:"timings"`
	Usage     *RunUsage  `json:"usage,omitempty"`
	Summary   string     `json:"summary"`
}

type RunTimings struct {
	StartMs int64 `json:"startMs"`
	SyncMs  int64 `json:"syncMs,omitempty"`
	RunMs   int64 `json:"runMs"`
	TotalMs int64 `json:"totalMs"`
}

type RunUsage struct {
	Seconds float64 `json:"seconds"`
	CostUsd float64 `json:"costUsd"`
}

// summaryLine is the one line `run` prints to stderr, for example
// `exit 0 · 12.4s (start 1.4s, sync 0.3s, run 10.6s) · small · $0.00003 · sbx_abc deleted`.
// sync is left out when nothing was pushed, and the cost when the API sent no usage.
func summaryLine(r RunResult, pushed bool) string {
	secs := func(ms int64) string { return fmt.Sprintf("%.1fs", float64(ms)/1000) }
	parts := []string{"start " + secs(r.Timings.StartMs)}
	if pushed {
		parts = append(parts, "sync "+secs(r.Timings.SyncMs))
	}
	parts = append(parts, "run "+secs(r.Timings.RunMs))
	out := []string{
		fmt.Sprintf("exit %d", r.ExitCode),
		fmt.Sprintf("%s (%s)", secs(r.Timings.TotalMs), strings.Join(parts, ", ")),
	}
	if r.Size != "" {
		out = append(out, r.Size)
	}
	if r.Usage != nil {
		out = append(out, formatCost(r.Usage.CostUsd))
	}
	return strings.Join(append(out, r.SandboxID+" "+r.Outcome), " · ")
}

// formatCost prints dollars with 4 decimals from $0.01 up, and below that with two significant digits (trailing zeros
// trimmed), so a two-second run shows $0.0000042 rather than rounding to zero.
func formatCost(usd float64) string {
	if usd >= 0.01 {
		return fmt.Sprintf("$%.4f", usd)
	}
	if usd <= 0 {
		return "$0"
	}
	d := int(math.Ceil(-math.Log10(usd))) + 1
	if d < 5 {
		d = 5
	}
	s := strings.TrimRight(fmt.Sprintf("%.*f", d, usd), "0")
	return "$" + strings.TrimSuffix(s, ".")
}

// warmKey is the label value that finds a paused sandbox from an earlier `run --warm` in the same folder.
func warmKey(dir string) string {
	abs, err := filepath.Abs(dir)
	if err != nil {
		abs = dir
	}
	sum := sha256.Sum256([]byte(abs))
	return hex.EncodeToString(sum[:])[:12]
}

type runOpts struct {
	push        string // folder to push; "" for none
	to          string
	size        string
	image       string
	template    string
	snapshot    string
	env         map[string]string
	secrets     map[string]string
	timeout     time.Duration
	warm        bool
	keepOnFail  time.Duration
	keep        bool
	command     any // string or []string
	commandArgs []string
}

// splitPush takes --push out of args: `--push DIR`, `--push=DIR`, or a bare `--push` (meaning ".") when the next
// argument is missing, "--" or another flag.
func splitPush(args []string) (dir string, set bool, rest []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return dir, set, append(rest, args[i:]...)
		}
		switch {
		case a == "--push" || a == "-push":
			set, dir = true, "."
			if i+1 < len(args) && args[i+1] != "--" && !strings.HasPrefix(args[i+1], "-") {
				dir = args[i+1]
				i++
			}
		case strings.HasPrefix(a, "--push=") || strings.HasPrefix(a, "-push="):
			set = true
			dir = a[strings.Index(a, "=")+1:]
			if dir == "" {
				dir = "."
			}
		default:
			rest = append(rest, a)
		}
	}
	return dir, set, rest
}

// parseRun reads `run`'s flags and command.
func parseRun(args []string) (runOpts, error) {
	return parseRunWithIO(args, defaultSecretIO(), false)
}

func parseRunWithIO(args []string, sio secretIO, suppressWarn bool) (runOpts, error) {
	var o runOpts
	pushDirArg, pushSet, args := splitPush(args)
	if pushSet {
		o.push = pushDirArg
	}
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	to := fs.String("to", "", "")
	size := fs.String("size", "", "")
	image := fs.String("image", "", "")
	tpl := fs.String("template", "", "")
	snap := fs.String("snapshot", "", "")
	timeout := fs.Duration("timeout", 0, "")
	warm := fs.Bool("warm", false, "")
	keepOnFail := fs.Duration("keep-on-fail", 0, "")
	keep := fs.Bool("keep", false, "")
	var env, secrets, secretFiles, secretFromEnv multi
	fs.Var(&env, "env", "")
	fs.Var(&secrets, "secret", "")
	fs.Var(&secretFiles, "secret-file", "")
	fs.Var(&secretFromEnv, "secret-from-env", "")
	pos, after, err := parse(fs, args)
	if err != nil {
		return o, err
	}
	o.to, o.size, o.image, o.template, o.snapshot = *to, *size, *image, *tpl, *snap
	o.timeout, o.warm, o.keepOnFail, o.keep = *timeout, *warm, *keepOnFail, *keep
	if o.to == "" && o.push != "" {
		o.to = defaultPushDir
	}
	if len(env) > 0 {
		if o.env, err = kv(env); err != nil {
			return o, err
		}
	}
	if o.warm && o.keep {
		return o, usageErr("--warm pauses the sandbox and --keep keeps it running; pick one")
	}
	cmdArgs := append(pos, after...)
	switch len(cmdArgs) {
	case 0:
		return o, usageErr("usage: " + cliName + " run [--push [DIR]] [flags] -- <command...>")
	case 1:
		o.command = cmdArgs[0]
	default:
		o.command = cmdArgs
	}
	o.commandArgs = cmdArgs
	if o.secrets, err = parseSecrets(secrets, secretFiles, secretFromEnv, suppressWarn, sio); err != nil {
		return o, err
	}
	return o, nil
}

func runCmd(g globals, c *Client, args []string) error {
	return runCmdWithIO(g, c, args, defaultSecretIO())
}

func runCmdWithIO(g globals, c *Client, args []string, sio secretIO) error {
	o, err := parseRunWithIO(args, sio, g.json)
	if err != nil {
		return err
	}
	if len(o.secrets) > 0 {
		c.addSecrets(o.secrets)
	}
	var stdout, stderr io.Writer = os.Stdout, os.Stderr
	var outBuf, errBuf bytes.Buffer
	if g.json {
		stdout, stderr = &outBuf, &errBuf
	}

	// The first SIGINT or SIGTERM stops the command and cleans up; a second one exits at once.
	sigs := make(chan os.Signal, 2)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigs)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var once sync.Once
	interrupted := make(chan struct{})
	go func() {
		for range sigs {
			select {
			case <-interrupted:
				os.Exit(130)
			default:
			}
			once.Do(func() { close(interrupted) })
			cancel()
		}
	}()
	wasInterrupted := func() bool {
		select {
		case <-interrupted:
			return true
		default:
			return false
		}
	}

	t0 := time.Now()
	res := RunResult{ExitCode: -1}
	sb, resumed, err := startRunSandbox(c, o)
	res.Timings.StartMs = time.Since(t0).Milliseconds()
	if err != nil {
		return err
	}
	res.SandboxID, res.Resumed = fmt.Sprint(sb["id"]), resumed
	res.Size, _ = sb["size"].(string)
	if resumed && !g.json {
		fmt.Fprintf(os.Stderr, "resumed %s (warm)\n", res.SandboxID)
	}

	var runErr error
	if o.push != "" && !wasInterrupted() {
		t := time.Now()
		_, _, runErr = pushDir(c, res.SandboxID, o.push, o.to)
		res.Timings.SyncMs = time.Since(t).Milliseconds()
	}
	if runErr == nil && !wasInterrupted() {
		body := map[string]any{"cmd": o.command}
		if o.push != "" {
			body["cwd"] = o.to
		}
		if o.timeout > 0 {
			body["timeoutMs"] = o.timeout.Milliseconds()
		}
		if len(o.env) > 0 && resumed {
			body["env"] = o.env // a resumed sandbox keeps the env it was created with
		}
		t := time.Now()
		res.ExitCode, runErr = streamExec(ctx, c, res.SandboxID, body, stdout, stderr)
		res.Timings.RunMs = time.Since(t).Milliseconds()
	}
	if wasInterrupted() {
		res.ExitCode, runErr = 130, nil
	}

	// Clean up whatever happened above; the usage comes back on the cleanup call.
	res.Outcome = "deleted"
	var cleanupErr error
	var v map[string]any
	switch {
	case o.warm:
		res.Outcome = "paused"
		cleanupErr = c.json("POST", "/v1/sandboxes/"+res.SandboxID+"/pause", nil, map[string]any{}, &v)
	case o.keep:
		res.Outcome = "kept"
	case o.keepOnFail > 0 && res.ExitCode != 0 && !wasInterrupted():
		res.Outcome = "kept"
		cleanupErr = c.json("POST", "/v1/sandboxes/"+res.SandboxID+"/timeout", nil,
			map[string]any{"ttlSeconds": int(o.keepOnFail.Seconds())}, &v)
	default:
		cleanupErr = c.json("DELETE", "/v1/sandboxes/"+res.SandboxID, nil, nil, &v)
	}
	if u, ok := v["usage"].(map[string]any); ok {
		res.Usage = &RunUsage{Seconds: toF(u["seconds"]), CostUsd: toF(u["costUsd"])}
	}
	if res.Outcome == "kept" {
		rememberLast(res.SandboxID)
	}
	res.Timings.TotalMs = time.Since(t0).Milliseconds()

	if runErr != nil {
		if cleanupErr == nil {
			fmt.Fprintf(os.Stderr, "%s %s\n", res.SandboxID, res.Outcome)
		}
		return runErr
	}
	if cleanupErr != nil {
		fmt.Fprintf(os.Stderr, "%s: could not clean up %s: %s\n", cliName, res.SandboxID, c.maskError(cleanupErr.Error()))
	}
	res.Summary = c.masker().mask(summaryLine(res, o.push != ""))
	if g.json {
		res.Stdout, res.Stderr = outBuf.String(), errBuf.String()
		printJSONMasked(os.Stdout, res, c.masker())
	} else {
		fmt.Fprintln(os.Stderr, res.Summary)
	}
	if res.ExitCode != 0 {
		return exitCode(res.ExitCode)
	}
	return nil
}

// startRunSandbox creates the sandbox for a run, or under --warm resumes the newest paused one from an earlier run in
// the same folder (creating one when none resumes).
func startRunSandbox(c *Client, o runOpts) (map[string]any, bool, error) {
	body := map[string]any{}
	set := func(k, v string) {
		if v != "" {
			body[k] = v
		}
	}
	set("size", o.size)
	set("image", o.image)
	set("template", o.template)
	set("snapshot", o.snapshot)
	if len(o.env) > 0 {
		body["env"] = o.env
	}
	if len(o.secrets) > 0 {
		body["secrets"] = o.secrets
	}
	if o.timeout > 0 && !o.warm {
		// The sandbox outlives the command by a little, so a killed CLI never leaves it running for long.
		body["ttlSeconds"] = int((o.timeout + 5*time.Minute).Seconds())
	}
	if o.warm {
		key := warmKey(firstNonEmpty(o.push, "."))
		body["labels"] = map[string]string{"run": key}
		var list struct {
			Sandboxes []map[string]any `json:"sandboxes"`
		}
		q := url.Values{"status": {"paused"}, "label": {"run:" + key}}
		if err := c.json("GET", "/v1/sandboxes", q, nil, &list); err == nil {
			sort.SliceStable(list.Sandboxes, func(i, j int) bool {
				return fmt.Sprint(list.Sandboxes[i]["createdAt"]) > fmt.Sprint(list.Sandboxes[j]["createdAt"])
			})
			for _, s := range list.Sandboxes {
				var v map[string]any
				if err := c.json("POST", "/v1/sandboxes/"+fmt.Sprint(s["id"])+"/resume", nil, map[string]any{}, &v); err == nil && v["status"] == "running" {
					return v, true, nil
				}
			}
		}
	}
	var v map[string]any
	if err := c.json("POST", "/v1/sandboxes", nil, body, &v); err != nil {
		return nil, false, err
	}
	if v["status"] != "running" {
		id := fmt.Sprint(v["id"])
		_ = c.json("DELETE", "/v1/sandboxes/"+id, nil, nil, nil)
		return nil, false, fmt.Errorf("sandbox %s did not start: %v %s", id, v["status"], c.maskError(fmt.Sprint(v["error"])))
	}
	return v, false, nil
}

var notFoundRe = regexp.MustCompile(`exec: "([^"]+)": executable file not found`)

// commandNotFound turns the API's "executable file not found" into what a shell prints, with the fix, so the caller
// exits 127 like a shell instead of reporting an API error.
func commandNotFound(err error) (string, bool) {
	var ae *APIError
	if !errors.As(err, &ae) {
		return "", false
	}
	m := notFoundRe.FindStringSubmatch(ae.Message)
	if m == nil {
		return "", false
	}
	fix := "install it first (for example `-- sh -c 'apt-get update && apt-get install -y <package> && ...'`), " +
		"or start from an image that has it (`--image`, `--template` or `--snapshot`)."
	switch m[1] {
	case "npm", "node", "npx", "yarn", "pnpm", "corepack":
		fix = "leave out --image: the default image has Node 22 and Python 3.12. Or start from another image with Node, such as `--image node:22`, or a template or snapshot that has it."
	case "go":
		fix = "start from an image with Go, such as `--image golang:1.24`, or a template or snapshot that has it."
	case "cargo", "rustc":
		fix = "start from an image with Rust, such as `--image rust:1`, or a template or snapshot that has it."
	}
	return fmt.Sprintf("%s: command not found in this sandbox's image\n  fix: %s\n", m[1], fix), true
}

// streamExec runs a command with streamed output and returns its exit code.
func streamExec(ctx context.Context, c *Client, id string, body map[string]any, stdout, stderr io.Writer) (int, error) {
	res, err := c.doCtx(ctx, "POST", "/v1/sandboxes/"+id+"/exec", url.Values{"stream": {"1"}}, body, "")
	if err != nil {
		if msg, ok := commandNotFound(err); ok {
			_, _ = io.WriteString(stderr, c.maskError(msg))
			return 127, nil
		}
		return -1, err
	}
	defer res.Body.Close()
	outW := c.masker().newWriter(stdout)
	errW := c.masker().newWriter(stderr)
	exit := -1
	err = stream(res.Body, func(ev map[string]any) bool {
		data := []byte(fmt.Sprint(ev["data"]))
		if b64, ok := ev["base64"].(string); ok {
			data, _ = base64.StdEncoding.DecodeString(b64)
		} else if ev["data"] == nil {
			data = nil
		}
		switch ev["type"] {
		case "stdout":
			_, _ = outW.Write(data)
		case "stderr":
			_, _ = errW.Write(data)
		case "exit":
			exit = int(toF(ev["exitCode"]))
			return false
		}
		return true
	})
	_ = outW.Flush()
	_ = errW.Flush()
	if err != nil {
		return -1, err
	}
	if exit < 0 {
		return -1, errors.New("the command's output ended without an exit code")
	}
	return exit, nil
}
