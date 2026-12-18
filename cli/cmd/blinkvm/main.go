// blinkvm is the command line for Blink Sandbox (agent sandboxes) and Blink Runners (CI). It talks to your
// deployment's controller with a team token; `--json` prints machine-readable output for agents.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"
	"unicode/utf8"

	"golang.org/x/term"
)

var version = "dev"

type globals struct {
	json     bool // --json: every command prints JSON
	autoJSON bool // stdout is not a terminal: list-like commands print JSON
	verbose  bool // --verbose: log HTTP methods, redacted URLs and status codes to stderr
	url      string
	token    string
	masker   *secretMasker
}

// listJSON says whether a list-like command (ls, get, sizes, usage, snapshots ls, templates ls) prints JSON.
func (g globals) listJSON() bool { return g.json || g.autoJSON }

const usageText = `{cli}: hosted sandboxes for AI agents, at https://blinkvm.dev.
Start: {cli} login (one Approve click in the browser), then {cli} run -- echo hello.
Also Blink Runners for CI, and a self-hosted controller in your own cloud (--url or BLINK_SANDBOX_URL).

Run a command in a fresh sandbox (deleted afterwards; the exit code is the command's):
  run [--push [DIR]] [--to PATH] [--size S] [--image I | --template T | --snapshot NAME]
      [--env K=V] [--secret K=- | --secret-file PATH | --secret-from-env K]
      [--timeout 10m] [--warm] [--keep-on-fail 30m] [--keep] -- <command...>

Sandboxes ([id] may be left out: it is then the last sandbox this terminal created; @last names it):
  create [--size S] [--image I | --template T | --snapshot NAME] [--env K=V]
         [--secret K=- | --secret-file PATH | --secret-from-env K]
         [--label K=V] [--ttl 1h] [--network open|none|allow:host,*.domain] [--model NAME] [--no-wait]
         (alias new)
  exec [id] [--cwd DIR] [--env K=V] [--timeout 10m] [--stdin] [--detach] -- <command...>
  shell [id] [--cmd CMD]               interactive terminal
  ssh [id] [--user U] [--ttl 1h] [-- ssh args]   SSH in with a one-hour certificate (needs OpenSSH)
  tcp [id] PORT                        stdin/stdout to a port in the sandbox (an ssh ProxyCommand, a database)
  push [id] [DIR] [--to PATH]          copy a folder in (git-aware; default DIR . and PATH /work)
  pull [id] PATH [DIR]                 copy a folder or file out
  cp <src> <dst>                       one side is <id>:<path>
  preview [id] PORT [--ttl 1h]         a signed preview URL for a port (alias ports)
  snapshot [id] NAME                   save the sandbox's files as a named snapshot
  snapshots ls | rm NAME
  ls [--label K=V] [--status S]    get [id]    logs [id] [--process PID]
  pause [id]    resume [id]    fork [id] [--copy-secrets]    network [id] open|none|open+vpc|allow:host,*.domain
  secret-rule set [id] NAME --hosts HOST[,HOST...] [--value VAL|-] [--placeholder TOK] [--header HDR] [--prefix PFX] [--kind header|ai-provider] [--provider NAME]
  secret-rule list [id]    secret-rule delete [id] NAME
  ai-access [id] on|off    ai-usage [id]
  delete <id>... | @last | --label K=V (alias rm)
  templates build <name> (-f Dockerfile | --context DIR [-f path/in/context])
  templates ls | rm <name> | logs <name>
  models upload <name> <file>... | ls | rm <name>
  sizes    usage [--month YYYY-MM]

CI (Blink Runners):
  runners status [--deep]    runners usage [--month YYYY-MM]

Set up (no account needed):
  init [--env-file .env.local] [--login [--no-wait]] [--force]   a free trial key (or, with --login, a key you
                                                     approve in the browser) saved to the project's git-ignored env file
  claim [--env-file .env.local]                      the link that keeps a trial's team and lifts its limits

Account:
  login [--url URL] [--no-wait | --with-token | --token T] [--runners-token T]    logout    whoami    version
  token create --sandbox ID|created|* [--scope S...] [--read-only] [--expires 1h]
  token rotate <kid> [--scope S...] [--expires 1h] [--revoke-previous]
  token self    token list    token revoke <kid>...

Flags and defaults for one command: {cli} help <command> (or <command> --help), for example {cli} help run.
Global flags: --json (machine-readable output and errors), --verbose, --url, --token.
Output: ls, get, sizes, usage, snapshots ls, templates ls and token self/list print JSON when stdout is not a terminal
(BLINK_SANDBOX_JSON=0 turns that off); run and exec always stream.
Environment: BLINK_SANDBOX_URL, BLINK_SANDBOX_API_KEY (or SANDBOX_API_URL, SANDBOX_API_KEY), BLINK_RUNNERS_TOKEN.
The key comes from --token, then the environment, then BLINK_SANDBOX_API_KEY in ./.env.local or ./.env, then the saved login.
Exit codes: run and exec return the command's exit code (127 when it is not in the image, 130 when interrupted); 1 API or network error;
2 usage error; 3 not logged in.
`

var usage = strings.ReplaceAll(usageText, "{cli}", cliName)

// verbs are the commands and aliases, for "did you mean".
var verbs = []string{"run", "create", "new", "ls", "list", "get", "delete", "rm", "pause", "resume", "fork", "network",
	"secret-rule", "secret-rules", "ai-access", "ai-usage", "exec",
	"shell", "ssh", "tcp", "cp", "push", "pull", "preview", "ports", "snapshot", "snapshots", "logs", "templates", "template", "models",
	"model", "sizes", "usage", "whoami", "token", "tokens", "runners", "login", "logout", "version", "help", "init", "claim"}

func main() {
	g, args := globalFlags(os.Args[1:])
	g.masker = newSecretMasker()
	switch os.Getenv("BLINK_SANDBOX_JSON") {
	case "0":
	case "1":
		g.json = true
	default:
		g.autoJSON = !term.IsTerminal(int(os.Stdout.Fd()))
	}
	if ok, err := helpRequest(args, os.Stdout); err != nil {
		printErrorMasked(os.Stderr, err, g.json, g.masker)
		os.Exit(2)
	} else if ok {
		return
	}
	err := run(g, args)
	if err == nil {
		return
	}
	if errors.Is(err, errHelpRequested) && len(args) > 0 {
		if !printCommandHelp(args[0]) {
			fmt.Print(usage)
		}
		return
	}
	var exit exitCode
	if errors.As(err, &exit) {
		os.Exit(int(exit))
	}
	code := 1
	var u usageErr
	switch {
	case errors.As(err, &u):
		code = 2
	case errors.Is(err, errNoLogin):
		code = 3
	}
	printErrorMasked(os.Stderr, err, g.json, g.masker)
	os.Exit(code)
}

type exitCode int

func (e exitCode) Error() string { return fmt.Sprintf("exit %d", int(e)) }

type usageErr string

func (u usageErr) Error() string { return string(u) }

// globalFlags pulls --json, --url and --token from anywhere before "--".
func globalFlags(in []string) (globals, []string) {
	var g globals
	var out []string
	for i := 0; i < len(in); i++ {
		a := in[i]
		if a == "--" {
			out = append(out, in[i:]...)
			break
		}
		switch {
		case a == "--json":
			g.json = true
		case a == "--verbose":
			g.verbose = true
		case a == "--url" && i+1 < len(in):
			g.url = in[i+1]
			i++
		case strings.HasPrefix(a, "--url="):
			g.url = strings.TrimPrefix(a, "--url=")
		case a == "--token" && i+1 < len(in) && (len(out) == 0 || out[0] != "login"):
			g.token = in[i+1]
			i++
		default:
			out = append(out, a)
		}
	}
	return g, out
}

// parse reads flags placed anywhere among the positionals; everything after "--" is returned separately.
// errHelpRequested is a command's own flag parser meeting -h or --help as a flag (not as a flag's value): main prints
// that command's help page and exits 0.
var errHelpRequested = errors.New("help requested")

func parse(fs *flag.FlagSet, args []string) ([]string, []string, error) {
	fs.SetOutput(io.Discard)
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, nil, errHelpRequested
			}
			return nil, nil, usageErr(err.Error())
		}
		rest := fs.Args()
		consumed := len(args) - len(rest)
		if consumed > 0 && args[consumed-1] == "--" {
			return pos, rest, nil
		}
		if len(rest) == 0 {
			return pos, nil, nil
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func kv(list []string) (map[string]string, error) {
	out := map[string]string{}
	for _, s := range list {
		k, v, ok := strings.Cut(s, "=")
		if !ok || k == "" {
			return nil, usageErr("expected KEY=VALUE, got " + s)
		}
		out[k] = v
	}
	return out, nil
}

func printJSON(v any) {
	b, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(b))
}

func need(pos []string, n int, what string) error {
	if len(pos) < n {
		return usageErr("usage: " + cliName + " " + what)
	}
	return nil
}

func run(g globals, args []string) error {
	cmd, args := args[0], args[1:]
	switch cmd {
	case "version", "--version", "-v":
		if g.json {
			printJSON(map[string]string{"version": version})
		} else {
			fmt.Println(version)
		}
		return nil
	case "login":
		return login(g, args)
	case "init":
		return initCmd(g, args)
	case "claim":
		return claimCmd(g, args)
	case "logout":
		c := loadConfig()
		c.Token, c.RunnersToken = "", ""
		if err := saveConfig(c); err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, "logged out")
		return nil
	}
	if !contains(verbs, cmd) {
		return unknownCommand(cmd)
	}
	c, err := newClient(g)
	if err != nil {
		return err
	}
	switch cmd {
	case "run":
		return runCmd(g, c, args)
	case "create", "new":
		return create(g, c, args)
	case "ls", "list":
		return list(g, c, args)
	case "get":
		return simple(g, c, args, "GET", "", "get [id]")
	case "rm", "delete":
		return deleteCmd(g, c, args)
	case "network":
		return networkCmd(g, c, args)
	case "secret-rule", "secret-rules":
		return secretRuleCmd(g, c, args)
	case "ai-access":
		return aiAccessCmd(g, c, args)
	case "ai-usage":
		return aiUsageCmd(g, c, args)
	case "pause":
		return simple(g, c, args, "POST", "/pause", "pause [id]")
	case "resume":
		return simple(g, c, args, "POST", "/resume", "resume [id]")
	case "fork":
		return forkCmd(g, c, args)
	case "exec":
		return execCmd(g, c, args)
	case "shell":
		return shell(c, args)
	case "ssh":
		return sshCmd(c, args)
	case "tcp":
		return tcpCmd(c, args)
	case "cp":
		return cp(g, c, args)
	case "push":
		return pushCmd(g, c, args)
	case "pull":
		return pullCmd(g, c, args)
	case "ports", "preview":
		return ports(g, c, args)
	case "snapshot":
		return snapshotCmd(g, c, args)
	case "snapshots":
		return snapshotsCmd(g, c, args)
	case "logs":
		return logs(g, c, args)
	case "templates", "template":
		return templates(g, c, args)
	case "models", "model":
		return models(g, c, args)
	case "sizes":
		var v any
		if err := c.json("GET", "/v1/sizes", nil, nil, &v); err != nil {
			return err
		}
		if g.listJSON() {
			printJSON(v)
			return nil
		}
		return printSizes(v)
	case "usage", "whoami":
		q := url.Values{}
		fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
		month := fs.String("month", "", "")
		if _, _, err := parse(fs, args); err != nil {
			return err
		}
		if *month != "" {
			q.Set("month", *month)
		}
		var v map[string]any
		if err := c.json("GET", "/v1/usage", q, nil, &v); err != nil {
			return err
		}
		if cmd == "usage" {
			printJSONMasked(os.Stdout, v, c.masker())
			return nil
		}
		// whoami: a trial's key adds the trial; a check that could not finish is said, never taken as "not a trial".
		cur, isTrial, terr := trialStatusOf(context.Background(), c)
		if terr != nil {
			fmt.Fprintln(os.Stderr, c.maskError(fmt.Sprintf("%s: could not check whether this key is a free trial's: %v", cliName, terr)))
		}
		if isTrial {
			v["trial"] = cur
		}
		if g.json {
			printJSONMasked(os.Stdout, v, c.masker())
			return nil
		}
		team := teamName(v["team"])
		if isTrial && cur["team"] != nil {
			team = teamName(cur["team"])
		} else if cfg := loadConfig(); cfg.Token != "" && cfg.Token == c.Token && cfg.TeamName != "" {
			team = cfg.TeamName
		}
		if isTrial {
			fmt.Printf("Team %s at %s.\n", team, c.URL)
		} else {
			fmt.Printf("Team %s at %s; spent $%.4f in %v.\n", team, c.URL, toF(v["totalUsd"]), v["month"])
		}
		for _, l := range trialLines(cur) {
			fmt.Println(l)
		}
		return nil
	case "token", "tokens":
		return tokenCmd(g, c, args)
	case "runners":
		return runners(g, c, args)
	}
	return usageErr("unknown command " + cmd)
}

// unknownCommand is the usage error for a command that does not exist, with the closest one when there is one.
func unknownCommand(cmd string) error {
	err := usageErr("unknown command " + cmd)
	if v := closest(cmd, verbs); v != "" {
		return withFix(err, "did you mean "+v+"? (`"+cliName+" help` lists every command)")
	}
	return withFix(err, "run `"+cliName+" help`")
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// printSizes is the table `sizes` prints in a terminal.
func printSizes(v any) error {
	m, _ := v.(map[string]any)
	sizes, _ := m["sizes"].([]any)
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "SIZE\tVCPUS\tMEMORY\tARCH\tUSD/HOUR")
	for _, s := range sizes {
		r, _ := s.(map[string]any)
		def := ""
		if r["name"] == m["default"] {
			def = " (default)"
		}
		// A hosted deployment says what the team is billed; elsewhere the machine's estimated cost is the price.
		price := r["pricePerHour"]
		if b, ok := r["billedPerHour"]; ok {
			price = b
		}
		fmt.Fprintf(tw, "%v%s\t%v\t%v GiB\t%v\t%.4f\n", r["name"], def, r["vcpus"], r["memoryGb"], r["arch"], toF(price))
	}
	return tw.Flush()
}

func toF(v any) float64 {
	f, _ := v.(float64)
	return f
}

func login(g globals, args []string) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	u := fs.String("url", "", "")
	tok := fs.String("token", "", "")
	rt := fs.String("runners-token", "", "")
	withToken := fs.Bool("with-token", false, "")
	noWait := fs.Bool("no-wait", false, "")
	if _, _, err := parse(fs, append([]string{}, args...)); err != nil {
		return err
	}
	if g.masker == nil {
		g.masker = newSecretMasker()
	}
	cfg := loadConfig()
	cfg.URL = strings.TrimRight(firstNonEmpty(*u, g.url, cfg.URL, os.Getenv("BLINK_SANDBOX_URL")), "/")
	if cfg.URL == "" {
		// A runners token alone belongs to a deployment, which needs its URL; a team key with no URL is a hosted key.
		if *rt != "" && firstNonEmpty(*tok, g.token) == "" && !*withToken {
			return withFix(usageErr("login with only a runners token needs the controller URL"), "run: "+cliName+" login --url https://<your controller> --runners-token <token>")
		}
		cfg.URL = hostedAPIURL
	}
	token := firstNonEmpty(*tok, g.token)
	if token == "" && *withToken {
		fmt.Fprint(os.Stderr, "Team API key: ")
		if term.IsTerminal(int(os.Stdin.Fd())) {
			b, err := term.ReadPassword(int(os.Stdin.Fd()))
			fmt.Fprintln(os.Stderr)
			if err != nil {
				return err
			}
			token = strings.TrimSpace(string(b))
		} else {
			b, _ := io.ReadAll(io.LimitReader(os.Stdin, 4096))
			token = strings.TrimSpace(string(b))
		}
		if token == "" {
			return withFix(usageErr("--with-token read no key from stdin"), "pipe the key in: printf %s \"$KEY\" | "+cliName+" login --with-token")
		}
	}
	if token == "" && *rt == "" {
		// The default: a one-click sign-in the human approves in the browser.
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		again := cliName + " login"
		if *u != "" {
			again += " --url " + *u
		}
		res, pending, err := deviceSignIn(ctx, g, cfg.URL, signIn{stateKey: "login:" + cfg.URL, noWait: *noWait, again: again})
		if err != nil || pending {
			return err
		}
		if au := strings.TrimRight(res.apiURL, "/"); au != "" {
			cfg.URL = au
		}
		cfg.Token = res.key
		cfg.TeamName = teamName(res.team)
		if err := saveConfig(cfg); err != nil {
			return err
		}
		if g.json {
			out := map[string]any{"ok": true, "mode": "login", "apiUrl": cfg.URL, "team": res.team,
				"approvedBy": res.approvedBy, "expiresAt": res.expiresAt}
			addCardStep(out, res)
			printJSONMasked(os.Stdout, out, g.masker)
			return nil
		}
		who := ""
		if res.approvedBy != "" {
			who = " (approved by " + res.approvedBy + ")"
		}
		fmt.Fprintf(os.Stderr, "logged in to %s as team %s%s\n", cfg.URL, teamName(res.team), who)
		if exp := localDate(res.expiresAt); exp != "" {
			fmt.Fprintf(os.Stderr, "This key expires %s.\n", exp)
		}
		if res.next != "" {
			fmt.Fprintln(os.Stderr, res.next)
		}
		return nil
	}
	if token != "" {
		hideKey(g.masker, token)
		c := &Client{URL: cfg.URL, Token: token, HTTP: &http.Client{}, Verbose: g.verbose, Masker: g.masker}
		var v map[string]any
		if err := c.json("GET", "/v1/usage", nil, nil, &v); err != nil {
			return fmt.Errorf("the token did not work: %w", err)
		}
		cfg.Token, cfg.TeamName = token, ""
		fmt.Fprintf(os.Stderr, "logged in to %s as team %v\n", cfg.URL, teamName(v["team"]))
	}
	if *rt != "" {
		g.masker.addCredential(*rt)
		cfg.RunnersToken = *rt
	}
	return saveConfig(cfg)
}

func create(g globals, c *Client, args []string) error {
	return createWithIO(g, c, args, defaultSecretIO())
}

func createWithIO(g globals, c *Client, args []string, sio secretIO) error {
	fs := flag.NewFlagSet("create", flag.ContinueOnError)
	size := fs.String("size", "", "")
	image := fs.String("image", "", "")
	tpl := fs.String("template", "", "")
	snap := fs.String("snapshot", "", "")
	ttl := fs.Duration("ttl", 0, "")
	network := fs.String("network", "", "")
	noWait := fs.Bool("no-wait", false, "")
	onTimeout := fs.String("on-timeout", "", "")
	startCmd := fs.String("start", "", "")
	var env, secrets, secretFiles, secretFromEnv, labels, modelList multi
	fs.Var(&env, "env", "")
	fs.Var(&secrets, "secret", "")
	fs.Var(&secretFiles, "secret-file", "")
	fs.Var(&secretFromEnv, "secret-from-env", "")
	fs.Var(&labels, "label", "")
	fs.Var(&modelList, "model", "")
	if _, _, err := parse(fs, args); err != nil {
		return err
	}
	body := map[string]any{}
	set := func(k, v string) {
		if v != "" {
			body[k] = v
		}
	}
	set("size", *size)
	set("image", *image)
	set("template", *tpl)
	set("snapshot", *snap)
	set("onTimeout", *onTimeout)
	set("startCmd", *startCmd)
	if *ttl > 0 {
		body["ttlSeconds"] = int(ttl.Seconds())
	}
	for name, list := range map[string]multi{"env": env, "labels": labels} {
		if len(list) > 0 {
			m, err := kv(list)
			if err != nil {
				return err
			}
			body[name] = m
		}
	}
	if len(modelList) > 0 {
		body["models"] = []string(modelList)
	}
	if *network != "" {
		pol, err := networkPolicy(*network)
		if err != nil {
			return err
		}
		body["network"] = pol
	}
	secretMap, err := parseSecrets(secrets, secretFiles, secretFromEnv, g.json, sio)
	if err != nil {
		return err
	}
	if len(secretMap) > 0 {
		c.addSecrets(secretMap)
		body["secrets"] = secretMap
	}
	if *noWait {
		body["wait"] = false
	}
	var v map[string]any
	if err := c.json("POST", "/v1/sandboxes", nil, body, &v); err != nil {
		return err
	}
	rememberLast(fmt.Sprint(v["id"]))
	if g.json {
		printJSONMasked(os.Stdout, v, c.masker())
		return nil
	}
	fmt.Println(v["id"])
	if v["status"] != "running" {
		errText := ""
		if v["error"] != nil {
			errText = c.maskError(fmt.Sprint(v["error"]))
		}
		fmt.Fprintf(os.Stderr, "status %v %v\n", v["status"], firstNonEmpty(errText))
	}
	return nil
}

func list(g globals, c *Client, args []string) error {
	fs := flag.NewFlagSet("ls", flag.ContinueOnError)
	status := fs.String("status", "", "")
	var labels multi
	fs.Var(&labels, "label", "")
	if _, _, err := parse(fs, args); err != nil {
		return err
	}
	q := url.Values{}
	for _, l := range labels {
		q.Add("label", strings.Replace(l, "=", ":", 1))
	}
	if *status != "" {
		q.Set("status", *status)
	}
	var v struct {
		Sandboxes []map[string]any `json:"sandboxes"`
	}
	if err := c.json("GET", "/v1/sandboxes", q, nil, &v); err != nil {
		return err
	}
	if g.listJSON() {
		printJSON(v.Sandboxes)
		return nil
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSTATUS\tSIZE\tIMAGE\tCREATED")
	for _, s := range v.Sandboxes {
		fmt.Fprintf(tw, "%v\t%v\t%v\t%v\t%v\n", s["id"], s["status"], s["size"], s["image"], s["createdAt"])
	}
	return tw.Flush()
}

// networkPolicy turns open, none, open+vpc or allow:host,*.domain into the API's network policy.
func networkPolicy(s string) (map[string]any, error) {
	switch {
	case s == "open" || s == "none":
		return map[string]any{"mode": s}, nil
	case s == "open+vpc":
		return map[string]any{"mode": "open", "allowVpc": true}, nil
	case strings.HasPrefix(s, "allow:") && len(s) > len("allow:"):
		return map[string]any{"mode": "allowlist", "allow": strings.Split(strings.TrimPrefix(s, "allow:"), ",")}, nil
	}
	return nil, usageErr("the network policy is open, open+vpc, none or allow:host,*.domain")
}

// networkCmd changes a running sandbox's network policy: network [id] MODE.
func networkCmd(g globals, c *Client, args []string) error {
	id, rest, err := takeID(args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return usageErr("usage: " + cliName + " network [id] open|none|open+vpc|allow:host,*.domain")
	}
	pol, err := networkPolicy(rest[0])
	if err != nil {
		return err
	}
	var v map[string]any
	if err := c.json("PATCH", "/v1/sandboxes/"+id, nil, map[string]any{"network": pol}, &v); err != nil {
		return err
	}
	if g.json {
		printJSON(v)
	} else {
		fmt.Println(id, "network", rest[0])
	}
	return nil
}

func simple(g globals, c *Client, args []string, method, suffix, what string) error {
	var body map[string]any
	if method == "POST" {
		body = map[string]any{}
	}
	return simpleBody(g, c, args, method, suffix, what, body)
}

// forkCmd forks a sandbox. The fork gets the sandbox's secrets only with --copy-secrets.
func forkCmd(g globals, c *Client, args []string) error {
	body := map[string]any{}
	var rest []string
	for _, a := range args {
		if a == "--copy-secrets" {
			body["copySecrets"] = true
			continue
		}
		rest = append(rest, a)
	}
	return simpleBody(g, c, rest, "POST", "/fork", "fork [id] [--copy-secrets]", body)
}

func simpleBody(g globals, c *Client, args []string, method, suffix, what string, fields map[string]any) error {
	id, rest, err := takeID(args)
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return usageErr("usage: " + cliName + " " + what)
	}
	var body any
	if fields != nil {
		body = fields
	}
	var v map[string]any
	if err := c.json(method, "/v1/sandboxes/"+id+suffix, nil, body, &v); err != nil {
		return err
	}
	if suffix == "/fork" {
		rememberLast(fmt.Sprint(v["id"]))
	}
	if g.json || method == "GET" {
		printJSON(v)
		return nil
	}
	if suffix == "/fork" {
		fmt.Println(v["id"])
		return nil
	}
	fmt.Println(v["id"], v["status"])
	return nil
}

func execCmd(g globals, c *Client, args []string) error {
	fs := flag.NewFlagSet("exec", flag.ContinueOnError)
	cwd := fs.String("cwd", "", "")
	user := fs.String("user", "", "")
	timeout := fs.Duration("timeout", 0, "")
	shellCmd := fs.String("c", "", "")
	withStdin := fs.Bool("stdin", false, "")
	detach := fs.Bool("detach", false, "")
	var env multi
	fs.Var(&env, "env", "")
	pos, after, err := parse(fs, args)
	if err != nil {
		return err
	}
	id, pos, err := takeID(pos)
	if err != nil {
		return err
	}
	cmdArgs := append(pos, after...)
	body := map[string]any{}
	switch {
	case *shellCmd != "":
		body["cmd"] = *shellCmd
	case len(cmdArgs) == 1:
		body["cmd"] = cmdArgs[0]
	case len(cmdArgs) > 1:
		body["cmd"] = cmdArgs
	default:
		return usageErr("usage: " + cliName + " exec [id] -- <command...>")
	}
	if *cwd != "" {
		body["cwd"] = *cwd
	}
	if *user != "" {
		body["user"] = *user
	}
	if *timeout > 0 {
		body["timeoutMs"] = timeout.Milliseconds()
	}
	if len(env) > 0 {
		m, err := kv(env)
		if err != nil {
			return err
		}
		body["env"] = m
	}
	if *withStdin {
		b, err := io.ReadAll(os.Stdin)
		if err != nil {
			return err
		}
		body["stdinBase64"] = base64.StdEncoding.EncodeToString(b)
	}
	if *detach {
		body["background"] = true
		var v map[string]any
		if err := c.json("POST", "/v1/sandboxes/"+id+"/exec", nil, body, &v); err != nil {
			return err
		}
		if g.json {
			printJSON(v)
		} else {
			pid := int(toF(v["pid"]))
			fmt.Println(pid)
			fmt.Fprintf(os.Stderr, "started in the background; follow its output with: %s logs %s --process %d\n", cliName, id, pid)
		}
		return nil
	}
	if g.json {
		var v map[string]any
		if err := c.json("POST", "/v1/sandboxes/"+id+"/exec", nil, body, &v); err != nil {
			return err
		}
		printJSONMasked(os.Stdout, v, c.masker())
		if code := int(toF(v["exitCode"])); code != 0 {
			return exitCode(code)
		}
		return nil
	}
	exit, err := streamExec(context.Background(), c, id, body, os.Stdout, os.Stderr)
	if err != nil {
		return err
	}
	if exit != 0 {
		return exitCode(exit)
	}
	return nil
}

func ports(g globals, c *Client, args []string) error {
	fs := flag.NewFlagSet("ports", flag.ContinueOnError)
	ttl := fs.Duration("ttl", time.Hour, "")
	pos, _, err := parse(fs, args)
	if err != nil {
		return err
	}
	id, pos, err := takeID(pos)
	if err != nil {
		return err
	}
	if err := need(pos, 1, "preview [id] PORT"); err != nil {
		return err
	}
	var port int
	if _, err := fmt.Sscan(pos[0], &port); err != nil {
		return usageErr("port must be a number")
	}
	var v map[string]any
	if err := c.json("POST", "/v1/sandboxes/"+id+"/preview-urls", nil,
		map[string]any{"port": port, "ttlSeconds": int(ttl.Seconds())}, &v); err != nil {
		return err
	}
	if g.json {
		printJSON(v)
	} else {
		fmt.Println(v["url"])
	}
	return nil
}

func logs(g globals, c *Client, args []string) error {
	fs := flag.NewFlagSet("logs", flag.ContinueOnError)
	pid := fs.Int("process", 0, "")
	pos, _, err := parse(fs, args)
	if err != nil {
		return err
	}
	id, _, err := takeID(pos)
	if err != nil {
		return err
	}
	if *pid > 0 {
		res, err := c.do("GET", fmt.Sprintf("/v1/sandboxes/%s/processes/%d/output", id, *pid), nil, nil, "")
		if err != nil {
			return err
		}
		defer res.Body.Close()
		m := c.masker()
		outW := m.newWriter(os.Stdout)
		errW := m.newWriter(os.Stderr)
		var outBuf, errBuf bytes.Buffer
		outJW := m.newWriter(&outBuf)
		errJW := m.newWriter(&errBuf)
		outPendingBase64 := false
		errPendingBase64 := false
		flushJSON := func() {
			for _, pair := range []struct {
				typ       string
				w         *maskWriter
				buf       *bytes.Buffer
				useBase64 *bool
			}{
				{"stdout", outJW, &outBuf, &outPendingBase64},
				{"stderr", errJW, &errBuf, &errPendingBase64},
			} {
				pair.buf.Reset()
				_ = pair.w.Flush()
				if pair.buf.Len() > 0 {
					chunk := pair.buf.Bytes()
					ev := map[string]any{"type": pair.typ}
					if *pair.useBase64 || !utf8.Valid(chunk) {
						ev["base64"] = base64.StdEncoding.EncodeToString(chunk)
					} else {
						ev["data"] = string(chunk)
					}
					b, _ := json.Marshal(ev)
					fmt.Println(string(b))
				}
				*pair.useBase64 = false
			}
		}
		streamErr := stream(res.Body, func(ev map[string]any) bool {
			var raw []byte
			hasData := false
			hadBase64 := false
			if b64, ok := ev["base64"].(string); ok {
				if d, decErr := base64.StdEncoding.DecodeString(b64); decErr == nil {
					raw, hasData, hadBase64 = d, true, true
				}
			} else if s, ok := ev["data"].(string); ok {
				raw, hasData = []byte(s), true
			}
			if g.json {
				if ev["type"] == "exit" {
					flushJSON()
				}
				if m.empty() {
					b, _ := json.Marshal(ev)
					fmt.Println(string(b))
					return true
				}
				if hasData && (ev["type"] == "stdout" || ev["type"] == "stderr") {
					w, buf, useBase64 := outJW, &outBuf, &outPendingBase64
					if ev["type"] == "stderr" {
						w, buf, useBase64 = errJW, &errBuf, &errPendingBase64
					}
					if hadBase64 {
						*useBase64 = true
					}
					buf.Reset()
					_, _ = w.Write(raw)
					if buf.Len() == 0 && len(raw) > 0 {
						return true
					}
					chunk := buf.Bytes()
					maskedEv := make(map[string]any, len(ev))
					for k, val := range ev {
						if k == "base64" || k == "data" {
							continue
						}
						if k == "type" {
							maskedEv[k] = val
						} else {
							maskedEv[k] = m.maskAny(val)
						}
					}
					if hadBase64 || *useBase64 || !utf8.Valid(chunk) {
						maskedEv["base64"] = base64.StdEncoding.EncodeToString(chunk)
					} else {
						maskedEv["data"] = string(chunk)
					}
					if len(w.pending) == 0 {
						*useBase64 = false
					}
					b, _ := json.Marshal(maskedEv)
					fmt.Println(string(b))
					return true
				}
				b, _ := json.Marshal(ev)
				b = m.maskJSONBytes(b)
				fmt.Println(string(b))
			} else if hasData {
				if ev["type"] == "stderr" {
					_, _ = errW.Write(raw)
				} else {
					_, _ = outW.Write(raw)
				}
			}
			return true
		})
		if g.json {
			flushJSON()
		} else {
			_ = outW.Flush()
			_ = errW.Flush()
		}
		return streamErr
	}
	var v struct {
		Events []struct {
			At      int64  `json:"at"`
			Type    string `json:"type"`
			Message string `json:"message"`
		} `json:"events"`
	}
	if err := c.json("GET", "/v1/sandboxes/"+id+"/logs", nil, nil, &v); err != nil {
		return err
	}
	for i := range v.Events {
		v.Events[i].Message = c.maskError(v.Events[i].Message)
	}
	if g.json {
		printJSONMasked(os.Stdout, v.Events, c.masker())
		return nil
	}
	for _, e := range v.Events {
		fmt.Printf("%s  %-16s %s\n", time.UnixMilli(e.At).UTC().Format(time.RFC3339), e.Type, e.Message)
	}
	return nil
}

func runners(g globals, c *Client, args []string) error {
	if len(args) == 0 {
		return usageErr("usage: " + cliName + " runners status|usage")
	}
	sub, args := args[0], args[1:]
	fs := flag.NewFlagSet("runners", flag.ContinueOnError)
	deep := fs.Bool("deep", false, "")
	month := fs.String("month", "", "")
	if _, _, err := parse(fs, args); err != nil {
		return err
	}
	q := url.Values{}
	switch sub {
	case "status":
		if *deep {
			q.Set("deep", "1")
		}
		res, err := c.do("GET", "/health", q, nil, c.RunnersToken)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		var v map[string]any
		if err := json.NewDecoder(res.Body).Decode(&v); err != nil {
			return err
		}
		if g.json {
			printJSON(v)
			return nil
		}
		sizes, _ := v["sizes"].([]any)
		fmt.Printf("controller %s: ok=%v, %d sizes, cache=%v, deployment=%v\n", c.URL, v["ok"], len(sizes), v["cache"], v["deploymentId"])
		if checks, ok := v["checks"].(map[string]any); ok {
			keys := make([]string, 0, len(checks))
			for k := range checks {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				ch, _ := checks[k].(map[string]any)
				fmt.Printf("  %-20s ok=%v %v\n", k, ch["ok"], firstNonEmpty(fmt.Sprint(ch["error"])))
			}
		}
		if ok, _ := v["ok"].(bool); !ok {
			return exitCode(1)
		}
		return nil
	case "usage":
		if c.RunnersToken == "" {
			return withFix(errors.New("runners usage needs the deployment's usage token"),
				"set BLINK_RUNNERS_TOKEN, or run `"+cliName+" login --runners-token <token>`")
		}
		if *month != "" {
			q.Set("month", *month)
		}
		res, err := c.do("GET", "/usage", q, nil, c.RunnersToken)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		var v map[string]any
		if err := json.NewDecoder(res.Body).Decode(&v); err != nil {
			return err
		}
		if g.json {
			printJSON(v)
			return nil
		}
		fmt.Printf("month %v\n", v["month"])
		if t, ok := v["totals"].(map[string]any); ok {
			b, _ := json.Marshal(t)
			fmt.Println("totals", string(b))
		}
		rows, _ := v["rows"].([]any)
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "OWNER\tREPO\tSIZE\tJOBS\tCOST USD\tHOSTED USD")
		for _, r := range rows {
			m, _ := r.(map[string]any)
			fmt.Fprintf(tw, "%v\t%v\t%v\t%v\t%.4f\t%.4f\n", m["owner"], m["repo"], m["size"], m["jobs"], toF(m["costUsd"]), toF(m["hostedUsd"]))
		}
		return tw.Flush()
	}
	return usageErr("usage: " + cliName + " runners status|usage")
}
