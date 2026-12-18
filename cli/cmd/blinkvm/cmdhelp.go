package main

import (
	"fmt"
	"io"
	"strings"
)

// commandHelp is `help <command>` and `<command> --help`: what the command does, every flag with its default, and
// an example. "%[1]s" is the CLI's name.
var commandHelp = map[string]string{
	"run": `%[1]s run [flags] -- <command...>

Runs one command in a fresh sandbox and cleans up. It creates the sandbox (about 1.5 s on the default image from a warm pool, about 30 s otherwise), pushes a
folder if asked, streams stdout and stderr, then deletes the sandbox and exits with the command's exit code. The last
line (stderr) shows the time and the cost: exit 0 · 12.4s (start 1.4s, sync 0.3s, run 10.6s) · small · $0.00003 · sbx_… deleted

  --push [DIR]          send DIR (default .) to the sandbox first: in a git work tree the files git tracks plus new
                        files that are not ignored, elsewhere everything but .git and node_modules
  --to PATH             where the pushed files go, and where the command runs (default /work)
  --size S              machine size (default: the deployment's default, usually small); '%[1]s sizes' lists them
  --image I             OCI image to start from (default: Node 22 and Python 3.12; use golang:1.24 for go)
  --template T          a template built with '%[1]s templates build'
  --snapshot NAME       a snapshot saved with '%[1]s snapshot'
  --env K=V             environment variable (repeatable)
  --secret K=- | K      secret read from stdin (or prompted on a terminal); K=V also works but exposes V in shell history and process lists (repeatable)
  --secret-from-env K   secret read from local environment variable K (or NAME=ENV_VAR) (repeatable)
  --secret-file PATH    secrets from a KEY=VALUE file, or '-' for stdin (repeatable)
  --timeout D           stop the command after D (default: no limit); the sandbox lives D + 5m at most
  --warm                pause instead of delete; the next 'run --warm' from the same folder resumes it with installed
                        dependencies still there (1-2 s on an image with a warm pool, about 30 s otherwise)
  --keep-on-fail D      when the command fails, keep the sandbox for D (such as 30m); '%[1]s shell' then opens it
  --keep                keep the sandbox running afterwards (its default lifetime is 60 minutes)
  --json                print one JSON object: exitCode, stdout, stderr, sandboxId, outcome, timings, usage, summary

Exit code: the command's own; 127 when the command is not in the image; 130 when interrupted (the sandbox is
deleted, or paused under --warm); 1 API or network error; 2 usage error; 3 not logged in.

Examples:
  %[1]s run --push -- python3 -m unittest
  %[1]s run --push --warm -- sh -c 'npm ci && npm test'
  %[1]s run --push --keep-on-fail 30m -- npm test`,

	"create": `%[1]s create [flags]     (alias: new)

Creates a sandbox and prints its id. Later commands in this terminal can leave the id out.

  --size S              machine size (default: the deployment's default, usually small)
  --image I | --template T | --snapshot NAME
                        what it starts from (default image: Python 3.12)
  --env K=V             environment variable (repeatable)
  --secret K=- | K      secret read from stdin (or prompted on a terminal); K=V also works but exposes V in shell history and process lists (repeatable)
  --secret-from-env K   secret read from local environment variable K (or NAME=ENV_VAR) (repeatable)
  --secret-file PATH    secrets from a KEY=VALUE file, or '-' for stdin (repeatable)
  --label K=V           label for 'ls --label' and 'delete --label' (repeatable)
  --ttl D               lifetime (default 60m); '%[1]s get' shows expiresAt
  --network MODE        open (default), none, open+vpc, or allow:host,*.domain
  --model NAME          mount a team model read-only at /models/NAME (GPU sizes)
  --no-wait             return at once instead of when the sandbox is running`,

	"exec": `%[1]s exec [id] [flags] -- <command...>

Runs a command in a running sandbox, streams its output and exits with its exit code. No time limit by default.

  --cwd DIR             working directory (default: the image's, usually /)
  --env K=V             environment variable for this command (repeatable)
  --timeout D           stop the command after D (default: no limit)
  --stdin               send this process's stdin to the command
  -c 'CMD'              run CMD through sh -c
  --detach              start it in the background and print its pid; follow the output with
                        '%[1]s logs [id] --process PID' (it keeps the last 8 MB)

Example: %[1]s exec -- sh -c 'cd /work && npm ci'`,

	"push": `%[1]s push [id] [DIR] [--to PATH]

Sends DIR (default .) into the sandbox as one archive. In a git work tree it sends the files git tracks plus new
files that are not ignored; elsewhere everything but .git and node_modules. Executable bits and symlinks are kept.

  --to PATH             destination folder (default /work)`,

	"pull": `%[1]s pull [id] PATH [DIR]

Copies a folder or a file out of the sandbox into DIR (default: a local folder named after PATH). Paths that would
land outside DIR are refused.`,

	"shell": `%[1]s shell [id] [--cmd CMD]

Opens an interactive terminal in the sandbox (default: the last sandbox this terminal created or kept).

  --cmd CMD             program to run instead of the login shell`,

	"ssh": `%[1]s ssh [id] [--user U] [--ttl D] [-- ssh arguments...]

Logs in to a sandbox on a microVM host over SSH. A key pair is made for this login alone (removed afterwards), the
team's SSH CA signs a certificate for it (an hour at most, for this sandbox only), the sandbox's host key is pinned,
and ssh runs through '%[1]s tcp' as its ProxyCommand: no port of the sandbox is published. The sandbox's own sshd
listens on its loopback only; an image without openssh-server gets it installed on first use (the sandbox needs
internet once). After --, ssh options -L, -R, -D, -N, -T, -t, -v, -q, -C and -f, then a remote command. Not on
Windows: use WSL, or '%[1]s tcp <id> 2222' as your ssh ProxyCommand.

  --user U              account to log in as (default the template's user, else root)
  --ttl D               how long the certificate works (default and at most 1h)`,

	"tcp": `%[1]s tcp [id] PORT

Copies stdin to a TCP connection to PORT on the sandbox's own loopback and the connection to stdout, through the API's
TCP tunnel (exec scope). Use it as an ssh ProxyCommand, or for a database or debugger:
  ssh -o ProxyCommand='%[1]s tcp %%h 2222' ...
It ends when the server closes; a revoked or expired key ends it with an error.`,

	"preview": `%[1]s preview [id] PORT [--ttl D]     (alias: ports)

Prints a signed HTTPS URL that a browser can open for a server listening on PORT in the sandbox.

  --ttl D               how long the URL works (default 1h)`,

	"snapshot": `%[1]s snapshot [id] NAME

Saves the sandbox's files under NAME while it keeps running; saving a name again replaces it. Start from it with
'create --snapshot NAME' or 'run --snapshot NAME'; list and remove with 'snapshots ls' and 'snapshots rm NAME'.`,

	"delete": `%[1]s delete <id>... | @last | --label K=V     (alias: rm)

Deletes sandboxes and stops their billing. '@last' is the last sandbox this terminal created; --label deletes every
sandbox with that label.`,

	"secret-rule": `%[1]s secret-rule set|list|delete ...     (alias: secret-rules)

Manage write-only named secrets injected by the host egress proxy. Only placeholder tokens enter the sandbox; real
values stay sealed on the controller and are injected on the host only for matching destination hosts.

  set [id] NAME --hosts HOST[,HOST...] [--value VAL|-] [--placeholder TOK]
                [--header HDR] [--prefix PFX] [--kind header|ai-provider] [--provider NAME]
                        create or update a rule; pass --value - to read the secret safely from stdin (or omit it
                        to enter interactively / read piped stdin)
  list [id]             list rule metadata and placeholders (values are never returned)
  delete [id] NAME      delete a rule and push the live removal to the host

Examples:
  printf '%%s' "$OPENAI_API_KEY" | %[1]s secret-rule set sbx_abc OPENAI_API_KEY --hosts api.openai.com --kind ai-provider --provider openai --value -
  %[1]s secret-rule list sbx_abc
  %[1]s secret-rule delete sbx_abc OPENAI_API_KEY`,

	"ai-access": `%[1]s ai-access [id] on|off

Enable or disable AI-provider requests through the sandbox's host egress proxy live.`,

	"ai-usage": `%[1]s ai-usage [id]

Show per-sandbox AI-provider token usage recorded by the host egress proxy.`,

	"init": `%[1]s init [--env-file .env.local] [--login [--no-wait]] [--force] [--json]

Gives this project a BlinkVM key in one command and saves it as BLINK_SANDBOX_API_KEY in the env file, which it
makes sure git ignores (a tracked env file is refused; an unignored one is added to .gitignore). The key is never
printed. With no account, it creates a free trial and prints the link that keeps the trial's team. With --login, it
prints a link where you click Approve in your account, waits for it, and saves that key.

  --env-file PATH       where the key goes (default .env.local); created with mode 0600 (a symbolic link is refused)
  --login               use your account: approve the key in the browser instead of creating a trial
  --no-wait             with --login: print the link, code and deadline, then exit 0 without waiting; run the
                        same command without --no-wait to wait on that same sign-in and save the key
  --force               make a new key even when a working one is already set (in the env file or .env)
  --json                print one object: ok, mode (trial, login or existing), envFile, team, trial, claimUrl,
                        approvedBy, expiresAt (with --no-wait: status pending, verificationUri, userCode, expiresAt)

When a key is already set it checks it first. A working key is kept: it prints the team (and a trial's minutes left).
A key that stopped working (revoked, expired, its trial ended) is replaced without --force: by a new trial, or with
--login by the key you approve. --login also replaces a working trial key. A key exported in the shell is never
replaced, --force included: unset BLINK_SANDBOX_API_KEY and run the command again. When BlinkVM cannot be reached to check the key,
nothing changes and it exits 1. A pending --login sign-in survives Ctrl-C: the same command resumes it with the same
link while the link works.

Examples:
  npx -y @blinkdotnew/blinkvm init
  %[1]s init --login
  %[1]s init --login --no-wait`,

	"claim": `%[1]s claim [--env-file .env.local] [--json]

Prints the link that keeps this project's free trial's team: open it, sign in, click Claim and add a card. Anyone with
the link can claim the team, so keep it private. Each link replaces the earlier ones. The key comes from --token,
BLINK_SANDBOX_API_KEY, the env file, .env, then the saved login. For a trial already claimed it says whether this key
still works.`,

	"login": `%[1]s login [--url URL] [--no-wait | --with-token | --token T] [--runners-token T] [--json]

Signs in the BlinkVM CLI: saves a key to its config (~/.config/%[1]s/config.json, mode 0600). By default it prints a
link where you click Approve in your account, waits, and saves the key it gets. A member's key expires after 90
days; it says when.

  --no-wait             print the link, code and deadline, then exit 0 without waiting; run '%[1]s login' again to
                        wait on that same sign-in and save the key
  --with-token          read a team API key from stdin (a pasted or piped key) instead of the browser
  --token T             use this key (it shows in shell history; prefer --with-token)
  --runners-token T     the deployment's usage token for '%[1]s runners usage'
  --url URL             a self-hosted controller (default https://api.blinkvm.dev)
  --json                print one object: ok, mode, apiUrl, team, approvedBy, expiresAt`,

	"whoami": `%[1]s whoami [--json]

Prints the key's team and API, and this month's spend. For a free trial it prints the trial's sandbox-minutes used,
held by running sandboxes and left, when it ends, and '%[1]s claim' instead of the spend.`,

	"token": `%[1]s token create | rotate | self | list | revoke     (alias: tokens)

Manages scoped, expiring child tokens minted from a team token.

  create --sandbox <id|created|*> [--sandbox <id> ...] [--scope S...] [--read-only] [--expires 1h]
                        mint a child token (shown once). Defaults: scopes read,exec,write and --expires 1h.
                        --sandbox (required) takes one or more sandbox ids (@last works), 'created', or '*' (repeatable).
                        --scope takes comma-separated or repeated scopes: create, read, exec, write, lifecycle, fork, secrets.
                        --read-only sets scopes to read only. --expires accepts whole s/m/h/d durations up to 30d (e.g. 30m, 1h, 8h, 7d).
  rotate <kid> [--scope S...] [--read-only] [--expires 1h] [--name NAME] [--revoke-previous]
                        rotate a child token without orphaning sandboxes it created (shown once). Inherits sandboxes
                        and scopes (or narrows scopes with --scope/--read-only); --revoke-previous revokes <kid> immediately.
  self                  show the current token's kid, team, name, parent, scopes, sandboxes, expiry and last used time
  list                  list child tokens for this team token (alias: ls)
  revoke <kid>...       revoke child tokens immediately on the controller (aliases: rm, delete)

Examples:
  %[1]s token create --sandbox sbx_abc --expires 8h
  %[1]s token create --sandbox sbx_abc --read-only
  %[1]s token rotate kid_123 --expires 1h
  %[1]s token self
  %[1]s token list
  %[1]s token revoke kid_123`,

	"ls": `%[1]s ls [--label K=V] [--status S] [--json]     (alias: list)

Lists the team's sandboxes: id, status, size, image and when each was created. Prints JSON when stdout is not a
terminal.

  --label K=V           only sandboxes with this label (repeatable)
  --status S            only sandboxes in this status, such as running or paused`,

	"get": `%[1]s get [id] [--json]

Prints one sandbox as JSON: its status, size, image, labels, network policy and expiresAt.`,

	"pause": `%[1]s pause [id]

Pauses a running sandbox. '%[1]s resume' starts it again where it was.`,

	"resume": `%[1]s resume [id]

Starts a paused sandbox again where it stopped.`,

	"fork": `%[1]s fork [id] [--copy-secrets]

Makes a new sandbox from a running one and prints the new id; later commands in this terminal can leave it out.

  --copy-secrets        give the fork the sandbox's secrets too (left out by default)`,

	"network": `%[1]s network [id] open|none|open+vpc|allow:host,*.domain

Changes a running sandbox's network policy: open (the default), none, open+vpc, or allow: followed by the only
hosts and *.domains it may reach.`,

	"logs": `%[1]s logs [id] [--process PID] [--json]

Prints a sandbox's lifecycle events. With --process, prints the output of a process started by
'%[1]s exec --detach' (the last 8 MB) and follows it while it runs.

  --process PID         the pid 'exec --detach' printed`,

	"snapshots": `%[1]s snapshots ls | rm NAME

Lists the team's snapshots (name, size, bytes, the sandbox each came from, when it was made), or removes one. Save
one with '%[1]s snapshot [id] NAME'.`,

	"templates": `%[1]s templates build <name> (-f Dockerfile | --context DIR [-f path/in/context]) [--no-wait]
%[1]s templates ls | rm <name> | logs <name>     (alias: template)

Builds a template from a Dockerfile so sandboxes start from it with '--template <name>'.

  -f PATH               the Dockerfile (with --context: its path inside DIR, default Dockerfile)
  --context DIR         upload DIR as the build context
  --no-wait             return once the build starts instead of when it finishes`,

	"models": `%[1]s models upload <name> <file>... | ls | rm <name>     (alias: model)

Uploads model files once for the team. 'create --model NAME' mounts them read-only at /models/NAME.`,

	"cp": `%[1]s cp <src> <dst>

Copies one file or folder into or out of a sandbox. One side is <id>:<path>, for example:
  %[1]s cp ./data.csv sbx_abc:/work/data.csv
  %[1]s cp sbx_abc:/work/out ./out`,

	"sizes": `%[1]s sizes [--json]

Lists the machine sizes: vCPUs, memory, architecture and the price per hour. The default size is marked.`,

	"usage": `%[1]s usage [--month YYYY-MM]

Prints the team's usage and spend for a month as JSON (default: this month).`,

	"runners": `%[1]s runners status [--deep] | usage [--month YYYY-MM]

Blink Runners (CI) on a self-hosted deployment. status checks the controller (--deep runs its deeper checks);
usage prints a month's CI usage and needs the deployment's usage token ('%[1]s login --runners-token T' or
BLINK_RUNNERS_TOKEN).`,

	"logout": `%[1]s logout

Removes the saved key and runners token from the CLI's config. Keys in the environment or an env file stay.`,

	"version": `%[1]s version [--json]

Prints the CLI's version.`,

	"help": `%[1]s help [command]

Prints the list of commands, or one command's flags, defaults and examples. '%[1]s <command> --help' does the same.`,
}

// helpAliases maps an alias to the command whose page it shares.
var helpAliases = map[string]string{"new": "create", "rm": "delete", "ports": "preview", "secret-rules": "secret-rule",
	"tokens": "token", "list": "ls", "template": "templates", "model": "models"}

// commandHelpText is one command's help page; it reports false for a command without one.
func commandHelpText(cmd string) (string, bool) {
	if a, ok := helpAliases[cmd]; ok {
		cmd = a
	}
	h, ok := commandHelp[cmd]
	if !ok {
		return "", false
	}
	return strings.TrimSpace(fmt.Sprintf(h, cliName)), true
}

// printCommandHelp prints help for one command; it reports false for a command without its own page.
func printCommandHelp(cmd string) bool {
	h, ok := commandHelpText(cmd)
	if ok {
		fmt.Println(h)
	}
	return ok
}

// isHelpFlag is true for the spellings of a help request: -h, -help and --help.
func isHelpFlag(a string) bool { return a == "-h" || a == "-help" || a == "--help" }

// helpRequest answers `help`, `--help`, `-h`, `help <command>` and `<command> --help` (or -h) right after the
// command: it writes the page to w and reports true. A help flag later among a command's flags reaches its flag parser,
// which tells a flag from a flag's value (`--value -h`), and answers errHelpRequested there (main prints the page). A
// help request for a command that does not exist is a usage error.
func helpRequest(args []string, w io.Writer) (bool, error) {
	if len(args) == 0 || (len(args) == 1 && (args[0] == "help" || isHelpFlag(args[0]))) {
		fmt.Fprint(w, usage)
		return true, nil
	}
	if len(args) < 2 {
		return false, nil
	}
	cmd := ""
	switch {
	case (args[0] == "help" || isHelpFlag(args[0])) && isHelpFlag(args[1]):
		cmd = "help"
	case args[0] == "help" || isHelpFlag(args[0]):
		cmd = args[1]
	case isHelpFlag(args[1]):
		cmd = args[0]
	}
	if cmd == "" {
		return false, nil
	}
	h, ok := commandHelpText(cmd)
	if !ok {
		return false, unknownCommand(cmd)
	}
	fmt.Fprintln(w, h)
	return true, nil
}
