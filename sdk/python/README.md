# BlinkVM (blinkvm.dev): sandboxes for AI agents, Python SDK and CLI

Isolated Linux microVMs for AI agents. Create one in under a second, run commands and stream their output, read and
write files, open terminals and preview URLs, pause with memory and resume, snapshot and fork, and build templates in
code. Blocking and asyncio APIs; Python 3.9+. The platform wheels also have the `blinkvm` command line.

Version 1.0. Docs: https://blinkvm.dev/docs/sdks/ · Quickstart: https://blinkvm.dev/docs/sandboxes/quickstart/

## Install

```sh
pip install blinkvm
```

**No key yet?** Run `blinkvm init` (or `uvx blinkvm init`) in your project. With no account it creates a free trial, saves the key as
`BLINK_SANDBOX_API_KEY` in the git-ignored `.env.local` (the key is never printed) and prints a link that keeps the
team. With an account, `blinkvm init --login` prints a link where you click Approve, and saves that key instead. A trial's
refusals (minutes used up, ended, claimed, new trials paused) raise `TrialError`, whose `fix` says what to run and whose `claim_command` is `blinkvm claim`.

Get an API key in the [console](https://app.blinkvm.dev/app/keys) ([how](https://blinkvm.dev/docs/api-keys/)), or from a
terminal or coding agent with three HTTPS calls, no browser and nothing to install:

```sh
API=https://api.blinkvm.dev/api/v1; J='content-type: application/json'
curl -sS -X POST $API/agent/signup -H "$J" -d '{"email": "you@example.com"}'   # emails a code; answers challengeId
curl -sS -X POST $API/agent/signup/verify -H "$J" \
  -d '{"email": "you@example.com", "challengeId": "chl_...", "code": "123456"}' # answers token and team.slug
curl -sS -X POST $API/teams/<slug>/sandbox-tokens -H "$J" -H "authorization: Bearer odr_..." \
  -d '{"name": "my-agent"}'                                                     # answers token: the sandbox key
```

An email sign-up starts at $0; the `verify` answer has links that unlock the one-time $10 credit (link GitHub, or
save a card with no charge). Then set the key:

```sh
export BLINK_SANDBOX_API_KEY=odr_sk_...
```

## Run code an AI wrote

One call runs the code and answers with its output, its result and any error. Code that raises an exception doesn't
make `run_code` raise: the error comes back with its `name`, `value` and `traceback`. This sandbox has no internet
access, a run stops after 30 seconds, and the sandbox is deleted after 2 minutes even if your program never deletes it.

```python
from blinkvm import Sandbox

with Sandbox.create("code-interpreter-v1", allow_internet_access=False, timeout=120) as sbx:
    execution = sbx.run_code("x = 6 * 7\nprint(x)", timeout=30)
    print("".join(execution.logs.stdout), end="")  # 42
    if execution.error:  # a raised exception, or a run past 30 seconds, as data
        raise SystemExit(execution.error.traceback or execution.error.value)
```

The sandbox keeps the kernel's variables and imports between calls, as in a notebook; `run_code` also runs JavaScript,
TypeScript, R, Java and Bash: https://blinkvm.dev/docs/sandboxes/templates/code-interpreter/.

## Run commands

```python
from blinkvm import Sandbox

# From an OCI image: Sandbox.create(image="ubuntu:24.04"). Its first create runs on a machine of its own; later ones run
# from the image's template on a host once it is built, where the controller builds image templates.
with Sandbox.create() as sbx:  # or Sandbox.create("my-template", envs=..., metadata=..., timeout=600)
    print(sbx.commands.run("python3 -V").stdout)

    sbx.files.write("/home/user/hello.py", "print('hi')")
    sbx.commands.run("python3 /home/user/hello.py", on_stdout=print)

    server = sbx.commands.run("python3 -m http.server 8000", background=True)
    print(sbx.ports.preview_url(8000))  # a signed URL a browser can open
    server.kill()
```

The asyncio twin:

```python
from blinkvm import AsyncSandbox

sbx = await AsyncSandbox.create()
r = await sbx.commands.run("echo hi")
await sbx.kill()
```

Moving from another sandbox SDK? The migration guides map every call: https://blinkvm.dev/docs/migrate/.

**Deprecated aliases.** A few methods also answer to an older name for the whole 1.x line and go in 2.0. These
raise a `DeprecationWarning`: `get_host`, `get_preview_url`, `get_port_token` and `fetch_port` (use `ports.host`,
`ports.preview_url`, `ports.token`, `ports.fetch`), `files.make_dir` and `files.watch_dir` (use `files.mkdir`,
`files.watch`) and `pty.send_stdin` (use `pty.write`). These are documented as deprecated only: `Sandbox.beta_pause`
(use `pause`), a terminal handle's `send_stdin` (use `write`), and on `Template` `make_dir`, `set_start_cmd` and
`set_ready_cmd` (use `mkdir`, `start_command`, `ready_check`).

**Templates: what the builder adds.** Nothing but your steps: it adds no `user` account, sudo, curl, git or procps to
an image. Add what your commands and ready checks use (`apt_install(["curl", "procps", "sudo"])`,
`run_cmd("useradd -m user")`). The image ends as root; the last `set_user` is the user the start command runs as.

**Which user a call runs as.** A command, file write, `files.mkdir` or terminal that names no `user` runs as the
sandbox's default user, as on E2B: the template's final user when its image records one in `/etc/e2b/user` (templates
built through BlinkVM's E2B-compatible API do), else `user`, which the SDK makes on first use when the image has no such
account. The SDK reads `/etc/e2b/user` and `/etc/passwd` through the files API once per sandbox handle. A sandbox on
a machine (not a microVM), a key without the `read` scope, or an image without `user` that cannot make one keeps root.
Pass `user` to choose, such as
`user="root"`; the native client (`blinkvm.SandboxClient`) and the REST API still run calls that name no user as root.

## What it does

- **Lifecycle:** `Sandbox.create`, `Sandbox.connect(id)` (resumes a paused one), `Sandbox.list(query=SandboxQuery(metadata=...))`,
  `sbx.kill()`, `set_timeout(seconds)`, `pause()`, `fork()`, `create_snapshot()`, `lifecycle={"on_timeout": "pause"}`.
  On a microVM sandbox, `pause()` waits while the sandbox is saved to storage, where its deployment stores paused
  sandboxes (one too large to upload stays on its host's disk;
  [details](https://blinkvm.dev/docs/sandboxes/pause-resume/)). A save longer than about 45 seconds raises a
  `SandboxError` with status 503 for the server's code `pause_not_stored` (named in its message; its `code` can read
  `error`): the sandbox is paused and its save goes on. Wait 2 seconds and call `pause()` again on the same `sbx`, for
  up to about two minutes. A handle that already sees `paused` returns `False` without checking the save.
- **Commands:** `commands.run` with `envs`, `cwd`, `user`, `timeout`, `on_stdout`/`on_stderr`, `background=True`
  handles, `send_stdin`, `kill`, `connect(pid)`.
- **Terminals:** `pty.create(PtySize(rows, cols), on_data=...)`, `write`, `resize`, `kill`.
- **Files:** `files.read` (text, bytes or a stream), `files.write` (str, bytes, a file object or an iterator, which
  streams), `list`, `mkdir`, `rename`, `remove`, `exists`, `get_info`, `watch`.
- **Ports:** `ports.host(port)`, `ports.preview_url(port)`, `ports.token(port)`, `ports.fetch(port, path)`.
- **Secrets:** `secrets` (masked as `[REDACTED]`), `secret_rules` (the egress proxy adds the credential; the sandbox
  never sees it), team secrets with `Secret`.
- **Network:** `allow_internet_access=False`, `network={"deny_out": [ALL_TRAFFIC], "allow_out": ["api.example.com"]}`,
  `update_network()`.
- **Templates in code:** `Template().from_image("python:3.12").apt_install(["git"]).copy("app", "/app")
  .start_command("python -m app", wait_for_port(8000))`, then `Template.build(t, "my-app", cpu_count=2, memory_mb=4096)`;
  versions with `Template.list_builds`, publish with `Template.publish`.
- **Code interpreter:** `sbx.run_code("df.describe()")` on the `code-interpreter-v1` template returns text, HTML and
  charts.
- **Errors:** `CommandExitException`, `TimeoutException`, `SandboxNotFoundException`, `FileNotFoundException`,
  `AuthenticationException`, `RateLimitException` (with `ConcurrencyLimitException` at the team's concurrent-sandbox limit),
  `PaymentRequiredException` (a team that needs a card or credit first; its message starts with the billing link) and
  more, each a `SandboxError` with `status`, `code`, `fix` and `retryable`. Transient failures are retried. A traceback
  ends at your own line: the SDK's internal frames are left out.

## The lower-level client: `SandboxClient`

`SandboxClient` (and `AsyncSandboxClient`) is the native client, with every native option (push and pull a folder,
logs, recovery, scoped tokens). It reads `BLINK_SANDBOX_API_KEY`, or the CLI's saved login. `BLINK_SANDBOX_URL`
defaults to `https://api.blinkvm.dev`; set it only to point the SDK at another API URL.

```sh
export BLINK_SANDBOX_API_KEY=odr_...
```

```python
from blinkvm import SandboxClient

client = SandboxClient()  # BLINK_SANDBOX_API_KEY (and BLINK_SANDBOX_URL), or the CLI's saved login

# One command in a fresh sandbox: create, copy this folder in, stream the output, delete.
r = client.run("pytest -q", push=".", on_stdout=lambda d: print(d, end=""))
print(r.summary)  # exit 0 · 12.4s (start 1.4s, sync 0.3s, run 10.6s) · small · $0.00003 · sbx_abc deleted

# Several commands in one sandbox.
with client.create(size="small", ttl_seconds=600) as sbx:
    r = sbx.exec("python3 -c 'print(6*7)'")
    print(r.exit_code, r.stdout)
    sbx.exec("pip install -q pandas", on_stdout=lambda d: print(d, end=""))  # streamed

    # One file in and out: write takes str or bytes, and creates missing folders.
    sbx.files.write("/work/notes.txt", open("notes.txt", "rb").read())
    print(sbx.id, sbx.path, sbx.files.read_text("/work/notes.txt"))  # sbx_..., "relay" or "host", the text

# Delete anything left over, for example after a crash.
for s in client.list():
    client.get(s["id"]).delete()
```

`client.run(cmd, ...)` takes `push` (a local folder), `to` (default `/work`, also the command's working directory when
pushing), `size`, `image`, `template`, `snapshot`, `env`, `secrets`, `labels`, `timeout` (seconds), `warm`, `keep_on_fail`
(seconds), `on_stdout` and `on_stderr`. Secret values passed in `create(secrets=...)` or `run(cmd, secrets=...)` (and
copied via `fork(copy_secrets=True)`) are masked as `[REDACTED]` across streamed stdout/stderr, logs and errors. It returns `RunResult(exit_code, stdout, stderr, sandbox_id, size, outcome,
timings=RunTimings(start_ms, sync_ms, run_ms, total_ms), usage=RunUsage(seconds, cost_usd), summary)`; a non-zero
exit is returned, not raised. Afterwards the sandbox is deleted (`outcome == "deleted"`); with `warm=True` it is
paused instead and the next `run` from the same folder resumes it (`"paused"`); with `keep_on_fail` and a failing
command its lifetime is extended by that many seconds so you can inspect it (`"kept"`).

`sbx.push(dir, to=)` sends a tar.gz: inside a git work tree the files `git ls-files -co --exclude-standard` lists
(tracked, plus untracked files that are not ignored), otherwise everything except `.git` and `node_modules`;
executable bits are kept. `sbx.pull(path, dir)` copies a folder out and refuses entries that would land outside `dir`.

| Area      | Calls                                                                                                                                    |
| --------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| One shot  | `client.run(cmd, **opts)` → `RunResult`                                                                                                  |
| Lifecycle | `client.create` (`snapshot=` to start from one), `get`, `list`, `sbx.pause`, `resume`, `fork`, `set_timeout`, `update`, `delete`, `logs` |
| Commands  | `exec` (with `on_stdout`/`on_stderr` to stream), `exec_stream`, `spawn` → `Process` (`output`, `wait`, `write_stdin`, `kill`)            |
| Folders   | `sbx.push(dir, to=)`, `sbx.pull(path, dir)`                                                                                              |
| Files     | `files.read`, `read_text`, `write`, `list`, `stat`, `exists`, `mkdir`, `move`, `remove`, `watch`, `upload_archive`, `download_archive`   |
| Ports     | `preview(port, ttl_seconds=)` (alias `preview_url`), `port_fetch(port, path)`                                                            |
| Snapshots | `sbx.snapshot(name)`, `client.list_snapshots()`, `get_snapshot(name)`, `delete_snapshot(name)`                                           |
| Tokens    | `client.tokens.create(sandboxes=, scopes=, expires_in=)`, `rotate(kid, ...)`, `self()`, `list()`, `revoke(kid)`                          |
| Other     | `client.build_template`, `create_volume`, `delete_volume`, `sizes`, `usage`                                                              |

When the controller restores a microVM sandbox from storage (about 10 s), `sbx.resume()` can return `resuming` before
it is ready; data calls sent meanwhile wait for the restore, up to 30 s. `client.connect(sandbox_id)` waits when it
starts the restore. A restore another caller started, or one that outlasts those waits, still answers `resuming`: call
`refresh()` until it says `running` before sending commands.

`AsyncSandboxClient` is the asyncio twin: `run`, `create`, `get`, `list`, `tokens` (`create`, `rotate`, `self`, `list`, `revoke`), the snapshot calls, and on `AsyncSandbox`
`exec`, `push`, `pull`, `preview`, `snapshot`, `pause`, `resume`, `fork`, `set_timeout`, `logs` and `delete`.

Idempotent calls retry on 429, 502, 503, 504 and network errors. Errors are `SandboxError` with `status`, `code`,
`fix` (the call or setting that fixes it, when the API names one), `retryable`, and `scope` (the missing scope on
`403 scope_required`); the message ends with ` Fix: <fix>`. Scoped-token errors use `403 scope_required`,
`401 token_expired` and `401 token_revoked` (revocation and expiry stop direct host grants and open streams within 5
minutes; [details](https://blinkvm.dev/docs/api/tokens/)).

## A controller deploy does not fail your command

A command, its output and its stdin writes re-attach by pid and output offset when a controller deploy cuts their
connection: nothing is lost or repeated, and a command never starts twice. A stream that is silent for 20 s counts as
cut, and the SDK keeps trying to re-attach for 60 s. Reads are repeated automatically; a move, a streamed upload, a
port request or a lifecycle call is reported with a retryable error instead. `SandboxClient(reconnect=False)` turns it off.

## Host or relay: `sbx.path` says where a sandbox runs

On a deployment with microVM hosts and host TLS (`SANDBOX_HOST_CA`), `create()` with no options, or with only `template`, `ttl_seconds`, `arch`,
`wait` or `timeout_seconds`, goes straight to a host when this client can reach one (a client inside the
deployment's network). Then `sbx.path == "host"` and every call on it skips the controller. Otherwise, and for any
other option, it goes through the controller's relay (`"relay"`), with no error. When the deployment carries calls to hosts for your team (`SANDBOX_HOST_VIA_CONTROLLER`), a client outside the
network gets a host sandbox through the controller instead: `path` is `"host-via-controller"`; `snapshot` works on
it (within the [snapshot limits](https://blinkvm.dev/docs/sandboxes/pause-resume/)), as does every other call but a few ([details](https://blinkvm.dev/docs/concepts/sandboxes/)). The client pins the hosts' CA from
the session grant and sends the host token only to `https://` hosts; a grant without a CA, or a client given its own
`transport`, uses the relay. A host sandbox gets a 1-hour lifetime unless you pass `ttl_seconds`. Exec, streams, processes,
files, `push`, `pull`, `port_fetch`, `metrics`, `logs`, `refresh`, `set_timeout`, `pause`, `resume`, `fork` and `delete`
work on both paths, and `preview` and `update` wherever the controller carries your team's calls; `snapshot` answers
`not_on_host` on a host for now.
`SandboxClient(direct_data_plane="never")` always uses the relay, `"always"` fails with `host_unavailable` instead
of relaying, and `client.end_session()` ends the host session. A host sandbox is reachable only from the client that
created it. [Details](https://blinkvm.dev/docs/concepts/sandboxes/).

## CLI

```sh
blinkvm login                      # asks for the team API key; --url to use another API URL
id=$(printf '%s' "$API_KEY" | blinkvm create --ttl 15m --secret API_KEY=-)  # stdin keeps secrets out of ps/history
blinkvm exec $id -- python3 -c 'print(6*7)'
blinkvm cp ./data $id:/work
blinkvm rm $id
```

`--json` prints machine-readable output for agents; `blinkvm help` lists every command.

License: Apache-2.0.
