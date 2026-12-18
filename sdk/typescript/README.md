# BlinkVM (blinkvm.dev): sandboxes for AI agents, TypeScript SDK and CLI

Isolated Linux microVMs for AI agents. Create one in under a second, run commands and stream their output, read and
write files, open terminals and preview URLs, pause with memory and resume, snapshot and fork, and build templates in
code. No dependencies; Node 22+, Bun, Deno, browsers and Workers. The package also has the `blinkvm` command line.

Version 1.0. Docs: https://blinkvm.dev/docs/sdks/ · Quickstart: https://blinkvm.dev/docs/sandboxes/quickstart/ ·
Source: https://github.com/blink-new/blinkvm/tree/main/sdk/typescript

## Install

```sh
npm install @blinkdotnew/blinkvm
```

**No key yet?** Run `npx -y @blinkdotnew/blinkvm init` in your project. With no account it creates a free trial, saves the key as
`BLINK_SANDBOX_API_KEY` in the git-ignored `.env.local` (the key is never printed) and prints a link that keeps the
team. With an account, `npx -y @blinkdotnew/blinkvm init --login` prints a link where you click Approve, and saves that key instead. A trial's
refusals (minutes used up, ended, claimed, new trials paused) raise `TrialError`, whose `fix` says what to run and whose `claimCommand` is `npx -y @blinkdotnew/blinkvm claim`.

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

One call runs the code and answers with its output, its result and any error. Code that raises doesn't throw: the error
comes back with its `name`, `value` and `traceback`. This sandbox has no internet access, a run stops after 30
seconds, and the sandbox is deleted after 2 minutes even if your program never deletes it.

```ts
import { Sandbox } from "@blinkdotnew/blinkvm";

const sbx = await Sandbox.create("code-interpreter-v1", { allowInternetAccess: false, timeoutMs: 120_000 });
try {
  const execution = await sbx.runCode("x = 6 * 7\nprint(x)", { timeoutMs: 30_000 });
  console.log(execution.logs.stdout.join("")); // 42
  // A raised exception, or a run past 30 seconds, comes back as data.
  if (execution.error) {
    console.error(execution.error.traceback || execution.error.value);
    process.exitCode = 1;
  }
} finally {
  await sbx.kill();
}
```

The sandbox keeps the kernel's variables and imports between calls, as in a notebook; `runCode` also runs JavaScript,
TypeScript, R, Java and Bash: https://blinkvm.dev/docs/sandboxes/templates/code-interpreter/.

## Run commands

```ts
import { Sandbox } from "@blinkdotnew/blinkvm";

const sbx = await Sandbox.create(); // or Sandbox.create("my-template", { envs, metadata, timeoutMs })
// From an OCI image: Sandbox.create({ image: "ubuntu:24.04" }). Its first create runs on a machine of its own; later
// ones run from the image's template on a host once it is built, where the controller builds image templates.

const r = await sbx.commands.run("node -v");
console.log(r.stdout);

await sbx.files.write("/home/user/hello.py", "print('hi')");
await sbx.commands.run("python3 /home/user/hello.py", { onStdout: (d) => process.stdout.write(d) });

const server = await sbx.commands.run("python3 -m http.server 8000", { background: true });
console.log(await sbx.ports.previewUrl(8000)); // a signed URL a browser can open
await server.kill();

await sbx.kill();
```

Moving from another sandbox SDK? The migration guides map every call: https://blinkvm.dev/docs/migrate/.

**Templates: what the builder adds.** Nothing but your steps: it adds no `user` account, sudo, curl, git or procps to
an image. Add what your commands and ready checks use (`aptInstall(["curl", "procps", "sudo"])`,
`runCmd("useradd -m user")`). The image ends as root; the last `setUser` is the user the start command runs as.

**Which user a call runs as.** A command, file write, `files.mkdir` or terminal that names no `user` runs as the
sandbox's default user, as on E2B: the template's final user when its image records one in `/etc/e2b/user` (templates
built through BlinkVM's E2B-compatible API do), else `user`, which the SDK makes on first use when the image has no such
account. The SDK reads `/etc/e2b/user` and `/etc/passwd` through the files API once per sandbox and API key. A
sandbox on a machine (not a microVM), a key without the `read` scope, or an image without `user` that cannot make one
keeps root. Pass `user` to choose, such as
`user: "root"`; the native client (`@blinkdotnew/blinkvm/native`) and the REST API still run calls that name no user as
root.

**ES modules.** `@blinkdotnew/blinkvm` is an ES module. CommonJS can `require("@blinkdotnew/blinkvm")` on Node 22.12 or later (Node loads ES
modules from `require`); on older Node 22 releases, use `await import("@blinkdotnew/blinkvm")`.

**Deprecated aliases.** A few methods also answer to an older name for the whole 1.x line: `getHost`,
`getPreviewUrl` and `fetchPort` (use `ports.host`, `ports.previewUrl`, `ports.fetch`), `files.makeDir` and
`files.watchDir` (use `files.mkdir`, `files.watch`), `pty.sendInput` and a terminal handle's `sendInput` (use
`pty.write`, `handle.write`), `Sandbox.betaPause` and
`sandbox.betaPause()` (use `pause`), and on `Template` `makeDir`, `setStartCmd` and `setReadyCmd` (use `mkdir`,
`startCommand`, `readyCheck`). They are marked `@deprecated` and go in 2.0.

## What it does

- **Lifecycle:** `Sandbox.create`, `Sandbox.connect(id)` (resumes a paused one), `Sandbox.list({ query: { metadata } })`,
  `sandbox.kill()`, `setTimeout(ms)`, `pause()`, `fork()`, `createSnapshot()`, `lifecycle: { onTimeout: "pause" }`.
  On a microVM sandbox, `pause()` waits while the sandbox is saved to storage, where its deployment stores paused
  sandboxes (one too large to upload stays on its host's disk;
  [details](https://blinkvm.dev/docs/sandboxes/pause-resume/)). A save longer than about 45 seconds throws an error with
  status 503 and code `pause_not_stored`: the sandbox is paused and its save goes on. Wait 2 seconds (`retryAfter`) and
  call `pause()` again on the same handle, for up to about two minutes. A handle, or `Sandbox.pause(id)`, that already
  sees `paused` returns `false` without checking the save.
- **Commands:** `commands.run` with `envs`, `cwd`, `user`, `timeoutMs`, streaming callbacks, `background: true`
  handles, `sendStdin`, `kill`, `connect(pid)`.
- **Terminals:** `pty.create({ cols, rows, onData })`, `write`, `resize`, `kill`.
- **Files:** `files.read` (text, bytes, Blob or a stream), `files.write` (strings, bytes or a stream for large files),
  `list`, `mkdir`, `rename`, `remove`, `exists`, `getInfo`, `watch`.
- **Ports:** `ports.host(port)`, `ports.previewUrl(port)`, `ports.token(port)`, `ports.fetch(port, path)`. `ports.previewUrl` hands out a URL this process already holds for the same sandbox, port, lifetime and API key while at least `max(ttlSeconds / 2, 600)` seconds of its life are left (a resumed or reconnected Sandbox reuses it); `{ fresh: true }` always mints.
- **Secrets:** `secrets` (masked as `[REDACTED]` in output), `secretRules` (the egress proxy adds the credential; the
  sandbox never sees it), team secrets with `Secret`.
- **Network:** `allowInternetAccess: false`, `network: { denyOut: [ALL_TRAFFIC], allowOut: ["api.example.com"] }`,
  `updateNetwork()`.
- **Templates in code:** `Template().fromImage("node:22").aptInstall(["git"]).copy("app", "/app").startCommand("npm start",
  waitForPort(3000))`, then `Template.build(t, "my-app", { cpuCount: 2, memoryMB: 4096 })`; versions with
  `Template.listBuilds`, publish with `Template.publish`.
- **Code interpreter:** `sandbox.runCode("df.describe()")` on the `code-interpreter-v1` template returns text, HTML and
  charts; `execution.text` is the text of the cell's value.
- **Errors:** `CommandExitError`, `TimeoutError`, `SandboxNotFoundError`, `FileNotFoundError`, `AuthenticationError`,
  `RateLimitError` (with `ConcurrencyLimitError` at the team's concurrent-sandbox limit) and more, each a `SandboxError` with `status`, `code`, `fix` and `retryable`. Transient failures are
  retried.

## The lower-level client: `SandboxClient`

`SandboxClient` is the native client the `Sandbox` API is built on, with every native option (push and pull a folder,
logs, recovery, scoped tokens). Import it from `@blinkdotnew/blinkvm` (or `@blinkdotnew/blinkvm/native`). It reads `BLINK_SANDBOX_URL` and
`BLINK_SANDBOX_API_KEY`, or the CLI's saved login. `BLINK_SANDBOX_URL` defaults to `https://api.blinkvm.dev`; set
it only to point the SDK at another API URL.

```sh
export BLINK_SANDBOX_API_KEY=odr_...
```

```ts
import { readFile } from "node:fs/promises";
import { SandboxClient } from "@blinkdotnew/blinkvm";

const client = new SandboxClient(); // BLINK_SANDBOX_API_KEY (and BLINK_SANDBOX_URL), or the CLI's saved login

// One command in a fresh sandbox: create, copy this folder in, stream the output, delete.
const r = await client.run("npm test", { push: ".", onStdout: (d) => process.stdout.write(d) });
console.error(r.summary); // exit 0 · 12.4s (start 1.4s, sync 0.3s, run 10.6s) · small · $0.00003 · sbx_abc deleted

// Several commands in one sandbox.
await using sbx = await client.create({ size: "small", ttlSeconds: 600 });
await sbx.push("./app"); // to /work
const t = await sbx.exec("cd /work && python3 -m pytest -q");
console.log(t.exitCode, t.stdout);

// One file in and out: write takes a string, bytes or a stream, and creates missing folders.
await sbx.files.write("/work/notes.txt", await readFile("notes.txt"));
console.log(sbx.id, sbx.path, await sbx.files.readText("/work/notes.txt")); // sbx_..., "relay" or "host", the text

// Delete anything left over, for example after a crash.
for (const s of await client.list()) await (await client.get(s.id)).delete();
```

`client.run(cmd, opts)` takes `push` (a local folder), `to` (default `/work`, also the command's working directory
when pushing), `size`, `image`, `template`, `snapshot`, `env`, `secrets`, `labels`, `timeoutMs`, `warm`, `keepOnFail` (seconds),
`onStdout` and `onStderr`. Secret values passed in `create({ secrets })` or `run(cmd, { secrets })` (and copied via
`fork({ copySecrets: true })`) are masked as `[REDACTED]` across streamed stdout/stderr, logs and errors. It returns `RunResult { exitCode, stdout, stderr, sandboxId, size, outcome, timings:
{ startMs, syncMs, runMs, totalMs }, usage: { seconds, costUsd }, summary }`; a non-zero exit is returned, not
thrown. Afterwards the sandbox is deleted (`outcome: "deleted"`); with `warm: true` it is paused instead and the next
`run` from the same folder resumes it (`"paused"`); with `keepOnFail` and a failing command its lifetime is extended
by that many seconds so you can inspect it (`"kept"`).

`sbx.push(dir, { to })` sends a tar.gz: inside a git work tree the files `git ls-files -co --exclude-standard` lists
(tracked, plus untracked files that are not ignored), otherwise everything except `.git` and `node_modules`;
executable bits are kept. `sbx.pull(path, dir)` copies a folder out and refuses entries that would land outside
`dir`. Both need local files (Node, Bun, Deno); the rest of the SDK also runs in browsers and Workers.

| Area      | Calls                                                                                                                                  |
| --------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| One shot  | `client.run(cmd, opts)` → `RunResult`                                                                                                  |
| Lifecycle | `client.create` (`snapshot` to start from one), `get`, `list`, `sbx.pause`, `resume`, `fork`, `setTimeout`, `update`, `delete`, `logs` |
| Commands  | `exec` (with `onStdout`/`onStderr` to stream), `execStream`, `spawn` → `Process` (`output`, `wait`, `writeStdin`, `kill`)              |
| Folders   | `sbx.push(dir, { to })`, `sbx.pull(path, dir)`                                                                                         |
| Files     | `files.read`, `readText`, `write`, `list`, `stat`, `exists`, `mkdir`, `move`, `remove`, `watch`, `uploadArchive`, `downloadArchive`    |
| Terminal  | `pty()` → `onData`, `write`, `resize`, `exited`                                                                                        |
| Ports     | `sbx.preview(port, { ttlSeconds })` (alias `ports.previewUrl`), `ports.url(port)`, `ports.fetch(port, path)`                           |
| Snapshots | `sbx.snapshot(name)`, `client.snapshots.list()`, `get(name)`, `delete(name)`                                                           |
| Tokens    | `client.tokens.create({ sandboxes, scopes, expiresIn })`, `rotate(kid, ...)`, `self()`, `list()`, `revoke(kid)`                        |
| Other     | `client.templates.build/get/list/logs/delete`, `client.volumes.*`, `client.sizes()`, `client.usage()`                                  |

When the controller restores a microVM sandbox from storage (about 10 s), `sbx.resume()` can return `resuming` before
it is ready; data calls sent meanwhile wait for the restore, up to 30 s. Pass `{ wait: true }` to wait in the resume
itself, or use `client.connect(id)`, which waits when it starts the restore. Either can still return `resuming` (a
restore another caller started, or one that outlasts the controller's waits): call `refresh()` until it says `running`
before sending commands.

Idempotent calls retry on 429, 502, 503, 504 and network errors with backoff (`retries`, default 4). Errors are
`SandboxError` with `status`, `code`, `fix` (the call or setting that fixes it, when the API names one), `retryable`,
and `scope` (the missing scope on `403 scope_required`); the message ends with ` Fix: <fix>`. Scoped-token errors use
`403 scope_required`, `401 token_expired` and `401 token_revoked` (revocation and expiry stop direct host grants and
open streams within 5 minutes; [details](https://blinkvm.dev/docs/api/tokens/)).

Pass `{ baseUrl, apiKey }` to set them in code; `SANDBOX_API_URL` and `SANDBOX_API_KEY` also work.

## Transport and keep-alive

On Node.js, `Sandbox` and `SandboxClient` use Node's built-in `node:https` / `node:http` `Agent` by default (`transport: "node-http"`, HTTP/1.1, 300 s idle keep-alive via `keepAliveTimeoutMs`, `maxSockets: 64`, and no `undici` import). Idle sockets are evicted only after `keepAliveTimeoutMs` (or a shorter server `Keep-Alive: timeout=` hint) so streaming commands are not cut mid-run. Pass `keepAliveTimeoutMs: 0` or a custom `fetch` to disable the pool.

Call `await Sandbox.warm(opts)` (or `client.warm()`) to open the TCP+TLS connection before the first `Sandbox.create(opts)` on the same connection options. The next request reuses the warmed socket even when issued in the same tick that `warm()` resolves or while `warm()` is already in flight; a failed or aborted warm does not mark the client fresh. Pass `keepWarmIntervalMs` to send idle `GET /` keep-warm pings (`redirect: "manual"`) across longer gaps.

To opt into `undici` instead of `node:https` / `node:http`, pass `transport: "undici"` (the SDK dynamically imports `undici` from the host application's `node_modules` with `allowH2: false`, yields to `setImmediate` before `warm()` resolves so same-tick follow-ups reuse the warmed socket, and falls back to `node:https` / `node:http` if `undici` is not installed).

The pool keeps running when Next.js patches `globalThis.fetch` (`__nextPatched`), defers to any other stubbed `globalThis.fetch` and to `NODE_USE_ENV_PROXY=1` / `--use-env-proxy` when proxy environment variables are set, and uses the runtime's own `fetch` on Workers runtimes, Deno, Bun and browsers.

## A controller deploy does not fail your command

A command, its output and its stdin writes re-attach by pid and output offset when a controller deploy cuts their
connection: nothing is lost or repeated, and a command never starts twice. A stream that is silent for 20 s counts as
cut, and the SDK keeps trying to re-attach for 60 s. Reads are repeated automatically; a move, a streamed upload, a
port request or a lifecycle call is reported with a retryable error instead. `new SandboxClient({ reconnect: false })` turns it off. A terminal cut this way ends with `terminal_lost` (`pty.onClose(err)`).

## Host or relay: `sbx.path` says where a sandbox runs

On a deployment with microVM hosts and host TLS (`SANDBOX_HOST_CA`), `create()` with no options, or with only `template`, `ttlSeconds`, `arch`,
`wait` or `timeoutSeconds`, goes straight to a host when this client can reach one (a client inside the deployment's
network). Then `sbx.path === "host"` and every call on it skips the controller. Otherwise, and for any other option,
it goes through the controller's relay (`"relay"`), with no error. When the deployment carries calls to hosts for your team (`SANDBOX_HOST_VIA_CONTROLLER`), a client outside the
network gets a host sandbox through the controller instead: `path` is `"host-via-controller"`; `snapshot` works on
it (within the [snapshot limits](https://blinkvm.dev/docs/sandboxes/pause-resume/)), as does every other call but a few ([details](https://blinkvm.dev/docs/concepts/sandboxes/)). On Node the SDK pins the hosts' CA from the
session grant and sends the host token only to `https://` hosts; a grant without a CA, browsers, Workers and Deno use
the relay. A host sandbox gets a 1-hour lifetime unless you pass
`ttlSeconds`. Exec, streams, processes, files, `push`, `pull`, `ports.fetch`, terminals, `metrics`, `logs`, `refresh`,
`setTimeout`, `pause`, `resume`, `fork` and `delete` work on both paths (a terminal on a TLS host goes through the
controller, which carries it over the host link), and `preview` wherever the controller carries your team's calls, and
`update` there too; `ports.url` is the controller's port proxy on every path, and `snapshot` answers `not_on_host` on a host
for now. `new SandboxClient({ directDataPlane: "never" })` always uses
the relay, `"always"` fails with `host_unavailable` instead of relaying, and `client.endSession()` ends the host
session. A host sandbox is reachable only from the client that created it. [Details](https://blinkvm.dev/docs/concepts/sandboxes/).

## CLI

```sh
blinkvm login                                    # asks for the team API key; --url to use another API URL
id=$(printf '%s' "$API_KEY" | blinkvm create --ttl 15m --secret API_KEY=-)  # stdin keeps secrets out of ps/history
blinkvm exec $id -- python3 -c 'print(6*7)'      # exit code is the command's
blinkvm cp ./src $id:/work                       # directories travel as archives
blinkvm ports $id 3000                           # a signed preview URL
blinkvm shell $id                                # interactive terminal
blinkvm rm $id
```

`--json` on any command prints machine-readable output for agents. `blinkvm help` lists every command.

## Use it from an agent

As a tool for Claude, the AI SDK, LangChain or the OpenAI Agents SDK: wrap `sbx.exec` and `sbx.files.write` as
tools. For MCP clients (Claude Code, Cursor and others), install `@blinkdotnew/blinkvm-mcp`
([setup](https://blinkvm.dev/docs/sdks/)).

License: Apache-2.0.
