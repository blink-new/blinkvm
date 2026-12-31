# BlinkVM (blinkvm.dev) MCP server: sandboxes for any MCP client

Gives any MCP client (Claude Code, Claude Desktop, Cursor, agent SDKs) BlinkVM sandboxes, isolated Linux microVMs, as
25 tools named with the same verbs as the SDKs and the CLI.

Version 1.0. Docs: https://blinkvm.dev/docs/sdks/ · Source: https://github.com/blink-new/blinkvm/tree/main/sdk/mcp

## Quick start

Get an API key at https://blinkvm.dev ([how](https://blinkvm.dev/docs/api-keys/)), then add the server. Claude Code:

```sh
claude mcp add blinkvm -e BLINK_SANDBOX_API_KEY=odr_... -- npx -y @blinkdotnew/blinkvm-mcp
```

Cursor, Claude Desktop or any client that reads an `mcpServers` file:

```json
{
  "mcpServers": {
    "blinkvm": {
      "command": "npx",
      "args": ["-y", "@blinkdotnew/blinkvm-mcp"],
      "env": { "BLINK_SANDBOX_API_KEY": "odr_..." }
    }
  }
}
```

Then ask the agent to "create a sandbox and run the tests in it". Or install it once with `npm i -g @blinkdotnew/blinkvm-mcp` and
run `blinkvm-mcp`. `BLINK_SANDBOX_URL` defaults to `https://api.blinkvm.dev`; set it only to point the server at another API
URL.

## Tools

| Tool                                                                          | Required scope(s)                                                       | What it does                                                                                                       |
| ----------------------------------------------------------------------------- | ----------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| `run`                                                                         | `create`, `exec`, `lifecycle` (+ `write` for `push`, `read` for `warm`) | One command in a fresh sandbox, then cleanup; returns the exit code, the last 20 KB of output and the summary line |
| `create`, `exec`                                                              | `create` / `exec`                                                       | A sandbox for several steps, and a command in it (`background: true` for servers)                                  |
| `push`, `pull`                                                                | `write` / `read`                                                        | Copy a folder between the machine this server runs on and a sandbox (git-aware)                                    |
| `read_file`, `write_file`, `list_files`                                       | `read` / `write` / `read`                                               | Single files                                                                                                       |
| `process_output`, `list_processes`, `kill_process`                            | `read` / `read` / `exec`                                                | Background processes                                                                                               |
| `preview`, `snapshot`                                                         | `read` / `fork`                                                         | A signed browser URL for a port; save the files under a name (`create`/`run` with `snapshot`)                      |
| `list`, `get`, `logs`, `pause`, `resume`, `fork`, `delete`                    | `read` / `lifecycle` / `fork`                                           | Lifecycle                                                                                                          |
| `set_secret_rule`, `list_secret_rules`, `delete_secret_rule`, `set_ai_access` | `secrets`                                                               | Write-only egress-proxy secret rules (values never exposed) and live AI kill switch                                |
| `ai_usage`                                                                    | `read`                                                                  | Per-sandbox AI-provider token usage recorded by the host egress proxy                                              |

Use `run` for one-off jobs and `create` then `exec` for several commands in the same sandbox. The earlier names
(`create_sandbox`, `run_command`, `preview_url`, `list_sandboxes`, `pause_sandbox`, `resume_sandbox`, `fork_sandbox`,
`delete_sandbox`) are not listed but still work in `tools/call` when the active token has the required scope. Tools
outside the active token's scopes are hidden from `tools/list` and refused in `tools/call` with `scope_required`. Errors
end with ` Fix: <fix>` when the API names one.

You need a BlinkVM API key or a scoped token (recommended, below).

## Scoped tokens and security

**Recommended: pass a scoped token.** Mint a least-privilege token for the session before starting the server:

```sh
blinkvm token create --sandbox sbx_abc --expires 8h            # read, exec, write on one sandbox
blinkvm token create --sandbox sbx_abc --read-only --expires 1h # read only
```

When given a scoped child token (`parent` is set in `GET /v1/tokens/self`), the server:

- **never renews it** — its expiry is the hard limit for the session (`401 token_expired` once expired);
- **hides every tool its scopes cannot call** (for example, a read-only token exposes only `pull`, `read_file`,
  `list_files`, `process_output`, `list_processes`, `preview`, `list`, `get`, `logs`, and `ai_usage`);
- **defaults `sandboxId`** automatically when the token is pinned to a single sandbox.

**Team-token fallback.** When given a root team token (`parent` is absent), the server keeps the team token only to mint
a 1-hour child token with `sandboxes: "created"` and `scopes: ["create", "read", "exec", "write", "lifecycle"]`, and
rotates that child before expiry via `POST /v1/tokens/{kid}/rotate` (preserving the child's `created` ownership group
and direct-host session ID so sandboxes this server created stay reachable across renewals). Every tool call runs under
that child token, so a prompt-injected agent cannot touch the team's other sandboxes. `fork` and `snapshot` are hidden
and refused unless you explicitly pass `--allow-fork`:

```json
{
  "mcpServers": {
    "blinkvm": {
      "command": "npx",
      "args": ["-y", "@blinkdotnew/blinkvm-mcp", "--allow-fork"],
      "env": { "BLINK_SANDBOX_API_KEY": "odr_..." }
    }
  }
}
```

If `GET /v1/tokens/self` returns `404` or `501` (an older controller without scoped tokens), the server writes a warning
to stderr and falls back to legacy mode with the configured token; malformed `200` responses fail closed. Revoking a
token (or its parent team token) takes effect on the next control-plane call and within **5 minutes** on direct host
grants and open terminals or streams
([details](https://blinkvm.dev/docs/api/tokens/)).

## Options

- `--allow-fork` (CLI flag): when running with a root team token, include the `fork` scope on the auto-minted child
  token so `fork` and `snapshot` are enabled. Ignored when a user-supplied scoped token is passed.
- `SANDBOX_ID`: a sandbox the tools use when a call names none (a single-sandbox scoped token also defaults to its
  sandbox automatically).
- `SANDBOX_DEFAULTS`: JSON create options, for example `{"size":"small-x64","network":{"mode":"none"}}`. Any `secrets`
  configured here or passed to `create`/`run` are masked as `[REDACTED]` in all MCP tool responses and errors.
- `SANDBOX_DIRECT_DATA_PLANE`: `never` keeps every sandbox on the controller's relay; `always` fails instead of
  relaying.
- `SANDBOX_MCP_SECRET_ENV_ALLOWLIST`: optional JSON object gating `set_secret_rule`'s `valueFromEnv` parameter by
  mapping each allowed host environment variable name to a non-empty array of pinned destination host patterns, for
  example `{"OPENAI_API_KEY":["api.openai.com"],"GITHUB_TOKEN":["*.github.com"]}`. Unset by default, which disables
  `valueFromEnv` completely. Sandbox authentication, key and allowlist variables (`SANDBOX_API_KEY`, `SANDBOX_TOKEN`,
  `SANDBOX_SECRET`, `SANDBOX_SECRETS_KEY`, `SANDBOX_SECRETS_KEYS_PREVIOUS`, `SANDBOX_ADMIN_TOKEN`,
  `SANDBOX_SIGNING_KEY`, `SANDBOX_HOST_CA_KEY`, `SANDBOX_IMAGE_SIGNING_KEY`, `SANDBOX_MCP_SECRET_ENV_ALLOWLIST`,
  `*_SANDBOX_API_KEY` and `*_SANDBOX_TOKEN`) are always denied. Omitting `hosts` uses the variable's pinned patterns;
  passing `hosts` requires every pattern to be a subset of the pinned list. `value` and `valueFromEnv` are mutually
  exclusive.

On a deployment with microVM hosts and host TLS (`SANDBOX_HOST_CA`), `create` and `run` with only `image: "template:<name>"` or `ttlSeconds` go to a
host when this server can reach one (it runs inside the deployment's network); other options, or no reachable host,
use the relay. On a direct host sandbox (`path: "host"`), `preview`, `snapshot`, `fork`, `get`, `logs`,
`set_secret_rule`, `list_secret_rules`, `delete_secret_rule`, `set_ai_access` and `ai_usage` answer `not_on_host`
(the five secret-rule and AI tools require a controller-carried microVM sandbox). Set
`SANDBOX_DIRECT_DATA_PLANE=never` when an agent needs `preview`, `snapshot`, `fork`, `get` or `logs` on the relay. A host sandbox is reachable only from the server process
that created it, so `SANDBOX_ID` must name a relay sandbox ([details](https://blinkvm.dev/docs/concepts/sandboxes/)).

Speaks MCP over stdio; Node 22 or later. License: Apache-2.0.
