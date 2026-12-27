# @blinkdotnew/blinkvm-ci-mcp

MCP server that lets coding agents make GitHub Actions faster and cheaper with [BlinkVM](https://blinkvm.dev) hosted runners.

**Evidence:** `blink-4vcpu` ($0.004/min) ran three public CI builds (spotify-player, opencode, PostHog; cold, medians of 5 runs) in 8m 09s against 19m 11s on GitHub's 4 vCPU runner, 2.35x as fast, measured 2026-12-17. Same-size 2 vCPU (`blink`, $0.002/min) is **67% cheaper per minute** than GitHub-hosted 2-core. Method and every job: https://blinkvm.dev/benchmarks/.

The server is a thin client for the public API at `https://api.blinkvm.dev`. It never edits files; the workflow tool only returns a diff for the user to approve.

## Tools

| Tool | What it does | Network |
| --- | --- | --- |
| `blinkvm_pricing` | Live prices for every runner size and plan (`GET /api/v1/pricing`), the GitHub-hosted baseline, the benchmark, and which sizes are live. | Yes |
| `blinkvm_estimate_savings` | Monthly and annual savings from the user's minutes per runner size: same-size at equal minutes, and the `blink-4vcpu` upgrade at 1.63x, the speedup of the older 2026-12-10 race against GitHub's 2-core runner. | No |
| `blinkvm_switch_workflows_preview` | Reads `.github/workflows` and returns a unified diff changing eligible `runs-on:` labels to `blink*`, with a reason for every skipped job. | No |
| `blinkvm_signup` | Starts signup for the user's email (`POST /api/v1/agent/signup`); a 6-digit code is emailed. | Yes |
| `blinkvm_verify` | Finishes signup with the code and `challengeId` (`POST /api/v1/agent/signup/verify`), saves the token, returns the GitHub App install URL. | Yes |
| `blinkvm_status` | Account, credit balance, GitHub App install state, and next action (`GET /api/v1/agent/status`). | Yes |

### Workflow safety rules

`blinkvm_switch_workflows_preview` applies the same rules as `blinkvm-agent switch`:

- Workflows triggered by `pull_request_target` are always refused.
- Workflows triggered by `pull_request` are blocked unless the repository is confirmed private. Unknown visibility fails closed. Public repositories need explicit `allowPublicPullRequest: true`.
- Windows jobs are skipped (hosted Windows is not yet enabled). macOS jobs are skipped (waitlist).
- Sizes above 16 vCPU are skipped (32 and 64 vCPU are not yet enabled).
- Expression-based, multi-label, runner-group, and self-hosted `runs-on` values are left untouched.
- Unparseable YAML or `on:` blocks fail closed.
- Each changed line keeps a `# blinkvm:was <label>` comment so any job rolls back with one edit.

### What is live

Linux x64 and Linux arm64, 2 to 16 vCPU, on an Ubuntu 26.04 image matching `ubuntu-latest`. GPU, Windows, and 32 or 64 vCPU sizes are not yet enabled. macOS is waitlist only. US jobs cache to a per-team S3 cache in us-east-2 and EU-pinned jobs use GitHub's cache, so `actions/cache` works unchanged.

## Install

The server runs over stdio. The npm package `@blinkdotnew/blinkvm-ci-mcp` is coming soon; until it is published, build it from this repository (`npm ci && npm run build` in `mcp/`) and replace `npx -y @blinkdotnew/blinkvm-ci-mcp` below with `node /absolute/path/to/blinkvm/mcp/dist/index.js`. Node.js 18.18 or newer is required. No API key is needed for prices, estimates, or the diff preview. `BLINKVM_TOKEN` is optional; after `blinkvm_verify` the token is saved to `~/.config/blinkvm/credentials.json`, shared with the `blinkvm-agent` CLI.

### Claude Code

```sh
claude mcp add blinkvm-ci -- npx -y @blinkdotnew/blinkvm-ci-mcp
```

### Claude Desktop

Add to `claude_desktop_config.json` (macOS: `~/Library/Application Support/Claude/`, Windows: `%APPDATA%\Claude\`):

```json
{
  "mcpServers": {
    "blinkvm-ci": {
      "command": "npx",
      "args": ["-y", "@blinkdotnew/blinkvm-ci-mcp"]
    }
  }
}
```

### Cursor

Add to `~/.cursor/mcp.json` (global) or `.cursor/mcp.json` (project):

```json
{
  "mcpServers": {
    "blinkvm-ci": {
      "command": "npx",
      "args": ["-y", "@blinkdotnew/blinkvm-ci-mcp"]
    }
  }
}
```

### Codex CLI

```sh
codex mcp add blinkvm-ci -- npx -y @blinkdotnew/blinkvm-ci-mcp
```

Or add to `~/.codex/config.toml`:

```toml
[mcp_servers.blinkvm-ci]
command = "npx"
args = ["-y", "@blinkdotnew/blinkvm-ci-mcp"]
```

### Gemini CLI

```sh
gemini mcp add blinkvm-ci npx -y @blinkdotnew/blinkvm-ci-mcp
```

Or add to `~/.gemini/settings.json`:

```json
{
  "mcpServers": {
    "blinkvm-ci": {
      "command": "npx",
      "args": ["-y", "@blinkdotnew/blinkvm-ci-mcp"]
    }
  }
}
```

### VS Code (GitHub Copilot agent mode)

```sh
code --add-mcp '{"name":"blinkvm-ci","command":"npx","args":["-y","@blinkdotnew/blinkvm-ci-mcp"]}'
```

Or add to `.vscode/mcp.json`:

```json
{
  "servers": {
    "blinkvm-ci": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "@blinkdotnew/blinkvm-ci-mcp"]
    }
  }
}
```

## Environment variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `BLINKVM_TOKEN` | none | API token for `blinkvm_status`. Overrides the saved credentials file. |
| `BLINKVM_API_URL` | `https://api.blinkvm.dev` | API origin. Must be https. |
| `BLINKVM_CONFIG_DIR` | `~/.config/blinkvm` | Where `credentials.json` is read and written. |

## Typical agent flow

1. The user asks to speed up CI or cut its cost.
2. `blinkvm_estimate_savings` with the user's monthly minutes, and `blinkvm_switch_workflows_preview` on the repository.
3. Show the numbers (with the comparison stated) and the diff. Get explicit approval.
4. `blinkvm_signup`, then `blinkvm_verify` with the emailed code.
5. Give the user the GitHub App install URL; poll `blinkvm_status` until `githubApp.installed` is true.
6. Apply the approved diff on a branch and open a pull request. Confirm the first run is green.

## Development

```sh
npm install
npm test          # vitest, offline
npm run build
npm run smoke     # stdio: list tools, call blinkvm_pricing against production
```

## License

MIT. Copyright 1Flow, Inc. Support: support@blinkvm.dev. Privacy: https://blinkvm.dev/privacy/. Terms: https://blinkvm.dev/terms/.
