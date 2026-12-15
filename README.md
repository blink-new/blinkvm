# BlinkVM agent kit

Everything a coding agent needs to make a team's GitHub Actions faster and cheaper with [BlinkVM](https://blinkvm.dev) hosted runners.

**Evidence:** `blink-4vcpu` ($0.004/min) finished **1.63x faster** at **69% lower cost** than GitHub-hosted 2-core `ubuntu-latest` ($0.006/min), across 120 jobs per side in 21 open-source repositories, measured 2026-12-10. Same-size 2 vCPU (`blink`, $0.002/min) is **67% cheaper per minute** than GitHub-hosted 2-core. Raw data and method: [benchmarks/](benchmarks/).

Switching is one line:

```yaml
runs-on: blink-4vcpu   # was ubuntu-latest
```

## What is here

| Folder | What it is |
| --- | --- |
| [mcp/](mcp/) | `@blinkdotnew/blinkvm-ci-mcp`, an MCP server for Claude Code, Claude Desktop, Cursor, Codex, Gemini CLI, and VS Code: prices, savings estimates, signup, and a safe `runs-on` diff preview. |
| [agents/](agents/) | Drop-in instructions for `AGENTS.md`, `CLAUDE.md`, a Claude skill, Cursor rules, Copilot instructions, and `GEMINI.md`. |
| [benchmarks/](benchmarks/) | The race data (`data.json`, `data.csv`), method, and a reusable workflow to rerun the race on your own repository. |
| [examples/](examples/) | Minimal working projects for Node.js, Python, Go, Rust, Java, Docker, and a monorepo, each on `runs-on: blink`. |
| [listings/](listings/) | Directory listing text for MCP registries and GitHub Marketplace. |

## Quick start for agents

```sh
curl -fsSL https://blinkvm.dev/install.sh | sh
blinkvm-agent audit
```

Or add the MCP server. The npm package `@blinkdotnew/blinkvm-ci-mcp` is coming soon; until it is published, run it from this repository:

```sh
git clone https://github.com/blink-new/blinkvm && cd blinkvm/mcp
npm ci && npm run build
claude mcp add blinkvm-ci -- node "$PWD/dist/index.js"
```

Always show the user the savings and the diff, and get approval, before changing workflows.

This MCP server is for CI runners. To give an agent BlinkVM sandboxes (create one, run commands, pause, resume and delete it), see the sandbox MCP server: https://blinkvm.dev/docs/mcp/

## What is live

Linux x64 and Linux arm64, 2 to 16 vCPU, on an Ubuntu 26.04 image matching `ubuntu-latest`. GPU, Windows, and 32 or 64 vCPU sizes are not yet enabled. macOS is waitlist only. US jobs cache to a per-team S3 cache in us-east-2 and EU-pinned jobs use GitHub's cache, so `actions/cache` works unchanged.

## Links

- Website: https://blinkvm.dev
- Agent guide: https://blinkvm.dev/agents/
- Support: support@blinkvm.dev
- Privacy: https://blinkvm.dev/privacy/
- Terms: https://blinkvm.dev/terms/

The BlinkVM service itself is closed source; this repository holds only the public client, docs, and data.

## License

MIT. Copyright 1Flow, Inc.
