# Listings

Ready-to-submit text for each directory. Nothing here has been submitted. Submit only after the GitHub repository `blink-new/blinkvm` is public and `@blinkdotnew/blinkvm-ci-mcp@0.1.0` is on npm, because every directory checks one or both.

| Directory | File | How it is submitted |
| --- | --- | --- |
| Official MCP registry (registry.modelcontextprotocol.io) | [mcp-registry.md](mcp-registry.md) | `mcp-publisher publish` with [../mcp/server.json](../mcp/server.json) |
| Smithery | [smithery.md](smithery.md) | Connect the GitHub repository at smithery.ai/new; reads [../mcp/smithery.yaml](../mcp/smithery.yaml) |
| Glama | [glama.md](glama.md) | Add server form at glama.ai/mcp/servers; [glama.json](glama.json) goes at the repository root |
| mcp.so | [mcp-so.md](mcp-so.md) | Submit form at mcp.so/submit |
| PulseMCP | [pulsemcp.md](pulsemcp.md) | Submit form at pulsemcp.com/submit (also ingests the official registry) |
| awesome-mcp-servers | [awesome-mcp-servers.md](awesome-mcp-servers.md) | Pull request to punkpeye/awesome-mcp-servers |
| GitHub Marketplace (GitHub App `blinkvm`) | [github-marketplace.md](github-marketplace.md) | App settings, then Marketplace listing draft |

Shared facts every listing uses (keep them identical):

- **Name:** BlinkVM
- **One line:** Faster, cheaper GitHub Actions runners. Change one `runs-on:` line.
- **Evidence:** `blink-4vcpu` ($0.004/min) ran three public CI builds (spotify-player, opencode, PostHog; cold, medians of 5 runs) in 8m 09s against 19m 11s on GitHub's 4 vCPU runner, 2.35x as fast, measured 2026-12-17. Same-size 2 vCPU (`blink`, $0.002/min) is 67% cheaper per minute than GitHub-hosted 2-core.
- **Live scope:** Linux x64 and arm64, 2 to 16 vCPU. GPU, Windows, and 32 or 64 vCPU are not yet enabled. macOS is waitlist only. US jobs cache to a per-team S3 cache in us-east-2; EU-pinned jobs use GitHub's cache.
- **Operator:** 1Flow, Inc.
- **Website:** https://blinkvm.dev
- **Agents page:** https://blinkvm.dev/agents/
- **Repository:** https://github.com/blink-new/blinkvm
- **npm:** https://www.npmjs.com/package/@blinkdotnew/blinkvm-ci-mcp
- **Support:** support@blinkvm.dev
- **Privacy:** https://blinkvm.dev/privacy/
- **Terms:** https://blinkvm.dev/terms/
- **Logo:** https://blinkvm.dev/brand/app-icon.png
- **Social image:** https://blinkvm.dev/og.png
- **License:** MIT
