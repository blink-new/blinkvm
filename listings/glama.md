# Glama

Glama indexes MCP servers from GitHub and runs a build check. Submit at https://glama.ai/mcp/servers with "Add server" and the repository URL `https://github.com/blink-new/blinkvm`.

To claim the listing, copy [glama.json](glama.json) to the repository root (Glama reads it from there) and list the GitHub usernames of maintainers in it.

## Fields

- **Name:** BlinkVM
- **Description:** Make GitHub Actions faster and cheaper with BlinkVM hosted runners. Live prices, savings estimates from your CI minutes, agent signup, and a safe runs-on diff preview. blink-4vcpu ($0.004/min) ran three public CI builds (spotify-player, opencode, PostHog; cold, medians of 5 runs) in 8m 09s against 19m 11s on GitHub's 4 vCPU runner, 2.35x as fast (measured 2026-12-17).
- **Categories:** Developer Tools, DevOps / CI/CD, Cloud Platforms
- **Install command:** `npx -y @blinkdotnew/blinkvm-ci-mcp`
- **Environment variables:** `BLINKVM_TOKEN` (optional)
- **License:** MIT
- **Website:** https://blinkvm.dev/agents/
