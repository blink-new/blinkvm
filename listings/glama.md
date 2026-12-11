# Glama

Glama indexes MCP servers from GitHub and runs a build check. Submit at https://glama.ai/mcp/servers with "Add server" and the repository URL `https://github.com/blink-new/blinkvm`.

To claim the listing, copy [glama.json](glama.json) to the repository root (Glama reads it from there) and list the GitHub usernames of maintainers in it. Replace `REPLACE_WITH_GITHUB_USERNAME` before committing.

## Fields

- **Name:** BlinkVM
- **Description:** Make GitHub Actions faster and cheaper with BlinkVM hosted runners. Live prices, savings estimates from your CI minutes, agent signup, and a safe runs-on diff preview. blink-4vcpu ($0.004/min) finished 1.63x faster at 69% lower cost than GitHub-hosted 2-core ubuntu-latest ($0.006/min) across 120 jobs in 21 open-source repositories.
- **Categories:** Developer Tools, DevOps / CI/CD, Cloud Platforms
- **Install command:** `npx -y @blinkdotnew/blinkvm-mcp`
- **Environment variables:** `BLINKVM_TOKEN` (optional)
- **License:** MIT
- **Website:** https://blinkvm.dev/agents/
