# mcp.so

Submit at https://mcp.so/submit (sign in with GitHub).

## Fields

- **Type:** MCP Server
- **Name:** BlinkVM
- **URL:** https://github.com/blink-new/blinkvm
- **Server config:**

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

- **Description:** Make GitHub Actions faster and cheaper with BlinkVM hosted runners. Your agent gets live runner prices, a savings estimate from your CI minutes, a safe diff that switches eligible `runs-on:` lines to BlinkVM, and email-code signup. `blink-4vcpu` ($0.004/min) finished 1.63x faster at 69% lower cost than GitHub-hosted 2-core `ubuntu-latest` ($0.006/min) across 120 jobs per side in 21 open-source repositories (measured 2026-12-10). Live today: Linux x64 and arm64, 2 to 16 vCPU.
- **Category:** Developer Tools
- **Tags:** github-actions, ci-cd, devops, cost-optimization, runners
- **Avatar:** https://blinkvm.dev/brand/app-icon.png
