# Smithery

Submit at https://smithery.ai/new by connecting the GitHub repository `blink-new/blinkvm` and setting the base directory to `mcp`. Smithery reads [../mcp/smithery.yaml](../mcp/smithery.yaml) (stdio, `npx -y @blinkdotnew/blinkvm-ci-mcp`, optional `blinkvmToken` config).

## Fields

- **Qualified name:** @blinkdotnew/blinkvm-ci-mcp
- **Display name:** BlinkVM
- **Short description:** Make GitHub Actions faster and cheaper. Live runner prices, savings estimates from your CI minutes, agent signup, and a safe runs-on diff preview for BlinkVM hosted runners.
- **Homepage:** https://blinkvm.dev/agents/
- **Repository:** https://github.com/blink-new/blinkvm
- **Icon:** https://blinkvm.dev/brand/app-icon.png
- **Tags:** github-actions, ci, devops, runners, cost

## Long description

BlinkVM runs GitHub Actions jobs on hosted Linux runners that are faster and cheaper than GitHub-hosted runners. You switch by changing one `runs-on:` line.

`blink-4vcpu` ($0.004/min) ran three public CI builds (spotify-player, opencode, PostHog; cold, medians of 5 runs) in 8m 09s against 19m 11s on GitHub's 4 vCPU runner, 2.35x as fast, measured 2026-12-17. Same-size 2 vCPU (`blink`, $0.002/min) is 67% cheaper per minute than GitHub-hosted 2-core.

Tools:

- `blinkvm_pricing`: live prices from the public API.
- `blinkvm_estimate_savings`: monthly and annual savings from your minutes, computed locally.
- `blinkvm_switch_workflows_preview`: reads `.github/workflows` and returns a diff. Refuses `pull_request_target`, skips Windows and macOS, fails closed on unknown visibility for `pull_request`. Never writes files.
- `blinkvm_signup` and `blinkvm_verify`: create an account with a 6-digit email code.
- `blinkvm_status`: account, credit balance, and GitHub App install state.

Live today: Linux x64 and arm64, 2 to 16 vCPU. GPU, Windows, and 32 or 64 vCPU are not yet enabled; macOS is waitlist only.

Operated by 1Flow, Inc. Support: support@blinkvm.dev.
