# PulseMCP

PulseMCP ingests the official MCP registry daily, so the listing usually appears after `mcp-publisher publish`. To list sooner or to correct details, submit at https://www.pulsemcp.com/submit.

## Fields

- **Server name:** BlinkVM
- **GitHub URL:** https://github.com/blink-new/blinkvm
- **Website:** https://blinkvm.dev/agents/
- **npm package:** @blinkdotnew/blinkvm-ci-mcp
- **Short description (one sentence):** Make GitHub Actions faster and cheaper by moving eligible jobs to BlinkVM hosted runners, with live prices, savings estimates, signup, and a safe runs-on diff.
- **Long description:** BlinkVM runs GitHub Actions jobs on hosted Linux runners; switching is a one-line `runs-on:` change. `blink-4vcpu` ($0.004/min) ran three public CI builds (spotify-player, opencode, PostHog; cold, medians of 5 runs) in 8m 09s against 19m 11s on GitHub's 4 vCPU runner, 2.35x as fast (measured 2026-12-17, https://blinkvm.dev/benchmarks/). The server wraps only the public API at api.blinkvm.dev. Its workflow tool never writes files, refuses `pull_request_target`, skips Windows and macOS, and fails closed on unknown repository visibility for `pull_request` workflows. Live today: Linux x64 and arm64, 2 to 16 vCPU.
- **Use cases:** "Make our CI faster", "Cut our GitHub Actions bill", "How much would we save on hosted runners?", "Switch our workflows to cheaper runners".
- **Contact:** support@blinkvm.dev
