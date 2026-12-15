# PulseMCP

PulseMCP ingests the official MCP registry daily, so the listing usually appears after `mcp-publisher publish`. To list sooner or to correct details, submit at https://www.pulsemcp.com/submit.

## Fields

- **Server name:** BlinkVM
- **GitHub URL:** https://github.com/blink-new/blinkvm
- **Website:** https://blinkvm.dev/agents/
- **npm package:** @blinkdotnew/blinkvm-ci-mcp
- **Short description (one sentence):** Make GitHub Actions faster and cheaper by moving eligible jobs to BlinkVM hosted runners, with live prices, savings estimates, signup, and a safe runs-on diff.
- **Long description:** BlinkVM runs GitHub Actions jobs on hosted Linux runners; switching is a one-line `runs-on:` change. In a published race, `blink-4vcpu` ($0.004/min) finished 1.63x faster at 69% lower cost than GitHub-hosted 2-core `ubuntu-latest` ($0.006/min) across 120 jobs per side in 21 open-source repositories (2026-12-10). The server wraps only the public API at api.blinkvm.dev. Its workflow tool never writes files, refuses `pull_request_target`, skips Windows and macOS, and fails closed on unknown repository visibility for `pull_request` workflows. Live today: Linux x64 and arm64, 2 to 16 vCPU.
- **Use cases:** "Make our CI faster", "Cut our GitHub Actions bill", "How much would we save on hosted runners?", "Switch our workflows to cheaper runners".
- **Contact:** support@blinkvm.dev
