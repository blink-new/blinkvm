# GitHub Marketplace listing: BlinkVM (GitHub App `blinkvm`)

App: https://github.com/apps/blinkvm. Create the draft at App settings > "List in Marketplace" (https://github.com/marketplace/new). Paid plans need the publisher organization to be a verified Marketplace publisher; a free listing can go live first and the paid plan be added after verification.

## Listing details

- **Listing name:** BlinkVM
- **Very short description (max 80 chars, shown in search):** Faster, cheaper GitHub Actions runners. Change one runs-on line.
- **Primary category:** Continuous integration
- **Secondary category:** Utilities
- **Supported languages:** Any (runners are language-agnostic)
- **Customer support URL:** mailto:support@blinkvm.dev
- **Company URL:** https://blinkvm.dev
- **Documentation URL:** https://blinkvm.dev/agents/
- **Status URL:** https://blinkvm.dev
- **Privacy policy URL:** https://blinkvm.dev/privacy/
- **Terms of service URL:** https://blinkvm.dev/terms/
- **Logo:** https://blinkvm.dev/brand/app-icon.png (upload a 200x200 or larger PNG; badge background `#0B0B0F`)
- **Feature card image:** https://blinkvm.dev/og.png

## Introductory description (max 150 characters)

Run GitHub Actions on BlinkVM hosted runners: 2.35x as fast on three public builds, 67% cheaper per minute at the same size. Per-second billing.

## Detailed description

BlinkVM runs your GitHub Actions jobs on hosted Linux runners. Install the app on the repositories you choose, then change one line:

```yaml
runs-on: blink-4vcpu   # was ubuntu-latest
```

**Measured, not promised.** `blink-4vcpu` at $0.004/min ran three public CI builds (spotify-player, opencode, PostHog; cold, medians of 5 runs) in 8m 09s against 19m 11s on GitHub's 4 vCPU runner, 2.35x as fast (2026-12-17). Same-size 2 vCPU `blink` at $0.002/min is 67% cheaper per minute than GitHub-hosted 2-core. Method, commits and every job: https://blinkvm.dev/benchmarks/

**How billing works.** Prepaid credits, deducted per second of each job's own run time with no per-job minimum. New accounts get a one-time $10 trial credit. When credit runs out, jobs wait in the queue instead of failing.

**What is live today.**

- Linux x64: `blink` (2 vCPU), `blink-4vcpu`, `blink-8vcpu`, `blink-16vcpu`
- Linux arm64 (native Graviton): `blink-arm64`, `blink-arm64-4vcpu`, `blink-arm64-8vcpu`, `blink-arm64-16vcpu`
- Ubuntu 26.04 image matching `ubuntu-latest`; `/dev/kvm` is available on `blink-4vcpu` (the Android emulator job in the race passed there)
- GPU, Windows, and 32 or 64 vCPU sizes are not yet enabled. macOS is waitlist only. US jobs cache to a per-team S3 cache in us-east-2 and EU-pinned jobs use GitHub's cache, so `actions/cache` works unchanged.

**Safe by default.** The `blinkvm-agent` CLI previews every change as a diff, never switches `pull_request_target` workflows, and blocks `pull_request` workflows on public repositories unless you opt in. Each changed line keeps a `# blinkvm:was <label>` comment so rollback is one command.

**Works with coding agents.** Claude Code, Cursor, Codex, Gemini CLI, and Copilot can audit and switch your workflows with the BlinkVM MCP server (`npx -y @blinkdotnew/blinkvm-ci-mcp`) or `curl -fsSL https://blinkvm.dev/install.sh | sh`.

Operated by 1Flow, Inc. Support: support@blinkvm.dev.

## Permissions explanation (shown during install)

BlinkVM uses its GitHub App permissions to register a just-in-time runner for each job that requests a `blink*` label and to report job status. It acts only on the repositories you choose at install time.

- **Repository > Actions: Read** reads the workflow runs and jobs that wait for a `blink*` runner, so BlinkVM starts one machine per queued job and stops when the job ends.
- **Repository > Administration: Read and write** registers and removes a just-in-time self-hosted runner on a repository owned by a personal account, which GitHub reserves to this permission.
- **Repository > Issues: Read and write** opens one "runners cannot start machines" issue in a repository whose jobs cannot get a machine, and closes it once a machine starts again.
- **Repository > Metadata: Read** is required by GitHub for every app and lists the repositories you selected.
- **Organization > Self-hosted runners: Read and write** registers and removes a just-in-time runner for a repository owned by an organization.
- **Webhook event: Workflow job** tells BlinkVM when a job is queued, starts or finishes.

## Screenshots (1280x800 PNG, up to 5, in this order)

1. **Workflow diff:** a pull request changing `runs-on: ubuntu-latest` to `runs-on: blink-4vcpu`, with the `# blinkvm:was ubuntu-latest` comment visible. Caption: "Switch with one line."
2. **Build time chart:** the three builds, `blink-4vcpu` vs GitHub's 4 vCPU runner, from https://blinkvm.dev/benchmarks/data.json. Caption: "2.35x as fast on three public builds."
3. **Actions run page:** a green run on a `blink-4vcpu` runner showing job durations. Caption: "Same Actions UI, faster jobs."
4. **Billing dashboard:** credit balance, per-second usage, and auto-reload setting. Caption: "Prepaid and per-second, with a 60-second minimum per job."
5. **Agent audit output:** `blinkvm-agent audit` table with monthly savings. Caption: "Your agent calculates the savings before anything changes."

## Pricing plans

Marketplace plans bill through GitHub; BlinkVM usage bills per second through prepaid credits on blinkvm.dev. List one free Marketplace plan and point to usage pricing:

- **Plan name:** Pay as you go
- **Price:** $0 per month (Marketplace)
- **Description:** No monthly fee. Add prepaid credit on blinkvm.dev and pay per second of job time. One-time $10 trial credit for new accounts.
- **Bullets (max 4):**
  - Linux x64 from $0.002/min (2 vCPU) to $0.014/min (16 vCPU)
  - Linux arm64 from $0.0016/min (2 vCPU) to $0.0086/min (16 vCPU)
  - Per-second billing, no per-job minimum
  - Jobs wait in the queue at $0 balance instead of failing

Per-minute prices (live at https://api.blinkvm.dev/api/v1/pricing):

| Label | vCPU | BlinkVM | GitHub-hosted same size |
| --- | --- | --- | --- |
| `blink` | 2 | $0.002/min | $0.006/min |
| `blink-4vcpu` | 4 | $0.004/min | $0.012/min |
| `blink-8vcpu` | 8 | $0.0073/min | $0.022/min |
| `blink-16vcpu` | 16 | $0.014/min | $0.042/min |
| `blink-arm64` | 2 | $0.0016/min | $0.005/min |
| `blink-arm64-4vcpu` | 4 | $0.0026/min | $0.008/min |
| `blink-arm64-8vcpu` | 8 | $0.0046/min | $0.014/min |
| `blink-arm64-16vcpu` | 16 | $0.0086/min | $0.026/min |
