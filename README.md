<a href="https://blinkvm.dev">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/readme-hero-dark.png">
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/readme-hero-light.png">
    <img alt="BlinkVM: fast Linux VMs for CI and AI agents. 67% less per CI minute than GitHub-hosted runners of the same size. 57% less per sandbox hour than E2B and Daytona list price." src=".github/assets/readme-hero-light.png" width="100%">
  </picture>
</a>

<p align="center"><b>BlinkVM: GitHub Actions runners and E2B-compatible sandboxes, billed per second.</b></p>

<p align="center">
  <a href="https://app.blinkvm.dev/signup"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/assets/readme-btn-start-dark.png"><img alt="Start free" src=".github/assets/readme-btn-start-light.png" height="44"></picture></a>&nbsp;&nbsp;<a href="https://blinkvm.dev/docs/"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/assets/readme-btn-docs-dark.png"><img alt="Read the docs" src=".github/assets/readme-btn-docs-light.png" height="44"></picture></a>
</p>

## Quickstart

**CI runners:** install the [GitHub App](https://app.blinkvm.dev/signup) on a private repository, add a card, then change one line.

```yaml
jobs:
  test:
    runs-on: blink  # was: ubuntu-latest
```

**Sandboxes:** [get an API key](https://app.blinkvm.dev/signup) (new teams add a card), set `BLINK_SANDBOX_API_KEY`, then run code.

```python
from blinkvm import Sandbox  # pip install blinkvm
with Sandbox.create("code-interpreter-v1") as sbx:
    print(sbx.run_code("print(6 * 7)").logs.stdout[0])  # 42
```

<details>
<summary><b>TypeScript</b></summary>

```ts
import { Sandbox } from "@blinkdotnew/blinkvm"; // npm install @blinkdotnew/blinkvm

const sandbox = await Sandbox.create("code-interpreter-v1");
try {
  const execution = await sandbox.runCode("x = 6 * 7\nprint(x)");
  console.log(execution.logs.stdout.join("")); // 42
} finally {
  await sandbox.kill();
}
```

</details>

<details>
<summary><b>Already on E2B? Keep your code</b></summary>

Set two variables (E2B SDK 2.46 or newer; for older SDKs see the [migration guide](https://blinkvm.dev/docs/migrate/e2b/)).

```sh
export E2B_DOMAIN=blinkvm.dev
export E2B_API_KEY="$BLINK_SANDBOX_API_KEY"
```

</details>

## GitHub Actions runners, 67% cheaper

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/readme-ci-dark.png">
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/readme-ci-light.png">
  <img alt="CI runner price per minute, BlinkVM vs GitHub, same size, Linux x64: blink (2 vCPU) $0.002 vs $0.006; blink-4vcpu $0.004 vs $0.012; blink-8vcpu $0.0073 vs $0.022; blink-16vcpu $0.014 vs $0.042. 67% less at every size." src=".github/assets/readme-ci-light.png" width="100%">
</picture>

Rates from [blinkvm.dev/pricing](https://blinkvm.dev/pricing/). Same-size build times: [CI scorecard](https://blinkvm.dev/benchmarks/).

- **Fresh VM per job.** Ubuntu 26.04, like `ubuntu-latest`. Wiped when the job ends.
- **Per-second billing.** Boot and teardown are free.
- **Same workflows.** Steps, secrets and `actions/cache` work unchanged.
- **x64 and arm64,** 2 to 16 vCPUs. See [every label](https://blinkvm.dev/docs/runners/labels/).

<details>
<summary><b>A complete workflow</b></summary>

```yaml
name: test
on: [push]
jobs:
  test:
    runs-on: blink
    steps:
      - uses: actions/checkout@v4
      - run: npm ci && npm test
```

</details>

<details>
<summary><b>Switch eligible jobs with one command</b></summary>

Needs Node.js 18.18+ and `gh auth login`; run it on an up-to-date default branch with clean workflows. The installer puts `blinkvm-agent` in `~/.local/bin`. The CLI rewrites eligible `runs-on` lines and opens a pull request. `blinkvm-agent switch --rollback` restores the files it changed.

```sh
curl -fsSL https://blinkvm.dev/install.sh | sh
~/.local/bin/blinkvm-agent switch --dir . --pr
```

</details>

## E2B-compatible sandboxes for AI agents

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/readme-bench-dark.png">
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/readme-bench-light.png">
  <img alt="Sandbox price per hour for 2 vCPU and 2 GiB: BlinkVM $0.0576, E2B $0.1332, Daytona $0.1332 (list price, read Dec 16, 2026). 57% less than E2B and Daytona." src=".github/assets/readme-bench-light.png" width="100%">
</picture>

- **Coding agents:** commands, files, terminals, ports and `run_code`.
- **Computer use:** a full desktop with a live view.
- **RL environments:** fork one running sandbox into up to 20 copies.
- **Pause and resume:** files and processes come back. Paused sandboxes pay no compute.

Measured p50: 176 ms to resume after a 10-second pause, 10.6 ms to run a command ([raw rows and method](https://blinkvm.dev/benchmarks/sandboxes/)).

## Pricing

| Plan | Monthly fee | At once |
| --- | --- | --- |
| Free | $0, with $10 credit | 10 sandboxes, 8 CI vCPUs |
| Pay as you go | $0 + usage | 100 sandboxes, 256 CI vCPUs |
| Team | $49 + usage | 500 sandboxes, 1,024 CI vCPUs |

Runners from $0.0016/min. A 2 vCPU, 2 GiB sandbox is $0.0576/hour. Credit never expires. See [all plans](https://blinkvm.dev/pricing/).

## Use from Claude Code and other agents (MCP)

In Claude Code:

```text
/plugin marketplace add blink-new/blinkvm
/plugin install blinkvm@blinkvm
```

The Claude Code plugin adds sandbox and CI tools. Other agents can use the [sandbox MCP server](sdk/mcp/) ([Glama listing](https://glama.ai/mcp/servers/blink-new/blinkvm)), the [CI MCP server](mcp/) or [LangChain and Mastra](integrations/).

## Self-host the open-source Firecracker engine

Run sandboxes on your own Linux host with `/dev/kvm`. The same SDKs work against it.

- **16.3 ms** cold restore (p50).
- **0.85 ms** warm resume (p50).
- **45 of 45** isolation checks pass.

Measured on one AWS `c8i.4xlarge` host with no network hop, `n=30`.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/readme-arch-dark.png">
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/readme-arch-light.png">
  <img alt="How a sandbox starts: your agent calls /v1/sandboxes on odr-hostd, which hands out a ready clone of a warm golden snapshot. Each sandbox is its own Firecracker v1.18.0 microVM (10 patches optional) with an XFS reflink copy-on-write disk, a dedicated TAP device with nftables rules and a DNS filter, and a guest agent over vsock." src=".github/assets/readme-arch-light.png" width="100%">
</picture>

<details>
<summary><b>Self-hosted quickstart (Ubuntu 24.04 host with KVM)</b></summary>

**Needs:** Ubuntu 24.04 on x86-64 with `/dev/kvm`, root, Go 1.26, Rust and build tools.

```sh
apt-get update && apt-get install -y \
  build-essential flex bison bc libelf-dev libssl-dev zstd jq xfsprogs nftables iptables
```

Install Docker too, or build the rootfs on another machine.

Put snapshots and clones on one XFS filesystem with reflinks:

```sh
mkdir -p /srv
truncate -s 70G /var/lib/srv.xfs
mkfs.xfs -m reflink=1 /var/lib/srv.xfs
mount -o loop /var/lib/srv.xfs /srv
```

**1. Clone and install Firecracker v1.18.0.** Or build the patched VMM with `engine/vmm/build.sh`.

```sh
git clone https://github.com/blink-new/blinkvm && cd blinkvm

FC=https://github.com/firecracker-microvm/firecracker/releases/download/v1.18.0
curl -fsSL $FC/firecracker-v1.18.0-x86_64.tgz | tar -xz
install -m 0755 release-v1.18.0-x86_64/firecracker-v1.18.0-x86_64 /usr/local/bin/firecracker
```

**2. Build the guest kernel and rootfs.**

```sh
image/microvm/build-kernel.sh /srv/vmlinux
image/microvm/template-from-image.sh sandbox/agent/internal/host/sandbox-image default.ext4.zst
zstd -d default.ext4.zst -o /srv/default.ext4
```

**3. Build the daemon and guest agents.**

```sh
(cd host && go build -o /usr/local/bin/odr-hostd ./cmd/odr-hostd \
  && CGO_ENABLED=0 go build -o /usr/local/bin/odr-guest ./cmd/odr-guest)
rustup target add x86_64-unknown-linux-musl
(cd engine/guest && cargo build --release --target x86_64-unknown-linux-musl)
m=$(mktemp -d) && mount -o loop /srv/default.ext4 "$m" \
  && install -D -m 0755 /usr/local/bin/odr-guest "$m/usr/local/bin/odr-guest" \
  && install -D -m 0755 engine/guest/target/x86_64-unknown-linux-musl/release/blink-guest \
       "$m/usr/local/bin/blink-guest" \
  && umount "$m" && rmdir "$m"
```

**4. Snapshot and serve on `127.0.0.1:8080`.** It prints an API key.

```sh
odr-hostd golden --kernel /srv/vmlinux --rootfs /srv/default.ext4 \
  --init /sbin/odr-init --dir /srv/golden/default --vcpus 2 --mem 2048
odr-hostd serve-local --golden /srv/golden/default --work /srv/vms --ready 4 --max-vms 32
```

**5. Point an SDK at it.**

```sh
export BLINK_SANDBOX_URL=http://127.0.0.1:8080
export BLINK_SANDBOX_API_KEY="key-printed-by-serve-local"
```

Use the `default` template: `Sandbox.create()` with no name, then `commands.run(...)`.

- Serve more templates: repeat `--golden name=/path`.
- Accept remote calls: `--listen 0.0.0.0:8080` with `--api-key`, behind TLS.
- Pause keeps the VM in host memory. Stored pause is in [BlinkVM Cloud](https://blinkvm.dev).
- `Ctrl-C` removes every VM, namespace and firewall rule.
- `GET /healthz` reports ready clones and active sandboxes.

Reproduce the latency numbers:

```sh
# Cold restore, paused hand-out and warm resume (p50/p90/p99):
odr-hostd sandbox --golden /srv/golden/default --n 30
# 20 clone restores to a live guest agent, 10 at a time:
odr-hostd restore --golden /srv/golden/default --n 20
```

</details>

<details>
<summary><b>Verify isolation yourself (45 checks)</b></summary>

```sh
(cd host && go build -o /usr/local/bin/odr-isolation ./cmd/odr-isolation)
odr-isolation pair --golden /srv/golden/default --vmm /usr/local/bin/firecracker
```

`pair` boots two microVMs and checks jails, seccomp, file descriptors, cross-VM network and cleanup. More checks: [`odr-isolation/main.go`](host/cmd/odr-isolation/main.go).

</details>

<details>
<summary><b>The 10 Firecracker v1.18.0 patches</b></summary>

Patches live in [`engine/vmm/patches/`](engine/vmm/patches/). [`build.sh`](engine/vmm/build.sh) builds them reproducibly; the binary matches [`firecracker-odr.sha256`](engine/vmm/firecracker-odr.sha256).

| Patch | What it does |
| --- | --- |
| `0001-prepopulate` | Touches a snapshot's recorded working set and fills KVM page tables (`KVM_PRE_FAULT_MEMORY`) before vCPUs start. |
| `0002-load-timings` | Logs each stage of a snapshot load as one JSON line for latency profiling. |
| `0003-seccomp-prefault` | Allows the `KVM_PRE_FAULT_MEMORY` ioctl added by `0001` in the musl seccomp filter. |
| `0004-zero-runs` | Maps absent zero regions of a memory snapshot as anonymous memory so sparse files stay sparse. |
| `0005-vsock-reset-on-restore` | Prevents snapshot creation from resetting guest vsock connections on a VM that keeps running. |
| `0006-precreate-vcpus` | Pre-creates the KVM VM and vCPUs before the API responds so restore skips that wait. |
| `0007-direct-io` | Routes aligned block reads and writes through `O_DIRECT` so host page cache stays bounded. |
| `0008-clock-advance` | Advances a restored checkpoint's guest clock by the time it spent parked on disk. |
| `0009-op-runs` | Counts sequential block I/O as one operation per 256 KiB in the rate limiter. |
| `0010-pause-freeze-clock` | Pauses a VM with guest clocks frozen so a resumed clone sees no time jump (x86-64). |

</details>

<details>
<summary><b>Self-hosted vs BlinkVM Cloud</b></summary>

| | Self-hosted (`odr-hostd serve-local`) | [BlinkVM Cloud](https://blinkvm.dev) |
| --- | --- | --- |
| Scale | One Linux KVM host | Managed fleet in several regions |
| Pause and resume | In-memory freeze (0.85 ms p50) | Persistent, object-stored pause and resume |
| Templates | Local XFS golden snapshots | Managed templates |
| GitHub Actions runners | Not included | `blink` to `blink-16vcpu`, x64 and arm64 |
| Billing | Your hardware | Per second: sandboxes with no minimum, CI jobs with a 60-second minimum per job |
| API | Core `/v1/sandboxes` API | Full `/v1/sandboxes` API |

</details>

## License

The engine is [AGPL-3.0](LICENSE). The SDKs, CLI and sandbox MCP server are Apache-2.0. The CI agent kit is MIT. Copyright 1Flow, Inc.

<details>
<summary><b>Every folder and its license</b></summary>

| Folder | What it is | License |
| --- | --- | --- |
| [`engine/`](engine/) | Firecracker v1.18.0 patches, Rust guest agent (`blink-guest`), mux protocol, snapshot store, tunnel | AGPL-3.0 |
| [`host/`](host/) | `odr-hostd`, `odr-guest`, `odr-isolation`, per-VM DNS egress filter, jails, network slots | AGPL-3.0 |
| [`sandbox/agent/`](sandbox/agent/) | In-VM Go sandbox agent (processes, PTYs, files, watches) and default sandbox image | AGPL-3.0 |
| [`image/microvm/`](image/microvm/), [`templates/`](templates/) | Guest kernel builder, ext4 rootfs builder, and `code-interpreter` template | AGPL-3.0 |
| [`sdk/typescript/`](sdk/typescript/), [`sdk/python/`](sdk/python/), [`sdk/mcp/`](sdk/mcp/), [`cli/`](cli/) | `@blinkdotnew/blinkvm`, `blinkvm` Python SDK, `@blinkdotnew/blinkvm-mcp`, and `blinkvm` CLI | Apache-2.0 |
| [`integrations/`](integrations/) | Sandbox backends for agent frameworks: `langchain-blinkvm` and `@blinkdotnew/langchain-blinkvm` (LangChain Deep Agents, Python and JavaScript), `llama-index-tools-blinkvm` (LlamaIndex agent tools), `@blinkdotnew/blinkvm-mastra` (Mastra) | MIT |
| [`mcp/`](mcp/), [`agents/`](agents/), [`plugins/`](plugins/), [`benchmarks/`](benchmarks/), [`examples/`](examples/), [`listings/`](listings/) | `@blinkdotnew/blinkvm-ci-mcp`, agent instructions, the Claude Code plugin, GitHub Actions benchmark data, examples | MIT |

</details>

---

<p align="center">
  <a href="https://blinkvm.dev">blinkvm.dev</a> &nbsp;·&nbsp;
  <a href="https://blinkvm.dev/docs/">Docs</a> &nbsp;·&nbsp;
  <a href="https://status.blinkvm.dev">Status</a> &nbsp;·&nbsp;
  <a href="SECURITY.md">Security</a> &nbsp;·&nbsp;
  <a href="mailto:support@blinkvm.dev">support@blinkvm.dev</a>
</p>
