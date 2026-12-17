<a href="https://blinkvm.dev">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/readme-hero-dark.png">
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/readme-hero-light.png">
    <img alt="BlinkVM: fast Linux microVMs for CI and AI agents. Change runs-on to blink for $0.002 a minute instead of $0.006 on GitHub, or create an E2B-compatible sandbox that resumes in 176 ms (p50) instead of 383 ms on E2B." src=".github/assets/readme-hero-light.png" width="100%">
  </picture>
</a>

<p align="center">
  <a href="https://app.blinkvm.dev/signup"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/assets/readme-btn-start-dark.png"><img alt="Start free" src=".github/assets/readme-btn-start-light.png" height="44"></picture></a>&nbsp;&nbsp;<a href="https://blinkvm.dev/docs/"><picture><source media="(prefers-color-scheme: dark)" srcset=".github/assets/readme-btn-docs-dark.png"><img alt="Read the docs" src=".github/assets/readme-btn-docs-light.png" height="44"></picture></a>
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/@blinkdotnew/blinkvm"><img src="https://img.shields.io/npm/v/%40blinkdotnew%2Fblinkvm?style=flat-square&label=npm&color=2da100" alt="npm"></a>
  <a href="https://pypi.org/project/blinkvm/"><img src="https://img.shields.io/pypi/v/blinkvm?style=flat-square&label=PyPI&color=2da100" alt="PyPI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/engine-AGPL--3.0-555?style=flat-square" alt="Engine: AGPL-3.0"></a>
  <a href="#repository-layout-and-licenses"><img src="https://img.shields.io/badge/SDKs-Apache--2.0-555?style=flat-square" alt="SDKs: Apache-2.0"></a>
</p>

BlinkVM runs **GitHub Actions jobs** and **AI agent sandboxes** on fresh Linux VMs, billed per second. This repository holds the open-source Firecracker microVM engine behind it, plus the SDKs, CLI and MCP servers.

| | [**CI runners →**](#ci-runners-change-one-line) | [**Sandboxes →**](#sandboxes-run-code-an-ai-wrote) |
| --- | --- | --- |
| **Start** | Change `runs-on: ubuntu-latest` to `runs-on: blink` | `Sandbox.create()` in TypeScript or Python, or keep your E2B code |
| **Price** | From $0.002/min, 67% less than GitHub's same-size runner | $0.0576/hour for 2 vCPU / 2 GiB; paused sandboxes pay no compute |
| **Measured** | [Same-size scorecard with raw rows](https://blinkvm.dev/benchmarks/) | Resumes 2.2&times; faster than E2B ([raw rows](https://blinkvm.dev/benchmarks/sandboxes/)) |

## CI runners: change one line

Install the [BlinkVM GitHub App](https://app.blinkvm.dev/signup), then point a job at a BlinkVM label:

```yaml
jobs:
  test:
    runs-on: blink # was: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: npm test
```

Your steps, actions, secrets and `actions/cache` stay as they are. Each job boots its own VM on Ubuntu 26.04, matching `ubuntu-latest`, and the VM is wiped when the job ends.

<picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/readme-ci-dark.png">
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/readme-ci-light.png">
    <img alt="CI runner price per minute, BlinkVM vs GitHub, same size, Linux x64: blink (2 vCPU) $0.002 vs $0.006; blink-4vcpu $0.004 vs $0.012; blink-8vcpu $0.0073 vs $0.022; blink-16vcpu $0.014 vs $0.042. 67% less at every size." src=".github/assets/readme-ci-light.png" width="100%">
  </picture>

Pick a size by label: `blink`, `blink-4vcpu`, `blink-8vcpu` or `blink-16vcpu` on x64, and `blink-arm64` to `blink-arm64-16vcpu` on native arm64 ([every label](https://blinkvm.dev/docs/runners/labels/)). Billing is per second of job time with no minimum. In our 32-repository compatibility suite, 27 repositories matched GitHub on every Linux job.

To switch every eligible job in a repository at once, the `blinkvm-agent` CLI opens a pull request (`blinkvm-agent switch --rollback` undoes it):

```sh
curl -fsSL https://blinkvm.dev/install.sh | sh
blinkvm-agent switch --dir . --pr
```

## Sandboxes: run code an AI wrote

Each sandbox is a microVM with its own kernel, disk and network, so code an agent writes never runs on your machine or next to another sandbox. [Create a sandbox key](https://app.blinkvm.dev/signup) and set it:

```sh
export BLINK_SANDBOX_API_KEY=odr_sk_...
```

**TypeScript** (`npm install @blinkdotnew/blinkvm`):

```ts
import { Sandbox } from "@blinkdotnew/blinkvm";

const sandbox = await Sandbox.create("code-interpreter-v1");
const execution = await sandbox.runCode("x = 6 * 7\nprint(x)");
console.log(execution.logs.stdout.join("")); // 42
await sandbox.kill();
```

**Python** (`pip install blinkvm`):

```python
from blinkvm import Sandbox

with Sandbox.create("code-interpreter-v1") as sandbox:
    execution = sandbox.run_code("x = 6 * 7\nprint(x)")
    print("".join(execution.logs.stdout), end="")  # 42
```

**Already on E2B?** Keep your E2B SDK code and point it at BlinkVM with two variables ([migration guide](https://blinkvm.dev/docs/migrate/e2b/)):

```sh
export E2B_DOMAIN=blinkvm.dev
export E2B_API_KEY="$BLINK_SANDBOX_API_KEY"
```

What teams run in sandboxes:

- **Coding agents and code interpreters:** commands, files, terminals, ports with preview URLs, and `runCode`, which returns output, results and tracebacks in one call.
- **Computer use:** Blink's computer-use agent resumes a desktop to its live view in 705 ms (p50), against 1,128 ms on E2B.
- **RL training environments:** fork one running microVM into up to 20 copies from a single capture, then pause and resume each rollout with its files and processes.

## Sandbox speed, measured

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/readme-bench-dark.png">
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/readme-bench-light.png">
  <img alt="Sandbox speed, BlinkVM vs E2B, p50: resume after a 10-second pause 176 ms vs 383 ms (2.2x); resume a computer-use desktop 705 ms vs 1,128 ms (1.6x); run a shell command 10.6 ms vs 33.3 ms (3.1x); write a 4 KiB file 5.7 ms vs 22.1 ms (3.9x); read a 4 KiB file 4.5 ms vs 22.4 ms (5.0x)." src=".github/assets/readme-bench-light.png" width="100%">
</picture>

- **Sandboxes:** every number above is computed from [raw rows you can download](https://blinkvm.dev/benchmarks/sandboxes/), with a script that recomputes them.
- **Sandbox price:** $0.0576/hour for 2 vCPU / 2 GiB; E2B and Daytona list $0.1332/hour for the same size ([pricing, read Dec 16, 2026](https://blinkvm.dev/pricing/)).
- **CI runners:** the [same-size CI scorecard](https://blinkvm.dev/benchmarks/) runs builds on `blink-4vcpu` and GitHub's 4-vCPU `ubuntu-latest` side by side, with [raw rows](https://blinkvm.dev/benchmarks/data.csv).

## Pricing

One account covers both products. New teams get a $10 one-time credit; prepaid credit never expires.

| Plan | Monthly fee | Sandboxes at once | CI vCPUs at once |
| --- | ---: | ---: | ---: |
| Free | $0 | 10 | 8 |
| Pay as you go | $0 + usage | 100 | 256 |
| Team | $49 + usage | 500 | 1,024 |
| Growth | $249 + usage | 2,000 | 1,024 |
| Scale | $749 + usage | 5,000 | 1,024 |

Full rates, spend limits and FAQ: [blinkvm.dev/pricing](https://blinkvm.dev/pricing/).

## Use it from your coding agent

The Claude Code plugin bundles the sandbox and CI MCP servers and a skill:

```text
/plugin marketplace add blink-new/blinkvm
/plugin install blinkvm@blinkvm
```

Other agents can use [`@blinkdotnew/blinkvm-mcp`](sdk/mcp/) for sandboxes, [`@blinkdotnew/blinkvm-ci-mcp`](mcp/) for CI, the [LangChain and Mastra backends](integrations/), and [blinkvm.dev/agents.md](https://blinkvm.dev/agents.md).

## Self-host the open-source engine

The engine runs on any Linux machine with `/dev/kvm`. One daemon, `odr-hostd`, keeps a pool of ready clones of a warm Firecracker snapshot and serves the same `/v1/sandboxes` API as BlinkVM Cloud, so both SDKs work against it by setting `BLINK_SANDBOX_URL`.

**Engine speed on one host.** These are measured on the host itself, so they leave out the network round trip that the cloud numbers above include.

| On an AWS `c8i.4xlarge` host (Ubuntu 24.04, KVM, `n=30`) | p50 | p99 |
| --- | ---: | ---: |
| Cold snapshot restore to a live guest agent | **16.3 ms** | 18.8 ms |
| Warm resume of a paused microVM | **0.85 ms** | 1.22 ms |
| Isolation checks passing (`odr-isolation pair`) | **45 / 45** | |

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/readme-arch-dark.png">
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/readme-arch-light.png">
  <img alt="How a sandbox starts: your agent calls /v1/sandboxes on odr-hostd, which hands out a ready clone of a warm golden snapshot in 16.3 ms cold or 0.85 ms warm. Each sandbox is one jailed Firecracker v1.18.0 microVM with 10 patches and a seccomp jail, an XFS reflink copy-on-write disk, its own netns, nftables and DNS egress filter, and a guest agent over vsock." src=".github/assets/readme-arch-light.png" width="100%">
</picture>

<details>
<summary><strong>Self-hosted quickstart (on an Ubuntu 24.04 host with KVM)</strong></summary>

**Requirements:** Ubuntu 24.04 on x86-64 with `/dev/kvm`, root, Go 1.26, Rust (`rustup target add x86_64-unknown-linux-musl`), and build tools:

```sh
apt-get update && apt-get install -y \
  build-essential flex bison bc libelf-dev libssl-dev zstd jq xfsprogs nftables iptables
```

Install Docker on the host (or build the rootfs on another machine with Docker). `serve-local` adds its own `odr*` `FORWARD` rules so VM egress works even when Docker sets the host's default `FORWARD` policy to `DROP`.

Golden snapshots and clone work directories must live on the same XFS filesystem with reflinks enabled:

```sh
mkdir -p /srv
truncate -s 70G /var/lib/srv.xfs
mkfs.xfs -m reflink=1 /var/lib/srv.xfs
mount -o loop /var/lib/srv.xfs /srv
```

**1. Clone the repository and install Firecracker v1.18.0** (stock release, or build the patched VMM with `engine/vmm/build.sh /usr/local/bin/firecracker`):

```sh
git clone https://github.com/blink-new/blinkvm && cd blinkvm

FC=https://github.com/firecracker-microvm/firecracker/releases/download/v1.18.0
curl -fsSL $FC/firecracker-v1.18.0-x86_64.tgz | tar -xz
install -m 0755 release-v1.18.0-x86_64/firecracker-v1.18.0-x86_64 /usr/local/bin/firecracker
```

**2. Build the guest kernel and default sandbox template rootfs:**

```sh
image/microvm/build-kernel.sh /srv/vmlinux
image/microvm/template-from-image.sh sandbox/agent/internal/host/sandbox-image default.ext4.zst
zstd -d default.ext4.zst -o /srv/default.ext4
```

**3. Build the host daemon and static guest agents, then install the guest agents into the rootfs:**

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

**4. Create the golden snapshot and start the local API on `127.0.0.1:8080`** (prints a fresh API key):

```sh
odr-hostd golden --kernel /srv/vmlinux --rootfs /srv/default.ext4 \
  --init /sbin/odr-init --dir /srv/golden/default --vcpus 2 --mem 2048
odr-hostd serve-local --golden /srv/golden/default --work /srv/vms --ready 4 --max-vms 32
```

**5. Point an SDK at it:**

```sh
export BLINK_SANDBOX_URL=http://127.0.0.1:8080
export BLINK_SANDBOX_API_KEY=<key printed by serve-local>
```

`serve-local` accepts `--golden name=/path` multiple times to serve several templates, and `--listen 0.0.0.0:8080` with `BLINKVM_LOCAL_KEY=...` (or `--api-key ...`) to accept remote calls behind a TLS proxy. Pause in `serve-local` freezes the microVM in host memory (`checkpointStored: false`); persistent object-stored pause and resume is part of [BlinkVM Cloud](https://blinkvm.dev). `Ctrl-C` tears down every sandbox, Firecracker process, network namespace and `odr*` nftables/iptables rule. `GET /healthz` reports ready clones, active sandboxes and loaded templates.

Reproduce the latency numbers on your own host:

```sh
# Cold restore, paused hand-out and warm resume (p50/p90/p99):
odr-hostd sandbox --golden /srv/golden/default --n 30
# N concurrent clone restores to a live guest agent:
odr-hostd restore --golden /srv/golden/default --n 20
```

</details>

<details>
<summary><strong>Verify isolation yourself (45 checks)</strong></summary>

```sh
(cd host && go build -o /usr/local/bin/odr-isolation ./cmd/odr-isolation)
odr-isolation pair --golden /srv/golden/default --vmm /usr/local/bin/firecracker
odr-isolation audit --pid <VMM pid> --jail <dir>
```

`odr-isolation pair` boots two Firecracker microVMs in separate jails and runs 45 checks (filesystem jails, seccomp filters, file descriptors, cross-VM network denial and post-exit cleanup), printed as JSON lines. Further checks (carryover between runs, core scheduling, disk quotas, and `net-suite`, which expects the CI runner image with passwordless `sudo`) are listed in [`host/cmd/odr-isolation/main.go`](host/cmd/odr-isolation/main.go).

</details>

<details>
<summary><strong>The 10 Firecracker v1.18.0 patches</strong></summary>

BlinkVM pins Firecracker v1.18.0 and ships ten focused patches in [`engine/vmm/patches/`](engine/vmm/patches/). [`engine/vmm/build.sh`](engine/vmm/build.sh) builds the static musl binary and seccomp filters reproducibly; its SHA-256 matches [`engine/vmm/firecracker-odr.sha256`](engine/vmm/firecracker-odr.sha256). Each patch advertises itself through `firecracker --odr-features`, and `odr-hostd` turns a feature on only when the binary reports it.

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
| `0009-op-runs` | Counts sequential block I/O as one operation per 256 KiB in the rate limiter, matching cloud volumes. |
| `0010-pause-freeze-clock` | Pauses a VM with guest clocks frozen so a resumed clone sees no time jump (x86-64). |

</details>

<details>
<summary><strong>Self-hosted vs BlinkVM Cloud</strong></summary>

| | Self-hosted (`odr-hostd serve-local`) | [BlinkVM Cloud](https://blinkvm.dev) |
| --- | --- | --- |
| Scale | One Linux KVM host | Managed fleet in several regions |
| Pause and resume | In-memory freeze (0.85 ms p50) | Persistent, object-stored pause and resume |
| Templates | Local XFS golden snapshots | Managed templates |
| GitHub Actions runners | Not included | `blink` to `blink-16vcpu`, x64 and arm64 |
| Billing | Your hardware | Per second, no minimum |
| API | Same `/v1/sandboxes` API | Same `/v1/sandboxes` API |

</details>

## Repository layout and licenses

The microVM engine, daemon, guest agents and image builders are licensed under the [GNU Affero General Public License v3.0](LICENSE): if you run a modified version as a network service, you must make its source available to users of that service. The SDKs, sandbox MCP server and CLI are Apache-2.0, and the CI agent kit is MIT (see each folder's `LICENSE` file). Copyright 1Flow, Inc.

<details>
<summary><strong>Every folder and its license</strong></summary>

| Folder | What it is | License |
| --- | --- | --- |
| [`engine/`](engine/) | Firecracker v1.18.0 patches, Rust guest agent (`blink-guest`), mux protocol, snapshot store, tunnel | AGPL-3.0 |
| [`host/`](host/) | `odr-hostd`, `odr-guest`, `odr-isolation`, per-VM DNS egress filter, jails, network slots | AGPL-3.0 |
| [`sandbox/agent/`](sandbox/agent/) | In-VM Go sandbox agent (processes, PTYs, files, watches) and default sandbox image | AGPL-3.0 |
| [`image/microvm/`](image/microvm/), [`templates/`](templates/) | Guest kernel builder, ext4 rootfs builder, and `code-interpreter` template | AGPL-3.0 |
| [`sdk/typescript/`](sdk/typescript/), [`sdk/python/`](sdk/python/), [`sdk/mcp/`](sdk/mcp/), [`cli/`](cli/) | `@blinkdotnew/blinkvm`, `blinkvm` Python SDK, `@blinkdotnew/blinkvm-mcp`, and `blinkvm` CLI | Apache-2.0 |
| [`integrations/`](integrations/) | Sandbox backends for agent frameworks: `langchain-blinkvm` and `@blinkdotnew/langchain-blinkvm` (LangChain Deep Agents, Python and JavaScript), `@blinkdotnew/blinkvm-mastra` (Mastra) | MIT |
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
