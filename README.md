<p align="center">
  <a href="https://blinkvm.dev">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset=".github/assets/blinkvm-lockup-on-dark.svg">
      <source media="(prefers-color-scheme: light)" srcset=".github/assets/blinkvm-lockup-on-light.svg">
      <img alt="BlinkVM" src=".github/assets/blinkvm-lockup-on-light.svg" height="56">
    </picture>
  </a>
</p>

<h3 align="center">Disposable Linux computers, faster than you blink.</h3>

<p align="center">
  Open-source Firecracker microVM engine for AI agent sandboxes, untrusted code execution, sub-20 ms snapshot restore, and fast GitHub Actions runners.
</p>

<p align="center">
  <a href="https://github.com/blink-new/blinkvm/stargazers"><img src="https://img.shields.io/github/stars/blink-new/blinkvm?style=flat&logo=github&label=Stars&color=7dff1a" alt="GitHub Stars"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-AGPL--3.0-blue?style=flat" alt="License: AGPL-3.0"></a>
  <a href="#repository-layout--licenses"><img src="https://img.shields.io/badge/SDKs%20%26%20CLI-Apache--2.0-brightgreen?style=flat" alt="SDKs & CLI: Apache-2.0"></a>
  <a href="https://github.com/blink-new/blinkvm/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/blink-new/blinkvm/ci.yml?branch=main&style=flat&label=CI" alt="CI"></a>
  <a href="https://www.npmjs.com/package/@blinkdotnew/blinkvm"><img src="https://img.shields.io/npm/v/%40blinkdotnew%2Fblinkvm?style=flat&logo=npm&label=npm" alt="npm"></a>
  <a href="https://pypi.org/project/blinkvm/"><img src="https://img.shields.io/pypi/v/blinkvm?style=flat&logo=pypi&label=PyPI" alt="PyPI"></a>
  <a href="https://glama.ai/mcp/servers/blink-new/blinkvm"><img src="https://glama.ai/mcp/servers/blink-new/blinkvm/badges/score.svg" alt="blinkvm-mcp on Glama" height="20"></a>
  <a href="#the-10-firecracker-v1180-patches"><img src="https://img.shields.io/badge/Firecracker-v1.18.0%20%2B%2010%20patches-orange?style=flat" alt="Firecracker v1.18.0 + 10 patches"></a>
</p>

<p align="center">
  <a href="#5-minute-self-hosted-quickstart">Quickstart</a> ·
  <a href="#use-in-10-lines">SDKs</a> ·
  <a href="#benchmarks-real-hardware-reproducible">Benchmarks</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#verify-isolation-yourself">Isolation</a> ·
  <a href="#the-10-firecracker-v1180-patches">Firecracker Patches</a> ·
  <a href="https://blinkvm.dev/docs/">Docs</a> ·
  <a href="https://blinkvm.dev">Cloud</a>
</p>

---

BlinkVM restores each AI agent sandbox or CI job from a warm Firecracker snapshot into its own KVM microVM on any Linux machine with `/dev/kvm`. One daemon (`odr-hostd`) maintains a pool of ready clones, serves the `/v1/sandboxes` API (create, exec, files, terminals, ports, pause, resume, fork), isolates every VM in its own jail and network namespace, and tears down every resource on exit.

## Why BlinkVM?

- **16.3 ms cold snapshot restore (p50)** — Restore a Firecracker microVM to a live guest agent in **16.3 ms p50** (18.8 ms p99), or restore + run a command end-to-end in **42.2 ms p50** (46.2 ms p99).
- **0.85 ms warm paused resume (p50)** — Freeze an idle microVM in host memory and resume it in **0.85 ms p50** (1.22 ms p99), or resume + execute a command in **3.62 ms p50**.
- **45/45 automated isolation checks** — Every sandbox runs in its own KVM microVM, filesystem jail, seccomp filter, network namespace, nftables ruleset, and per-VM DNS egress filter. Run `odr-isolation pair` yourself to verify.
- **10 reproducible Firecracker v1.18.0 patches** — SHA-256 verified musl VMM build in [`engine/vmm/patches/`](engine/vmm/patches/) for KVM memory prefaulting, vCPU pre-creation, sparse zero-runs, `O_DIRECT` block I/O, and clock-freeze pause.
- **TypeScript, Python, MCP, CLI & REST** — Official Apache-2.0 SDKs (`@blinkdotnew/blinkvm`, `blinkvm`), MCP servers, and CLI work identically against local `odr-hostd` or [BlinkVM Cloud](https://blinkvm.dev).
- **1.63x faster GitHub Actions at 69% lower cost** — BlinkVM Cloud hosted runners (`blink-4vcpu` at `$0.004/min`) beat GitHub-hosted 2-core `ubuntu-latest` (`$0.006/min`) across 120 jobs/side in 21 open-source repos, with per-second billing and `$0` boot/teardown.
- **Tested Rust & Go engine** — 120/120 Rust tests passing across `engine/mux` (5/5), `engine/guest` (92/92), and `engine/store` (23/23).

## Use from Claude Code

Install the BlinkVM plugin, which bundles both MCP servers and a skill for sandboxes and CI:

```text
/plugin marketplace add blink-new/blinkvm
/plugin install blinkvm@blinkvm
```

See [`plugins/blinkvm/`](plugins/blinkvm/).

## Use in 10 Lines

Point the TypeScript SDK, Python SDK, or `curl` at your local `odr-hostd serve-local` daemon (or omit `BLINK_SANDBOX_URL` to use [BlinkVM Cloud](https://blinkvm.dev)):

```sh
export BLINK_SANDBOX_URL=http://127.0.0.1:8080
export BLINK_SANDBOX_API_KEY=<key printed by serve-local>
```

**TypeScript** (`npm install @blinkdotnew/blinkvm`):

```ts
import { Sandbox } from "@blinkdotnew/blinkvm";

const sbx = await Sandbox.create();
await sbx.files.write("/tmp/main.py", "print(6 * 7)\n");
const res = await sbx.commands.run("python3 /tmp/main.py");
console.log(res.stdout.trim()); // 42

await sbx.pause();
const resumed = await Sandbox.connect(sbx.sandboxId);
console.log((await resumed.commands.run("cat /tmp/main.py")).stdout.trim());
await resumed.kill();
```

**Python** (`pip install blinkvm`):

```python
from blinkvm import Sandbox

with Sandbox.create() as sbx:
    sbx.files.write("/tmp/main.py", "print(6 * 7)\n")
    print(sbx.commands.run("python3 /tmp/main.py").stdout.strip())  # 42
```

**`curl`:**

```sh
API="$BLINK_SANDBOX_URL/v1/sandboxes"; H="Authorization: Bearer $BLINK_SANDBOX_API_KEY"
ID=$(curl -fsS -H "$H" -d '{"template": "default", "network": {"mode": "none"}}' "$API" | jq -r .id)
curl -fsS -H "$H" -X PUT --data-binary 'print(6 * 7)' "$API/$ID/files?path=/tmp/main.py"
curl -fsS -H "$H" -d '{"cmd": "python3 /tmp/main.py"}' "$API/$ID/exec"    # stdout: 42
curl -fsS -H "$H" -X POST "$API/$ID/pause" && curl -fsS -H "$H" -X POST "$API/$ID/resume"
curl -fsS -H "$H" -X DELETE "$API/$ID"
```

## Architecture

Every sandbox is a copy-on-write clone of a warm golden snapshot, launched inside a jailed Firecracker microVM with dedicated networking and vsock control channels:

```mermaid
flowchart LR
    Client["AI Agent / SDK / CLI"] -->|"REST /v1/sandboxes"| Hostd["odr-hostd (Warm Snapshot Pool)"]
    subgraph VM["Jailed Firecracker MicroVM (per sandbox)"]
        direction TB
        VMM["Firecracker v1.18.0 + seccomp jail"]
        Disk["XFS Reflink Rootfs (CoW)"]
        Net["Per-VM netns + nftables + DNS Filter"]
        Guest["vsock -> blink-guest / odr-guest"]
        VMM --- Disk
        VMM --- Net
        VMM --- Guest
    end
    Hostd -->|"16.3 ms cold / 0.85 ms warm"| VMM
```

## Benchmarks (Real Hardware, Reproducible)

### Single-Host Firecracker MicroVM Latency

Measured on AWS `c8i.4xlarge` (Ubuntu 24.04 KVM, stock Firecracker v1.18.0, `n=30`):

| Operation | p50 | p99 |
| --- | ---: | ---: |
| Cold snapshot restore to live guest agent | **16.3 ms** | 18.8 ms |
| Cold restore + command execution | **42.2 ms** | 46.2 ms |
| Warm paused VM resume | **0.85 ms** | 1.22 ms |
| Warm paused resume + command execution | **3.62 ms** | — |

Reproduce on your own KVM host in two commands:

```sh
odr-hostd sandbox --golden /srv/golden/default --n 30   # cold restore, paused hand-out and warm resume (p50/p90/p99)
odr-hostd restore --golden /srv/golden/default --n 20   # N concurrent clone restores to a live guest agent
```

### Hosted GitHub Actions Runners (BlinkVM Cloud)

Measured across 120 Linux jobs per side in 21 pinned open-source repositories ([raw data and race workflow in `benchmarks/`](benchmarks/)):

| Metric | BlinkVM `blink-4vcpu` (`$0.004/min`) | GitHub `ubuntu-latest` (`$0.006/min`) | Delta |
| --- | ---: | ---: | --- |
| Aggregate wall time (start-up included) | **3,278 s** (54.6 min) | 5,352 s (89.2 min) | **1.63x faster** |
| Total job execution time | **9,395 s** | 16,398 s | **1.75x faster** |
| Billed cost (all 120 jobs, per-second, `$0` boot/teardown) | **$0.63** | $2.02 | **69% lower cost** |
| Workflow results matching | **21 / 21** | 21 / 21 | Exact parity |

Switch any workflow with one line (`runs-on: blink-4vcpu`). See [`benchmarks/`](benchmarks/) for the full CSV/JSON dataset, [`mcp/`](mcp/) for `@blinkdotnew/blinkvm-ci-mcp`, and [`agents/`](agents/) for drop-in agent instructions.

## 5-Minute Self-Hosted Quickstart

<details>
<summary><strong>Prerequisites &amp; XFS reflink setup (Ubuntu 24.04 + KVM)</strong></summary>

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

</details>

**1. Clone the repository and install Firecracker v1.18.0** (stock release, or build the patched VMM with `engine/vmm/build.sh /usr/local/bin/firecracker`):

```sh
git clone https://github.com/blink-new/blinkvm && cd blinkvm

curl -fsSL https://github.com/firecracker-microvm/firecracker/releases/download/v1.18.0/firecracker-v1.18.0-x86_64.tgz | tar -xz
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
  && install -D -m 0755 engine/guest/target/x86_64-unknown-linux-musl/release/blink-guest "$m/usr/local/bin/blink-guest" \
  && umount "$m" && rmdir "$m"
```

**4. Create the golden snapshot and start the local API on `127.0.0.1:8080`** (prints a fresh API key):

```sh
odr-hostd golden --kernel /srv/vmlinux --rootfs /srv/default.ext4 \
  --init /sbin/odr-init --dir /srv/golden/default --vcpus 2 --mem 2048
odr-hostd serve-local --golden /srv/golden/default --work /srv/vms --ready 4 --max-vms 32
```

> **Operational notes:** `serve-local` accepts `--golden name=/path` multiple times to serve several templates, and `--listen 0.0.0.0:8080` with `BLINKVM_LOCAL_KEY=...` (or `--api-key ...`) to accept remote calls behind a TLS proxy. Pause in `serve-local` freezes the microVM in host memory (`checkpointStored: false`; persistent object-stored pause/resume lives in [BlinkVM Cloud](https://blinkvm.dev)). `Ctrl-C` tears down every active sandbox, Firecracker process, network namespace, and `odr*` nftables/iptables rule cleanly. `GET /healthz` reports ready clones, active sandboxes, and loaded templates.

## Verify Isolation Yourself

You can read every line that separates one sandbox from the next and run the automated isolation verifier on your own hardware (**45/45 checks passing** on Ubuntu 24.04 KVM):

```sh
(cd host && go build -o /usr/local/bin/odr-isolation ./cmd/odr-isolation)
odr-isolation pair --golden /srv/golden/default --vmm /usr/local/bin/firecracker
odr-isolation audit --pid <VMM pid> --jail <dir>
```

`odr-isolation pair` boots two Firecracker microVMs in separate jails and verifies 45 isolation checks — filesystem jails, seccomp filters, file descriptors, cross-VM network denial, and post-exit cleanup — emitted as JSON lines. Additional checks (carryover between runs, core scheduling, disk quotas, and `net-suite`, which expects the CI runner image with passwordless `sudo`) are listed in [`host/cmd/odr-isolation/main.go`](host/cmd/odr-isolation/main.go).

## The 10 Firecracker v1.18.0 Patches

BlinkVM pins Firecracker v1.18.0 and ships ten focused patches in [`engine/vmm/patches/`](engine/vmm/patches/). [`engine/vmm/build.sh`](engine/vmm/build.sh) builds the static musl binary and seccomp filters reproducibly; its SHA-256 matches [`engine/vmm/firecracker-odr.sha256`](engine/vmm/firecracker-odr.sha256). Each patch advertises itself via `firecracker --odr-features`, and `odr-hostd` auto-detects and enables features only when the binary reports them.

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

## Self-Hosted (AGPL-3.0) vs. BlinkVM Cloud

| Capability | Self-Hosted (`odr-hostd serve-local`) | [BlinkVM Cloud](https://blinkvm.dev) |
| --- | --- | --- |
| Scale & topology | Single Linux KVM host | Multi-region autoscaling fleet |
| Pause & resume | In-memory freeze (`checkpointStored: false`, 0.85 ms p50) | Persistent object-stored snapshot pause & resume |
| Templates & images | Local XFS golden snapshots (`--golden name=/path`) | Managed templates & global distribution |
| Hosted GitHub Actions runners | Self-managed | `blink-4vcpu` (`$0.004/min`), 1.63x faster at 69% lower cost |
| Billing & operations | Your hardware, self-managed | Per-second billing, `$0` boot/teardown, fully managed |
| SDK, CLI & MCP API | Same `/v1/sandboxes` API (`BLINK_SANDBOX_URL`) | Same `/v1/sandboxes` API |

## Repository Layout & Licenses

| Folder | What it is | License |
| --- | --- | --- |
| [`engine/`](engine/) | Firecracker v1.18.0 patches, Rust guest agent (`blink-guest`), mux protocol, snapshot store, tunnel | AGPL-3.0 |
| [`host/`](host/) | `odr-hostd`, `odr-guest`, `odr-isolation`, per-VM DNS egress filter, jails, network slots | AGPL-3.0 |
| [`sandbox/agent/`](sandbox/agent/) | In-VM Go sandbox agent (processes, PTYs, files, watches) and default sandbox image | AGPL-3.0 |
| [`image/microvm/`](image/microvm/), [`templates/`](templates/) | Guest kernel builder, ext4 rootfs builder, and `code-interpreter` template | AGPL-3.0 |
| [`sdk/typescript/`](sdk/typescript/), [`sdk/python/`](sdk/python/), [`sdk/mcp/`](sdk/mcp/), [`cli/`](cli/) | `@blinkdotnew/blinkvm`, `blinkvm` Python SDK, `@blinkdotnew/blinkvm-mcp`, and `blinkvm` CLI | Apache-2.0 |
| [`integrations/`](integrations/) | Sandbox backends for agent frameworks: `langchain-blinkvm` and `@blinkdotnew/langchain-blinkvm` (LangChain Deep Agents, Python and JavaScript), `@blinkdotnew/blinkvm-mastra` (Mastra) | MIT |
| [`mcp/`](mcp/), [`agents/`](agents/), [`plugins/`](plugins/), [`benchmarks/`](benchmarks/), [`examples/`](examples/), [`listings/`](listings/) | `@blinkdotnew/blinkvm-ci-mcp`, agent instructions, the Claude Code plugin, GitHub Actions benchmark data, examples | MIT |

The microVM engine, daemon, guest agents, and image builders are licensed under the [GNU Affero General Public License v3.0](LICENSE): if you run a modified version as a network service, you must make its source available to users of that service. The SDKs, sandbox MCP server, and CLI are licensed under Apache-2.0, and the CI agent kit is licensed under MIT (see each folder's `LICENSE` file). Copyright 1Flow, Inc.

---

<p align="center">
  If BlinkVM helps you run safer AI sandboxes or faster CI, consider giving it a ⭐ on <a href="https://github.com/blink-new/blinkvm">GitHub</a>.
</p>

<p align="center">
  <a href="https://blinkvm.dev">Website &amp; Cloud</a> ·
  <a href="https://blinkvm.dev/docs/">Documentation</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="mailto:support@blinkvm.dev">support@blinkvm.dev</a>
</p>
