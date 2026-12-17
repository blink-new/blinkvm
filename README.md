# BlinkVM

**Disposable Linux computers, faster than you blink — AGPL-3.0 Firecracker microVM engine for AI agent sandboxes & GitHub Actions runners.**

BlinkVM restores each sandbox or CI job from a warm Firecracker snapshot into its own KVM microVM on any Linux machine with `/dev/kvm`. One daemon (`odr-hostd`) maintains a pool of ready clones, serves the `/v1/sandboxes` API (create, exec, files, terminals, ports, pause, resume, fork), isolates every VM in its own jail and network namespace, and tears down every resource on exit. You can read every line that separates one sandbox from the next, run the isolation suite yourself, and measure snapshot-restore latency on your own hardware.

For managed multi-region sandboxes, autoscaling, object-stored pause/resume, and hosted GitHub Actions runners, use [BlinkVM Cloud](https://blinkvm.dev).

## 5-minute single-host quickstart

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

Build the engine, template, and golden snapshot, then start the local API:

```sh
git clone https://github.com/blink-new/blinkvm && cd blinkvm

# 1. VMM: stock Firecracker v1.18.0, or the patched build (engine/vmm/build.sh /usr/local/bin/firecracker)
curl -fsSL https://github.com/firecracker-microvm/firecracker/releases/download/v1.18.0/firecracker-v1.18.0-x86_64.tgz | tar -xz
install -m 0755 release-v1.18.0-x86_64/firecracker-v1.18.0-x86_64 /usr/local/bin/firecracker

# 2. Guest kernel and default sandbox template rootfs
image/microvm/build-kernel.sh /srv/vmlinux
image/microvm/template-from-image.sh sandbox/agent/internal/host/sandbox-image default.ext4.zst
zstd -d default.ext4.zst -o /srv/default.ext4

# 3. Host daemon and static guest agents, installed into the template rootfs
(cd host && go build -o /usr/local/bin/odr-hostd ./cmd/odr-hostd \
  && CGO_ENABLED=0 go build -o /usr/local/bin/odr-guest ./cmd/odr-guest)
rustup target add x86_64-unknown-linux-musl
(cd engine/guest && cargo build --release --target x86_64-unknown-linux-musl)
m=$(mktemp -d) && mount -o loop /srv/default.ext4 "$m" \
  && install -D -m 0755 /usr/local/bin/odr-guest "$m/usr/local/bin/odr-guest" \
  && install -D -m 0755 engine/guest/target/x86_64-unknown-linux-musl/release/blink-guest "$m/usr/local/bin/blink-guest" \
  && umount "$m" && rmdir "$m"

# 4. Create the golden snapshot, then start the API on 127.0.0.1:8080 (prints a fresh API key)
odr-hostd golden --kernel /srv/vmlinux --rootfs /srv/default.ext4 \
  --init /sbin/odr-init --dir /srv/golden/default --vcpus 2 --mem 2048
odr-hostd serve-local --golden /srv/golden/default --work /srv/vms --ready 4 --max-vms 32
```

## Use it with the TypeScript SDK, Python SDK, or `curl`

Point either SDK at your local `odr-hostd serve-local` instance with two environment variables:

```sh
export BLINK_SANDBOX_URL=http://127.0.0.1:8080
export BLINK_SANDBOX_API_KEY=<key printed by serve-local>
```

**TypeScript (`npm install @blinkdotnew/blinkvm`):**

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

**Python (`pip install blinkvm`):**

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

`serve-local` accepts `--golden name=/path` multiple times to serve several templates, and `--listen 0.0.0.0:8080` with `BLINKVM_LOCAL_KEY=...` (or `--api-key ...`) to accept remote calls behind a TLS proxy. Pause in `serve-local` freezes the microVM in host memory (`checkpointStored: false`; persistent disk/object-store checkpoints live in BlinkVM Cloud). `Ctrl-C` tears down every active sandbox, Firecracker process, network namespace, and `odr*` nftables/iptables rule cleanly. `GET /healthz` reports ready clones, active sandboxes, and loaded templates.

## Verify isolation yourself

```sh
(cd host && go build -o /usr/local/bin/odr-isolation ./cmd/odr-isolation)
odr-isolation pair --golden /srv/golden/default --vmm /usr/local/bin/firecracker
odr-isolation audit --pid <VMM pid> --jail <dir>
```

`odr-isolation pair` boots two Firecracker microVMs in separate jails and verifies 45 isolation checks (filesystem jails, seccomp filters, file descriptors, cross-VM network denial, and post-exit cleanup) as JSON lines. Additional checks — carryover between runs, core scheduling, disk quotas, and `net-suite` (which expects the CI runner image with passwordless `sudo`) — are listed in [host/cmd/odr-isolation/main.go](host/cmd/odr-isolation/main.go).

## Measure latency yourself

```sh
odr-hostd sandbox --golden /srv/golden/default --n 30   # cold restore, paused hand-out and warm resume (p50/p90/p99)
odr-hostd restore --golden /srv/golden/default --n 20   # N concurrent clone restores to a live guest agent
```

On an AWS `c8i.4xlarge` (Ubuntu 24.04 KVM, stock Firecracker v1.18.0, `n=30`):

- **Cold snapshot restore to live guest agent:** 16.3 ms p50 (18.8 ms p99)
- **Cold restore + command execution:** 42.2 ms p50 (46.2 ms p99)
- **Warm paused VM resume:** 0.85 ms p50 (1.22 ms p99)
- **Warm paused VM resume + command execution:** 3.62 ms p50

## The Firecracker patches

The engine pins Firecracker v1.18.0 and adds ten patches in [engine/vmm/patches/](engine/vmm/patches/). `engine/vmm/build.sh` builds the static musl binary with its seccomp filters reproducibly; its SHA-256 matches `engine/vmm/firecracker-odr.sha256`. Each patch advertises its name in `firecracker --odr-features`, and `odr-hostd` enables a feature only when the VMM binary reports it.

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

## Hosted GitHub Actions runners & CI agent kit

BlinkVM Cloud also runs faster, cheaper GitHub Actions runners with one workflow line (`runs-on: blink-4vcpu` instead of `ubuntu-latest`). Across 120 jobs per side in 21 open-source repositories, `blink-4vcpu` ($0.004/min) finished **1.63x faster** at **69% lower cost** than GitHub-hosted `ubuntu-latest` ($0.006/min). See [benchmarks/](benchmarks/) for the raw data and reusable race workflow, [mcp/](mcp/) for `@blinkdotnew/blinkvm-ci-mcp`, and [agents/](agents/) for drop-in agent instructions.

## Repository layout & licenses

| Folder | What it is | License |
| --- | --- | --- |
| [engine/](engine/) | Firecracker v1.18.0 patches, Rust guest agent (`blink-guest`), mux protocol, snapshot store, tunnel | AGPL-3.0 |
| [host/](host/) | `odr-hostd`, `odr-guest`, `odr-isolation`, per-VM DNS egress filter, jails, network slots | AGPL-3.0 |
| [sandbox/agent/](sandbox/agent/) | In-VM Go sandbox agent (processes, PTYs, files, watches) and default sandbox image | AGPL-3.0 |
| [image/microvm/](image/microvm/), [templates/](templates/) | Guest kernel builder, ext4 rootfs builder, and `code-interpreter` template | AGPL-3.0 |
| [sdk/typescript/](sdk/typescript/), [sdk/python/](sdk/python/), [sdk/mcp/](sdk/mcp/), [cli/](cli/) | `@blinkdotnew/blinkvm`, `blinkvm` Python SDK, `@blinkdotnew/blinkvm-mcp`, and `blinkvm` CLI | Apache-2.0 |
| [mcp/](mcp/), [agents/](agents/), [benchmarks/](benchmarks/), [examples/](examples/), [listings/](listings/) | `@blinkdotnew/blinkvm-ci-mcp`, agent instructions, GitHub Actions benchmark data, examples | MIT |

## License

The microVM engine, daemon, guest agents, and image builders are licensed under the [GNU Affero General Public License v3.0](LICENSE): if you run a modified version as a network service, you must make its source available to users of that service. The SDKs, sandbox MCP server, and CLI are licensed under Apache-2.0, and the CI agent kit is licensed under MIT (see each folder's `LICENSE` file). Copyright 1Flow, Inc.

## Links

- Website & Cloud: https://blinkvm.dev
- Docs: https://blinkvm.dev/docs/
- Security: [SECURITY.md](SECURITY.md)
- Contact: support@blinkvm.dev
