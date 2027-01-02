# verifiers-blinkvm

[BlinkVM](https://blinkvm.dev) runtime for [verifiers](https://github.com/PrimeIntellect-ai/verifiers). Each rollout's sandbox is its own Linux microVM: task setup, the harness, the agent's commands and scoring all run in it, and teardown deletes it.

## Install

```bash
pip install verifiers-blinkvm
```

Create an API key in the [BlinkVM console](https://app.blinkvm.dev) and set it:

```bash
export BLINK_SANDBOX_API_KEY=odr_...
```

## Use it

verifiers loads runtime plugins with `type = "custom"`:

```toml
[env.agent.runtime]
type = "custom"
import_path = "verifiers_blinkvm.BlinkVMBackend"
cpu = 2
memory = 4
```

Or on the command line: `--env.agent.runtime.type custom --env.agent.runtime.import-path verifiers_blinkvm.BlinkVMBackend`.

[examples/](examples/) has the `file-sum` taskset from the verifiers docs and a `vf-validate` config that scores its gold answers and untouched workspaces on BlinkVM with no model calls.

## Options

| Option | Default | Purpose |
| --- | --- | --- |
| `image` | BlinkVM's default image (Debian 12, Python 3, Node.js 22) | Image to run. `TaskData.image` sets it per task. It is built into a BlinkVM template on first use (about a minute) and reused after. |
| `template` | | A BlinkVM template to start from instead of `image` |
| `workdir` | the task's workdir, or `/app` | Working directory, created at start |
| `cpu`, `memory` | the default sandbox size | vCPUs and GB of memory; `TaskData.resources` sets them per task |
| `size` | | A BlinkVM size name, in place of `cpu` and `memory` |
| `lifetime` | 3600 | Seconds the sandbox lives at most (up to 24 hours); teardown deletes it sooner |
| `allow`, `block` | `["*"]`, `[]` | Egress during the agent phase, as for the built-in runtimes. `block` takes IP addresses and CIDR blocks. |
| `metadata` | | Metadata on the sandbox |

## Features

| Feature | Supported |
| --- | --- |
| Task images | yes |
| `agent_user` and `runtime.with_user(...)` | yes |
| Network policies (`TaskData.network`, `runtime.allow`) | yes; `block` takes IP addresses and CIDR blocks, not host names |
| Stop confirmation (`verify_stopped`) | yes |
| Memory limits | yes, the VM's memory |
| Disk limits, GPUs, Compose, memory snapshots | no; verifiers refuses tasks that need them before provisioning |

Commands run as root unless a view names a user. The sandbox starts with egress open, so `setup` can install packages; the task's network policy applies when the agent starts.

Harnesses that call a model reach verifiers' interception server through a tunnel, as with any remote runtime: verifiers' default tunnel, or a URL of your own with a custom tunnel config.

## Tests

```bash
uv pip install -e . pytest pytest-asyncio pytest-timeout
pytest tests/test_backend.py
BLINK_SANDBOX_API_KEY=odr_... pytest tests/test_live.py
```

verifiers' own runtime contract suite runs against it too, from a verifiers checkout:

```bash
pytest tests/unit/test_runtimes.py --runtime '{"type": "custom", "import_path": "verifiers_blinkvm.BlinkVMBackend"}'
```

## Release

Push a tag `verifiers-v<version>` matching `pyproject.toml`; [publish-verifiers.yml](../../.github/workflows/publish-verifiers.yml) tests, builds and publishes to PyPI with trusted publishing.

## License

MIT
