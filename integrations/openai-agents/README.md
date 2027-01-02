# blinkvm-openai-agents

[BlinkVM](https://blinkvm.dev) sandbox client for the [OpenAI Agents SDK](https://openai.github.io/openai-agents-python/sandbox/clients/). A `SandboxAgent`'s shell, files and workspace run in a BlinkVM Linux microVM.

## Install

```bash
pip install blinkvm-openai-agents
```

Create an API key in the [BlinkVM console](https://app.blinkvm.dev) and set it:

```bash
export BLINK_SANDBOX_API_KEY=odr_...
```

## Use it

```python
import asyncio

from agents import RunConfig, Runner
from agents.sandbox import SandboxAgent, SandboxRunConfig
from agents.sandbox.capabilities import Shell

from blinkvm_openai_agents import BlinkVMSandboxClient, BlinkVMSandboxClientOptions


async def main() -> None:
    agent = SandboxAgent(
        name="Coder",
        instructions="Use the shell to check your answers.",
        capabilities=[Shell()],
    )
    result = await Runner.run(
        agent,
        "Which Python version is installed?",
        run_config=RunConfig(
            sandbox=SandboxRunConfig(
                client=BlinkVMSandboxClient(),
                options=BlinkVMSandboxClientOptions(lifetime_s=900),
            ),
        ),
    )
    print(result.final_output)


asyncio.run(main())
```

A runnable script that needs no model key is in [examples/sandbox_agent.py](examples/sandbox_agent.py).

## Options

`BlinkVMSandboxClient(api_key=None, api_url=None)` reads `BLINK_SANDBOX_API_KEY` when `api_key` is not given.

`BlinkVMSandboxClientOptions`:

| Field | Default | Purpose |
| --- | --- | --- |
| `template` | BlinkVM's `default` image (Debian 12, Python 3, Node.js 22) | Template to boot from |
| `lifetime_s` | 3600 | Seconds the sandbox lives, at most 24 hours |
| `size` | `small` (2 vCPU, 2 GiB) | A BlinkVM size: `small`, `medium` (2 vCPU, 8 GiB), `large` (4 vCPU, 16 GiB) |
| `envs` | none | Environment variables for every command |
| `metadata` | none | Sandbox metadata |
| `allow_internet_access` | allowed | `False` blocks outbound traffic |

Unknown fields are refused. Options parse from JSON by their `type`, `"blinkvm"`, once this package is imported.

## Behavior

- Each session is one microVM. The workspace root (`/workspace` unless the manifest sets another) is created at start.
- Commands and file operations run as root inside the microVM. Per-call users other than `root` are refused.
- PTY sessions, exposed ports and mounts aren't supported yet; the SDK reports them as unavailable.
- `stop()` saves the workspace as a tar archive into the run's snapshot. Shutdown and `client.delete()` delete the microVM.
- `resume(state)` reattaches to the microVM when it still exists, resuming it if it was paused. Otherwise it starts a new one and restores the saved workspace.

Tested with `openai-agents` 0.27.0.

## Tests

```bash
uv pip install -e . pytest pytest-asyncio pytest-timeout
pytest tests/test_options.py
BLINK_SANDBOX_API_KEY=odr_... pytest tests/test_live.py   # sessions, resume and the Runner path, live
```

## Release

Push a tag `openai-agents-v<version>` matching `pyproject.toml`; [publish-openai-agents.yml](../../.github/workflows/publish-openai-agents.yml) tests, builds and publishes to PyPI with trusted publishing.

## License

MIT
