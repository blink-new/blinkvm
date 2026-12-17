# langchain-blinkvm

[BlinkVM](https://blinkvm.dev) sandbox backend for [LangChain Deep Agents](https://docs.langchain.com/oss/python/deepagents/sandboxes). Each agent's shell commands and file edits run in its own Linux microVM instead of on your machine.

## Install

```bash
pip install langchain-blinkvm
```

Create an API key in the [BlinkVM console](https://app.blinkvm.dev) and set it:

```bash
export BLINK_SANDBOX_API_KEY=odr_...
```

## Use it with a Deep Agent

```python
from deepagents import create_deep_agent
from langchain_blinkvm import BlinkVMSandbox

with BlinkVMSandbox.create() as backend:
    agent = create_deep_agent(
        model="anthropic:claude-sonnet-5-5",
        backend=backend,
        system_prompt="You are a coding assistant. Run code in the sandbox to check your answers.",
    )
    result = agent.invoke({"messages": [{"role": "user", "content": "Print the first 5 primes with Python."}]})
    print(result["messages"][-1].content)
```

`BlinkVMSandbox.create()` makes a sandbox and deletes it when the `with` block ends. To use a sandbox you manage yourself, wrap it:

```python
from blinkvm import Sandbox
from langchain_blinkvm import BlinkVMSandbox

sandbox = Sandbox.create(timeout=3600)
backend = BlinkVMSandbox(sandbox=sandbox)
# ... run agents ...
sandbox.kill()
```

A runnable script is in [examples/deep_agent.py](examples/deep_agent.py).

## Options

`BlinkVMSandbox.create(...)`:

| Option | Default | Purpose |
| --- | --- | --- |
| `template` | BlinkVM's `default` image (Debian 12, Python 3, Node.js 22) | Template to boot from |
| `lifetime` | 3600 | Seconds the sandbox lives, at most 24 hours |
| `timeout` | 1800 | Seconds a command may run when `execute` gets no `timeout` |
| `cwd` | the user's home | Directory commands start in |
| other keywords | | Passed to `blinkvm.Sandbox.create`: `envs`, `metadata`, `size`, `allow_internet_access`, `network`, `api_key`, ... |

`backend.sandbox` is the underlying `blinkvm.Sandbox`, for preview URLs (`sandbox.ports.preview_url(port)`), pause and resume, and snapshots.

## Behavior

- `execute` runs the command in bash and returns stdout and stderr combined, with the exit code. A command stopped by its timeout returns exit code 124.
- `upload_files` and `download_files` use BlinkVM's file API. A missing file returns `file_not_found`; a refused write returns `permission_denied`.
- File listing, search and edits come from Deep Agents' `BaseSandbox`, which runs them as shell and Python commands in the sandbox.

## Tests

```bash
uv pip install -e . pytest pytest-asyncio pytest-timeout langchain-tests
pytest tests/unit_tests
BLINK_SANDBOX_API_KEY=odr_... pytest tests/integration_tests   # LangChain's standard sandbox tests, live
```

## Release

Push a tag `langchain-v<version>` matching `pyproject.toml`; [publish-langchain.yml](../../.github/workflows/publish-langchain.yml) tests, builds and publishes to PyPI with trusted publishing.

## License

MIT
