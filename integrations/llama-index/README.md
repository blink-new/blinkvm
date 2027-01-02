# llama-index-tools-blinkvm

[BlinkVM](https://blinkvm.dev) sandbox tools for [LlamaIndex](https://developers.llamaindex.ai/python/framework/) agents. The agent's code, shell commands and file edits run in its own Linux microVM instead of on your machine.

## Install

```bash
pip install llama-index-tools-blinkvm
```

Create an API key in the [BlinkVM console](https://app.blinkvm.dev) and set it:

```bash
export BLINK_SANDBOX_API_KEY=odr_...
```

## Use it with an agent

```python
import asyncio

from llama_index.core.agent.workflow import FunctionAgent
from llama_index.llms.anthropic import Anthropic
from llama_index.tools.blinkvm import BlinkVMToolSpec


async def main() -> None:
    with BlinkVMToolSpec() as spec:
        agent = FunctionAgent(
            tools=spec.to_tool_list(),
            llm=Anthropic(model="claude-sonnet-5-5"),
            system_prompt="You are a data analyst. Run code in the sandbox to check your answers.",
        )
        print(await agent.run("What is the 30th Fibonacci number? Compute it."))


asyncio.run(main())
```

The sandbox is created on the first tool call and deleted when the `with` block ends (or on `spec.close()`). Any LlamaIndex LLM that supports tool calling works.

## Tools

| Tool | What it does |
| --- | --- |
| `run_code(code, language="python")` | Runs a cell in a persistent Jupyter kernel (Python, JavaScript, TypeScript, R, Java, Bash). Variables stay defined between calls. Returns stdout, stderr, the cell's result and any error. |
| `run_command(command)` | Runs a bash command and returns its exit code and output. |
| `read_file(path)` | Reads a text file. |
| `write_file(path, content)` | Writes a text file, creating its folders. |
| `list_files(path=".")` | Lists a directory; folders end in `/`. |

Relative paths resolve against `/home/user`. A missing file or a refused write comes back to the model as an `error: ...` line it can act on; server errors raise.

## Sandbox lifecycle

```python
spec = BlinkVMToolSpec()
spec.run_command("pip install httpx")   # creates the sandbox
spec.pause()                             # keeps files and memory, stops compute
spec.run_code("import httpx")            # the next call resumes the same sandbox
sandbox_id = spec.sandbox_id

later = BlinkVMToolSpec(sandbox_id=sandbox_id)  # attach from another process
later.read_file("notes.txt")
spec.close()                             # deletes it
```

`spec.sandbox` is the underlying `blinkvm.Sandbox`, for preview URLs (`sandbox.ports.preview_url(port)`), snapshots and anything else in the [BlinkVM SDK](https://pypi.org/project/blinkvm/). Pass your own with `BlinkVMToolSpec(sandbox=Sandbox.create(...))`; sandboxes you pass in (or attach to by id) are never deleted by the spec.

## Options

| Option | Default | Purpose |
| --- | --- | --- |
| `template` | `code-interpreter-v1` | Template for a new sandbox. `run_code` needs a code-interpreter template; `None` boots BlinkVM's `default` image (shell and file tools only). |
| `lifetime` | 3600 | Seconds a new or resumed sandbox lives, at most 24 hours |
| `command_timeout` | 300 | Seconds a command or code cell may run |
| `cwd` | `/home/user` | Directory commands start in and relative paths resolve against |
| `max_output_chars` | 20000 | Longest tool answer; longer output keeps its head and tail |
| other keywords | | Passed to `blinkvm.Sandbox.create`: `envs`, `metadata`, `size`, `allow_internet_access`, `network`, `lifecycle`, `api_key`, ... |

## Tests

```bash
uv pip install -e . pytest pytest-asyncio pytest-timeout
pytest tests/unit_tests
BLINK_SANDBOX_API_KEY=odr_... pytest tests/integration_tests   # every tool against BlinkVM, no LLM
```

A runnable script is in [examples/tools.py](examples/tools.py).

## Release

Push a tag `llama-index-v<version>` matching `pyproject.toml`; [publish-llama-index.yml](../../.github/workflows/publish-llama-index.yml) tests, builds and publishes to PyPI with trusted publishing.

## License

MIT
