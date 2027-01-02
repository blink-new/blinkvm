# inspect-blinkvm

[BlinkVM](https://blinkvm.dev) sandbox environment for [Inspect AI](https://inspect.aisi.org.uk/). Each eval sample runs in its own Linux microVM: `sandbox().exec()`, `read_file()` and `write_file()` and Inspect's tools (`bash()`, `python()`, `text_editor()`) all act inside it.

## Install

```bash
pip install inspect-blinkvm
```

Create an API key in the [BlinkVM console](https://app.blinkvm.dev) and set it:

```bash
export BLINK_SANDBOX_API_KEY=odr_...
```

Installing the package registers the `blinkvm` sandbox type with Inspect; no import is needed.

## Use it in a task

```python
from inspect_ai import Task, task


@task
def my_eval():
    return Task(
        dataset=...,
        solver=...,
        scorer=...,
        sandbox="blinkvm",  # BlinkVM's default image (Debian 12, Python 3, Node.js 22)
        # sandbox=("blinkvm", "Dockerfile"),  # your own image
        # sandbox=("blinkvm", "compose.yaml"),
    )
```

Or switch an existing Docker task without editing it: `inspect eval task.py --sandbox blinkvm`.

A runnable example with a deterministic solver and scorer (no model calls) is in [examples/eval_task.py](examples/eval_task.py).

## Images

- **No config:** BlinkVM's default image.
- **Dockerfile:** built into a BlinkVM template the first time, then reused. The template's name is a hash of the Dockerfile and every build-context file `.dockerignore` keeps, so an edit to either builds a new one. `COPY` and `ADD` read the Dockerfile's folder.
- **Compose file:** one service, from `image` or `build`. `environment`, `user`, `working_dir`, `ports`, `cpus`, `mem_limit` and `deploy.resources` apply. Settings for BlinkVM go in an `x-blinkvm` block:

```yaml
services:
  default:
    build: .
    working_dir: /work
x-blinkvm:
  template: my-eval-image    # start from a template you built yourself; skips the build
  timeout: 7200              # seconds the sandbox lives (default 3600); it is deleted when the sample ends
  size: blink-4vcpu          # or cpu_count / memory_mb
  allow_internet_access: false
  envs: {HF_HUB_OFFLINE: "1"}
  metadata: {team: evals}
```

A compose file with more than one service is refused: BlinkVM runs one service per sample.

## Behavior

- Commands run as root, as in Docker, unless the Dockerfile's final `USER` or the compose `user` names another user. `exec(user=...)` runs as any user the image has.
- A command that is not found exits 127, a program that is not executable raises `PermissionError`, and a command a signal ends exits 128 + the signal number.
- `exec(timeout=...)` raises `SandboxTimeoutError` with reason `command` when the command runs past it.
- File reads and writes as a non-root user check that user's permissions first.
- When the team is at its concurrency limit, a sample waits up to 15 minutes for room to create its sandbox.
- Every sandbox carries `created_by: inspect-ai` metadata. `inspect sandbox cleanup blinkvm` deletes them all, or one by id.
- `connection()` gives `blinkvm shell <id>`, which opens a shell in the sample's sandbox while it runs (with the `blinkvm` CLI).

## Tests

```bash
uv pip install -e . pytest pytest-asyncio pytest-timeout
pytest tests/unit_tests
BLINK_SANDBOX_API_KEY=odr_... pytest tests/integration_tests   # Inspect's sandbox conformance checks, live
```

## Release

Push a tag `inspect-v<version>` matching `pyproject.toml`; [publish-inspect.yml](../../.github/workflows/publish-inspect.yml) tests, builds and publishes to PyPI with trusted publishing.

## License

MIT
