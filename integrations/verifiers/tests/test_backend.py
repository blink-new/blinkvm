from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any

import pytest
from blinkvm import CommandExitException, NotFoundException, RateLimitException, TemplateException
from pydantic import TypeAdapter, ValidationError
from verifiers.v1.configs.runtime import NetworkPolicyConfig
from verifiers.v1.errors import SandboxError
from verifiers.v1.runtimes import RuntimeConfig, backend_cls

import verifiers_blinkvm
from verifiers_blinkvm import BlinkVMBackend, BlinkVMConfig
from verifiers_blinkvm import backend as backend_module

IMPORT_PATH = "verifiers_blinkvm.BlinkVMBackend"


def config(**fields: Any) -> BlinkVMConfig:
    parsed = TypeAdapter(RuntimeConfig).validate_python({"type": "custom", "import_path": IMPORT_PATH, **fields})
    assert isinstance(parsed, BlinkVMConfig)
    return parsed


class FakeHandle:
    def __init__(self, sandbox: FakeSandbox, pid: int, kw: dict[str, Any]) -> None:
        self.pid = pid
        self._sandbox = sandbox
        self._kw = kw
        self.done: asyncio.Future[Any] = asyncio.get_running_loop().create_future()
        self.disconnected = False

    async def wait(self) -> Any:
        return await self.done

    async def disconnect(self) -> None:
        self.disconnected = True


class FakeSandbox:
    def __init__(self) -> None:
        self.sandbox_id = "sbx-1"
        self.runs: list[tuple[list[str], dict[str, Any]]] = []
        self.results: list[Any] = []
        self.handles: list[FakeHandle] = []
        self.stdin: list[tuple[int, bytes]] = []
        self.killed: list[int] = []
        self.files_store: dict[str, bytes] = {}
        self.writes: list[tuple[str, str | None]] = []
        self.networks: list[dict[str, Any]] = []
        self.commands = SimpleNamespace(run=self._run, send_stdin=self._send_stdin, kill=self._kill)
        self.files = SimpleNamespace(write=self._write, read=self._read, get_info=self._get_info)

    async def _run(self, cmd: list[str], **kw: Any) -> Any:
        self.runs.append((cmd, kw))
        if kw.get("background"):
            handle = FakeHandle(self, 100 + len(self.handles), kw)
            self.handles.append(handle)
            return handle
        result = self.results.pop(0) if self.results else SimpleNamespace(stdout="", stderr="", exit_code=0)
        if isinstance(result, Exception):
            raise result
        return result

    async def _send_stdin(self, pid: int, data: bytes) -> None:
        self.stdin.append((pid, data))

    async def _kill(self, pid: int) -> bool:
        self.killed.append(pid)
        return True

    async def _write(self, path: str, data: bytes, user: str | None = None, request_timeout: float = 0) -> None:
        self.writes.append((path, user))
        self.files_store[path] = data

    async def _read(self, path: str, format: str = "text", request_timeout: float = 0) -> bytes:  # noqa: A002
        return self.files_store[path]

    async def _get_info(self, path: str) -> Any:
        if path not in self.files_store:
            raise NotFoundException("no such file", 404, "not_found")
        return SimpleNamespace(size=len(self.files_store[path]))

    async def update_network(self, **policy: Any) -> None:
        self.networks.append(policy)


def started(**fields: Any) -> tuple[BlinkVMBackend, FakeSandbox]:
    backend = BlinkVMBackend(config(**fields))
    fake = FakeSandbox()
    backend.sandbox = fake  # type: ignore[assignment]
    backend.info.id = fake.sandbox_id
    return backend, fake


def test_public_exports() -> None:
    assert set(verifiers_blinkvm.__all__) == {"BlinkVMBackend", "BlinkVMConfig", "BlinkVMProcess", "BlinkVMRuntimeInfo"}


def test_the_plugin_loads_from_its_import_path() -> None:
    parsed = config(image="python:3.12-slim", cpu=2, memory=4, lifetime=600)
    assert backend_cls(parsed) is BlinkVMBackend
    assert isinstance(parsed, NetworkPolicyConfig)
    assert (parsed.image, parsed.cpu, parsed.memory, parsed.lifetime) == ("python:3.12-slim", 2, 4, 600)
    assert BlinkVMBackend.SUPPORTS_TASK_IMAGES and BlinkVMBackend.SUPPORTS_USER_SWITCHING
    assert not BlinkVMBackend.SUPPORTS_COMPOSE and not BlinkVMBackend.is_local
    with pytest.raises(ValidationError):
        config(imgae="typo")
    with pytest.raises(ValidationError):
        config(lifetime=0)


def test_host_names_cannot_be_blocked() -> None:
    with pytest.raises(ValidationError, match="not host names"):
        config(block=["huggingface.co"])
    assert config(block=["10.0.0.0/8"]).block == ["10.0.0.0/8"]
    assert config(allow=[]).block == ["*"]


def test_the_workdir_defaults_to_app() -> None:
    assert BlinkVMBackend(config()).workdir == "/app"
    assert BlinkVMBackend(config(workdir="/srv")).workdir == "/srv"


def test_egress_policies() -> None:
    backend = BlinkVMBackend(config(allow=["https://pypi.org:443/simple", "*.github.com"]))
    routes = ["https://tunnel.example:8443/v1"]
    assert backend._policy(routes, backend.config) == {
        "allow_out": ["tunnel.example", "pypi.org", "*.github.com"],
        "deny_out": [backend_module.ALL_TRAFFIC],
    }
    assert backend._policy(None, backend.config) == {"allow_out": [], "deny_out": []}
    blocked = BlinkVMBackend(config(block=["10.0.0.0/8"]))
    assert blocked._policy([], blocked.config) == {"allow_out": [], "deny_out": ["10.0.0.0/8"]}
    offline = BlinkVMBackend(config(allow=[]))
    assert offline._policy([], offline.config) == {"allow_out": [], "deny_out": [backend_module.ALL_TRAFFIC]}


async def test_prepare_execution_applies_the_policy_once() -> None:
    backend, fake = started(allow=["pypi.org"])
    await backend.prepare_execution([])
    await backend.prepare_execution([])
    await backend.prepare_execution(None)
    assert fake.networks == [
        {"allow_out": ["pypi.org"], "deny_out": [backend_module.ALL_TRAFFIC]},
        {"allow_out": [], "deny_out": []},
    ]
    open_backend, open_fake = started()
    await open_backend.prepare_execution([])
    assert open_fake.networks == []


async def test_run_wraps_argv_and_runs_as_root_in_the_workdir() -> None:
    backend, fake = started()
    fake.results = [SimpleNamespace(stdout="hi\n", stderr="", exit_code=0)]
    result = await backend.run(backend.bind(env={"A": "1"}), ["echo", "hi"], {"B": "2"})
    assert (result.exit_code, result.stdout) == (0, "hi\n")
    cmd, kw = fake.runs[0]
    assert cmd == ["/bin/sh", "-c", backend_module._RUN, "sh", "echo", "hi"]
    assert kw == {"envs": {"A": "1", "B": "2"}, "user": "root", "cwd": "/app", "timeout": 0}


async def test_run_reports_exit_codes_and_signals() -> None:
    backend, fake = started()
    fake.results = [CommandExitException("o", "e", 3), CommandExitException("", "", -1, "killed by SIGKILL")]
    first = await backend.run(backend.bind(), ["false"], {})
    assert (first.exit_code, first.stdout, first.stderr) == (3, "o", "e")
    assert (await backend.run(backend.bind(), ["sleep", "1"], {})).exit_code == 137


async def test_a_user_view_runs_as_that_user() -> None:
    backend, fake = started()
    await backend.run(backend.bind().with_user("nobody"), ["id"], {})
    assert fake.runs[0][1]["user"] == "nobody"


async def test_a_large_command_runs_from_a_script() -> None:
    backend, fake = started()
    await backend.run(backend.bind(), ["printf", "%s", "x" * 60_000], {})
    script_path = fake.writes[0][0]
    assert fake.runs[0][0] == ["/bin/sh", script_path]
    script = fake.files_store[script_path].decode()
    assert "set -- printf %s xxx" in script and backend_module._RUN in script


async def test_exec_streams_output_and_stdin() -> None:
    backend, fake = started()
    process = await backend.exec(backend.bind(), ["cat"], {})
    handle = fake.handles[0]
    assert fake.runs[0][0] == ["/bin/sh", "-c", backend_module._EXEC, "sh", "cat"]
    await process.write(b"ping\n")
    assert fake.stdin == [(handle.pid, b"ping\n")]
    assert await process.poll() is None
    handle._kw["on_stdout"]("got ping\n")
    handle._kw["on_stderr"]("oops\n")
    handle.done.set_exception(CommandExitException("got ping\n", "oops\n", 4))
    stdout = b"".join([chunk async for chunk in process.stdout])
    stderr = b"".join([chunk async for chunk in process.stderr])
    assert (stdout, stderr) == (b"got ping\n", b"oops\n")
    assert await process.wait() == 4
    assert await process.poll() == 4


async def test_exec_kill_and_terminate() -> None:
    backend, fake = started()
    process = await backend.exec(backend.bind(), ["sleep", "600"], {})
    await process.terminate()
    assert fake.runs[-1][0] == ["kill", "-TERM", str(fake.handles[0].pid)]
    await process.kill()
    assert fake.killed == [fake.handles[0].pid]


async def test_run_background_detaches() -> None:
    backend, fake = started()
    await backend.run_background(backend.bind(), ["python3", "-m", "http.server"], {}, "http.log")
    cmd, kw = fake.runs[0]
    assert cmd[:3] == ["/bin/sh", "-c", 'exec "$@" > http.log 2>&1 < /dev/null']
    assert cmd[4:] == ["python3", "-m", "http.server"]
    assert kw["background"] and kw["cwd"] == "/app"
    assert fake.handles[0].disconnected


async def test_files_resolve_against_the_workdir() -> None:
    backend, fake = started()
    await backend.write(backend.bind(), "out/a.txt", b"abc")
    assert fake.writes == [("/app/out/a.txt", "root")]
    assert await backend.read(backend.bind(), "out/a.txt") == b"abc"
    fake.results = [SimpleNamespace(stdout="YWI=\n", stderr="", exit_code=0)]
    assert await backend.read(backend.bind(), "out/a.txt", max_bytes=2) == b"ab"


async def test_a_user_write_is_copied_in_as_that_user() -> None:
    backend, fake = started()
    await backend.write(backend.bind().with_user("agent"), "/home/agent/a.txt", b"x")
    staged = fake.writes[0][0]
    assert staged.startswith("/tmp/.vf-write-")
    copy = next(kw for cmd, kw in fake.runs if 'cat -- "$2" > "$1"' in " ".join(cmd))
    assert copy["user"] == "agent"
    assert fake.runs[-1][0] == ["rm", "-f", staged]


async def test_start_builds_the_image_template_and_creates(monkeypatch: pytest.MonkeyPatch) -> None:
    created: list[tuple[Any, dict[str, Any]]] = []
    fake = FakeSandbox()
    calls = 0

    async def create(template: str | None, **kw: Any) -> FakeSandbox:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RateLimitException("429 quota_vcpus", 429, "quota_vcpus")
        created.append((template, kw))
        return fake

    async def template_for_image(image: str) -> str:
        return "vf-built"

    async def no_sleep(_: float) -> None:
        return None

    monkeypatch.setattr(backend_module.AsyncSandbox, "create", create)
    monkeypatch.setattr(backend_module, "template_for_image", template_for_image)
    monkeypatch.setattr(backend_module.asyncio, "sleep", no_sleep)
    backend = BlinkVMBackend(config(image="python:3.12-slim", cpu=2, memory=4, metadata={"team": "rl"}))
    backend.env = {"TOKEN_NAME": "x"}
    await backend.start()
    template, kw = created[0]
    assert template == "vf-built" and backend.info.template == "vf-built" and backend.info.id == "sbx-1"
    assert kw["cpu_count"] == 2 and kw["memory_mb"] == 4096 and kw["envs"] == {"TOKEN_NAME": "x"}
    assert kw["metadata"] == {"team": "rl", "created_by": "verifiers", "vf_runtime": backend.name}
    assert fake.runs[0][0] == ["mkdir", "-p", "--", "/app"]


async def test_teardown_and_cleanup_delete_the_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    deleted: list[str] = []

    async def kill(sandbox_id: str) -> bool:
        deleted.append(sandbox_id)
        return True

    monkeypatch.setattr(backend_module.AsyncSandbox, "kill", kill)
    monkeypatch.setattr(backend_module.Sandbox, "kill", lambda sandbox_id: deleted.append(f"sync:{sandbox_id}"))
    backend, _ = started()
    await backend.stop()
    backend.cleanup()
    assert deleted == ["sbx-1", "sync:sbx-1"]


async def test_verify_stopped(monkeypatch: pytest.MonkeyPatch) -> None:
    async def gone(sandbox_id: str) -> Any:
        raise NotFoundException("gone", 404, "not_found")

    monkeypatch.setattr(backend_module.AsyncSandbox, "get_info", gone)
    backend, _ = started()
    with pytest.raises(SandboxError):
        await backend.verify_stopped()
    backend.stopped = True
    await backend.verify_stopped()


async def test_template_for_image_reuses_or_builds(monkeypatch: pytest.MonkeyPatch) -> None:
    states: dict[str, Any] = {}
    built: list[str] = []

    async def get_info(name: str) -> dict[str, Any]:
        if name not in states:
            raise TemplateException(f"no template {name}", 404, "not_found")
        return {"status": states[name]}

    async def build(template: Any, name: str, timeout: float) -> None:
        built.append(name)
        states[name] = "ready"

    monkeypatch.setattr(backend_module.AsyncTemplate, "get_info", get_info)
    monkeypatch.setattr(backend_module.AsyncTemplate, "build", build)
    name = await backend_module.template_for_image("python:3.12-slim")
    assert name == backend_module.template_name("python:3.12-slim") and name.startswith("vf-")
    assert await backend_module.template_for_image("python:3.12-slim") == name
    assert built == [name]
    assert backend_module.template_name("python:3.12-slim") != backend_module.template_name("python:3.13-slim")
