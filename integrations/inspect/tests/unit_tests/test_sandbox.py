from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from blinkvm import (
    AuthenticationException,
    CommandExitException,
    FileNotFoundException,
    FileType,
    InvalidArgumentException,
    RateLimitException,
    SandboxException,
    SandboxNotFoundException,
    TimeoutException,
)
from inspect_ai.util import (
    OutputLimitExceededError,
    SandboxTimeoutError,
    SandboxUnavailableError,
    SandboxUserUnsupportedError,
)

from inspect_blinkvm import BlinkVMSandboxEnvironment
from inspect_blinkvm import sandbox as sandbox_module


class FakeSandbox:
    """Records what the environment asks of `blinkvm.AsyncSandbox`."""

    def __init__(self) -> None:
        self.sandbox_id = "sbx-test"
        self.runs: list[tuple[list[str], dict[str, Any]]] = []
        self.results: list[Any] = []
        self.files_store: dict[str, bytes] = {}
        self.writes: list[tuple[str, bytes, str | None]] = []
        self.commands = SimpleNamespace(run=self._run)
        self.files = SimpleNamespace(write=self._write, read=self._read, get_info=self._get_info)
        self.ports = SimpleNamespace(host=lambda port: f"{port}-sbx.blinkvm.dev")

    async def _run(self, cmd: list[str], **kw: Any) -> Any:
        self.runs.append((cmd, kw))
        result = self.results.pop(0) if self.results else SimpleNamespace(stdout="", stderr="", exit_code=0)
        if isinstance(result, Exception):
            raise result
        return result

    async def _write(self, path: str, data: bytes, user: str | None = None, request_timeout: float = 0) -> None:
        if path.startswith("/proc/"):
            raise SandboxException("permission denied", 403, "forbidden")
        self.writes.append((path, data, user))
        self.files_store[path] = data

    async def _read(self, path: str, format: str = "text", request_timeout: float = 0) -> bytes:  # noqa: A002
        if path not in self.files_store:
            raise FileNotFoundException(f"no such file: {path}", 404, "not_found")
        return self.files_store[path]

    async def _get_info(self, path: str) -> Any:
        if path == "/dir":
            return SimpleNamespace(type=FileType.DIR, size=0)
        if path not in self.files_store:
            raise FileNotFoundException(f"no such file: {path}", 404, "not_found")
        return SimpleNamespace(type=FileType.FILE, size=len(self.files_store[path]))


def ok(stdout: str = "", stderr: str = "") -> Any:
    return SimpleNamespace(stdout=stdout, stderr=stderr, exit_code=0)


def env(user: str | None = None, workdir: str | None = None) -> tuple[BlinkVMSandboxEnvironment, FakeSandbox]:
    fake = FakeSandbox()
    return BlinkVMSandboxEnvironment(fake, user=user, workdir=workdir), fake  # type: ignore[arg-type]


def test_public_exports_and_registration() -> None:
    from inspect_ai.util._sandbox.registry import registry_find_sandboxenv

    import inspect_blinkvm._registry  # noqa: F401

    assert inspect_blinkvm.__all__ == ["BlinkVMSandboxEnvironment"]
    assert registry_find_sandboxenv("blinkvm") is BlinkVMSandboxEnvironment
    assert BlinkVMSandboxEnvironment.is_docker_compatible()
    assert "compose.yaml" in BlinkVMSandboxEnvironment.config_files()


async def test_exec_runs_argv_through_sh_as_root_by_default() -> None:
    sandbox, fake = env()
    fake.results = [ok("hi\n", "warn\n")]
    result = await sandbox.exec(["echo", "hi"], env={"A": "1"}, timeout=5)
    assert (result.success, result.returncode, result.stdout, result.stderr) == (True, 0, "hi\n", "warn\n")
    cmd, kw = fake.runs[0]
    assert cmd == ["/bin/sh", "-c", sandbox_module._RUN, "sh", "echo", "hi"]
    assert kw == {"cwd": None, "envs": {"A": "1"}, "user": "root", "timeout": 5}


async def test_exec_uses_the_dockerfile_user_and_compose_workdir() -> None:
    sandbox, fake = env(user="agent", workdir="/work")
    await sandbox.exec(["ls"])
    await sandbox.exec(["ls"], cwd="sub", user="root")
    assert fake.runs[0][1]["user"] == "agent" and fake.runs[0][1]["cwd"] == "/work"
    assert fake.runs[1][1]["user"] == "root" and fake.runs[1][1]["cwd"] == "/work/sub"


async def test_exec_input_goes_through_a_file_the_shell_removes() -> None:
    sandbox, fake = env()
    await sandbox.exec(["cat"], input="data")
    (path, data, user) = fake.writes[0]
    assert path.startswith("/tmp/.inspect-stdin-") and data == b"data" and user == "root"
    assert fake.runs[0][0] == ["/bin/sh", "-c", sandbox_module._RUN_WITH_INPUT, path, "cat"]


async def test_a_large_command_runs_from_a_script() -> None:
    sandbox, fake = env()
    args = ["x" * 50_000, "y y", "it's"]
    await sandbox.exec(["printf", "%s", *args])
    path, script, _ = fake.writes[0]
    assert fake.runs[0][0] == ["/bin/sh", path]
    assert script.decode().splitlines()[1] == "printf %s " + " ".join(["x" * 50_000, "'y y'", "'it'\"'\"'s'"])


async def test_a_failing_command_is_a_result() -> None:
    sandbox, fake = env()
    fake.results = [CommandExitException("out", "err", 3)]
    result = await sandbox.exec(["false"])
    assert (result.success, result.returncode, result.stdout, result.stderr) == (False, 3, "out", "err")


async def test_a_signal_reports_128_plus_its_number() -> None:
    sandbox, fake = env()
    fake.results = [CommandExitException("", "", -1, "killed by SIGTERM")]
    assert (await sandbox.exec(["sleep", "9"])).returncode == 143


async def test_a_program_that_is_not_executable_is_a_permission_error() -> None:
    sandbox, fake = env()
    fake.results = [CommandExitException("", "sh: 1: /etc/passwd: Permission denied\n", 126)]
    with pytest.raises(PermissionError):
        await sandbox.exec(["/etc/passwd"])


async def test_the_command_deadline_is_a_timeout_without_retries() -> None:
    sandbox, fake = env()
    fake.results = [TimeoutException("command timed out after 2 s", 408, "command_timeout")]
    with pytest.raises(SandboxTimeoutError) as error:
        await sandbox.exec(["sleep", "10"], timeout=2)
    assert error.value.reason == "command"
    assert len(fake.runs) == 1


async def test_a_lost_answer_is_retried_with_shorter_waits() -> None:
    sandbox, fake = env()
    lost = TimeoutException("request timed out", 504, "timeout")
    fake.results = [lost, lost, lost]
    with pytest.raises(SandboxTimeoutError) as error:
        await sandbox.exec(["sleep", "1"], timeout=600)
    assert error.value.reason == "no_response"
    assert [kw["timeout"] for _, kw in fake.runs] == [600, 60, 30]
    fake.runs.clear()
    fake.results = [lost, ok("done")]
    assert (await sandbox.exec(["true"], timeout=600)).stdout == "done"


async def test_an_unknown_user_is_unsupported() -> None:
    sandbox, fake = env()
    fake.results = [InvalidArgumentException("400 bad_request: unknown user ghost", 400, "bad_request")]
    with pytest.raises(SandboxUserUnsupportedError):
        await sandbox.exec(["id"], user="ghost")


async def test_a_workdir_the_user_cannot_enter_is_a_permission_error() -> None:
    sandbox, fake = env()
    fake.results = [AuthenticationException("Permission denied (os error 13)", 403, "permission_denied")]
    with pytest.raises(PermissionError):
        await sandbox.exec(["id"], user="guest")


async def test_a_gone_sandbox_is_unavailable() -> None:
    sandbox, fake = env()
    fake.results = [SandboxNotFoundException("sandbox_gone", 404, "sandbox_gone")]
    with pytest.raises(SandboxUnavailableError):
        await sandbox.exec(["true"])


async def test_rate_limits_are_retried(monkeypatch: pytest.MonkeyPatch) -> None:
    async def no_sleep(_: float) -> None:
        return None

    monkeypatch.setattr(sandbox_module.asyncio, "sleep", no_sleep)
    sandbox, fake = env()
    fake.results = [RateLimitException("429", 429, "rate_limited"), ok("ran")]
    assert (await sandbox.exec(["true"])).stdout == "ran"


async def test_output_over_the_limit_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sandbox_module.SandboxEnvironmentLimits, "MAX_EXEC_OUTPUT_SIZE", 4)
    sandbox, fake = env()
    fake.results = [ok("too long")]
    with pytest.raises(OutputLimitExceededError):
        await sandbox.exec(["yes"])


async def test_relative_paths_resolve_against_the_working_directory() -> None:
    sandbox, fake = env()
    fake.results = [ok("/home/agent\n")]
    await sandbox.write_file("notes/a.txt", "hello")
    assert fake.writes[-1] == ("/home/agent/notes/a.txt", b"hello", "root")
    assert await sandbox.read_file("notes/a.txt") == "hello"
    assert await sandbox.read_file("/home/agent/notes/a.txt", text=False) == b"hello"
    assert len(fake.runs) == 1  # the working directory is looked up once


async def test_root_file_errors() -> None:
    sandbox, fake = env(workdir="/w")
    with pytest.raises(FileNotFoundError):
        await sandbox.read_file("/missing")
    with pytest.raises(IsADirectoryError):
        await sandbox.read_file("/dir")
    with pytest.raises(IsADirectoryError):
        await sandbox.write_file("/dir", "x")
    with pytest.raises(PermissionError):
        await sandbox.write_file("/proc/x", "x")
    fake.files_store["/bin.dat"] = b"\xff\xfe"
    with pytest.raises(UnicodeDecodeError):
        await sandbox.read_file("/bin.dat")


async def test_a_non_root_user_is_checked_before_the_file_api(monkeypatch: pytest.MonkeyPatch) -> None:
    sandbox, fake = env(user="agent", workdir="/w")
    fake.files_store["/w/a.txt"] = b"abc"
    fake.results = [ok("3\n")]
    assert await sandbox.read_file("a.txt") == "abc"
    cmd, kw = fake.runs[0]
    assert cmd[:3] == ["/bin/sh", "-c", sandbox_module._CAN_READ] and cmd[3] == "/w/a.txt"
    assert kw["user"] == "agent"

    for code, error in ((2, FileNotFoundError), (21, IsADirectoryError), (13, PermissionError)):
        fake.results = [CommandExitException("", "", code)]
        with pytest.raises(error):
            await sandbox.read_file("a.txt")
        fake.results = [CommandExitException("", "", code)]
        with pytest.raises(error):
            await sandbox.write_file("a.txt", "x")

    fake.results = [ok()]
    await sandbox.write_file("b.txt", b"x")
    assert fake.runs[-1][0][2] == sandbox_module._CAN_WRITE
    assert fake.writes[-1] == ("/w/b.txt", b"x", "agent")

    monkeypatch.setattr(sandbox_module.SandboxEnvironmentLimits, "MAX_READ_FILE_SIZE", 2)
    fake.results = [ok("3\n")]
    with pytest.raises(OutputLimitExceededError):
        await sandbox.read_file("a.txt")


async def test_connection_names_the_shell_command_and_ports() -> None:
    fake = FakeSandbox()
    sandbox = BlinkVMSandboxEnvironment(fake, ports=[8080])  # type: ignore[arg-type]
    connection = await sandbox.connection()
    assert connection.type == "blinkvm"
    assert connection.command == "blinkvm shell sbx-test"
    assert connection.container == "sbx-test"
    assert connection.ports is not None
    assert connection.ports[0].container_port == 8080
    assert connection.ports[0].mappings[0].host_ip == "8080-sbx.blinkvm.dev"


async def test_sample_lifecycle_creates_and_deletes(monkeypatch: pytest.MonkeyPatch) -> None:
    created: list[dict[str, Any]] = []
    killed: list[str] = []
    fake = FakeSandbox()

    async def create(template: str | None, **kw: Any) -> FakeSandbox:
        created.append({"template": template, **kw})
        return fake

    async def kill(sandbox_id: str) -> bool:
        killed.append(sandbox_id)
        return True

    class EmptyList:
        has_next = False

    monkeypatch.setattr(sandbox_module.AsyncSandbox, "create", create)
    monkeypatch.setattr(sandbox_module.AsyncSandbox, "kill", kill)
    monkeypatch.setattr(sandbox_module.AsyncSandbox, "list", lambda **_: EmptyList())

    await BlinkVMSandboxEnvironment.task_init("my-task", None)
    envs = await BlinkVMSandboxEnvironment.sample_init("my-task", None, {"__sample_id__": 7})
    assert set(envs) == {"default"}
    meta = created[0]["metadata"]
    assert created[0]["template"] is None and created[0]["timeout"] == sandbox_module.DEFAULT_LIFETIME
    assert meta["created_by"] == "inspect-ai" and meta["inspect_task"] == "my-task" and meta["inspect_sample"] == "7"
    assert len(meta["inspect_run_id"]) == 32

    await BlinkVMSandboxEnvironment.sample_cleanup("my-task", None, envs, False)
    await BlinkVMSandboxEnvironment.task_cleanup("my-task", None, cleanup=True)
    assert killed == ["sbx-test"]


async def test_create_waits_while_the_team_is_at_its_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = 0

    async def create(template: str | None, **kw: Any) -> str:
        nonlocal calls
        calls += 1
        if calls < 3:
            raise RateLimitException("429 quota_vcpus", 429, "quota_vcpus")
        return "sandbox"

    async def no_sleep(_: float) -> None:
        return None

    monkeypatch.setattr(sandbox_module.AsyncSandbox, "create", create)
    monkeypatch.setattr(sandbox_module.asyncio, "sleep", no_sleep)
    assert await sandbox_module._create(None, timeout=60) == "sandbox"
    assert calls == 3
