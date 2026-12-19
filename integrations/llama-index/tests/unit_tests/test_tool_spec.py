from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from blinkvm import (
    CommandExitException,
    FileNotFoundException,
    FileType,
    SandboxException,
    TimeoutException,
)
from llama_index.core.tools.tool_spec.base import BaseToolSpec

import llama_index.tools.blinkvm as pkg
from llama_index.tools.blinkvm import BlinkVMToolSpec
from llama_index.tools.blinkvm import base as base_module


class FakeResult:
    def __init__(self, is_main_result: bool, text: str | None = None, png: str | None = None) -> None:
        self.is_main_result = is_main_result
        self.text = text
        self.png = png

    def formats(self) -> list[str]:
        return [k for k in ("text", "png") if getattr(self, k) is not None]


def make_execution(stdout=(), stderr=(), results=(), error=None) -> Any:
    return SimpleNamespace(
        logs=SimpleNamespace(stdout=list(stdout), stderr=list(stderr)), results=list(results), error=error
    )


class FakeSandbox:
    def __init__(self, sandbox_id: str = "sbx-test") -> None:
        self.sandbox_id = sandbox_id
        self.calls: list[tuple[str, Any]] = []
        self.run_result: Any = SimpleNamespace(stdout="out\n", stderr="", exit_code=0)
        self.code_result: Any = make_execution(stdout=["hi\n"])
        self.store: dict[str, str] = {}
        self.paused = False
        self.commands = SimpleNamespace(run=self._run)
        self.files = SimpleNamespace(write=self._write, read=self._read, list=self._list)

    def _run(self, cmd: str, **kw: Any) -> Any:
        self.calls.append(("run", (cmd, kw)))
        if isinstance(self.run_result, Exception):
            raise self.run_result
        return self.run_result

    def run_code(self, code: str, **kw: Any) -> Any:
        self.calls.append(("run_code", (code, kw)))
        if isinstance(self.code_result, Exception):
            raise self.code_result
        return self.code_result

    def _write(self, path: str, data: str) -> None:
        if path.startswith("/proc/"):
            raise SandboxException("permission denied", 403, "forbidden")
        if path.startswith("/boom/"):
            raise SandboxException("server error", 500, "internal")
        self.store[path] = data

    def _read(self, path: str) -> str:
        if path not in self.store:
            raise FileNotFoundException(f"no such file: {path}", 404, "not_found")
        return self.store[path]

    def _list(self, path: str) -> list[Any]:
        if path == "/missing":
            raise FileNotFoundException("no such dir", 404, "not_found")
        return [SimpleNamespace(name="b.txt", type=FileType.FILE), SimpleNamespace(name="a", type=FileType.DIR)]

    def pause(self) -> bool:
        self.paused = True
        return True


class FakeSandboxClass:
    """Stands in for `blinkvm.Sandbox`'s class methods."""

    def __init__(self) -> None:
        self.created: list[tuple[Any, dict[str, Any]]] = []
        self.connected: list[tuple[str, dict[str, Any]]] = []
        self.killed: list[tuple[str, dict[str, Any]]] = []
        self.instance = FakeSandbox("sbx-new")

    def create(self, template: Any = None, **kw: Any) -> FakeSandbox:
        self.created.append((template, kw))
        return self.instance

    def connect(self, sandbox_id: str, **kw: Any) -> FakeSandbox:
        self.connected.append((sandbox_id, kw))
        return FakeSandbox(sandbox_id)

    def kill(self, sandbox_id: str, **kw: Any) -> bool:
        self.killed.append((sandbox_id, kw))
        return True


@pytest.fixture
def fake_cls(monkeypatch: pytest.MonkeyPatch) -> FakeSandboxClass:
    fake = FakeSandboxClass()
    monkeypatch.setattr(base_module, "Sandbox", fake)
    return fake


def test_public_exports_and_tool_list() -> None:
    assert pkg.__all__ == ["BlinkVMToolSpec"]
    assert BlinkVMToolSpec in BaseToolSpec.__subclasses__()
    tools = BlinkVMToolSpec(sandbox=FakeSandbox()).to_tool_list()  # type: ignore[arg-type]
    names = [t.metadata.name for t in tools]
    assert names == ["run_code", "run_command", "read_file", "write_file", "list_files"]
    descriptions = {t.metadata.name: t.metadata.description for t in tools}
    assert "persistent Jupyter kernel" in descriptions["run_code"]
    schema = tools[0].metadata.fn_schema.model_json_schema()
    assert schema["required"] == ["code"]


def test_tool_list_creates_nothing_until_first_call(fake_cls: FakeSandboxClass) -> None:
    spec = BlinkVMToolSpec(api_key="odr_test", metadata={"a": "b"}, lifetime=600)
    spec.to_tool_list()
    assert fake_cls.created == []
    assert spec.sandbox_id is None

    spec.run_command("ls")

    expected = {"timeout": 600, "api_key": "odr_test", "metadata": {"a": "b"}}
    assert fake_cls.created == [("code-interpreter-v1", expected)]
    assert spec.sandbox_id == "sbx-new"
    spec.close()
    assert fake_cls.killed == [("sbx-new", {"api_key": "odr_test"})]
    assert spec.sandbox_id is None


def test_context_manager_deletes_only_owned_sandboxes(fake_cls: FakeSandboxClass) -> None:
    with BlinkVMToolSpec(sandbox=FakeSandbox()) as spec:  # type: ignore[arg-type]
        spec.run_command("true")
    with BlinkVMToolSpec(sandbox_id="sbx-old") as spec:
        spec.run_command("true")
    assert fake_cls.killed == []
    with BlinkVMToolSpec() as spec:
        spec.run_command("true")
    assert [k[0] for k in fake_cls.killed] == ["sbx-new"]


def test_sandbox_and_sandbox_id_are_exclusive() -> None:
    with pytest.raises(ValueError):
        BlinkVMToolSpec(sandbox=FakeSandbox(), sandbox_id="x")  # type: ignore[arg-type]


def test_attach_by_id_connects_with_connection_options_only(fake_cls: FakeSandboxClass) -> None:
    spec = BlinkVMToolSpec(sandbox_id="sbx-old", api_key="odr_test", envs={"A": "1"}, lifetime=120)
    spec.run_command("true")
    assert fake_cls.connected == [("sbx-old", {"timeout": 120, "api_key": "odr_test"})]
    assert fake_cls.created == []


def test_pause_then_next_call_resumes_same_sandbox(fake_cls: FakeSandboxClass) -> None:
    spec = BlinkVMToolSpec()
    spec.write_file("x.txt", "1")
    first = fake_cls.instance

    spec.pause()

    assert first.paused
    assert spec.sandbox_id == "sbx-new"
    spec.run_command("cat x.txt")
    assert fake_cls.connected == [("sbx-new", {"timeout": 3600})]
    spec.pause()
    assert spec.resume().sandbox_id == "sbx-new"
    assert len(fake_cls.connected) == 2


def test_run_code_formats_output_results_and_errors() -> None:
    fake = FakeSandbox()
    fake.code_result = make_execution(
        stdout=["a\n", "b\n"],
        stderr=["warn\n"],
        results=[FakeResult(False, png="iVBOR"), FakeResult(True, text="42")],
        error=SimpleNamespace(name="ValueError", value="bad", traceback="Traceback ..."),
    )
    spec = BlinkVMToolSpec(sandbox=fake, command_timeout=30)  # type: ignore[arg-type]

    out = spec.run_code("6*7", language="javascript")

    assert fake.calls == [("run_code", ("6*7", {"language": "javascript", "timeout": 30}))]
    assert out == (
        "stdout:\na\nb\n\n\nstderr:\nwarn\n\n\n"
        "display output (png)\n\nresult:\n42\n\nerror: ValueError: bad\nTraceback ..."
    )


def test_run_code_empty_and_timeout() -> None:
    fake = FakeSandbox()
    fake.code_result = make_execution()
    spec = BlinkVMToolSpec(sandbox=fake, command_timeout=5)  # type: ignore[arg-type]
    assert spec.run_code("x = 1") == "(no output)"
    fake.code_result = TimeoutException("timed out", 408, "timeout")
    assert spec.run_code("while True: pass") == "error: the code ran longer than 5 seconds and was stopped"


def test_run_command_success_failure_and_timeout() -> None:
    fake = FakeSandbox()
    spec = BlinkVMToolSpec(sandbox=fake, cwd="/srv", command_timeout=9)  # type: ignore[arg-type]

    assert spec.run_command("echo out") == "exit_code: 0\nstdout:\nout\n"
    assert fake.calls == [("run", ("echo out", {"timeout": 9, "cwd": "/srv"}))]

    fake.run_result = CommandExitException("", "boom", 2)
    assert spec.run_command("false") == "exit_code: 2\nstderr:\nboom"

    fake.run_result = TimeoutException("timed out", 408, "timeout")
    assert spec.run_command("sleep 99").startswith("exit_code: 124\n")


def test_files_resolve_relative_paths_and_report_errors() -> None:
    fake = FakeSandbox()
    spec = BlinkVMToolSpec(sandbox=fake)  # type: ignore[arg-type]

    assert spec.write_file("src/app.py", "print('hé')") == "wrote 12 bytes to /home/user/src/app.py"
    assert spec.read_file("/home/user/src/app.py") == "print('hé')"
    assert spec.read_file("src/../src/app.py") == "print('hé')"
    assert spec.read_file("nope.txt") == "error: no such file: /home/user/nope.txt"
    assert spec.write_file("/proc/x", "1").startswith("error: /proc/x: ")
    assert spec.list_files() == "a/\nb.txt"
    assert spec.list_files("/missing") == "error: no such directory: /missing"


def test_server_errors_propagate() -> None:
    spec = BlinkVMToolSpec(sandbox=FakeSandbox())  # type: ignore[arg-type]
    with pytest.raises(SandboxException):
        spec.write_file("/boom/x", "1")


def test_long_output_is_clipped() -> None:
    fake = FakeSandbox()
    fake.run_result = SimpleNamespace(stdout="x" * 500, stderr="", exit_code=0)
    spec = BlinkVMToolSpec(sandbox=fake, max_output_chars=100)  # type: ignore[arg-type]
    out = spec.run_command("yes")
    assert "characters cut" in out
    assert len(out) < 200


async def test_tools_work_through_async_call() -> None:
    fake = FakeSandbox()
    tools = {t.metadata.name: t for t in BlinkVMToolSpec(sandbox=fake).to_tool_list()}  # type: ignore[arg-type]
    output = await tools["run_command"].acall(command="echo out")
    assert output.content == "exit_code: 0\nstdout:\nout\n"
