from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from blinkvm import CommandExitException, FileNotFoundException, SandboxException, TimeoutException

import langchain_blinkvm
from langchain_blinkvm import BlinkVMSandbox


class FakeSandbox:
    def __init__(self) -> None:
        self.sandbox_id = "sbx-test"
        self.calls: list[tuple[str, Any]] = []
        self.run_result: Any = SimpleNamespace(stdout="out\n", stderr="", exit_code=0)
        self.files_store: dict[str, bytes] = {}
        self.killed = False
        self.commands = SimpleNamespace(run=self._run)
        self.files = SimpleNamespace(write=self._write, read=self._read)

    def _run(self, cmd: str, **kw: Any) -> Any:
        self.calls.append((cmd, kw))
        if isinstance(self.run_result, Exception):
            raise self.run_result
        return self.run_result

    def _write(self, path: str, data: bytes) -> None:
        if path.startswith("/proc/"):
            raise SandboxException("permission denied", 403, "forbidden")
        self.files_store[path] = data

    def _read(self, path: str, format: str = "text") -> bytes:  # noqa: A002
        assert format == "bytes"
        if path not in self.files_store:
            raise FileNotFoundException(f"no such file: {path}", 404, "not_found")
        return self.files_store[path]

    def kill(self) -> bool:
        self.killed = True
        return True


def test_public_exports() -> None:
    assert langchain_blinkvm.__all__ == ["BlinkVMSandbox"]


def test_execute_starts_in_home_and_combines_output() -> None:
    fake = FakeSandbox()
    fake.run_result = SimpleNamespace(stdout="a", stderr="b", exit_code=0)
    backend = BlinkVMSandbox(sandbox=fake)  # type: ignore[arg-type]

    response = backend.execute("ls", timeout=5)

    assert response.output == "a\nb"
    assert response.exit_code == 0
    assert fake.calls == [("cd ~ 2>/dev/null; ls", {"timeout": 5, "cwd": None})]
    assert backend.id == "sbx-test"


def test_execute_with_cwd_and_default_timeout() -> None:
    fake = FakeSandbox()
    backend = BlinkVMSandbox(sandbox=fake, cwd="/srv", timeout=99)  # type: ignore[arg-type]

    backend.execute("pwd")

    assert fake.calls == [("pwd", {"timeout": 99, "cwd": "/srv"})]


def test_execute_returns_nonzero_exit() -> None:
    fake = FakeSandbox()
    fake.run_result = CommandExitException("", "boom", 2)
    backend = BlinkVMSandbox(sandbox=fake)  # type: ignore[arg-type]

    response = backend.execute("false")

    assert response.exit_code == 2
    assert response.output == "boom"


def test_execute_reports_timeout_as_124() -> None:
    fake = FakeSandbox()
    fake.run_result = TimeoutException("deadline")
    backend = BlinkVMSandbox(sandbox=fake)  # type: ignore[arg-type]

    response = backend.execute("sleep 10", timeout=1)

    assert response.exit_code == 124
    assert "timed out" in response.output


def test_files_round_trip_and_error_codes() -> None:
    fake = FakeSandbox()
    backend = BlinkVMSandbox(sandbox=fake)  # type: ignore[arg-type]

    uploads = backend.upload_files([("/tmp/a.txt", b"hi"), ("/proc/x", b"no")])
    downloads = backend.download_files(["/tmp/a.txt", "/tmp/missing"])

    assert [(u.path, u.error) for u in uploads] == [
        ("/tmp/a.txt", None),
        ("/proc/x", "permission_denied"),
    ]
    assert downloads[0].content == b"hi"
    assert downloads[0].error is None
    assert downloads[1].error == "file_not_found"
    assert downloads[1].content is None


def test_relative_paths_are_invalid() -> None:
    backend = BlinkVMSandbox(sandbox=FakeSandbox())  # type: ignore[arg-type]

    assert backend.upload_files([("a.txt", b"x")])[0].error == "invalid_path"
    assert backend.download_files(["a.txt"])[0].error == "invalid_path"


def test_unexpected_errors_propagate() -> None:
    fake = FakeSandbox()

    def broken(path: str, format: str = "text") -> bytes:  # noqa: A002
        raise SandboxException("server error", 500, "internal")

    fake.files.read = broken
    backend = BlinkVMSandbox(sandbox=fake)  # type: ignore[arg-type]

    with pytest.raises(SandboxException):
        backend.download_files(["/tmp/a"])


def test_close_deletes_only_owned_sandboxes() -> None:
    borrowed = FakeSandbox()
    BlinkVMSandbox(sandbox=borrowed).close()  # type: ignore[arg-type]
    assert not borrowed.killed

    owned = FakeSandbox()
    with BlinkVMSandbox(sandbox=owned, owns_sandbox=True):  # type: ignore[arg-type]
        pass
    assert owned.killed
