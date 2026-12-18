"""File calls fail as E2B's do: a deleted sandbox is SandboxNotFoundException, a file in mkdir's way InvalidArgument."""

import asyncio
import json

import httpx
import pytest

from blinkvm import (AsyncSandbox, FileNotFoundException, InvalidArgumentException, SandboxNotFoundException,
                     SandboxNotRunningException, TimeoutException)
from blinkvm import _sandbox as A
from blinkvm._client import SandboxError
from blinkvm._errors import map_error

INFO = {"id": "sbx_abc", "status": "running", "image": "template:default", "labels": {}}


def serve(monkeypatch, files):
    """A sandbox whose file routes answer from ``files`` (a function of the request), and the mkdir bodies sent."""
    made = []

    def handler(req: httpx.Request) -> httpx.Response:
        if req.method == "POST" and req.url.path == "/v1/sandboxes":
            return httpx.Response(201, json=INFO)
        if req.url.path.endswith("/files/mkdir"):
            made.append(json.loads(req.content))
        return files(req)

    def client(self):
        return httpx.AsyncClient(base_url=self.conn.api_url, transport=httpx.MockTransport(handler))
    monkeypatch.setattr(A._Http, "client", client)
    return made


def gone(message, code="not_found"):
    return httpx.Response(404, json={"error": {"code": code, "message": message}})


@pytest.mark.parametrize("message,code", [("sandbox not found", "not_found"),
                                          ("sandbox sbx_abc not found", "not_found"),
                                          ("no such sandbox", "not_found"),
                                          ("the sandbox ended", "sandbox_ended")])
def test_a_file_call_on_a_deleted_sandbox_names_the_sandbox(monkeypatch, message, code):
    serve(monkeypatch, lambda req: gone(message, code))

    async def go():
        sbx = await AsyncSandbox.create(api_key="odr_x", api_url="https://api.example.test")
        for call in (lambda: sbx.files.read("/a"), lambda: sbx.files.get_info("/a")):
            with pytest.raises(SandboxNotFoundException) as e:
                await call()
            assert e.value.code == "sandbox_gone"
            # An existing `except FileNotFoundException` (what 1.0.4 raised here) still catches it.
            assert isinstance(e.value, FileNotFoundException)
        # exists() answers False, as it did; mkdir fails at its first look, as a deleted sandbox.
        assert await sbx.files.exists("/a") is False
        with pytest.raises(SandboxNotFoundException):
            await sbx.files.mkdir("/a", user="root")
    asyncio.run(go())


def test_a_missing_file_in_a_live_sandbox_stays_a_missing_file():
    for message in ("no such file or directory: /sandbox/a", "file not found", "/sandbox not found"):
        e = map_error(SandboxError(404, "not_found", message), "file")
        assert isinstance(e, FileNotFoundException) and not isinstance(e, SandboxNotFoundException), message
    e = map_error(SandboxError(404, "not_found", "sandbox not found"), "file")
    assert isinstance(e, SandboxNotFoundException) and isinstance(e, FileNotFoundException) and e.code == "sandbox_gone"
    # A sandbox call's gone sandbox is SandboxNotFoundException alone, as before.
    e = map_error(SandboxError(404, "not_found", "sandbox not found"), "sandbox")
    assert isinstance(e, SandboxNotFoundException) and not isinstance(e, FileNotFoundException)


def test_mkdir_over_a_file_raises_not_directory_and_over_a_folder_returns_false(monkeypatch):
    kinds = {"/f": "file", "/d": "dir"}

    stats = []

    def files(req):
        if req.url.path.endswith("/files/stat"):
            p = req.url.params["path"]
            stats.append(p)
            if p in kinds:
                return httpx.Response(200, json={"name": p[1:], "path": p, "type": kinds[p], "size": 0})
            return gone("no such file or directory: " + p)
        if req.url.path.endswith("/files/mkdir"):
            return httpx.Response(200, json={"path": json.loads(req.content)["path"], "created": True})
        return gone(req.url.path)
    made = serve(monkeypatch, files)

    async def go():
        sbx = await AsyncSandbox.create(api_key="odr_x", api_url="https://api.example.test")
        with pytest.raises(InvalidArgumentException) as e:
            await sbx.files.mkdir("/f", user="root")
        assert (e.value.status, e.value.code) == (400, "not_directory")
        assert str(e.value.message) == "path already exists but it is not a directory: /f"
        assert await sbx.files.mkdir("/d", user="root") is False
        assert await sbx.files.mkdir("/new", user="root") is True
        # The host reported created: from now on mkdir asks it alone, without a stat first.
        assert await sbx.files.mkdir("/new2", user="root") is True
    asyncio.run(go())
    assert [b["path"] for b in made] == ["/new", "/new2"]
    assert stats == ["/f", "/d", "/new"]


def test_mkdir_reads_a_hosts_created_and_an_older_hosts_already_exists(monkeypatch):
    """A symlink's stat is neither file nor folder, so the host decides: its created, or an older host's 409."""
    answer = {}

    def files(req):
        if req.url.path.endswith("/files/stat"):
            return httpx.Response(200, json={"name": "l", "path": "/l", "type": "symlink", "size": 0})
        if req.url.path.endswith("/files/mkdir"):
            return answer["r"]
        return gone(req.url.path)
    serve(monkeypatch, files)

    async def go():
        sbx = await AsyncSandbox.create(api_key="odr_x", api_url="https://api.example.test")
        answer["r"] = httpx.Response(200, json={"path": "/l", "created": False})
        assert await sbx.files.mkdir("/l", user="root") is False
        answer["r"] = httpx.Response(409, json={"error": {"code": "already_exists", "message": "File exists"}})
        with pytest.raises(InvalidArgumentException) as e:
            await sbx.files.mkdir("/l", user="root")
        assert e.value.code == "not_directory"
        answer["r"] = httpx.Response(400, json={"error": {
            "code": "not_directory", "message": "path already exists but it is not a directory: /l"}})
        with pytest.raises(InvalidArgumentException) as e:
            await sbx.files.mkdir("/l", user="root")
        assert e.value.code == "not_directory"
    asyncio.run(go())


def test_a_call_on_a_paused_sandbox_is_sandbox_not_running_as_on_e2b():
    """E2B refuses a call on a paused sandbox (no resume by traffic) with SandboxNotRunningException, a timeout."""
    for subject in ("file", "sandbox", "other"):
        for body in ("sandbox is paused", "409 conflict: sandbox is paused", "sandbox sbx_abc is paused"):
            e = map_error(SandboxError(409, "conflict", body), subject)
            assert isinstance(e, SandboxNotRunningException) and isinstance(e, TimeoutException), (subject, body)
            assert (e.status, e.code) == (409, "conflict")
    other = map_error(SandboxError(409, "call_exists", "the call already started"), "other")
    assert not isinstance(other, SandboxNotRunningException)
