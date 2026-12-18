"""A call that names no user acts as the sandbox's default user, as BlinkVM's E2B-compatible API and E2B take it (the
template's final user, else ``user``), never the native API's root; an explicit user always wins. The SDK reads
/etc/e2b/user and /etc/passwd through the files API."""

import asyncio
import json
import sys
import types

import httpx
import pytest

from blinkvm import AsyncSandbox, InvalidArgumentException, SandboxError, SandboxNotFoundException
from blinkvm import _sandbox as A

INFO = {"id": "sbx_abc", "status": "running", "image": "template:tpl", "labels": {}, "backend": "microvm"}
PASSWD = "root:x:0:0:root:/root:/bin/bash\nuser:x:1000:1000::/home/user:/bin/bash\napp:x:1001:1001::/srv/app:/bin/sh\n"


def fake(monkeypatch, files, ensure=(0,), made=None, start_hook="ready", backend="microvm", deny_as_user=False,
         script=0, stat=None, mkdir_as_root=None):
    """An API whose file reads answer ``files`` by path (a str is the file; an int is an error status; a tuple is
    (status, code, message); no entry: 404) and whose account script exits ``ensure``, one code per run (the last
    repeats); ``made`` is the passwd the image has once a run exits 0 or 9 (another call made it). Every request is
    kept."""
    calls = []
    codes = list(ensure)

    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content) if req.content and req.headers.get("content-type", "").startswith(
            "application/json") else {}
        calls.append((req.method, req.url, body))
        if req.method == "POST" and req.url.path == "/v1/sandboxes":
            info = {k: v for k, v in INFO.items() if k != "backend"}
            return httpx.Response(201, json={**info, **({"startHook": start_hook} if start_hook else {}),
                                             **({"backend": backend} if backend else {})})
        if req.url.path.endswith("/exec") and body.get("background"):
            return httpx.Response(200, json={"pid": 9})
        if req.url.path.endswith("/exec"):
            is_ensure = isinstance(body.get("cmd"), list) and A._ENSURE_E2B_USER in body["cmd"]
            is_script = (isinstance(body.get("cmd"), list) and len(body["cmd"]) > 2
                         and str(body["cmd"][2]).startswith(A._FS_PRELUDE))
            code = ((codes.pop(0) if len(codes) > 1 else codes[0]) if is_ensure
                    else (script(body["cmd"]) if callable(script) else script) if is_script else 0)
            if is_ensure and code in (0, 9) and made is not None:
                files["/etc/passwd"] = made
            lines = [{"type": "start", "pid": 7}, {"type": "exit", "seq": 0, "exitCode": code}]
            return httpx.Response(200, text="".join(json.dumps(x) + "\n" for x in lines))
        if req.url.path.endswith("/files") and req.method == "GET":
            got = files.get(req.url.params.get("path"))
            if got is None:
                return httpx.Response(404, json={"error": {"code": "not_found",
                                                           "message": "No such file or directory (os error 2)"}})
            if isinstance(got, int):
                return httpx.Response(got, json={"error": {"code": "scope_required" if got == 403 else "bad_request",
                                                           "message": "refused"}})
            if isinstance(got, tuple):
                return httpx.Response(got[0], json={"error": {"code": got[1], "message": got[2]}})
            return httpx.Response(200, content=got.encode())
        if req.url.path.endswith("/files/stat"):
            kind = stat(req.url.params.get("path")) if stat else None
            if kind:
                return httpx.Response(200, json={"name": "f", "path": req.url.params.get("path"), "type": kind, "size": 0})
            return httpx.Response(404, json={"error": {"code": "not_found", "message": "no file"}})
        denied = {"error": {"code": "permission_denied", "message": "Permission denied (os error 13)"}}
        if req.url.path.endswith("/files/mkdir"):
            if deny_as_user and body.get("user"):
                return httpx.Response(403, json=denied)
            if mkdir_as_root and not body.get("user"):
                return mkdir_as_root()
            return httpx.Response(200, json={"path": body.get("path"), "created": True})
        if req.url.path.endswith("/files") and req.method == "PUT":
            if deny_as_user and req.url.params.get("user"):
                return httpx.Response(403, json=denied)
            return httpx.Response(200, json={"path": req.url.params.get("path"), "size": 2})
        return httpx.Response(404, json={"error": {"code": "not_found", "message": req.url.path}})

    def client(self):
        return httpx.AsyncClient(base_url=self.conn.api_url, transport=httpx.MockTransport(handler))
    monkeypatch.setattr(A._Http, "client", client)

    def execs():
        return [b for m, u, b in calls if u.path.endswith("/exec")]

    def reads():
        return [u.params.get("path") for m, u, b in calls if m == "GET" and u.path.endswith("/files")]
    return calls, execs, reads


async def make(template=None, secrets=None):
    return await AsyncSandbox.create(template, api_key="odr_x", api_url="https://api.example.test", secrets=secrets)


@pytest.mark.parametrize("marker,account,want", [
    (None, "\n", "user"),
    ("", "\n", "user"),
    ("missing", "\n", "user"),
    (" app", "\n", "user"),
    ("app\nroot", "app\n/srv/app", "app"),
    ("001001", "app\n/srv/app", "app"),
    ("000", "root\n/root", "root"),
    ("1000", "user\n/home/user", "user"),
    ("1002", "service\nrelative", "user"),
    ("1003", "bad name\n/home/bad", "user"),
    ("1004", "nohome\n", "user"),
])
def test_default_user_probe(marker, account, want):
    passwd = PASSWD + "service:x:1002:1002::relative:/bin/sh\nbad name:x:1003:1003::/home/bad:/bin/sh\nnohome:x:1004\n"
    assert A._probe_account_of(marker, passwd) == account
    assert A._probed_user(account) == want


def test_a_command_that_names_no_user_runs_as_the_templates_user_read_once(monkeypatch):
    calls, execs, reads = fake(monkeypatch, {"/etc/e2b/user": "app\n", "/etc/passwd": PASSWD})

    async def go():
        sbx = await make("tpl")
        await sbx.commands.run("id -un")
        await sbx.commands.run(["id", "-un"])
        await sbx.commands.run("id -un", background=True)
        await sbx.commands.run("whoami", user="root")
    asyncio.run(go())
    assert [b.get("user") for b in execs()] == ["app", "app", "app", "root"]
    assert reads() == ["/etc/e2b/user", "/etc/passwd"]


def test_files_and_folders_are_the_default_users(monkeypatch):
    calls, execs, reads = fake(monkeypatch, {"/etc/passwd": PASSWD})

    async def go():
        sbx = await make()
        await sbx.files.write("/home/user/a.txt", "hi")
        await sbx.files.write([A.WriteEntry("/home/user/b.txt", "b"), A.WriteEntry("/home/user/c.txt", "c")])
        await sbx.files.write("/etc/x", "x", user="root")
        assert await sbx.files.mkdir("/home/user/d") is True
        assert await sbx.files.mkdir("/home/user/e", user="root") is True
    asyncio.run(go())
    assert [u.params.get("user") for m, u, b in calls if m == "PUT"] == ["user", "user", "user", "root"]
    assert [b.get("user") for m, u, b in calls if u.path.endswith("/files/mkdir")] == ["user", "root"]
    assert len(reads()) == 2


def test_a_terminal_opens_as_the_default_user(monkeypatch):
    calls, execs, reads = fake(monkeypatch, {"/etc/e2b/user": "app\n", "/etc/passwd": PASSWD})
    urls = []

    class Opened(Exception):
        pass

    class connect:  # noqa: N801 - websockets' own name
        """websockets' client connect, stopped at its handshake with the URL it was given."""

        def __init__(self, uri, **kw):
            urls.append(uri)
            raise Opened()

    # A stand-in websockets package (CI installs only httpx and pytest).
    client = types.ModuleType("websockets.asyncio.client")
    client.connect = connect
    monkeypatch.setitem(sys.modules, "websockets", types.ModuleType("websockets"))
    monkeypatch.setitem(sys.modules, "websockets.asyncio", types.ModuleType("websockets.asyncio"))
    monkeypatch.setitem(sys.modules, "websockets.asyncio.client", client)

    async def go():
        sbx = await make()
        for user in (None, "root"):
            with pytest.raises(Opened):
                await sbx.pty.create(user=user)
    asyncio.run(go())
    assert [httpx.URL(u).params.get("user") for u in urls] == ["app", "root"]


def test_root_where_the_template_names_root_and_user_where_it_names_none(monkeypatch):
    for marker, want in (("root\n", "root"), (None, "user")):
        files = {"/etc/passwd": PASSWD, **({"/etc/e2b/user": marker} if marker else {})}
        calls, execs, reads = fake(monkeypatch, files)

        async def go():
            await (await make()).commands.run("id -un")
        asyncio.run(go())
        assert execs()[-1].get("user") == want


def test_e2bs_user_is_made_when_missing_and_the_native_default_kept_when_it_cannot_be(monkeypatch):
    lacks = "root:x:0:0:root:/root:/bin/bash\n"
    for code, want in ((0, "user"), (127, None)):
        calls, execs, reads = fake(monkeypatch, {"/etc/passwd": lacks}, ensure=(code,))

        async def go():
            sbx = await make()
            await sbx.commands.run("id -un")
            await sbx.files.write("/tmp/a", "a")
        asyncio.run(go())
        assert execs()[0].get("cmd") == ["/bin/sh", "-c", A._ENSURE_E2B_USER, "sh", "user"]
        # At "/" and with the standard PATH, whatever the sandbox's own (a venv-only PATH has no useradd).
        assert execs()[0].get("cwd") == "/" and "/usr/sbin" in execs()[0].get("env", {}).get("PATH", "")
        assert "user" not in execs()[0]
        assert execs()[-1].get("user") == want
        # No user parameter at all for the native default, as before (httpx drops a None parameter).
        assert [u.params.get("user") for m, u, b in calls if m == "PUT"] == [want]


def test_a_key_without_the_read_scope_keeps_the_native_default(monkeypatch):
    calls, execs, reads = fake(monkeypatch, {"/etc/e2b/user": 403, "/etc/passwd": 403})

    async def go():
        sbx = await make()
        await sbx.files.write("/tmp/a", "a")
        assert await sbx.files.mkdir("/tmp/d") is True
        await sbx.commands.run("id -un")
    asyncio.run(go())
    assert [u.params.get("user") for m, u, b in calls if m == "PUT"] == [None]
    assert [b.get("user") for m, u, b in calls if u.path.endswith("/files/mkdir")] == [None]
    assert [b.get("user") for b in execs()] == [None]


def test_an_unreadable_marker_refuses_the_call_and_is_read_again(monkeypatch):
    files = {"/etc/e2b/user": 400, "/etc/passwd": PASSWD}
    calls, execs, reads = fake(monkeypatch, files)

    async def go():
        sbx = await make()
        with pytest.raises(SandboxError) as e:
            await sbx.commands.run("id -un")
        assert e.value.code == "default_user_unknown"
        assert execs() == []
        files["/etc/e2b/user"] = "app\n"
        await sbx.commands.run("id -un")
    asyncio.run(go())
    assert reads().count("/etc/e2b/user") == 2
    assert execs()[-1].get("user") == "app"


def test_concurrent_calls_share_one_read(monkeypatch):
    calls, execs, reads = fake(monkeypatch, {"/etc/e2b/user": "app\n", "/etc/passwd": PASSWD})

    async def go():
        sbx = await make()
        await asyncio.gather(sbx.commands.run("a"), sbx.files.write("/tmp/b", "b"), sbx.files.mkdir("/tmp/c"))
    asyncio.run(go())
    assert reads() == ["/etc/e2b/user", "/etc/passwd"]


def test_the_start_hook_still_runs_as_root(monkeypatch):
    calls, execs, reads = fake(monkeypatch, {"/etc/e2b/user": "app\n", "/etc/passwd": PASSWD}, start_hook=None)

    async def go():
        await make("tpl")
    asyncio.run(go())
    assert [b.get("cmd") for b in execs()] == [["/bin/sh", "-c", A._START_HOOK_CMD]]
    assert "user" not in execs()[0]
    assert reads() == []


def test_a_sandbox_on_a_machine_keeps_the_native_default_with_nothing_read(monkeypatch):
    calls, execs, reads = fake(monkeypatch, {"/etc/e2b/user": "app\n", "/etc/passwd": PASSWD}, backend=None)

    async def go():
        sbx = await make()
        await sbx.commands.run("id -un")
        assert await sbx.files.mkdir("/tmp/project") is True
    asyncio.run(go())
    assert [b.get("user") for b in execs()] == [None]
    assert [b.get("user") for m, u, b in calls if u.path.endswith("/files/mkdir")] == [None]
    assert reads() == []


@pytest.mark.parametrize("answer", [(404, "not_found", "sandbox sbx_abc not found"),
                                    (403, "permission_denied", "refused by policy")])
def test_errors_that_are_not_a_missing_file_or_the_read_scope_refuse_the_call_and_keep_nothing(monkeypatch, answer):
    calls, execs, reads = fake(monkeypatch, {"/etc/e2b/user": answer, "/etc/passwd": PASSWD})

    async def go():
        sbx = await make()
        for _ in range(2):
            with pytest.raises(SandboxError) as e:
                await sbx.commands.run("id -un")
            assert e.value.status == answer[0]
            if answer[0] == 404:
                assert isinstance(e.value, SandboxNotFoundException)
                assert e.value.code == "sandbox_gone"
    asyncio.run(go())
    assert execs() == []
    assert reads().count("/etc/e2b/user") == 2


def test_a_failed_account_script_is_looked_at_again_and_retried_unless_users_cannot_be_made(monkeypatch):
    lacks = "root:x:0:0:root:/root:/bin/bash\n"
    for codes, made, want_users, want_runs in (
            ((9,), PASSWD, ["user", "user"], 1),        # another call made it at the same moment
            ((1, 0), PASSWD, ["user"], 2),              # a failure that may pass: refused, then the next call makes it
            ((127,), None, [None, None], 1)):           # no useradd or adduser: the native default for good
        calls, execs, reads = fake(monkeypatch, {"/etc/passwd": lacks}, ensure=codes, made=made)

        async def go():
            sbx = await make()
            for cmd in ("a", "b"):
                try:
                    await sbx.commands.run(cmd)
                except SandboxError as e:
                    assert (e.code, e.retryable) == ("default_user_unavailable", True)
        asyncio.run(go())

        def ensure(b):
            return isinstance(b.get("cmd"), list) and A._ENSURE_E2B_USER in b["cmd"]
        assert (codes, len([b for b in execs() if ensure(b)])) == (codes, want_runs)
        assert (codes, [b.get("user") for b in execs() if not ensure(b)]) == (codes, want_users)


def test_a_missing_marker_is_found_even_when_a_secret_masks_the_apis_words(monkeypatch):
    calls, execs, reads = fake(monkeypatch, {"/etc/passwd": PASSWD})

    async def go():
        # "No such file or directory" with a create secret "file" reads "No such [REDACTED] or directory".
        sbx = await make(secrets={"DRIVER": "file"})
        await sbx.commands.run("id -un")
    asyncio.run(go())
    assert execs()[-1].get("user") == "user"


def test_where_the_default_user_may_not_write_the_file_is_written_as_root_and_given_to_it(monkeypatch):
    calls, execs, reads = fake(monkeypatch, {"/etc/passwd": PASSWD}, deny_as_user=True)

    async def go():
        sbx = await make()
        await sbx.files.write("/app/out.txt", "ok")
        assert await sbx.files.mkdir("/app/data") is True
        # A call that names its user keeps that user's permissions: no fallback.
        with pytest.raises(SandboxError) as e:
            await sbx.files.write("/app/x", "x", user="user")
        assert e.value.code == "permission_denied"
    asyncio.run(go())
    assert [u.params.get("user") for m, u, b in calls if m == "PUT"] == ["user", None, "user"]
    scripts = [b["cmd"][2:] for b in execs()
               if isinstance(b.get("cmd"), list) and len(b["cmd"]) > 2 and str(b["cmd"][2]).startswith(A._FS_PRELUDE)]
    # Absolute paths run at "/", there even when the sandbox's own folder was removed.
    assert all(b.get("cwd") == "/" for b in _scripts(execs))
    assert scripts == [[A._FS_PRELUDE + A._MKDIRS_AS_OWNER, "sh", "/app", "user"],
                       [A._FS_PRELUDE + 'own "$1"', "sh", "/app/out.txt", "user"],
                       [A._FS_PRELUDE + A._MKDIRS_AS_OWNER, "sh", "/app/data", "user"]]


def test_where_the_key_cannot_run_the_fallback_the_file_is_written_as_root_as_before(monkeypatch):
    calls, execs, reads = fake(monkeypatch, {"/etc/passwd": PASSWD}, deny_as_user=True)
    real = A.AsyncCommands._run

    async def no_exec(self, cmd, *a, **kw):
        if isinstance(cmd, list) and str(cmd[2]).startswith(A._FS_PRELUDE):
            raise SandboxError(403, "scope_required", "token lacks exec scope")
        return await real(self, cmd, *a, **kw)
    monkeypatch.setattr(A.AsyncCommands, "_run", no_exec)

    async def go():
        await (await make()).files.write("/app/out.txt", "ok")
    asyncio.run(go())
    assert [u.params.get("user") for m, u, b in calls if m == "PUT"] == ["user", None]


def _scripts(execs):
    return [b for b in execs() if isinstance(b.get("cmd"), list) and len(b["cmd"]) > 2
            and str(b["cmd"][2]).startswith(A._FS_PRELUDE)]


def test_a_relative_paths_folder_is_dirnames_and_the_scripts_run_where_the_files_api_takes_it_from(monkeypatch):
    calls, execs, reads = fake(monkeypatch, {"/etc/passwd": PASSWD}, deny_as_user=True)

    async def go():
        await (await make()).files.write("app.jsx", "x")
    asyncio.run(go())
    assert [b["cmd"][4:] for b in _scripts(execs)] == [[".", "user"], ["app.jsx", "user"]]
    assert all(b.get("cwd") == "." and "/usr/bin" in b.get("env", {}).get("PATH", "") for b in _scripts(execs))


def test_a_stream_for_the_default_user_is_written_as_root_and_given_to_it_never_sent_twice(monkeypatch):
    calls, execs, reads = fake(monkeypatch, {"/etc/passwd": PASSWD}, deny_as_user=True)

    async def chunks():
        yield b"big"

    async def go():
        await (await make()).files.write("/app/data.bin", chunks())
    asyncio.run(go())
    assert [u.params.get("user") for m, u, b in calls if m == "PUT"] == [None]
    assert [b["cmd"][4:] for b in _scripts(execs)] == [["/app", "user"], ["/app/data.bin", "user"]]


def test_a_write_whose_scripts_run_and_fail_fails_rather_than_leave_the_file_as_roots(monkeypatch):
    for script, code in ((lambda cmd: 67 if str(cmd[2]).endswith('own "$1"') else 0, "default_user_files_failed"),
                         (1, "default_user_files_failed"), (13, "permission_denied")):
        calls, execs, reads = fake(monkeypatch, {"/etc/passwd": PASSWD}, deny_as_user=True, script=script)

        async def go():
            with pytest.raises(SandboxError) as e:
                await (await make()).files.write("/app/out.txt", "ok")
            return e.value.code
        assert asyncio.run(go()) == code


def test_an_ended_sandbox_is_gone_with_no_attempt_to_make_a_user(monkeypatch):
    ended = (404, "sandbox_ended", "its VM ended, and it had no checkpoint to go back to")
    calls, execs, reads = fake(monkeypatch, {"/etc/e2b/user": ended, "/etc/passwd": ended})

    async def go():
        with pytest.raises(SandboxNotFoundException) as e:
            await (await make()).commands.run("id -un")
        assert e.value.code == "sandbox_gone"
    asyncio.run(go())
    assert execs() == []


def test_mkdir_where_the_user_may_not_look_and_root_finds_a_file_is_not_directory(monkeypatch):
    """As TypeScript's: root's MKDIRS failing on a file in the way, or root's own mkdir meeting one, is not_directory."""
    looks = []

    def stat(path):
        looks.append(path)
        return "file" if path == "/root/f" and len(looks) > 1 else None
    fake(monkeypatch, {"/etc/passwd": PASSWD}, deny_as_user=True, script=13, stat=stat)

    async def go():
        sbx = await make()
        with pytest.raises(InvalidArgumentException) as e:
            await sbx.files.mkdir("/root/f")
        assert e.value.code == "not_directory"
        # Anything else root could not make is the user's permission_denied, as before.
        with pytest.raises(SandboxError) as e:
            await sbx.files.mkdir("/root/g")
        assert e.value.code == "permission_denied"
    asyncio.run(go())

    fake(monkeypatch, {"/etc/passwd": PASSWD}, deny_as_user=True, mkdir_as_root=lambda: httpx.Response(
        409, json={"error": {"code": "already_exists", "message": "File exists (os error 17)"}}))
    real = A.AsyncCommands._run

    async def no_exec(self, cmd, *a, **kw):
        if isinstance(cmd, list) and str(cmd[2]).startswith(A._FS_PRELUDE):
            raise SandboxError(403, "scope_required", "token lacks exec scope")
        return await real(self, cmd, *a, **kw)
    monkeypatch.setattr(A.AsyncCommands, "_run", no_exec)

    async def go2():
        with pytest.raises(InvalidArgumentException) as e:
            await (await make()).files.mkdir("/root/h")
        assert e.value.code == "not_directory"
    asyncio.run(go2())
