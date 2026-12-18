"""commands.run runs a command as E2B does: in a login bash (/bin/sh without bash), listed as /bin/bash -l -c."""

import asyncio
import json
import os
import shutil
import subprocess
import tempfile

import httpx
import pytest

from blinkvm import AsyncSandbox
from blinkvm import _sandbox as A

INFO = {"id": "sbx_abc", "status": "running", "image": "template:default", "labels": {}}


def test_run_sends_a_login_bash_and_list_shows_it_as_bash(monkeypatch):
    sent = []

    def handler(req: httpx.Request) -> httpx.Response:
        if req.method == "POST" and req.url.path == "/v1/sandboxes":
            return httpx.Response(201, json=INFO)
        if req.url.path.endswith("/exec"):
            body = json.loads(req.content)
            sent.append(body["cmd"])
            if body.get("background"):
                return httpx.Response(200, json={"pid": 9})
            lines = [{"type": "start", "pid": 7}, {"type": "exit", "seq": 0, "exitCode": 0}]
            return httpx.Response(200, text="".join(json.dumps(x) + "\n" for x in lines))
        if req.url.path.endswith("/processes"):
            return httpx.Response(200, json={"processes": [
                {"pid": 7, "cmd": A.login_bash("echo hi"), "running": True},
                {"pid": 8, "cmd": ["/bin/sh", "-c", "native"], "running": True}]})
        return httpx.Response(404, json={"error": {"code": "not_found", "message": req.url.path}})

    def client(self):
        return httpx.AsyncClient(base_url=self.conn.api_url, transport=httpx.MockTransport(handler))
    monkeypatch.setattr(A._Http, "client", client)

    async def go():
        sbx = await AsyncSandbox.create(api_key="odr_x", api_url="https://api.example.test")
        # Each command names its user: the default user's one-time read is test_default_user.py's.
        await sbx.commands.run("echo hi", user="user")
        await sbx.commands.run("sleep 1", background=True, user="user")
        await sbx.commands.run(["/bin/sh", "-c", "as is"], user="user")
        return await sbx.commands.list()

    ps = asyncio.run(go())
    assert sent == [A.login_bash("echo hi"), A.login_bash("sleep 1"), ["/bin/sh", "-c", "as is"]]
    assert [(p.pid, p.cmd, p.args) for p in ps] == [(7, "/bin/bash", ["-l", "-c", "echo hi"]),
                                                     (8, "/bin/sh", ["-c", "native"])]


@pytest.mark.skipif(not os.path.exists("/bin/bash"), reason="needs /bin/bash")
def test_the_login_bash_argv_runs_bash_keeps_path_and_falls_back_to_sh():
    home = tempfile.mkdtemp()
    try:
        with open(os.path.join(home, ".bash_profile"), "w") as f:
            f.write(f'export PATH="{home}/prof:$PATH"; export FROM_PROFILE=1\n')
        env = {"HOME": home, "PATH": f"{home}/given:/usr/bin:/bin"}
        argv = A.login_bash('arr=(a b); [[ ${#arr[@]} == 2 ]] && echo "$FROM_PROFILE $PATH"')
        out = subprocess.run(argv, env=env, capture_output=True, text=True, check=True).stdout.strip()
        flag, path = out.split(" ")
        assert flag == "1" and path.startswith(f"{home}/prof:") and path.endswith(f":{home}/given:/usr/bin:/bin")
        assert "$(" not in A.login_bash("true")[3]
        assert subprocess.run(A.login_bash("exit 7"), env=env).returncode == 7
        kept = subprocess.run(
            A.login_bash('echo "$p|$d|${BLINKVM_RUN_PATH-unset}|${_blinkvm_r-unset}|${_blinkvm_p-unset}|${_blinkvm_d-unset}"'),
            env={**env, "p": "keep1", "d": "keep2"}, capture_output=True, text=True).stdout
        assert kept == "keep1|keep2|unset|unset|unset|unset\n"
        spaced = subprocess.run(
            A.login_bash('echo "$PATH"'),
            env={**env, "PATH": f"{home}/my dir:/usr/bi?:/usr/bin:/bin"},
            capture_output=True, text=True, check=True).stdout.strip()
        assert spaced.endswith(f":{home}/my dir:/usr/bi?:/usr/bin:/bin")
        legacy = A.login_bash("echo old")
        assert A.command_of([legacy[0], legacy[1], legacy[2], A._LEGACY_LOGIN_BASH_KEEP_PATH + "echo old"]) == [
            "/bin/bash", "-l", "-c", "echo old"]
        no_bash = A.login_bash('echo "$0 $PATH"')
        no_bash[2] = no_bash[2].replace("/bin/bash", "/nonexistent/bash")
        out = subprocess.run(no_bash, env=env, capture_output=True, text=True, check=True).stdout.strip()
        assert out == f"/bin/sh {home}/given:/usr/bin:/bin"
    finally:
        shutil.rmtree(home, ignore_errors=True)


def test_a_command_too_large_for_the_wrapper_goes_as_the_string():
    big = "echo " + "x" * (61 * 1024)
    assert A.run_command(big) == big
    assert A.run_command("echo hi", {"BIG": "y" * (61 * 1024)}) == "echo hi"
    assert A.run_command("echo hi") == A.login_bash("echo hi")

    angles = "true #" + ">" * 10875
    assert A.run_command(angles) == angles


def test_a_refused_argv_goes_again_as_the_string(monkeypatch):
    for status, message in ((501, "data plane unavailable: this template runs a shell string only"),
                            (400, "arguments larger than 64 KiB")):
        sent = []

        def handler(req: httpx.Request) -> httpx.Response:
            if req.method == "POST" and req.url.path == "/v1/sandboxes":
                return httpx.Response(201, json=INFO)
            if req.url.path.endswith("/exec"):
                body = json.loads(req.content)
                sent.append(body["cmd"])
                if isinstance(body["cmd"], list):
                    return httpx.Response(status, json={"error": {"code": "not_on_host", "message": message}})
                if body.get("background"):
                    return httpx.Response(200, json={"pid": 9})
                lines = [{"type": "start", "pid": 7}, {"type": "exit", "seq": 0, "exitCode": 0}]
                return httpx.Response(200, text="".join(json.dumps(x) + "\n" for x in lines))
            return httpx.Response(404, json={"error": {"code": "not_found", "message": req.url.path}})

        def client(self):
            return httpx.AsyncClient(base_url=self.conn.api_url, transport=httpx.MockTransport(handler))
        monkeypatch.setattr(A._Http, "client", client)

        async def go():
            sbx = await AsyncSandbox.create(api_key="odr_x", api_url="https://api.example.test")
            # Each command names its user: the default user's one-time read is test_default_user.py's.
            await sbx.commands.run("true", user="user")
            await sbx.commands.run("sleep 1", background=True, user="user")

        asyncio.run(go())
        assert sent == [A.login_bash("true"), "true", A.login_bash("sleep 1"), "sleep 1"]


# The TypeScript SDK's tests pin the same boundary (test/sdk-sandbox-api.test.ts, BOUNDARY_X).
BOUNDARY_X = 60811


def test_switches_to_the_string_at_the_same_byte_count_as_typescript():
    at = "true #" + "x" * BOUNDARY_X
    past = "true #" + "x" * (BOUNDARY_X + 1)
    assert A.run_command(at) == A.login_bash(at)
    assert A.run_command(past) == past


def test_only_a_hosts_own_refusal_counts():
    assert not A.refused_before_run(Exception("arguments larger than 64 KiB"))
    assert A.refused_before_run(A.SandboxError(400, "bad_request", "arguments larger than 64 KiB"))
    assert A.refused_before_run(A.SandboxError(501, "not_on_host", "this template runs a shell string only"))
    assert not A.refused_before_run(A.SandboxError(500, "error", "arguments larger than 64 KiB"))


def test_as_given_sends_the_string_exactly_as_given(monkeypatch):
    sent = []
    bodies = []

    def handler(req: httpx.Request) -> httpx.Response:
        if req.method == "POST" and req.url.path == "/v1/sandboxes":
            return httpx.Response(201, json=INFO)
        if req.url.path.endswith("/exec"):
            body = json.loads(req.content)
            sent.append(body["cmd"])
            bodies.append({k: v for k, v in body.items() if k not in ("callId", "callFirst", "callAgeMs")})
            if body.get("background"):
                return httpx.Response(200, json={"pid": 9})
            lines = [{"type": "start", "pid": 7}, {"type": "exit", "seq": 0, "exitCode": 0}]
            return httpx.Response(200, text="".join(json.dumps(x) + "\n" for x in lines))
        return httpx.Response(404, json={"error": {"code": "not_found", "message": req.url.path}})

    def client(self):
        return httpx.AsyncClient(base_url=self.conn.api_url, transport=httpx.MockTransport(handler))
    monkeypatch.setattr(A._Http, "client", client)

    async def go():
        sbx = await AsyncSandbox.create(api_key="odr_x", api_url="https://api.example.test")
        # Each command names its user: the default user's one-time read is test_default_user.py's.
        await sbx.commands.run("exec bash -l -c 'echo hi'", as_given=True, envs={}, timeout=1.001, user="user")
        await sbx.commands.run("exec bash -l -c 'sleep 1'", as_given=True, background=True, envs={}, timeout=1.001,
                               user="user")
        await sbx.commands.run("echo hi", user="user")

    asyncio.run(go())
    assert sent == ["exec bash -l -c 'echo hi'", "exec bash -l -c 'sleep 1'", A.login_bash("echo hi")]
    # The same bodies TypeScript sends for asGiven with envs {} and timeoutMs 1001.
    assert bodies[0] == {"cmd": "exec bash -l -c 'echo hi'", "env": {}, "user": "user", "timeoutMs": 1001}
    assert bodies[1] == {"cmd": "exec bash -l -c 'sleep 1'", "env": {}, "user": "user", "timeoutMs": 1001,
                         "background": True, "keepStdin": False}


def test_a_background_command_keeps_stdin_open_only_with_stdin_true(monkeypatch):
    """As on E2B: a background command's stdin is /dev/null (a read ends at once) unless stdin=True keeps it open."""
    keeps = []

    def handler(req: httpx.Request) -> httpx.Response:
        if req.method == "POST" and req.url.path == "/v1/sandboxes":
            return httpx.Response(201, json=INFO)
        if req.url.path.endswith("/exec"):
            body = json.loads(req.content)
            keeps.append(body.get("keepStdin", "absent"))
            return httpx.Response(200, json={"pid": 9})
        return httpx.Response(404, json={"error": {"code": "not_found", "message": req.url.path}})

    def client(self):
        return httpx.AsyncClient(base_url=self.conn.api_url, transport=httpx.MockTransport(handler))
    monkeypatch.setattr(A._Http, "client", client)

    async def go():
        sbx = await AsyncSandbox.create(api_key="odr_x", api_url="https://api.example.test")
        await sbx.commands.run("read x", background=True, user="user")
        await sbx.commands.run("read x", background=True, stdin=True, user="user")
        await sbx.commands.run("read x", background=True, as_given=True, user="user")
    asyncio.run(go())
    assert keeps == [False, True, False]
