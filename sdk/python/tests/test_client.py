"""SDK tests against a mock server (httpx.MockTransport): no network, no deployment."""
import json
import time

import httpx
import pytest

from blinkvm import SandboxClient, SandboxError

INFO = {"id": "sbx_abc", "status": "running", "size": "small", "image": "python", "dataPlane": None, "timings": {}}


def client(handler):
    return SandboxClient("https://c.example", "odr_sk_t", transport=httpx.MockTransport(handler), retries=2)


def test_create_exec_and_files_go_through_the_relay():
    seen = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append((req.method, req.url.path, req.headers["authorization"]))
        if req.url.path == "/v1/sandboxes":
            assert json.loads(req.content)["ttlSeconds"] == 60
            return httpx.Response(201, json=INFO)
        if req.url.path.endswith("/exec"):
            # Through the controller exec streams, with a call id so a cut call never starts twice (issue 589).
            body = json.loads(req.content)
            assert body["cmd"] == ["echo", "hi"] and len(body["callId"]) == 32 and req.url.params["stream"] == "1"
            return httpx.Response(200, content=b'{"type":"start","pid":7}\n{"type":"stdout","seq":3,"data":"hi\\n"}\n'
                                               b'{"type":"exit","seq":3,"exitCode":0}\n')
        if req.url.path.endswith("/files") and req.method == "PUT":
            assert req.url.params["path"] == "/a.txt" and req.content == b"x"
            return httpx.Response(200, json={"path": "/a.txt", "size": 1})
        return httpx.Response(404, json={"error": {"code": "not_found", "message": "no"}})

    c = client(handler)
    s = c.create(ttl_seconds=60)
    r = s.exec(["echo", "hi"])
    assert (r.exit_code, r.stdout, r.ok) == (0, "hi\n", True)
    assert s.files.write("/a.txt", "x")["size"] == 1
    assert all(a == "Bearer odr_sk_t" for _, _, a in seen)
    # A create with only a lifetime asks for a host session first; without one (404 here) the relay serves it.
    assert [p for _, p, _ in seen if p != "/v1/sessions"] == ["/v1/sandboxes", "/v1/sandboxes/sbx_abc/exec", "/v1/sandboxes/sbx_abc/files"]


def test_streamed_exec_reports_output_and_exit():
    lines = [{"type": "start", "pid": 3}, {"type": "stdout", "data": "a\n", "seq": 0},
             {"type": "stderr", "base64": "Yg==", "seq": 1}, {"type": "exit", "exitCode": 2, "seq": 2}]

    def handler(req):
        if req.url.path == "/v1/sandboxes/sbx_abc":
            return httpx.Response(200, json=INFO)
        assert req.url.params["stream"] == "1"
        return httpx.Response(200, content="".join(json.dumps(x) + "\n" for x in lines).encode())

    got = []
    r = client(handler).get("sbx_abc").exec("x", on_stdout=got.append)
    assert (r.exit_code, r.stdout, r.stderr, got) == (2, "a\n", "b", ["a\n"])


def test_retries_idempotent_calls_and_raises_api_errors():
    calls = {"n": 0}

    def handler(req):
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(503, json={"error": {"code": "agent_disconnected", "message": "retry"}})
        if req.url.path == "/v1/sandboxes/sbx_abc":
            return httpx.Response(200, json=INFO)
        return httpx.Response(409, json={"error": {"code": "not_running", "message": "sandbox is paused"}})

    c = client(handler)
    s = c.get("sbx_abc")
    assert calls["n"] == 2
    with pytest.raises(SandboxError) as e:
        s.exec("true")
    assert (e.value.status, e.value.code) == (409, "not_running")


def test_uses_the_direct_data_plane_with_its_own_token():
    info = dict(INFO, dataPlane={"url": "http://10.0.0.5:7070/v1/sandboxes/sbx_abc", "token": "dp_tok"})

    def handler(req):
        if req.url.host == "c.example":
            return httpx.Response(200, json=info)
        assert req.url.host == "10.0.0.5" and req.headers["authorization"] == "Bearer dp_tok"
        return httpx.Response(200, json={"exitCode": 0, "stdout": "", "stderr": ""})

    c = SandboxClient("https://c.example", "odr_sk_t", transport=httpx.MockTransport(handler), direct_data_plane="always")
    assert c.get("sbx_abc").exec("true").exit_code == 0


# ------------------------------------------------------------------------------------------- run, push, pull, verbs

import asyncio  # noqa: E402
import hashlib  # noqa: E402
import io  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402
import subprocess  # noqa: E402
import tarfile  # noqa: E402

from blinkvm import AsyncSandboxClient, RunResult  # noqa: E402
from blinkvm._client import RunTimings, RunUsage, run_summary  # noqa: E402

USAGE = {"seconds": 3, "costUsd": 0.00003}


def _stream(code, out="ok\n"):
    lines = [{"type": "start", "pid": 1}, {"type": "stdout", "data": out, "seq": 0}, {"type": "exit", "exitCode": code, "seq": 1}]
    return httpx.Response(200, content="".join(json.dumps(x) + "\n" for x in lines).encode())


def _routes(routes, seen):
    def handler(req):
        seen.append(req)
        for (method, suffix), fn in routes.items():
            if req.method == method and req.url.path.endswith(suffix):
                return fn(req)
        return httpx.Response(404, json={"error": {"code": "not_found", "message": f"{req.method} {req.url.path}"}})

    return handler


def test_run_creates_pushes_streams_deletes_and_reports_usage(tmp_path):
    (tmp_path / "main.py").write_text("print(1)\n")
    seen = []
    c = client(_routes({
        ("POST", "/v1/sandboxes"): lambda r: httpx.Response(201, json=INFO),
        ("PUT", "/files/archive"): lambda r: httpx.Response(200, json={"path": "/work", "files": 1}),
        ("POST", "/exec"): lambda r: _stream(0),
        ("DELETE", "/sbx_abc"): lambda r: httpx.Response(200, json=dict(INFO, status="deleted", usage=USAGE)),
    }, seen))
    got = []
    r = c.run("python3 main.py", push=str(tmp_path), size="small", on_stdout=got.append)
    assert [f"{q.method} {q.url.path}" for q in seen] == [
        "POST /v1/sandboxes", "PUT /v1/sandboxes/sbx_abc/files/archive", "POST /v1/sandboxes/sbx_abc/exec",
        "DELETE /v1/sandboxes/sbx_abc"]
    assert json.loads(seen[0].content)["size"] == "small"
    assert seen[1].url.params["path"] == "/work"
    assert json.loads(seen[2].content)["cwd"] == "/work" and seen[2].url.params["stream"] == "1"
    assert isinstance(r, RunResult) and (r.exit_code, r.stdout, r.outcome, r.sandbox_id, r.size) == (0, "ok\n", "deleted", "sbx_abc", "small")
    assert (r.usage.seconds, r.usage.cost_usd, got) == (3, 0.00003, ["ok\n"])
    assert re.match(r"^exit 0 · \d+\.\ds \(start \d+\.\ds, sync \d+\.\ds, run \d+\.\ds\) · small · \$0\.00003 · sbx_abc deleted$", r.summary)


def test_run_keep_on_fail_extends_the_lifetime_and_timeout_is_seconds():
    seen = []
    c = client(_routes({
        ("POST", "/v1/sandboxes"): lambda r: httpx.Response(201, json=INFO),
        ("POST", "/exec"): lambda r: _stream(1),
        ("POST", "/timeout"): lambda r: httpx.Response(200, json=dict(INFO, usage=USAGE)),
    }, seen))
    r = c.run("make test", keep_on_fail=1800, timeout=30)
    assert (r.exit_code, r.outcome) == (1, "kept") and r.summary.endswith("sbx_abc kept") and "sync" not in r.summary
    seen = [q for q in seen if q.url.path != "/v1/sessions"]
    assert json.loads(seen[0].content)["ttlSeconds"] == 630
    assert json.loads(seen[1].content)["timeoutMs"] == 30000 and "cwd" not in json.loads(seen[1].content)
    assert json.loads(seen[-1].content) == {"ttlSeconds": 1800}
    assert not any(q.method == "DELETE" for q in seen)


def test_run_cleans_up_when_a_call_fails():
    seen = []
    c = client(_routes({
        ("POST", "/v1/sandboxes"): lambda r: httpx.Response(201, json=INFO),
        ("POST", "/exec"): lambda r: httpx.Response(500, json={"error": {"code": "internal", "message": "boom"}}),
        ("DELETE", "/sbx_abc"): lambda r: httpx.Response(200, json=dict(INFO, status="deleted")),
    }, seen))
    with pytest.raises(SandboxError) as e:
        c.run("true")
    assert e.value.code == "internal" and e.value.retryable is True
    assert seen[-1].method == "DELETE"


def test_run_warm_resumes_the_newest_paused_sandbox_or_creates_a_labelled_one(tmp_path):
    key = hashlib.sha256(os.path.abspath(str(tmp_path)).encode()).hexdigest()[:12]
    seen = []
    paused = [dict(INFO, id="sbx_old", status="paused", createdAt="2026-12-01"), dict(INFO, id="sbx_new", status="paused", createdAt="2026-12-05")]
    c = client(_routes({
        ("GET", "/v1/sandboxes"): lambda r: httpx.Response(200, json={"sandboxes": paused}),
        ("POST", "/sbx_new/resume"): lambda r: httpx.Response(200, json=dict(INFO, id="sbx_new")),
        ("PUT", "/files/archive"): lambda r: httpx.Response(200, json={"path": "/work"}),
        ("POST", "/exec"): lambda r: _stream(0),
        ("POST", "/pause"): lambda r: httpx.Response(200, json=dict(INFO, id="sbx_new", status="paused", usage=USAGE)),
    }, seen))
    r = c.run("npm test", push=str(tmp_path), warm=True)
    assert seen[0].url.params.get_list("label") == [f"run:{key}"] and seen[0].url.params["status"] == "paused"
    assert (r.sandbox_id, r.outcome) == ("sbx_new", "paused")
    assert not any(q.method == "POST" and q.url.path == "/v1/sandboxes" for q in seen)

    seen.clear()
    c = client(_routes({
        ("GET", "/v1/sandboxes"): lambda r: httpx.Response(200, json={"sandboxes": [dict(INFO, status="paused")]}),
        ("POST", "/resume"): lambda r: httpx.Response(409, json={"error": {"code": "conflict", "message": "no"}}),
        ("POST", "/v1/sandboxes"): lambda r: httpx.Response(201, json=INFO),
        ("PUT", "/files/archive"): lambda r: httpx.Response(200, json={"path": "/work"}),
        ("POST", "/exec"): lambda r: _stream(0),
        ("POST", "/pause"): lambda r: httpx.Response(200, json=dict(INFO, status="paused", usage=USAGE)),
    }, seen))
    assert c.run("npm test", push=str(tmp_path), warm=True).outcome == "paused"
    created = next(q for q in seen if q.method == "POST" and q.url.path == "/v1/sandboxes")
    assert json.loads(created.content)["labels"] == {"run": key}


def test_summary_line_format():
    r = RunResult(0, "", "", "sbx_abc", "small", "deleted", RunTimings(1400, 300, 10600, 12400), RunUsage(12, 0.00003))
    assert run_summary(r) == "exit 0 · 12.4s (start 1.4s, sync 0.3s, run 10.6s) · small · $0.00003 · sbx_abc deleted"
    r = RunResult(2, "", "", "sbx_abc", "small", "kept", RunTimings(900, 0, 100, 1000), RunUsage(1, 0.0123))
    assert run_summary(r) == "exit 2 · 1.0s (start 0.9s, run 0.1s) · small · $0.0123 · sbx_abc kept"


def _capture():
    box = {}

    def handler(req):
        if req.method == "GET" and req.url.path == "/v1/sandboxes/sbx_abc":
            return httpx.Response(200, json=INFO)
        assert req.method == "PUT" and req.url.path.endswith("/files/archive")
        box["tgz"], box["path"] = req.content, req.url.params["path"]
        return httpx.Response(200, json={"path": req.url.params["path"]})

    return client(handler).get("sbx_abc"), box


def _names(tgz):
    with tarfile.open(fileobj=io.BytesIO(tgz), mode="r:gz") as t:
        return sorted(m.name for m in t.getmembers())


def test_push_round_trips_through_the_system_tar(tmp_path):
    src = tmp_path / "src"
    (src / "bin").mkdir(parents=True)
    (src / "bin" / "run.sh").write_text("#!/bin/sh\n")
    os.chmod(src / "bin" / "run.sh", 0o755)
    (src / "a.txt").write_text("hello")
    os.symlink("a.txt", src / "link")
    sb, box = _capture()
    r = sb.push(str(src), to="/app")
    assert (r["path"], r["files"], box["path"]) == ("/app", 3, "/app")
    out = tmp_path / "out"
    out.mkdir()
    (tmp_path / "a.tgz").write_bytes(box["tgz"])
    subprocess.run(["tar", "-xzf", str(tmp_path / "a.tgz"), "-C", str(out)], check=True)
    assert (out / "a.txt").read_text() == "hello" and os.readlink(out / "link") == "a.txt"
    assert os.stat(out / "bin" / "run.sh").st_mode & 0o777 == 0o755


def test_push_is_git_aware_and_skips_git_and_node_modules_elsewhere(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    (repo / ".gitignore").write_text("ignored.txt\nnode_modules/\n")
    for f in ("tracked.txt", "untracked.txt", "ignored.txt"):
        (repo / f).write_text(f)
    (repo / "node_modules").mkdir()
    (repo / "node_modules" / "x.js").write_text("x")
    subprocess.run(["git", "-C", str(repo), "add", "tracked.txt", ".gitignore"], check=True)
    sb, box = _capture()
    sb.push(str(repo))
    assert _names(box["tgz"]) == [".gitignore", "tracked.txt", "untracked.txt"] and box["path"] == "/work"

    plain = tmp_path / "plain"
    (plain / "node_modules" / "p").mkdir(parents=True)
    (plain / ".git").mkdir()
    (plain / ".git" / "HEAD").write_text("x")
    (plain / "node_modules" / "p" / "i.js").write_text("x")
    (plain / "src").mkdir()
    (plain / "src" / "a.py").write_text("a")
    sb.push(str(plain))
    assert _names(box["tgz"]) == ["src/a.py"]


def test_pull_extracts_and_refuses_entries_outside_the_folder(tmp_path):
    src = tmp_path / "out"
    (src / "sub").mkdir(parents=True)
    (src / "sub" / "r.txt").write_text("result")
    subprocess.run(["tar", "-czf", str(tmp_path / "o.tgz"), "-C", str(src), "."], check=True,
                   env={**os.environ, "COPYFILE_DISABLE": "1"})
    body = {"b": (tmp_path / "o.tgz").read_bytes()}

    def handler(req):
        if req.url.path == "/v1/sandboxes/sbx_abc":
            return httpx.Response(200, json=INFO)
        return httpx.Response(200, content=body["b"])

    sb = client(handler).get("sbx_abc")
    r = sb.pull("/work/out", str(tmp_path / "pulled"))
    assert r["files"] == 1 and (tmp_path / "pulled" / "sub" / "r.txt").read_text() == "result"
    for bad in ("../evil.txt", "/etc/evil.txt", "a/../../evil.txt"):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as t:
            ti = tarfile.TarInfo(bad)
            ti.size = 1
            t.addfile(ti, io.BytesIO(b"x"))
        body["b"] = buf.getvalue()
        with pytest.raises(ValueError, match="refusing to extract"):
            sb.pull("/work", str(tmp_path / "p"))
        assert not (tmp_path / "evil.txt").exists()


def test_preview_snapshot_snapshots_and_errors_with_fix():
    snap = {"name": "base", "sandboxId": "sbx_abc", "image": "python", "size": "small", "bytes": 9, "createdAt": "x"}
    seen = []
    c = client(_routes({
        ("POST", "/v1/sandboxes"): lambda r: httpx.Response(201, json=INFO),
        ("POST", "/preview-urls"): lambda r: httpx.Response(201, json={"url": "https://p.example/x"}),
        ("POST", "/sbx_abc/snapshot"): lambda r: httpx.Response(201, json=snap),
        ("GET", "/v1/snapshots"): lambda r: httpx.Response(200, json={"snapshots": [snap]}),
        ("DELETE", "/v1/snapshots/base"): lambda r: httpx.Response(200, json={"deleted": True}),
        ("POST", "/pause"): lambda r: httpx.Response(409, json={"error": {
            "code": "conflict", "message": "sandbox is paused", "fix": "POST /v1/sandboxes/sbx_abc/resume first."}}),
    }, seen))
    s = c.create(snapshot="base")
    assert json.loads(seen[0].content) == {"snapshot": "base"}
    assert s.preview(3000, ttl_seconds=60) == "https://p.example/x" == s.preview_url(3000)
    assert json.loads(seen[1].content) == {"port": 3000, "ttlSeconds": 60}
    assert s.snapshot("base")["name"] == "base" and json.loads(seen[3].content) == {"name": "base"}
    assert c.list_snapshots() == [snap]
    c.delete_snapshot("base")
    with pytest.raises(SandboxError) as e:
        s.pause()
    assert (e.value.fix, e.value.retryable) == ("POST /v1/sandboxes/sbx_abc/resume first.", False)
    assert str(e.value).endswith("Fix: POST /v1/sandboxes/sbx_abc/resume first.")


def test_async_run_and_verbs(tmp_path):
    (tmp_path / "a.txt").write_text("a")
    seen = []
    handler = _routes({
        ("POST", "/v1/sandboxes"): lambda r: httpx.Response(201, json=INFO),
        ("PUT", "/files/archive"): lambda r: httpx.Response(200, json={"path": "/work"}),
        ("POST", "/exec"): lambda r: _stream(0),
        ("POST", "/preview-urls"): lambda r: httpx.Response(201, json={"url": "u"}),
        ("POST", "/sbx_abc/snapshot"): lambda r: httpx.Response(201, json={"name": "base"}),
        ("DELETE", "/sbx_abc"): lambda r: httpx.Response(200, json=dict(INFO, status="deleted", usage=USAGE)),
    }, seen)

    async def go():
        c = AsyncSandboxClient("https://c.example", "t", retries=0)
        c._http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        r = await c.run("ls", push=str(tmp_path))
        s = await c.create()
        assert await s.preview(80) == "u" and (await s.snapshot("base"))["name"] == "base"
        assert (await s.push(str(tmp_path)))["files"] == 1
        await c.aclose()
        return r

    r = asyncio.run(go())
    assert (r.exit_code, r.outcome, r.usage.cost_usd) == (0, "deleted", 0.00003)
    # A plain create asks for a host session first; without one (404 here) the relay serves it.
    assert [q.url.path for q in seen if q.url.path != "/v1/sessions"][:4] == ["/v1/sandboxes", "/v1/sandboxes/sbx_abc/files/archive",
                                              "/v1/sandboxes/sbx_abc/exec", "/v1/sandboxes/sbx_abc"]


def test_format_cost() -> None:
    from blinkvm._client import format_cost

    assert [format_cost(x) for x in (0.0123456, 0.0000349, 0.0000042, 0.00003, 0)] == ["0.0123", "0.000035", "0.0000042", "0.00003", "0"]


def test_credentials_order(tmp_path, monkeypatch) -> None:
    import json as _json
    import sys as _sys

    from blinkvm import _client

    for k in ("BLINK_SANDBOX_URL", "BLINK_SANDBOX_API_KEY", "SANDBOX_API_URL", "SANDBOX_API_KEY"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / ".config"))
    monkeypatch.setenv("APPDATA", str(tmp_path / "AppData"))
    base = {"darwin": tmp_path / "Library" / "Application Support", "win32": tmp_path / "AppData"}.get(_sys.platform, tmp_path / ".config")
    (base / _client.CLI_CONFIG_DIR).mkdir(parents=True)
    (base / _client.CLI_CONFIG_DIR / "config.json").write_text(_json.dumps({"url": "https://saved.test/", "token": "t"}))
    assert _client._Config(None, None, "never", 0, 5).base_url == "https://saved.test"
    monkeypatch.setenv("SANDBOX_API_URL", "https://old.test")
    assert _client._Config(None, None, "never", 0, 5).base_url == "https://old.test"
    monkeypatch.setenv("BLINK_SANDBOX_URL", "https://new.test")
    assert _client._Config(None, None, "never", 0, 5).base_url == "https://new.test"


# ------------------------------------------------------------------------------------------- create on a host

HOST = "https://10.0.1.5:7443"
CA = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
GRANT = {
    "session": "ses_1",
    "token": "v1.claims.sig",
    "expiresAt": "2099-01-01T00:05:00Z",
    "renewAfter": "2099-01-01T00:03:00Z",
    "ca": CA,
    "cells": [{"id": "c1", "hosts": [{"url": "https://10.0.9.9:7443"}, {"url": HOST}]}],
}


def pin(c):
    """The host path as a client that pins the grant's CA sees it: host calls go to the same mock transport."""
    cls = httpx.AsyncClient if isinstance(c._http, httpx.AsyncClient) else httpx.Client
    c._pinned_host_http = lambda ca: cls(transport=c._transport)
    return c


def host_handler(seen, host, grant=lambda: httpx.Response(201, json=GRANT)):
    def handler(req: httpx.Request) -> httpx.Response:
        seen.append((req.method, str(req.url.copy_with(query=None)), req.headers["authorization"]))
        origin = f"{req.url.scheme}://{req.url.netloc.decode()}"
        if origin == "https://c.example":
            if req.url.path == "/v1/sessions":
                return grant()
            if req.url.path.startswith("/v1/sessions/"):
                return httpx.Response(200, json={"session": "ses_1"})
            if req.url.path == "/v1/sandboxes":
                return httpx.Response(201, json=INFO)
            return httpx.Response(404, json={})
        if origin == "https://10.0.9.9:7443":
            raise httpx.ConnectTimeout("timeout", request=req)
        return host(req)

    return handler


def fake_host(req: httpx.Request) -> httpx.Response:
    if req.url.path == "/v1/sandboxes" and req.method == "GET":
        return httpx.Response(200, json={"sandboxes": []})
    if req.url.path == "/v1/sandboxes":
        return httpx.Response(201, json={"id": "vm_1", "size": "small-x64", "readyMs": 0.5, "serverMs": 0.6})
    if req.url.path.endswith("/exec"):
        # The relay's exec body and answer: an argument list stays a list.
        assert json.loads(req.content)["cmd"] == ["echo", "a b"]
        return httpx.Response(200, json={"pid": 7, "exitCode": 0, "stdout": "a b\n", "stderr": "", "durationMs": 1})
    if req.url.path.endswith("/files") and req.method == "PUT":
        return httpx.Response(200, json={"path": "/a", "size": 1})
    if req.method == "DELETE":
        return httpx.Response(204)
    return httpx.Response(200, json={"serverMs": 1})


def test_template_sandbox_runs_on_the_first_host_that_answers():
    seen = []
    c = SandboxClient("https://c.example", "odr_sk_t", transport=httpx.MockTransport(host_handler(seen, fake_host)), retries=0)
    pin(c)
    s = c.create(template="python")
    assert (s.path, s.id) == ("host", "vm_1")
    assert s.info.size == ""
    assert s.exec(["echo", "a b"]).stdout == "a b\n"
    # Files go to the host too, in the relay's shapes.
    s.files.write("/a", "x")
    assert s.pause().status == "paused" and s.resume().status == "running"
    s.delete()
    on_host = [(m, u.split("?")[0].removeprefix(HOST)) for m, u, a in seen if u.startswith(HOST)]
    assert on_host == [("GET", "/v1/sandboxes"), ("POST", "/v1/sandboxes"), ("POST", "/v1/sandboxes/vm_1/exec"),
                       ("PUT", "/v1/sandboxes/vm_1/files"), ("POST", "/v1/sandboxes/vm_1/pause"),
                       ("POST", "/v1/sandboxes/vm_1/resume"), ("DELETE", "/v1/sandboxes/vm_1")]
    assert all(a == "Bearer v1.claims.sig" for _, u, a in seen if u.startswith(HOST))
    assert [u for _, u, _ in seen if u.startswith("https://c.example")] == ["https://c.example/v1/sessions"]
    c.end_session()
    assert seen[-1][:2] == ("DELETE", "https://c.example/v1/sessions/ses_1")
    c.close()


def test_host_create_gets_an_hour_by_default_and_unserved_calls_fail_before_sending():
    seen, bodies = [], []

    def host(req: httpx.Request) -> httpx.Response:
        if req.method == "GET":
            return httpx.Response(200, json={"sandboxes": []})
        bodies.append(json.loads(req.content))
        return httpx.Response(201, json={"id": "vm_1", "readyMs": 0.5, "serverMs": 0.6})

    c = SandboxClient("https://c.example", "odr_sk_t", transport=httpx.MockTransport(host_handler(seen, host)), retries=0)
    pin(c)
    s = c.create(template="python")
    c.create(template="python", ttl_seconds=120)
    assert bodies == [{"template": "python", "ttlSeconds": 3600}, {"template": "python", "ttlSeconds": 120}]
    before = len(seen)
    with pytest.raises(SandboxError) as e:
        s.snapshot("base")
    assert e.value.code == "not_on_host"
    assert len(seen) == before
    # Logs and previews are the controller's to answer for a host sandbox (issue 379): they are sent.
    for call in (lambda: s.preview(3000), s.logs):
        try:
            call()
        except SandboxError:
            pass
    assert len(seen) > before
    c.close()


FORK_SIZES = [
    ({"size": "small-x64"}, "small-x64"),
    ({}, "python"),
    ({"size": ""}, "python"),
    ({"size": None}, "python"),
    ({"size": 42}, "python"),
]


@pytest.mark.parametrize("answer, expected_size", FORK_SIZES)
def test_controller_fork_size_sync_and_async(answer, expected_size):
    def handler(req):
        if req.url.path.endswith("/fork"):
            return httpx.Response(201, json={"id": "child", "status": "running", "image": "template:python", **answer})
        return httpx.Response(200, json=INFO)

    c = client(handler)
    assert c.get("sbx_abc").fork().info.size == expected_size
    c.close()

    async def run():
        ac = AsyncSandboxClient("https://c.example", "odr_sk_t", transport=httpx.MockTransport(handler))
        parent = await ac.get("sbx_abc")
        assert (await parent.fork()).info.size == expected_size
        await ac.aclose()

    asyncio.run(run())


@pytest.mark.parametrize("answer, expected_size", FORK_SIZES)
def test_direct_host_fork_sync_and_async(answer, expected_size):
    seen: list = []
    fork_bodies: list = []

    def host(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/v1/sandboxes" and req.method == "GET":
            return httpx.Response(200, json={"sandboxes": []})
        if req.url.path == "/v1/sandboxes" and req.method == "POST":
            return httpx.Response(201, json={"id": "h1-parent01", "readyMs": 0.5, "serverMs": 0.6})
        if req.url.path == "/v1/sandboxes/h1-parent01/fork" and req.method == "POST":
            fork_bodies.append(json.loads(req.content))
            return httpx.Response(201, json={
                **answer,
                "id": "h1-child002",
                "template": "python",
                "from": "fork",
                "forkedFrom": "h1-parent01",
                "readyMs": 1.2,
                "serverMs": 0.9,
            })
        if req.url.path == "/v1/sandboxes/h1-child002/exec" and req.method == "POST":
            return httpx.Response(200, json={"pid": 7, "exitCode": 0, "stdout": "child-ok\n", "stderr": "", "durationMs": 1})
        return httpx.Response(200, json={})

    c = SandboxClient("https://c.example", "odr_sk_t", transport=httpx.MockTransport(host_handler(seen, host)), retries=0)
    pin(c)
    parent = c.create(template="python")
    assert parent.path == "host"
    default_child = parent.fork()
    assert default_child.path == "host"
    assert default_child.info.size == expected_size
    assert default_child.info.forked_from == "h1-parent01"
    child = parent.fork(ttl_seconds=300, idle_seconds=120, env={"ROLE": "worker"})
    assert child.path == "host"
    assert child.id == "h1-child002"
    assert child.info.forked_from == "h1-parent01"
    assert child.info.image == "template:python"
    assert child.exec("echo hi").stdout == "child-ok\n"
    assert fork_bodies == [
        {"ttlSeconds": 3600},
        {"ttlSeconds": 300, "idleSeconds": 120, "env": {"ROLE": "worker"}},
    ]
    c.close()

    async def run_async():
        async_seen: list = []
        ac = AsyncSandboxClient(
            "https://c.example",
            "odr_sk_t",
            transport=httpx.MockTransport(host_handler(async_seen, host)),
            retries=0,
        )
        pin(ac)
        ap = await ac.create(template="python")
        assert ap.path == "host"
        adefault = await ap.fork()
        assert adefault.path == "host"
        assert adefault.info.size == expected_size
        achild = await ap.fork(ttl_seconds=120, idle_seconds=60, env={"ASYNC": "1"})
        assert achild.path == "host"
        assert achild.id == "h1-child002"
        assert achild.info.forked_from == "h1-parent01"
        assert (await achild.exec("echo hi")).stdout == "child-ok\n"
        await ac.aclose()

    asyncio.run(run_async())
    assert fork_bodies[-2:] == [
        {"ttlSeconds": 3600},
        {"ttlSeconds": 120, "idleSeconds": 60, "env": {"ASYNC": "1"}},
    ]


def test_relay_serves_create_without_hosts_and_for_other_options():
    seen = []
    no_hosts = lambda: httpx.Response(501, json={"error": {"code": "not_configured", "message": "no hosts"}})  # noqa: E731
    c = SandboxClient("https://c.example", "odr_sk_t", transport=httpx.MockTransport(host_handler(seen, fake_host, no_hosts)), retries=0)
    pin(c)
    assert c.create(template="python").path == "relay"
    assert c.create(template="python").path == "relay"
    assert c.create(template="python", env={"A": "1"}).path == "relay"
    assert [u.removeprefix("https://c.example") for _, u, _ in seen] == ["/v1/sessions", "/v1/sandboxes", "/v1/sandboxes", "/v1/sandboxes"]


@pytest.mark.parametrize("status", [501, 404])
def test_a_501_or_404_turns_hosts_off_for_the_client_life(status, monkeypatch):
    import blinkvm._client as mod

    seen = []
    off = lambda: httpx.Response(status, json={"error": {"code": "not_configured", "message": "no hosts"}})  # noqa: E731
    transport = httpx.MockTransport(host_handler(seen, fake_host, off))
    c = SandboxClient("https://c.example", "odr_sk_t", transport=transport, retries=0)
    pin(c)
    t0 = time.time()
    monkeypatch.setattr(mod.time, "time", lambda: t0)
    assert c.create(template="python").path == "relay"
    for i in range(1, 11):
        monkeypatch.setattr(mod.time, "time", lambda i=i: t0 + i * 3600)
        assert c.create(template="python").path == "relay"
    sessions = lambda: sum(1 for _, u, _ in seen if u.endswith("/v1/sessions"))  # noqa: E731
    assert sessions() == 1
    # A new client asks again.
    c2 = SandboxClient("https://c.example", "odr_sk_t", transport=transport, retries=0)
    pin(c2)
    c2.create(template="python")
    assert sessions() == 2
    c.close()
    c2.close()


@pytest.mark.parametrize("status", [501, 404])
def test_async_a_501_or_404_turns_hosts_off_for_the_client_life(status, monkeypatch):
    import blinkvm._client as mod

    seen = []
    off = lambda: httpx.Response(status, json={"error": {"code": "not_configured", "message": "no hosts"}})  # noqa: E731
    t0 = time.time()

    async def go():
        c = AsyncSandboxClient("https://c.example", "odr_sk_t", transport=httpx.MockTransport(host_handler(seen, fake_host, off)), retries=0)
        pin(c)
        monkeypatch.setattr(mod.time, "time", lambda: t0)
        assert (await c.create(template="python")).path == "relay"
        for i in range(1, 11):
            monkeypatch.setattr(mod.time, "time", lambda i=i: t0 + i * 3600)
            assert (await c.create(template="python")).path == "relay"
        await c.aclose()

    asyncio.run(go())
    assert sum(1 for _, u, _ in seen if u.endswith("/v1/sessions")) == 1


def test_a_503_from_sessions_backs_off_then_asks_again(monkeypatch):
    import blinkvm._client as mod

    seen = []
    busy = lambda: httpx.Response(503, json={"error": {"code": "unavailable", "message": "busy"}})  # noqa: E731
    c = SandboxClient("https://c.example", "odr_sk_t", transport=httpx.MockTransport(host_handler(seen, fake_host, busy)), retries=0)
    pin(c)
    sessions = lambda: sum(1 for _, u, _ in seen if u.endswith("/v1/sessions"))  # noqa: E731
    t0 = time.time()
    monkeypatch.setattr(mod.time, "time", lambda: t0)
    c.create(template="python")
    monkeypatch.setattr(mod.time, "time", lambda: t0 + 59)
    c.create(template="python")
    assert sessions() == 1
    monkeypatch.setattr(mod.time, "time", lambda: t0 + 61)
    c.create(template="python")
    assert sessions() == 2
    c.close()


def test_a_full_host_falls_back_to_the_relay():
    seen = []
    full = lambda req: httpx.Response(200, json={"sandboxes": []}) if req.method == "GET" else httpx.Response(503, json={"error": "full"})  # noqa: E731
    c = SandboxClient("https://c.example", "odr_sk_t", transport=httpx.MockTransport(host_handler(seen, full)), retries=0)
    pin(c)
    assert c.create(template="python").path == "relay"
    c.close()


def test_a_401_renews_the_token_for_the_same_session():
    seen, grants = [], []

    def grant():
        grants.append(1)
        return httpx.Response(201, json=dict(GRANT, token="v1.claims.sig" if len(grants) == 1 else "v1.renewed.sig"))

    def host(req):
        if req.url.path == "/v1/sandboxes":
            return fake_host(req)
        ok = req.headers["authorization"] == "Bearer v1.renewed.sig"
        return (httpx.Response(200, json={"pid": 1, "exitCode": 0, "stdout": "", "stderr": "", "durationMs": 1}) if ok
                else httpx.Response(401, json={"error": {"code": "unauthorized", "message": "expired"}}))

    bodies = []
    def handler(req):
        if req.url.path == "/v1/sessions":
            bodies.append(json.loads(req.content))
        return host_handler(seen, host, grant)(req)

    c = SandboxClient("https://c.example", "odr_sk_t", transport=httpx.MockTransport(handler), retries=0)
    pin(c)
    s = c.create(template="python")
    assert s.exec("true").exit_code == 0
    assert bodies == [{}, {"session": "ses_1"}]
    c.close()


def test_async_client_creates_on_a_host():
    import asyncio

    from blinkvm import AsyncSandboxClient

    async def run():
        seen = []
        c = AsyncSandboxClient("https://c.example", "odr_sk_t", transport=httpx.MockTransport(host_handler(seen, fake_host)), retries=0)
        pin(c)
        s = await c.create(template="python")
        assert s.path == "host"
        assert (await s.exec(["echo", "a b"])).stdout == "a b\n"
        await s.delete()
        await c.aclose()

    asyncio.run(run())


# Issue 483: a grant whose hosts the controller carries to gives a linked host 50 ms to connect.
FAR = "https://10.0.9.9:7443"


def link_handler(seen, connect, hosts, probes=None):
    """``connect``: how long each reachable host takes to accept a connection; any other host never answers. The mock
    keeps the probe's connect timeout, as httpx does on a real socket."""
    grant = dict(GRANT, cells=[{"id": "c1", "hosts": [dict(h, templates=["default", "python"]) for h in hosts]}])

    def handler(req: httpx.Request) -> httpx.Response:
        origin = f"{req.url.scheme}://{req.url.netloc.decode()}"
        seen.append((req.method, f"{origin}{req.url.path}"))
        if origin == "https://c.example":
            if req.url.path == "/v1/sessions":
                return httpx.Response(201, json=grant)
            if req.url.path.endswith("/snapshot"):
                return httpx.Response(201, json={"name": "base", "sandboxId": "sbx_carried", "kind": "microvm"})
            return httpx.Response(201, json=dict(INFO, id="sbx_carried", backend="microvm", path="host-via-controller"))
        limit = (req.extensions.get("timeout") or {}).get("connect")
        if req.method == "GET" and probes is not None:
            probes.append((origin, limit))
        delay = connect.get(origin)
        if delay is None or (limit is not None and delay > limit):
            raise httpx.ConnectTimeout("timeout", request=req)
        time.sleep(delay)
        if req.method == "GET":
            return httpx.Response(200, json={"sandboxes": []})
        return httpx.Response(201, json={"id": "vm_1", "readyMs": 1, "serverMs": 1})

    return handler


def wait_for(cond, seconds=2.0):
    end = time.time() + seconds
    while not cond() and time.time() < end:
        time.sleep(0.005)


LINKED = [{"url": HOST, "link": True}, {"url": FAR, "link": True}]


def link_client(seen, connect, hosts, probes=None, **kw):
    return pin(SandboxClient("https://c.example", "k", retries=0,
                             transport=httpx.MockTransport(link_handler(seen, connect, hosts, probes)), **kw))


def test_a_carried_grant_inside_the_network_creates_directly_first_time():
    seen, probes = [], []
    c = link_client(seen, {HOST: 0.001}, LINKED, probes)
    assert c.create().path == "host"
    assert sorted(probes) == [(HOST, 0.05), (FAR, 0.05)]
    assert [u for _, u in seen if u.startswith("https://c.example")] == ["https://c.example/v1/sessions"]
    c.close()


def test_a_carried_grant_without_a_connection_in_50_ms_is_carried_and_later_creates_do_not_wait():
    seen, probes = [], []
    c = link_client(seen, {}, LINKED, probes)
    assert c.create().path == "host-via-controller"
    # The background probe follows with the whole budget, on the same grant; no host answers.
    wait_for(lambda: len(probes) == 4 and not c._probing)
    assert sorted(probes[2:]) == [(HOST, 0.3), (FAR, 0.3)]
    assert len([u for _, u in seen if u.endswith("/v1/sessions")]) == 1
    assert c.create().path == "host-via-controller"
    assert len(probes) == 4
    c.close()


def test_a_carried_host_sandboxs_snapshot_is_saved_through_the_controller():
    seen = []
    c = link_client(seen, {}, LINKED)
    s = c.create()
    assert s.path == "host-via-controller"
    assert s.snapshot("base")["kind"] == "microvm"
    assert ("POST", f"https://c.example/v1/sandboxes/{s.id}/snapshot") in seen
    c.close()


@pytest.mark.parametrize("carried", [True, False])
def test_a_reattached_host_sandbox_is_snapshotted_through_the_controller_only_when_it_carries_it(carried):
    posts = []

    def handler(req: httpx.Request) -> httpx.Response:
        if req.method == "GET" and req.url.path == "/v1/sandboxes/vm_1":
            extra = {"path": "host-via-controller"} if carried else {}
            return httpx.Response(200, json=dict(INFO, id="vm_1", backend="microvm", **extra))
        if req.method == "POST" and req.url.path == "/v1/sandboxes/vm_1/snapshot":
            posts.append((req.headers.get("authorization"), json.loads(req.content)))
            return httpx.Response(201, json={"name": "base", "kind": "microvm"})
        return httpx.Response(404, json={})

    c = SandboxClient("https://c.example", "k", transport=httpx.MockTransport(handler), retries=0)
    s = c.get("vm_1")
    if carried:
        assert s.snapshot("base")["name"] == "base"
        assert posts == [("Bearer k", {"name": "base"})]
    else:
        with pytest.raises(SandboxError) as e:
            s.snapshot("base")
        assert e.value.code == "not_via_controller" and posts == []

    async def go():
        ac = AsyncSandboxClient("https://c.example", "k", retries=0)
        ac._http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        a = await ac.get("vm_1")
        if carried:
            assert (await a.snapshot("base"))["name"] == "base"
        else:
            with pytest.raises(SandboxError) as ae:
                await a.snapshot("base")
            assert ae.value.code == "not_via_controller"
        await ac._http.aclose()

    asyncio.run(go())
    c.close()


def test_a_host_connecting_after_the_budget_leaves_the_carried_sandbox_carried_and_takes_the_next_create():
    seen = []
    c = link_client(seen, {HOST: 0.08}, LINKED)
    first = c.create()
    assert first.path == "host-via-controller"
    wait_for(lambda: c._host is not None and not c._probing)
    nxt = c.create(template="python")
    assert nxt.path == "host" and seen[-1] == ("POST", f"{HOST}/v1/sandboxes")
    assert first.path == "host-via-controller"
    c.close()


@pytest.mark.parametrize("hosts", [[{"url": HOST}], [{"url": HOST}, {"url": FAR, "link": True}]])
def test_a_grant_without_the_link_keeps_the_300_ms_budget(hosts):
    seen, probes = [], []
    c = link_client(seen, {HOST: 0.08}, hosts, probes)
    assert c.create().path == "host"
    assert dict(probes)[HOST] == 0.3
    if len(hosts) == 2:
        assert dict(probes)[FAR] == 0.05
    c.close()


def test_always_keeps_the_whole_budget_with_a_carried_grant():
    seen, probes = [], []
    c = link_client(seen, {HOST: 0.08}, [{"url": HOST, "link": True}], probes, direct_data_plane="always")
    assert c.create().path == "host"
    assert probes == [(HOST, 0.3)]
    c.close()


def test_async_a_carried_grant_gets_the_short_budget_then_the_background_probe():
    import asyncio

    from blinkvm import AsyncSandboxClient

    async def run():
        # Inside the network: the first create goes direct.
        seen = []
        c = pin(AsyncSandboxClient("https://c.example", "k", retries=0,
                                   transport=httpx.MockTransport(link_handler(seen, {HOST: 0.001}, LINKED))))
        assert (await c.create()).path == "host"
        await c.aclose()
        # Slow to connect: carried first, and the background probe finds the host for the next create.
        seen, probes = [], []
        c = pin(AsyncSandboxClient("https://c.example", "k", retries=0,
                                   transport=httpx.MockTransport(link_handler(seen, {HOST: 0.08}, LINKED, probes))))
        first = await c.create()
        assert first.path == "host-via-controller"
        await c._probe_task
        assert sorted(probes[2:]) == [(HOST, 0.3), (FAR, 0.3)]
        assert len([u for _, u in seen if u.endswith("/v1/sessions")]) == 1
        nxt = await c.create(template="python")
        assert nxt.path == "host" and first.path == "host-via-controller"
        await c.aclose()

    asyncio.run(run())


def test_a_plain_create_goes_to_a_host_that_lists_the_default_template():
    seen = []
    listed = dict(GRANT, cells=[{"id": "c1", "hosts": [{"url": "https://10.0.1.6:7443", "templates": ["linux-x64-2cpu"]},
                                                       {"url": HOST, "templates": ["default"]}]}])
    c = SandboxClient("https://c.example", "odr_sk_t", retries=0,
                      transport=httpx.MockTransport(host_handler(seen, fake_host, lambda: httpx.Response(201, json=listed))))
    pin(c)
    s = c.create()
    assert s.path == "host"
    assert ("POST", f"{HOST}/v1/sandboxes") in [(m, u) for m, u, _ in seen]
    c.close()
    # A host that lists no templates (an older host) never gets a plain create.
    seen2 = []
    unlisted = dict(GRANT, cells=[{"id": "c1", "hosts": [{"url": HOST}]}])
    c2 = SandboxClient("https://c.example", "odr_sk_t", retries=0,
                       transport=httpx.MockTransport(host_handler(seen2, fake_host, lambda: httpx.Response(201, json=unlisted))))
    pin(c2)
    assert c2.create().path == "relay"
    c2.close()


def test_create_picks_a_host_of_the_asked_architecture_and_the_controller_maps_arch_otherwise():
    seen = []
    both = dict(GRANT, cells=[{"id": "c1", "hosts": [{"url": "https://10.0.1.7:7443", "templates": ["default"], "arch": "arm64"},
                                                     {"url": HOST, "templates": ["default"], "arch": "x64"}]}])
    bodies = []
    handler = host_handler(seen, fake_host, lambda: httpx.Response(201, json=both))

    def spy(req):
        if str(req.url) == "https://c.example/v1/sandboxes":
            bodies.append(json.loads(req.content))
        return handler(req)

    c = SandboxClient("https://c.example", "odr_sk_t", retries=0, transport=httpx.MockTransport(spy))
    pin(c)
    assert c.create(arch="x64").path == "host"
    assert ("POST", f"{HOST}/v1/sandboxes") in [(m, u) for m, u, _ in seen]
    # No host serves it: the controller places it, and arch picks a size of that architecture there (issue 378).
    assert c.create(template="python", arch="arm64").path == "relay"
    assert bodies[-1] == {"template": "python", "arch": "arm64"}
    c.close()


VIA = {"id": "h1-ab12", "status": "running", "size": "default", "image": "template:default", "backend": "microvm",
       "host": "h1", "path": "host-via-controller", "dataPlane": None}


def via_handler(seen, cut):
    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(f"{req.method} {req.url.path}" + (f"?{req.url.query.decode()}" if req.url.query else ""))
        if req.url.path == "/v1/sandboxes" and req.method == "POST":
            return httpx.Response(201, json=VIA)
        if req.url.path.endswith("/exec"):
            lines = ('{"type":"stdout","seq":2,"data":"v2"}\n'
                     '{"type":"error","code":"host_link_closed","message":"cut","fix":"Retry the call."}\n') if cut[0] else (
                '{"type":"start","pid":7}\n{"type":"stdout","seq":8,"data":"v24.1.0\\n"}\n{"type":"exit","seq":8,"exitCode":0}\n')
            return httpx.Response(200, content=lines.encode(), headers={"content-type": "application/x-ndjson"})
        if req.url.path == "/v1/sandboxes/h1-ab12/fork" and req.method == "POST":
            body = json.loads(req.content) if req.content else {}
            if "idleSeconds" in body:
                seen.append(f"fork_idle={body['idleSeconds']}")
            return httpx.Response(201, json=dict(VIA, id="h1-cd34", forkedFrom="h1-ab12"))
        return httpx.Response(200, json=dict(VIA, status="paused"))

    return handler


def test_a_host_sandbox_through_the_controller_streams_exec_and_names_a_cut():
    seen, cut = [], [False]
    c = SandboxClient("https://c.example", "odr_sk_t", retries=0, direct_data_plane="never",
                      transport=httpx.MockTransport(via_handler(seen, cut)))
    s = c.create()
    assert s.path == "host-via-controller"
    r = s.exec("node -v")
    assert (r.exit_code, r.stdout, r.pid) == (0, "v24.1.0\n", 7)
    assert seen[-1] == "POST /v1/sandboxes/h1-ab12/exec?stream=1"
    cut[0] = True
    with pytest.raises(SandboxError) as e:
        s.exec("node -v")
    # Cut before its start, on a path that does not carry process calls yet: the sandbox cannot say whether the
    # command started, so the SDK does not send it again (issue 589).
    assert (e.value.code, e.value.retryable) == ("exec_interrupted", True)
    assert len([x for x in seen if x.startswith("POST /v1/sandboxes/h1-ab12/exec")]) == 2
    assert any(x.startswith("GET /v1/sandboxes/h1-ab12/processes?callId=") for x in seen)
    assert s.pause().status == "paused"
    assert seen[-1] == "POST /v1/sandboxes/h1-ab12/pause"
    forked = s.fork(ttl_seconds=300, idle_seconds=90)
    assert forked.path == "host-via-controller"
    assert forked.id == "h1-cd34"
    assert forked.info.forked_from == "h1-ab12"
    assert seen[-2:] == ["POST /v1/sandboxes/h1-ab12/fork", "fork_idle=90"]
    assert c.get("h1-ab12").path == "host-via-controller"
    c.close()


def test_a_host_sandbox_through_the_controller_async():
    async def run():
        seen, cut = [], [False]
        c = AsyncSandboxClient("https://c.example", "odr_sk_t", retries=0, direct_data_plane="never")
        c._http = httpx.AsyncClient(transport=httpx.MockTransport(via_handler(seen, cut)))
        s = await c.create()
        assert s.path == "host-via-controller"
        r = await s.exec("node -v")
        assert (r.exit_code, r.stdout) == (0, "v24.1.0\n")
        assert seen[-1] == "POST /v1/sandboxes/h1-ab12/exec?stream=1"
        forked = await s.fork(ttl_seconds=300, idle_seconds=45)
        assert forked.path == "host-via-controller"
        assert forked.id == "h1-cd34"
        assert forked.info.forked_from == "h1-ab12"
        assert seen[-2:] == ["POST /v1/sandboxes/h1-ab12/fork", "fork_idle=45"]
        cut[0] = True
        with pytest.raises(SandboxError) as e:
            await s.exec("node -v")
        assert e.value.code == "exec_interrupted"
        await c.aclose()

    asyncio.run(run())


# A grant with a CA sends the token only to https hosts, through a client that pins that CA (#358).
PLAIN = "http://10.0.1.7:7070"


def ca_grant(*urls):
    return lambda: httpx.Response(201, json=dict(GRANT, ca=CA, cells=[{"id": "c1", "hosts": [{"url": u} for u in urls]}]))


def pinned_spy(seen_pinned, cls=httpx.Client):
    """Stands in for the pinned host client: records every request that would reach a host."""
    def make(ca):
        assert ca == CA

        def handler(req):
            seen_pinned.append((req.method, str(req.url)))
            return fake_host(req)

        return cls(transport=httpx.MockTransport(handler))

    return make


def test_a_ca_grant_sends_nothing_to_an_http_host_and_uses_the_relay():
    seen, pinned = [], []
    c = SandboxClient("https://c.example", "odr_sk_t", transport=httpx.MockTransport(host_handler(seen, fake_host, ca_grant(PLAIN))), retries=0)
    c._pinned_host_http = pinned_spy(pinned)
    assert c.create(template="python").path == "relay"
    assert pinned == []
    assert [(m, u) for m, u, _ in seen] == [("POST", "https://c.example/v1/sessions"), ("POST", "https://c.example/v1/sandboxes")]
    c.close()


def test_a_ca_grant_on_a_client_that_cannot_pin_sends_nothing_to_an_https_host():
    # A custom transport does its own TLS, so the CA cannot be pinned: no host gets the token, the relay serves.
    seen = []
    c = SandboxClient("https://c.example", "odr_sk_t", transport=httpx.MockTransport(host_handler(seen, fake_host, ca_grant(HOST))), retries=0)
    assert c.create(template="python").path == "relay"
    assert [u for _, u, _ in seen if not u.startswith("https://c.example")] == []
    assert [u for _, u, _ in seen] == ["https://c.example/v1/sessions", "https://c.example/v1/sandboxes"]
    c.close()
    strict = SandboxClient("https://c.example", "odr_sk_t", transport=httpx.MockTransport(host_handler(seen, fake_host, ca_grant(HOST))),
                           retries=0, direct_data_plane="always")
    try:
        strict.create(template="python")
        raise AssertionError("expected host_unavailable")
    except SandboxError as e:
        assert e.code == "host_unavailable"
    assert [u for _, u, _ in seen if not u.startswith("https://c.example")] == []
    strict.close()


def test_a_ca_grant_uses_an_https_host_only_through_the_pinned_client():
    seen, pinned = [], []
    c = SandboxClient("https://c.example", "odr_sk_t", transport=httpx.MockTransport(host_handler(seen, fake_host, ca_grant(PLAIN, HOST))), retries=0)
    c._pinned_host_http = pinned_spy(pinned)
    assert c.create(template="python").path == "host"
    assert pinned == [("GET", f"{HOST}/v1/sandboxes"), ("POST", f"{HOST}/v1/sandboxes")]
    assert [u for _, u, _ in seen if not u.startswith("https://c.example")] == []
    c.close()


def test_the_pin_context_trusts_only_the_grant_ca_and_refuses_a_custom_transport():
    from blinkvm._client import _pin_context

    assert _pin_context(CA, httpx.MockTransport(lambda r: httpx.Response(200))) is None
    assert _pin_context("not a certificate", None) is None


def test_async_ca_grant_sends_nothing_to_an_http_host_or_without_a_pin():
    import asyncio

    from blinkvm import AsyncSandboxClient

    async def run():
        seen, pinned = [], []
        c = AsyncSandboxClient("https://c.example", "odr_sk_t", transport=httpx.MockTransport(host_handler(seen, fake_host, ca_grant(PLAIN))), retries=0)
        c._pinned_host_http = pinned_spy(pinned, httpx.AsyncClient)
        assert (await c.create(template="python")).path == "relay"
        assert pinned == []
        await c.aclose()
        c2 = AsyncSandboxClient("https://c.example", "odr_sk_t", transport=httpx.MockTransport(host_handler(seen, fake_host, ca_grant(HOST))), retries=0)
        assert (await c2.create(template="python")).path == "relay"
        await c2.aclose()
        c3 = AsyncSandboxClient("https://c.example", "odr_sk_t", transport=httpx.MockTransport(host_handler(seen, fake_host, ca_grant(PLAIN, HOST))), retries=0)
        c3._pinned_host_http = pinned_spy(pinned, httpx.AsyncClient)
        assert (await c3.create(template="python")).path == "host"
        assert pinned == [("GET", f"{HOST}/v1/sandboxes"), ("POST", f"{HOST}/v1/sandboxes")]
        await c3.aclose()
        assert [u for _, u, _ in seen if not u.startswith("https://c.example")] == []

    asyncio.run(run())


def no_ca_grant():
    return httpx.Response(201, json=dict(GRANT, ca=None, cells=[{"id": "c1", "hosts": [{"url": PLAIN}, {"url": HOST}]}]))


def test_a_grant_without_a_ca_sends_nothing_to_any_host_and_uses_the_relay():
    seen, pinned = [], []
    c = SandboxClient("https://c.example", "odr_sk_t", transport=httpx.MockTransport(host_handler(seen, fake_host, no_ca_grant)), retries=0)
    c._pinned_host_http = pinned_spy(pinned)
    assert c.create(template="python").path == "relay"
    assert pinned == [] and c._host_http is None
    assert [(m, u) for m, u, _ in seen] == [("POST", "https://c.example/v1/sessions"), ("POST", "https://c.example/v1/sandboxes")]
    c.close()


def test_async_a_grant_without_a_ca_sends_nothing_to_any_host_and_uses_the_relay():
    import asyncio

    from blinkvm import AsyncSandboxClient

    async def run():
        seen, pinned = [], []
        c = AsyncSandboxClient("https://c.example", "odr_sk_t", transport=httpx.MockTransport(host_handler(seen, fake_host, no_ca_grant)), retries=0)
        c._pinned_host_http = pinned_spy(pinned, httpx.AsyncClient)
        assert (await c.create(template="python")).path == "relay"
        assert pinned == [] and c._host_http is None
        assert [(m, u) for m, u, _ in seen] == [("POST", "https://c.example/v1/sessions"), ("POST", "https://c.example/v1/sandboxes")]
        await c.aclose()

    asyncio.run(run())


# A renewal with a new CA reaches a long-lived client: real TLS hosts, one per CA, behind a mocked controller (#358).


def _make_ca(d, name):
    """A CA and a host certificate it signs for 127.0.0.1, made with the openssl command."""
    import subprocess

    run = lambda *a: subprocess.run(["openssl", *a], cwd=d, check=True, capture_output=True)  # noqa: E731
    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
    run("req", "-x509", *ec, "-keyout", f"{name}-ca.key", "-out", f"{name}-ca.pem", "-days", "1", "-subj", f"/CN=test CA {name}",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-addext", "subjectKeyIdentifier=hash")
    run("req", *ec, "-keyout", f"{name}.key", "-out", f"{name}.csr", "-subj", f"/CN=host {name}")
    (d / f"{name}.ext").write_text("basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n"
                                   "subjectAltName=IP:127.0.0.1\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n")
    run("x509", "-req", "-in", f"{name}.csr", "-CA", f"{name}-ca.pem", "-CAkey", f"{name}-ca.key", "-set_serial", "0x5a" + name.encode().hex(),
        "-days", "1", "-out", f"{name}.pem", "-extfile", f"{name}.ext")
    return (d / f"{name}-ca.pem").read_text(), str(d / f"{name}.pem"), str(d / f"{name}.key")


class _TlsHost:
    """A minimal host API over TLS with one certificate; records the requests it answers."""

    def __init__(self, cert, key, vm):
        import http.server
        import ssl
        import threading

        seen = self.seen = []

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, body):
                data = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                seen.append(("GET", self.path))
                self._send(200, {"sandboxes": []})

            def do_POST(self):
                n = int(self.headers.get("content-length") or 0)
                self.rfile.read(n)
                seen.append(("POST", self.path))
                if self.path == "/v1/sandboxes":
                    return self._send(201, {"id": vm, "readyMs": 1, "serverMs": 1})
                self._send(200, {"pid": 1, "exitCode": 0, "stdout": vm, "stderr": "", "durationMs": 1})

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        self.url = f"https://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def two_cas(tmp_path):
    import shutil

    if not shutil.which("openssl"):
        pytest.skip("needs the openssl command")
    ca_a, cert_a, key_a = _make_ca(tmp_path, "a")
    ca_b, cert_b, key_b = _make_ca(tmp_path, "b")
    host_a, host_b = _TlsHost(cert_a, key_a, "vm_a"), _TlsHost(cert_b, key_b, "vm_b")
    yield ca_a, ca_b, host_a, host_b
    host_a.close()
    host_b.close()


def _rotating_controller(ca_a, ca_b, host_a, host_b):
    """Grant 1 carries CA A and host A; every renewal carries CA B and host B."""
    grants = []

    def handler(req):
        if req.url.path == "/v1/sessions":
            first = not grants
            grants.append(json.loads(req.content))
            ca, url = (ca_a, host_a.url) if first else (ca_b, host_b.url)
            return httpx.Response(201, json=dict(GRANT, ca=ca, cells=[{"id": "c1", "hosts": [{"url": url}]}]))
        return httpx.Response(201, json=INFO)

    return handler, grants


def test_a_renewal_with_a_new_ca_pins_it_without_a_restart_and_the_old_ca_host_is_refused(two_cas):
    ca_a, ca_b, host_a, host_b = two_cas
    handler, grants = _rotating_controller(ca_a, ca_b, host_a, host_b)
    c = SandboxClient("https://c.example", "odr_sk_t", transport=httpx.MockTransport(handler), retries=0)
    c._host_transport = None  # host calls use real TLS; the controller stays mocked
    first = c.create(template="python")
    assert (first.path, first.id, c._host_ca) == ("host", "vm_a", ca_a)
    client_a = c._host_http
    c._host.expires_at = 0  # the renewal is due
    second = c.create(template="python")
    assert grants == [{}, {"session": "ses_1"}]
    assert (second.path, second.id, c._host_ca) == ("host", "vm_b", ca_b)
    assert c._host_http is not client_a and client_a.is_closed
    assert second.exec("true").stdout == "vm_b"
    assert host_b.seen[-1] == ("POST", "/v1/sandboxes/vm_b/exec")
    # Host A presents a certificate from CA A, which the renewed client no longer trusts: the call fails in TLS.
    before = list(host_a.seen)
    with pytest.raises(httpx.ConnectError, match="CERTIFICATE_VERIFY_FAILED"):
        first.exec("true")
    assert host_a.seen == before
    c.close()


def test_async_a_renewal_with_a_new_ca_pins_it_without_a_restart_and_the_old_ca_host_is_refused(two_cas):
    import asyncio

    from blinkvm import AsyncSandboxClient

    ca_a, ca_b, host_a, host_b = two_cas

    async def run():
        handler, grants = _rotating_controller(ca_a, ca_b, host_a, host_b)
        c = AsyncSandboxClient("https://c.example", "odr_sk_t", transport=httpx.MockTransport(handler), retries=0)
        c._host_transport = None
        first = await c.create(template="python")
        assert (first.path, first.id, c._host_ca) == ("host", "vm_a", ca_a)
        client_a = c._host_http
        c._host.expires_at = 0
        second = await c.create(template="python")
        assert grants == [{}, {"session": "ses_1"}]
        assert (second.path, second.id, c._host_ca) == ("host", "vm_b", ca_b)
        assert c._host_http is not client_a and client_a.is_closed
        assert (await second.exec("true")).stdout == "vm_b"
        before = list(host_a.seen)
        with pytest.raises(httpx.ConnectError, match="CERTIFICATE_VERIFY_FAILED"):
            await first.exec("true")
        assert host_a.seen == before
        await c.aclose()

    asyncio.run(run())


class _Listener:
    """A plain TCP port that counts the connections it is offered."""

    def __init__(self):
        import socket

        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.sock.setblocking(False)
        self.url = f"http://127.0.0.1:{self.sock.getsockname()[1]}"

    def connections(self) -> int:
        n = 0
        while True:
            try:
                conn, _ = self.sock.accept()
            except BlockingIOError:
                return n
            conn.close()
            n += 1

    def close(self):
        self.sock.close()


def test_the_pinned_host_client_refuses_an_http_url_and_sends_nothing(two_cas):
    ca_a = two_cas[0]
    c = SandboxClient("https://c.example", "odr_sk_t", transport=httpx.MockTransport(lambda r: httpx.Response(500)), retries=0)
    c._host_transport = None
    http = c._pinned_host_http(ca_a)
    assert http is not None
    plain = _Listener()
    try:
        with pytest.raises(httpx.UnsupportedProtocol, match="needs https"):
            http.get(f"{plain.url}/v1/sandboxes", headers={"authorization": "Bearer v1.claims.sig"})
        assert plain.connections() == 0
    finally:
        plain.close()
        http.close()
        c.close()


def test_async_the_pinned_host_client_refuses_an_http_url_and_sends_nothing(two_cas):
    import asyncio

    from blinkvm import AsyncSandboxClient

    ca_a = two_cas[0]

    async def run():
        c = AsyncSandboxClient("https://c.example", "odr_sk_t", transport=httpx.MockTransport(lambda r: httpx.Response(500)), retries=0)
        c._host_transport = None
        http = c._pinned_host_http(ca_a)
        assert http is not None
        plain = _Listener()
        try:
            with pytest.raises(httpx.UnsupportedProtocol, match="needs https"):
                await http.get(f"{plain.url}/v1/sandboxes", headers={"authorization": "Bearer v1.claims.sig"})
            assert plain.connections() == 0
        finally:
            plain.close()
            await http.aclose()
            await c.aclose()

    asyncio.run(run())


def test_an_upload_that_failed_for_time_or_size_is_not_resent():
    puts = []
    answer = [(504, "host_timeout")]

    def handler(req: httpx.Request) -> httpx.Response:
        if req.method == "PUT":
            puts.append(1)
            status, code = answer[0]
            return httpx.Response(status, json={"error": {"code": code, "message": "m", "fix": "f", "retryable": False}})
        return httpx.Response(201, json=VIA)

    c = SandboxClient("https://c.example", "odr_sk_t", retries=4, direct_data_plane="never",
                      transport=httpx.MockTransport(handler))
    c._cfg.retries = 4
    s = c.create()
    with pytest.raises(SandboxError) as e:
        s.files.write("/f", "x" * 1024)
    assert (e.value.code, e.value.retryable, len(puts)) == ("host_timeout", False, 1)
    answer[0] = (413, "body_too_large")
    with pytest.raises(SandboxError) as e:
        s.files.write("/f", "x")
    assert (e.value.code, len(puts)) == ("body_too_large", 2)
    c.close()


def test_a_hosted_key_with_no_url_uses_the_hosted_api(tmp_path, monkeypatch) -> None:
    from blinkvm import _client

    for k in ("BLINK_SANDBOX_URL", "BLINK_SANDBOX_API_KEY", "SANDBOX_API_URL", "SANDBOX_API_KEY"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / ".config"))
    monkeypatch.setenv("APPDATA", str(tmp_path / "AppData"))
    assert _client._Config(None, "odr_x", "never", 0, 5).base_url == "https://api.blinkvm.dev"
    monkeypatch.setenv("BLINK_SANDBOX_API_KEY", "odr_x")
    assert _client._Config(None, None, "never", 0, 5).base_url == "https://api.blinkvm.dev"
    monkeypatch.delenv("BLINK_SANDBOX_API_KEY")
    # The older SANDBOX_API_KEY belongs to a self-hosted deployment and still needs its URL.
    monkeypatch.setenv("SANDBOX_API_KEY", "t_self_hosted")
    with pytest.raises(ValueError, match="No controller URL"):
        _client._Config(None, None, "never", 0, 5)
    # No key anywhere is a new hosted user: the error says where a key comes from, never "No controller URL".
    monkeypatch.delenv("SANDBOX_API_KEY")
    with pytest.raises(ValueError) as ei:
        _client._Config(None, None, "never", 0, 5)
    msg = str(ei.value)
    assert msg.startswith("No BlinkVM API key. Fix: ") and "No controller URL" not in msg
    for want in ("BLINK_SANDBOX_API_KEY", "https://app.blinkvm.dev/app/keys", "npx -y @blinkdotnew/blinkvm login"):
        assert want in msg


def test_saved_login_falls_back_to_the_old_cli_folder(tmp_path, monkeypatch):
    import blinkvm._client as mod

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / ".config"))
    monkeypatch.setenv("APPDATA", str(tmp_path / "AppData"))
    for base in (tmp_path / ".config", tmp_path / "Library" / "Application Support", tmp_path / "AppData"):
        (base / "blink-sandbox").mkdir(parents=True)
        (base / "blink-sandbox" / "config.json").write_text('{"url": "https://old", "token": "t_old"}')
    assert mod.saved_login() == {"url": "https://old", "token": "t_old"}
    for base in (tmp_path / ".config", tmp_path / "Library" / "Application Support", tmp_path / "AppData"):
        (base / mod.CLI_CONFIG_DIR).mkdir(parents=True)
        (base / mod.CLI_CONFIG_DIR / "config.json").write_text('{"url": "https://new", "token": "t_new"}')
    assert mod.saved_login() == {"url": "https://new", "token": "t_new"}


def test_a_fork_asks_for_the_secrets_only_when_told_to():
    bodies = []

    def handler(req: httpx.Request) -> httpx.Response:
        if req.method == "GET":
            return httpx.Response(200, json=INFO)
        assert req.url.path == "/v1/sandboxes/sbx_abc/fork"
        bodies.append(json.loads(req.content))
        return httpx.Response(201, json=dict(INFO, id="sbx_fork"))

    c = client(handler)
    s = c.get("sbx_abc")
    assert s.fork().id == "sbx_fork"
    s.fork(copy_secrets=True)
    assert bodies == [{}, {"copySecrets": True}]

    async def run():
        ac = AsyncSandboxClient("https://c.example", "odr_sk_t", retries=0)
        ac._http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        a = await ac.get("sbx_abc")
        await a.fork()
        await a.fork(copy_secrets=True)
        await ac.aclose()

    asyncio.run(run())
    assert bodies[2:] == [{}, {"copySecrets": True}]


def test_secret_rules_and_ai_controls_sync_and_async():
    import base64
    from blinkvm import AiModelUsage, CreateSecretRuleInput, SecretRuleInput
    from blinkvm._client import AsyncSandbox, Sandbox, SandboxInfo

    assert SecretRuleInput is not None and CreateSecretRuleInput is not None and AiModelUsage is not None
    seen = []

    rule_json = {
        "name": "OPENAI_API_KEY",
        "placeholder": "blink_sec_py001",
        "hosts": ["api.openai.com"],
        "header": "Authorization",
        "prefix": "Bearer ",
        "kind": "ai-provider",
        "provider": "openai",
        "createdAt": "2026-12-09T00:00:00Z",
        "updatedAt": "2026-12-09T00:00:00Z",
    }

    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content) if req.content else None
        seen.append((req.method, req.url.path, body))
        if req.method == "GET" and req.url.path == "/v1/sandboxes/h1-abc":
            return httpx.Response(200, json=dict(INFO, id="h1-abc", backend="microvm", path="host-via-controller", secretRuleNames=["OPENAI_API_KEY"], aiEnabled=True))
        if req.method == "PUT" and req.url.path == "/v1/sandboxes/h1-abc/secret-rules/OPENAI_API_KEY":
            return httpx.Response(200, json=rule_json)
        if req.method == "PUT" and req.url.path == "/v1/sandboxes/h1-abc/secret-rules/ECHO_ERR":
            val = body["value"]
            b64 = base64.b64encode(val.encode("utf-8")).decode("ascii")
            return httpx.Response(400, json={"error": {"code": "bad_request", "message": f"bad {val} {b64}"}})
        if req.method == "POST" and req.url.path == "/v1/sandboxes":
            val = body["secretRules"][0]["value"]
            return httpx.Response(400, json={"error": {"code": "bad_request", "message": f"leaked {val}"}})
        if req.method == "GET" and req.url.path == "/v1/sandboxes/h1-abc/secret-rules":
            return httpx.Response(200, json={"rules": [rule_json], "aiEnabled": True})
        if req.method == "DELETE" and req.url.path == "/v1/sandboxes/h1-abc/secret-rules/OPENAI_API_KEY":
            return httpx.Response(200, json={"deleted": "OPENAI_API_KEY"})
        if req.url.path.startswith("/v1/sandboxes/sbx-relay1/"):
            return httpx.Response(501, json={"error": {"code": "not_configured", "message": "egress-proxy secret rules and AI access controls are not supported on relay sandboxes"}})
        if req.method == "PATCH" and req.url.path == "/v1/sandboxes/h1-abc/ai-access":
            return httpx.Response(200, json={"sandboxId": "h1-abc", "enabled": False, "updatedAt": "2026-12-09T00:00:01Z"})
        if req.method == "GET" and req.url.path == "/v1/sandboxes/h1-abc/ai-usage":
            return httpx.Response(200, json={
                "sandboxId": "h1-abc",
                "aiEnabled": False,
                "requests": 2,
                "blockedRequests": 1,
                "inputTokens": 50,
                "outputTokens": 25,
                "totalTokens": 75,
                "byProvider": {
                    "openai": {"provider": "openai", "requests": 2, "blockedRequests": 1, "inputTokens": 50, "outputTokens": 25, "totalTokens": 75}
                },
                "byModel": {
                    "openai:gpt-4o": {"provider": "openai", "model": "gpt-4o", "requests": 2, "inputTokens": 50, "outputTokens": 25, "totalTokens": 75}
                },
            })
        return httpx.Response(404)

    c = client(handler)
    s = c.get("h1-abc")
    assert s.path == "host-via-controller"
    assert s.info.secret_rule_names == ["OPENAI_API_KEY"]
    r = s.set_secret_rule(
        "OPENAI_API_KEY",
        value="sk-live-py-test",
        hosts=["api.openai.com"],
        kind="ai-provider",
        provider="openai",
    )
    assert r.placeholder == "blink_sec_py001"
    assert r.provider == "openai"
    rules = s.list_secret_rules()
    assert len(rules) == 1 and rules[0].name == "OPENAI_API_KEY"
    state = s.set_ai_access(False)
    assert state.enabled is False
    usage = s.ai_usage()
    assert usage.ai_enabled is False
    assert usage.requests == 2 and usage.output_tokens == 25 and usage.total_tokens == 75 and usage.blocked_requests == 1
    assert usage.by_provider["openai"].provider == "openai"
    assert usage.by_provider["openai"].blocked_requests == 1
    assert usage.by_model["openai:gpt-4o"].model == "gpt-4o"
    s.delete_secret_rule("OPENAI_API_KEY")

    # Rejects traversal/invalid rule names locally with zero HTTP requests.
    count_before = len(seen)
    for bad in ("..", ".", "a/b", "a\\b", "", "1bad", "-bad"):
        with pytest.raises(SandboxError) as exc:
            s.set_secret_rule(bad, value="sk-live-py-test", hosts=["api.openai.com"])
        assert exc.value.code == "bad_request"
        with pytest.raises(SandboxError) as exc:
            s.delete_secret_rule(bad)
        assert exc.value.code == "bad_request"
    assert len(seen) == count_before

    # A host sandbox the SDK reaches directly (path == "host"): the controller serves all five calls by team and ID,
    # whatever path created it, so they go to the controller and succeed.
    direct = Sandbox(c, SandboxInfo.from_json(dict(INFO, id="h1-abc")), host_url="https://h1.internal")
    assert direct.path == "host"
    direct.set_secret_rule("OPENAI_API_KEY", value="sk-live-py-test", hosts=["api.openai.com"])
    assert direct.list_secret_rules()[0].name == "OPENAI_API_KEY"
    direct.delete_secret_rule("OPENAI_API_KEY")
    assert direct.set_ai_access(False).enabled is False
    assert direct.ai_usage().total_tokens == 75
    assert [m + " " + p for m, p, _ in seen[count_before:]] == [
        "PUT /v1/sandboxes/h1-abc/secret-rules/OPENAI_API_KEY",
        "GET /v1/sandboxes/h1-abc/secret-rules",
        "DELETE /v1/sandboxes/h1-abc/secret-rules/OPENAI_API_KEY",
        "PATCH /v1/sandboxes/h1-abc/ai-access",
        "GET /v1/sandboxes/h1-abc/ai-usage",
    ]
    # The controller's own refusal reaches the caller as it is (here a relay sandbox's 501 not_configured).
    relay = Sandbox(c, SandboxInfo.from_json(dict(INFO, id="sbx-relay1")))
    with pytest.raises(SandboxError) as exc:
        relay.ai_usage()
    assert exc.value.status == 501 and exc.value.code == "not_configured"
    assert "not supported on relay sandboxes" in str(exc.value)
    count_before = len(seen)

    # Redacts secret values (raw, base64, and generic message for length 1-3) on error responses.
    secret = "sk-live-py-redact-98765"
    with pytest.raises(SandboxError) as exc:
        s.set_secret_rule("ECHO_ERR", value=secret, hosts=["api.openai.com"])
    assert secret not in str(exc.value)
    assert base64.b64encode(secret.encode()).decode() not in str(exc.value)
    with pytest.raises(SandboxError) as exc:
        s.set_secret_rule("ECHO_ERR", value="xy", hosts=["api.openai.com"])
    assert "bad " not in str(exc.value)
    with pytest.raises(SandboxError) as exc:
        c.create(secret_rules=[{"name": "K", "value": secret, "hosts": ["api.openai.com"]}])
    assert secret not in str(exc.value)

    async def run():
        ac = AsyncSandboxClient("https://c.example", "odr_sk_t", retries=0)
        ac._http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        a = await ac.get("h1-abc")
        ar = await a.set_secret_rule(
            "OPENAI_API_KEY",
            value="sk-live-py-test",
            hosts=["api.openai.com"],
            kind="ai-provider",
            provider="openai",
        )
        assert ar.placeholder == "blink_sec_py001"
        assert len(await a.list_secret_rules()) == 1
        assert (await a.set_ai_access(False)).enabled is False
        au = await a.ai_usage()
        assert au.ai_enabled is False and au.total_tokens == 75 and au.by_provider["openai"].provider == "openai"
        await a.delete_secret_rule("OPENAI_API_KEY")
        before_async = len(seen)
        with pytest.raises(SandboxError) as exc:
            await a.delete_secret_rule("..")
        assert exc.value.code == "bad_request"
        with pytest.raises(SandboxError) as exc:
            await a.set_secret_rule("..", value="sk-live-py-test", hosts=["api.openai.com"])
        assert exc.value.code == "bad_request"
        assert len(seen) == before_async
        adirect = AsyncSandbox(ac, SandboxInfo.from_json(dict(INFO, id="h1-abc")), host_url="https://h1.internal")
        assert adirect.path == "host"
        await adirect.set_secret_rule("OPENAI_API_KEY", value="sk-live-py-test", hosts=["api.openai.com"])
        assert len(await adirect.list_secret_rules()) == 1
        await adirect.delete_secret_rule("OPENAI_API_KEY")
        assert (await adirect.set_ai_access(False)).enabled is False
        assert (await adirect.ai_usage()).total_tokens == 75
        assert len(seen) == before_async + 5
        with pytest.raises(SandboxError) as exc:
            await a.set_secret_rule("ECHO_ERR", value=secret, hosts=["api.openai.com"])
        assert secret not in str(exc.value)
        with pytest.raises(SandboxError) as exc:
            await ac.create(secret_rules=[{"name": "K", "value": secret, "hosts": ["api.openai.com"]}])
        assert secret not in str(exc.value)
        await ac.aclose()

    asyncio.run(run())
    assert [m + " " + p for m, p, _ in seen[:6]] == [
        "GET /v1/sandboxes/h1-abc",
        "PUT /v1/sandboxes/h1-abc/secret-rules/OPENAI_API_KEY",
        "GET /v1/sandboxes/h1-abc/secret-rules",
        "PATCH /v1/sandboxes/h1-abc/ai-access",
        "GET /v1/sandboxes/h1-abc/ai-usage",
        "DELETE /v1/sandboxes/h1-abc/secret-rules/OPENAI_API_KEY",
    ]
    assert seen[1][2] == {
        "value": "sk-live-py-test",
        "hosts": ["api.openai.com"],
        "kind": "ai-provider",
        "provider": "openai",
    }
    assert seen[3][2] == {"enabled": False}
