"""Sandbox.create and the template's start hook: the relay's startHook answer, or the SDK's own run of the hook."""

import asyncio
import json

import httpx
import pytest

from blinkvm import AsyncSandbox, TemplateException
from blinkvm import _sandbox as A

INFO = {"id": "sbx_abc", "status": "running", "image": "template:tpl", "labels": {}}


def run(answer, hook_exit=None, hook_out="", hook_err=""):
    calls = []

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append((req.method, req.url.path))
        if req.method == "POST" and req.url.path == "/v1/sandboxes":
            return httpx.Response(201, json={**INFO, **answer})
        if req.url.path.endswith("/exec"):
            lines = [{"type": "start", "pid": 7}]
            if hook_out:
                lines.append({"type": "stdout", "seq": len(hook_out), "data": hook_out})
            if hook_err:
                lines.append({"type": "stderr", "seq": len(hook_out) + len(hook_err), "data": hook_err})
            lines.append({"type": "exit", "seq": len(hook_out) + len(hook_err), "exitCode": hook_exit or 0})
            return httpx.Response(200, text="".join(json.dumps(x) + "\n" for x in lines))
        if req.method == "DELETE":
            return httpx.Response(200, json={**INFO, "status": "deleted"})
        return httpx.Response(404, json={"error": {"code": "not_found", "message": req.url.path}})

    return handler, calls


@pytest.fixture
def transport(monkeypatch):
    holder = {}

    def client(self):
        return httpx.AsyncClient(base_url=self.conn.api_url, transport=httpx.MockTransport(holder["handler"]))
    monkeypatch.setattr(A._Http, "client", client)
    return holder


def create(transport, answer, **kw):
    handler, calls = run(answer, kw.pop("hook_exit", None), kw.pop("hook_out", ""), kw.pop("hook_err", ""))
    transport["handler"] = handler
    transport["calls"] = calls
    key = kw.pop("api_key", "odr_x")
    sbx = asyncio.run(AsyncSandbox.create("tpl", api_key=key, api_url="https://api.example.test", **kw))
    return sbx, calls


def execs(calls):
    return [c for c in calls if c[1].endswith("/exec")]


def deletes(calls):
    return [c for c in calls if c[0] == "DELETE"]


def test_relay_ready_runs_no_hook(transport):
    sbx, calls = create(transport, {"startHook": "ready"})
    assert sbx.start_hook == "ready" and not execs(calls)


def test_no_answer_runs_the_hook_itself(transport):
    sbx, calls = create(transport, {})
    assert len(execs(calls)) == 1 and sbx.start_hook == "ready"


def test_failed_is_handed_back_by_default(transport):
    sbx, calls = create(transport, {"startHook": "failed", "startHookOutput": "boom"})
    assert (sbx.start_hook, sbx.start_hook_output) == ("failed", "boom")
    assert not execs(calls) and not deletes(calls)


def test_failed_kills_with_the_opt_in(transport):
    with pytest.raises(TemplateException) as e:
        create(transport, {"startHook": "failed", "startHookOutput": "boom"}, kill_on_start_hook_failure=True)
    assert e.value.code == "start_hook_failed" and "boom" in str(e.value)
    assert deletes(transport["calls"])


def test_timeout_and_skipped_are_left_alone(transport):
    for state in ("timeout", "skipped"):
        sbx, calls = create(transport, {"startHook": state, "startHookOutputOmitted": True},
                            kill_on_start_hook_failure=True)
        assert (sbx.start_hook, sbx.start_hook_output_omitted) == (state, True)
        assert not execs(calls) and not deletes(calls)


def test_own_failed_run_is_failed_and_kills_only_when_asked(transport):
    sbx, calls = create(transport, {}, hook_exit=1, hook_out="ready check failed")
    assert (sbx.start_hook, sbx.start_hook_output) == ("failed", "ready check failed")
    assert not deletes(calls)
    with pytest.raises(TemplateException):
        create(transport, {}, hook_exit=1, hook_out="ready check failed", kill_on_start_hook_failure=True)
    assert deletes(transport["calls"])


def test_secret_split_across_streams_is_masked(transport):
    sbx, _ = create(transport, {}, hook_exit=1, hook_out="key abcd", hook_err="efgh!", secrets={"TOKEN": "abcdefgh"})
    assert sbx.start_hook == "failed" and "abcdefgh" not in sbx.start_hook_output


def test_short_secret_masked_in_the_opt_in_exception(transport):
    with pytest.raises(TemplateException) as e:
        create(transport, {"startHook": "failed", "startHookOutput": "pin 12345"}, secrets={"PIN": "12345"},
               kill_on_start_hook_failure=True)
    assert "12345" not in str(e.value)


def test_own_run_killed_at_its_limit_is_timeout(transport, monkeypatch):
    import time as real_time
    from types import SimpleNamespace
    ticks = iter(range(0, 10**9, 1000))
    # Only the SDK module's clock jumps (1000 s per read), so the hook's run looks as long as its limit.
    monkeypatch.setattr(A, "time", SimpleNamespace(monotonic=lambda: float(next(ticks)), time=real_time.time,
                                                  sleep=real_time.sleep))
    sbx, calls = create(transport, {}, hook_exit=-1, kill_on_start_hook_failure=True)
    assert sbx.start_hook == "timeout" and not deletes(calls)


def test_api_key_never_in_output_or_error(transport):
    key = "odr_sk_parity_key_1234567890"  # gitleaks:allow (test fixture, not a credential)
    for answer in ({}, {"startHook": "failed", "startHookOutput": f"token {key}"}):
        sbx, _ = create(transport, answer, hook_exit=1, hook_out=f"token {key}", api_key=key)
        assert key not in sbx.start_hook_output
        with pytest.raises(TemplateException) as e:
            create(transport, answer, hook_exit=1, hook_out=f"token {key}", api_key=key, kill_on_start_hook_failure=True)
        assert key not in str(e.value)


def test_key_cut_by_the_4k_tail_is_still_masked(transport):
    key = "odr_sk_parity_key_1234567890"  # gitleaks:allow (test fixture, not a credential)
    # The key starts 4 characters before the last 4 KiB: a cut first would leave its tail unmasked.
    out = "x" * 100 + key + "y" * (4096 - len(key) + 4)
    sbx, _ = create(transport, {}, hook_exit=1, hook_out=out, api_key=key)
    assert key[4:] not in sbx.start_hook_output and len(sbx.start_hook_output) <= 4096


def test_escaped_key_in_an_error_body_is_redacted(monkeypatch):
    key = "odr_sk_parity_key_1234567890"  # gitleaks:allow (test fixture, not a credential)
    escaped = "".join(f"\\u{ord(c):04x}" for c in key)

    def handler(req):
        return httpx.Response(403, content=('{"error":{"code":"forbidden","message":"bad key ' + escaped + '"}}').encode(),
                              headers={"content-type": "application/json"})
    monkeypatch.setattr(A._Http, "client", lambda self: httpx.AsyncClient(
        base_url=self.conn.api_url, transport=httpx.MockTransport(handler)))
    from blinkvm import AuthenticationException
    # Through a raw refusal (kill) and through the direct error path (get_info).
    for call in (AsyncSandbox.kill, AsyncSandbox.get_info):
        with pytest.raises(AuthenticationException) as e:
            asyncio.run(call("sbx_abc", api_key=key, api_url="https://api.example.test"))
        assert key not in str(e.value) and key not in repr(e.value.__dict__)
        assert e.value.code == "forbidden"


def test_ports_fetch_hands_back_the_servers_error_untouched(monkeypatch):
    body = bytes([0xFF, 0xFE, 0x00, 0x41])

    def handler(req):
        if req.url.path.startswith("/v1/sandboxes/sbx_abc/ports/"):
            return httpx.Response(404, content=body)
        return httpx.Response(200, json=INFO)
    monkeypatch.setattr(A._Http, "client", lambda self: httpx.AsyncClient(
        base_url=self.conn.api_url, transport=httpx.MockTransport(handler)))

    async def go():
        sbx = A.AsyncSandbox(INFO, A._resolve(api_key="odr_x", api_url="https://api.example.test"))
        return await sbx.ports.fetch(8080, "/missing")
    res = asyncio.run(go())
    assert res.status_code == 404 and res.content == body
    with pytest.raises(httpx.HTTPStatusError):
        res.raise_for_status()


def test_a_gateway_refusal_on_a_port_never_carries_the_key(monkeypatch):
    key = "odr_sk_parity_key_1234567890"  # gitleaks:allow (test fixture, not a credential)

    def handler(req):
        if "/ports/" in req.url.path:
            return httpx.Response(403, content=f"denied: Bearer {key}".encode())
        return httpx.Response(200, json=INFO)
    monkeypatch.setattr(A._Http, "client", lambda self: httpx.AsyncClient(
        base_url=self.conn.api_url, transport=httpx.MockTransport(handler)))

    async def go():
        sbx = A.AsyncSandbox(INFO, A._resolve(api_key=key, api_url="https://api.example.test"))
        return await sbx.ports.fetch(8080, "/")
    res = asyncio.run(go())
    assert res.status_code == 403 and key not in res.text
    with pytest.raises(httpx.HTTPStatusError):
        res.raise_for_status()


def test_utf16_refusal_keeps_its_error_fields(monkeypatch):
    key = "odr_sk_parity_key_1234567890"  # gitleaks:allow (test fixture, not a credential)
    from blinkvm import AuthenticationException

    def handler(req):
        body = json.dumps({"error": {"code": "forbidden", "message": f"no {key}"}}).encode("utf-16-le")
        return httpx.Response(403, content=body, headers={"content-type": "application/json; charset=utf-16le"})
    monkeypatch.setattr(A._Http, "client", lambda self: httpx.AsyncClient(
        base_url=self.conn.api_url, transport=httpx.MockTransport(handler)))
    with pytest.raises(AuthenticationException) as e:
        asyncio.run(AsyncSandbox.kill("sbx_abc", api_key=key, api_url="https://api.example.test"))
    assert e.value.code == "forbidden" and key not in str(e.value)


def test_gzip_encoded_port_error_reads_back(monkeypatch):
    import gzip

    def handler(req):
        if "/ports/" in req.url.path:
            return httpx.Response(404, content=gzip.compress(b"not here"),
                                  headers={"content-encoding": "gzip", "content-type": "text/plain"})
        return httpx.Response(200, json=INFO)
    monkeypatch.setattr(A._Http, "client", lambda self: httpx.AsyncClient(
        base_url=self.conn.api_url, transport=httpx.MockTransport(handler)))

    async def go():
        sbx = A.AsyncSandbox(INFO, A._resolve(api_key="odr_x", api_url="https://api.example.test"))
        return await sbx.ports.fetch(8080, "/")
    res = asyncio.run(go())
    assert res.status_code == 404 and res.text == "not here" and res.content == b"not here"


def test_start_hook_script_uses_e2b_pid_and_golden_short_circuit():
    from blinkvm._template import ReadyCmd, start_hook_script
    hook = start_hook_script("npm start", ReadyCmd(port=3000), "app")
    assert "pidf=/run/e2b-start.pid" in hook
    assert "/run/e2b-start.boot" in hook
    assert "rm -f /run/e2b-golden-started" in hook
    assert "if [ -e /run/e2b-golden-started ]" in hook
    assert "su -s /bin/sh app -c 'npm start'" in hook


def test_connect_sends_extend_only(monkeypatch):
    seen = []

    def make_legacy_handler(status):
        def handler(req):
            body = json.loads(req.content.decode()) if req.content else None
            seen.append((req.method, req.url.path, body))
            if req.method == "POST" and req.url.path.endswith("/connect"):
                return httpx.Response(
                    404,
                    json={"error": {"code": "not_found", "message": f"no route POST {req.url.path}"}},
                )
            if req.method == "GET":
                return httpx.Response(200, json={**INFO, "status": status})
            return httpx.Response(200, json=INFO)
        return handler

    monkeypatch.setattr(A._Http, "client", lambda self: httpx.AsyncClient(
        base_url=self.conn.api_url, transport=httpx.MockTransport(make_legacy_handler("running"))))
    asyncio.run(AsyncSandbox.connect("sbx_abc", timeout=60, api_key="odr_x", api_url="https://api.example.test"))
    assert ("POST", "/v1/sandboxes/sbx_abc/timeout", {"ttlSeconds": 60, "extendOnly": True}) in seen

    seen.clear()
    monkeypatch.setattr(A._Http, "client", lambda self: httpx.AsyncClient(
        base_url=self.conn.api_url, transport=httpx.MockTransport(make_legacy_handler("paused"))))
    asyncio.run(AsyncSandbox.connect("sbx_abc", timeout=60, api_key="odr_x", api_url="https://api.example.test"))
    assert ("POST", "/v1/sandboxes/sbx_abc/resume", {"ttlSeconds": 60, "extendOnly": True}) in seen
