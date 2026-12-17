"""Tests for secret masking in the Python SDK (sync and async)."""
import asyncio
import base64
import json

import httpx
import pytest

from blinkvm import AsyncSandboxClient, REDACTED, SandboxClient, SandboxError, SecretMasker

INFO = {"id": "sbx_sec", "status": "running", "size": "small", "image": "python", "dataPlane": None, "timings": {}}
SECRET = "sk_live_py_secret_987654321"  # gitleaks:allow (test fixture, not a credential)
API_KEY = "odr_sk_py_team_token_123456789"


def _ndjson(events):
    return httpx.Response(
        200,
        content="".join(json.dumps(e) + "\n" for e in events).encode(),
        headers={"content-type": "application/x-ndjson"},
    )


def test_secret_masker_and_stream_chunk_boundaries():
    m = SecretMasker(["secret-full-value", "secret-full", 'quote"val\\x', "line1\nline2", "ababc"])
    assert m.mask("a secret-full-value b secret-full c") == f"a {REDACTED} b {REDACTED} c"
    assert m.mask('raw quote"val\\x escaped quote\\"val\\\\x') == f"raw {REDACTED} escaped {REDACTED}"
    assert m.mask("lf line1\nline2 crlf line1\r\nline2") == f"lf {REDACTED} crlf {REDACTED}"
    assert "secret-full" not in repr(m)
    assert str(m) == REDACTED

    text = "start secret-full-value mid secret-full false secret-ful9 overlap abababc tail secret-fu"
    want = m.mask(text)
    assert "secret-full" not in want and "ababc" not in want
    assert want.endswith(" tail secret-fu")

    stream = m.stream()
    out = "".join(stream.feed(ch) for ch in text) + stream.flush()
    assert out == want


def test_sync_create_exec_stream_and_oneshot_mask_secrets():
    p1, p2 = SECRET[:10], SECRET[10:]

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/v1/sandboxes":
            return httpx.Response(201, json={**INFO, "error": f"boot {SECRET}"})
        if req.url.path.endswith("/exec"):
            return _ndjson([
                {"type": "start", "pid": 4},
                {"type": "stdout", "seq": 10, "data": f"tok={p1}"},
                {"type": "stderr", "seq": 15, "data": f"err={p1}"},
                {"type": "stdout", "seq": 30, "base64": base64.b64encode((p2 + "\n").encode()).decode()},
                {"type": "stderr", "seq": 45, "data": f"{p2}!\n"},
                {"type": "stdout", "seq": 50, "data": p1},
                {"type": "exit", "seq": 50, "exitCode": 0},
            ])
        return httpx.Response(404, json={})

    c = SandboxClient("https://c.example", API_KEY, transport=httpx.MockTransport(handler), retries=0, direct_data_plane="never")
    sbx = c.create(secrets={"API_KEY": SECRET})
    assert sbx.info.error == f"boot {REDACTED}"
    out_chunks, err_chunks = [], []
    r = sbx.exec("env", on_stdout=out_chunks.append, on_stderr=err_chunks.append)
    assert r.stdout == f"tok={REDACTED}\n{p1}"
    assert r.stderr == f"err={REDACTED}!\n"
    assert "".join(out_chunks) == r.stdout
    assert "".join(err_chunks) == r.stderr
    assert SECRET not in r.stdout and SECRET not in r.stderr

    # One-shot non-streaming exec (direct data plane).
    dp_info = dict(INFO, dataPlane={"url": "http://10.0.0.5:7070/v1/sandboxes/sbx_sec", "token": "dp_tok_123456"})  # gitleaks:allow (test fixture, not a credential)

    def dp_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/v1/sandboxes":
            return httpx.Response(201, json=dp_info)
        return httpx.Response(200, json={"exitCode": 0, "pid": 1, "stdout": f"v={SECRET}", "stderr": f"e={SECRET}"})

    c_dp = SandboxClient("https://c.example", API_KEY, transport=httpx.MockTransport(dp_handler), retries=0, direct_data_plane="always")
    r_dp = c_dp.create(secrets={"K": SECRET}).exec("env")
    assert (r_dp.stdout, r_dp.stderr) == (f"v={REDACTED}", f"e={REDACTED}")


def test_sync_get_fork_logs_run_and_errors_mask_secrets():
    seen_create = []
    fail_create = [False]

    def handler(req: httpx.Request) -> httpx.Response:
        if req.method == "POST" and req.url.path == "/v1/sandboxes":
            seen_create.append(json.loads(req.content))
            if fail_create[0]:
                return httpx.Response(400, json={"error": {
                    "code": "bad_request",
                    "message": f"bad {SECRET} with Bearer {API_KEY}",
                    "fix": f"url ?access_token={API_KEY} and {SECRET}",
                }})
            return httpx.Response(201, json=INFO)
        if req.method == "GET" and req.url.path == "/v1/sandboxes/sbx_sec":
            return httpx.Response(200, json=INFO)
        if req.url.path == "/v1/sandboxes/sbx_sec/fork":
            b = json.loads(req.content)
            return httpx.Response(201, json={**INFO, "id": "sbx_f_sec" if b.get("copySecrets") else "sbx_f_plain"})
        if req.url.path.endswith("/logs"):
            return httpx.Response(200, json={"events": [{"at": 1, "type": "warn", "message": f"saw {SECRET}"}]})
        if req.url.path.endswith("/exec"):
            return _ndjson([
                {"type": "start", "pid": 2},
                {"type": "stdout", "seq": 10, "data": f"out:{SECRET[:8]}"},
                {"type": "stdout", "seq": 30, "data": f"{SECRET[8:]}\n"},
                {"type": "exit", "seq": 30, "exitCode": 0},
            ])
        if req.method == "DELETE":
            return httpx.Response(200, json={**INFO, "status": "deleted", "usage": {"seconds": 1, "costUsd": 0.00001}})
        return httpx.Response(400, json={"error": {"code": "bad_request", "message": f"oops {SECRET} {API_KEY}", "fix": f"fix {SECRET}"}})

    c = SandboxClient("https://c.example", API_KEY, transport=httpx.MockTransport(handler), retries=0, direct_data_plane="never")
    sbx = c.create(secrets={"K": SECRET})
    attached = c.get("sbx_sec")
    assert attached.exec("x").stdout == f"out:{REDACTED}\n"
    assert attached.logs()[0]["message"] == f"saw {REDACTED}"

    assert sbx.fork(copy_secrets=True).exec("x").stdout == f"out:{REDACTED}\n"
    assert sbx.fork().exec("x").stdout == f"out:{SECRET}\n"

    # client.run with secrets
    got = []
    rr = c.run("env", secrets={"K": SECRET}, on_stdout=got.append)
    assert seen_create[-1]["secrets"] == {"K": SECRET}
    assert rr.stdout == f"out:{REDACTED}\n"
    assert "".join(got) == rr.stdout

    # Error masking on failed create (before sandbox id exists)
    fail_create[0] = True
    with pytest.raises(SandboxError) as exc:
        c.create(secrets={"K": SECRET})
    assert SECRET not in exc.value.message and API_KEY not in exc.value.message
    assert exc.value.fix is not None and SECRET not in exc.value.fix and API_KEY not in exc.value.fix
    assert REDACTED in exc.value.message and REDACTED in exc.value.fix


def test_async_client_masks_secrets_in_exec_run_fork_logs_and_errors():
    p1, p2 = SECRET[:9], SECRET[9:]

    def handler(req: httpx.Request) -> httpx.Response:
        if req.method == "POST" and req.url.path == "/v1/sandboxes":
            return httpx.Response(201, json=INFO)
        if req.url.path == "/v1/sandboxes/sbx_sec/fork":
            b = json.loads(req.content)
            return httpx.Response(201, json={**INFO, "id": "sbx_af_sec" if b.get("copySecrets") else "sbx_af_plain"})
        if req.url.path.endswith("/logs"):
            return httpx.Response(200, json={"events": [{"at": 1, "type": "info", "message": f"async {SECRET}"}]})
        if req.url.path.endswith("/exec"):
            return _ndjson([
                {"type": "start", "pid": 5},
                {"type": "stdout", "seq": 10, "data": f"a={p1}"},
                {"type": "stdout", "seq": 30, "data": f"{p2}\n"},
                {"type": "exit", "seq": 30, "exitCode": 0},
            ])
        if req.method == "DELETE":
            return httpx.Response(200, json={**INFO, "status": "deleted", "usage": {"seconds": 1, "costUsd": 0.00001}})
        return httpx.Response(400, json={"error": {"code": "bad_request", "message": f"fail {SECRET} {API_KEY}"}})

    async def go():
        c = AsyncSandboxClient("https://c.example", API_KEY, transport=httpx.MockTransport(handler), retries=0, direct_data_plane="never")
        sbx = await c.create(secrets={"K": SECRET})
        assert (await sbx.exec("env")).stdout == f"a={REDACTED}\n"
        assert (await sbx.logs())[0]["message"] == f"async {REDACTED}"
        assert (await (await sbx.fork(copy_secrets=True)).exec("env")).stdout == f"a={REDACTED}\n"
        assert (await (await sbx.fork()).exec("env")).stdout == f"a={SECRET}\n"
        rr = await c.run("env", secrets={"K": SECRET})
        assert rr.stdout == f"a={REDACTED}\n"
        with pytest.raises(SandboxError) as exc:
            await sbx.preview(3000)
        assert SECRET not in exc.value.message and API_KEY not in exc.value.message
        await c.aclose()

    asyncio.run(go())


def test_overlapping_spans_clone_unicode_json_and_thread_safety():
    import threading

    m = SecretMasker(["ab", "bcdefghij"])
    assert m.mask("abcdefghij") == REDACTED
    assert m.mask("pre abcdefghij mid abXYZ") == f"pre {REDACTED} mid {REDACTED}XYZ"
    s = m.stream()
    out = "".join(s.feed(ch) for ch in "pre abcdefghij mid abXYZ") + s.flush()
    assert out == f"pre {REDACTED} mid {REDACTED}XYZ"

    # clone() avoids double-escaping growth, preserves credentials, normalizes CRLF->LF and ensure_ascii=False.
    m2 = SecretMasker(['a"b\\c', "crlf1\r\ncrlf2", 'café"x'])
    m2.add_credential("tok_py_cred_123456")
    cloned = m2
    for _ in range(6):
        cloned = cloned.clone()
    assert cloned.mask('raw a"b\\c json a\\"b\\\\c') == f"raw {REDACTED} json {REDACTED}"
    assert 'a\\\\\\"' in cloned.mask('double a\\\\\\"b\\\\\\\\c')
    assert cloned.mask("lf crlf1\ncrlf2 crlf crlf1\r\ncrlf2") == f"lf {REDACTED} crlf {REDACTED}"
    assert cloned.mask('utf8 café\\"x ascii caf\\u00e9\\"x') == f"utf8 {REDACTED} ascii {REDACTED}"
    assert cloned.mask_error("err tok_py_cred_123456") == f"err {REDACTED}"

    # Thread safety under concurrent add/mask/clone/stream.
    shared = SecretMasker(["seed_secret_0"])
    errors = []

    def worker(idx: int) -> None:
        try:
            for j in range(50):
                sec = f"sec_{idx}_{j}_token"
                shared.add(sec)
                assert shared.mask(f"x {sec} y") == f"x {REDACTED} y"
                c = shared.clone()
                assert c.mask(sec) == REDACTED
                st = shared.stream()
                assert st.feed(sec[:5]) + st.feed(sec[5:]) + st.flush() == REDACTED
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors


def test_dropped_output_gap_fails_closed_and_resets_utf8_decoder():
    partial = SECRET[:10]
    calls = [0]

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/v1/sandboxes":
            return httpx.Response(201, json=INFO)
        if req.url.path.endswith("/exec"):
            calls[0] += 1
            b64 = base64.b64encode(f"head:{partial}".encode() + b"\xe2").decode()
            return _ndjson([
                {"type": "start", "pid": 7, "offset": 0},
                {"type": "stdout", "seq": 20, "base64": b64},
            ])
        if req.url.path.endswith("/processes/7/output"):
            calls[0] += 1
            b64 = base64.b64encode(" after €\n".encode("utf-8")).decode()
            return _ndjson([
                {"type": "start", "pid": 7, "offset": 80},
                {"type": "stdout", "seq": 90, "base64": b64},
                {"type": "exit", "seq": 90, "exitCode": 0},
            ])
        return httpx.Response(404, json={})

    c = SandboxClient("https://c.example", API_KEY, transport=httpx.MockTransport(handler), retries=0, direct_data_plane="never", reconnect=True)
    sbx = c.create(secrets={"K": SECRET})
    events = list(sbx.exec_stream("cmd"))
    assert calls[0] == 2
    stdout_text = "".join(e.data for e in events if e.type == "stdout")
    assert stdout_text == f"head:{REDACTED} after €\n"
    assert partial not in stdout_text
    assert any(e.type == "start" and e.dropped == 60 for e in events)


def test_masks_transport_json_stop_errors_registers_dp_token_and_prunes_on_delete():
    from blinkvm import _client

    dp_token = "dp_tok_py_direct_secret_9988"  # gitleaks:allow (test fixture, not a credential)
    dp_info = dict(INFO, dataPlane={"url": "http://10.0.0.5:7070/v1/sandboxes/sbx_sec", "token": dp_token})
    mode = ["ok"]

    def handler(req: httpx.Request) -> httpx.Response:
        if req.method == "POST" and req.url.path == "/v1/sandboxes":
            return httpx.Response(201, json=dp_info)
        if req.method == "DELETE" and req.url.path == "/v1/sandboxes/sbx_sec":
            return httpx.Response(200, json={**dp_info, "status": "deleted"})
        if req.method == "GET" and req.url.path == "/v1/sandboxes/sbx_sec":
            return httpx.Response(200, json=INFO)
        if mode[0] == "broken_ndjson":
            return httpx.Response(200, content=f'{{"type":"stdout","data":"{SECRET}'.encode(), headers={"content-type": "application/x-ndjson"})
        if mode[0] == "bad_json":
            return httpx.Response(200, content=f"not-json {SECRET} {dp_token}".encode(), headers={"content-type": "application/json"})
        if mode[0] == "transport":
            raise httpx.ConnectError(f"dial failed {SECRET} {dp_token}", request=req)
        if req.url.path.endswith("/exec"):
            return httpx.Response(200, json={"exitCode": 0, "pid": 1, "stdout": f"out={SECRET}", "stderr": ""})
        return httpx.Response(404, json={})

    c = SandboxClient("https://c.example", API_KEY, transport=httpx.MockTransport(handler), retries=0, direct_data_plane="never", reconnect=False)
    sbx = c.create(secrets={"K": SECRET})
    assert c._mask_err_text(f"tok {dp_token}") == f"tok {REDACTED}"

    # Broken NDJSON line must not leak raw line via message or __cause__ (JSONDecodeError.doc).
    mode[0] = "broken_ndjson"
    with pytest.raises(SandboxError) as nd_exc:
        list(sbx.exec_stream("cmd"))
    assert SECRET not in str(nd_exc.value)
    assert nd_exc.value.__cause__ is None

    # Bad JSON response masks both str(err) and err.doc with no unmasked __cause__.
    mode[0] = "bad_json"
    with pytest.raises(json.JSONDecodeError) as j_exc:
        sbx.logs()
    assert SECRET not in str(j_exc.value) and dp_token not in str(j_exc.value)
    assert SECRET not in j_exc.value.doc and dp_token not in j_exc.value.doc
    assert j_exc.value.__cause__ is None

    # TransportError raised out of request/exec is masked with no unmasked __cause__.
    mode[0] = "transport"
    with pytest.raises(httpx.ConnectError) as t_exc:
        sbx.logs()
    assert SECRET not in str(t_exc.value) and dp_token not in str(t_exc.value)
    assert t_exc.value.__cause__ is None

    # _Stop.wait() masks host_stopping fix when deadline has expired.
    stop = _client._Stop(mask=c._mask_err_text)
    stop.fields = {"fix": f"retry with {SECRET} and {dp_token}"}
    stop.until = _client._now() - 1.0
    with pytest.raises(SandboxError) as s_exc:
        stop.wait()
    assert s_exc.value.fix is not None
    assert SECRET not in s_exc.value.fix and dp_token not in s_exc.value.fix

    # delete() prunes per-sandbox secrets and dataPlane.token, while keeping API_KEY masked.
    mode[0] = "ok"
    sbx.delete()
    assert c._mask_err_text(f"after {dp_token}") == f"after {dp_token}"
    assert c._mask_err_text(f"after {API_KEY}") == f"after {REDACTED}"
    reattached = c.get("sbx_sec")
    assert reattached.exec("env").stdout == f"out={SECRET}"


def test_async_dropped_gap_transport_json_and_delete_pruning():
    dp_token = "dp_tok_async_secret_445566"
    dp_info = dict(INFO, dataPlane={"url": "http://10.0.0.5:7070/v1/sandboxes/sbx_sec", "token": dp_token})
    mode = ["ok"]

    def handler(req: httpx.Request) -> httpx.Response:
        if req.method == "POST" and req.url.path == "/v1/sandboxes":
            return httpx.Response(201, json=dp_info)
        if req.method == "DELETE" and req.url.path == "/v1/sandboxes/sbx_sec":
            return httpx.Response(200, json={**dp_info, "status": "deleted"})
        if req.method == "GET" and req.url.path == "/v1/sandboxes/sbx_sec":
            return httpx.Response(200, json=INFO)
        if mode[0] == "transport":
            raise httpx.ConnectError(f"async dial failed {SECRET} {dp_token}", request=req)
        if mode[0] == "bad_json":
            return httpx.Response(200, content=f"bad {SECRET} {dp_token}".encode(), headers={"content-type": "application/json"})
        if req.url.path.endswith("/exec"):
            return httpx.Response(200, json={"exitCode": 0, "pid": 1, "stdout": f"out={SECRET}", "stderr": ""})
        return httpx.Response(404, json={})

    async def go():
        c = AsyncSandboxClient("https://c.example", API_KEY, transport=httpx.MockTransport(handler), retries=0, direct_data_plane="never", reconnect=False)
        sbx = await c.create(secrets={"K": SECRET})
        assert c._mask_err_text(f"tok {dp_token}") == f"tok {REDACTED}"

        mode[0] = "transport"
        with pytest.raises(httpx.ConnectError) as t_exc:
            await sbx.logs()
        assert SECRET not in str(t_exc.value) and dp_token not in str(t_exc.value)

        mode[0] = "bad_json"
        with pytest.raises(json.JSONDecodeError) as j_exc:
            await sbx.logs()
        assert SECRET not in j_exc.value.doc and dp_token not in j_exc.value.doc

        mode[0] = "ok"
        await sbx.delete()
        assert c._mask_err_text(f"after {dp_token}") == f"after {dp_token}"
        assert c._mask_err_text(f"after {API_KEY}") == f"after {REDACTED}"
        reattached = await c.get("sbx_sec")
        assert (await reattached.exec("env")).stdout == f"out={SECRET}"
        await c.aclose()

    asyncio.run(go())


def test_secret_rule_error_redaction_preserves_scope_and_placeholder():
    rule_secret = "sk-live-py-rule-secret-998877"
    placeholder = "blink_sec_0011223344556677"
    mode = ["create-err"]

    def handler(req: httpx.Request) -> httpx.Response:
        if req.method == "POST" and req.url.path == "/v1/sandboxes":
            if mode[0] == "create-err":
                return httpx.Response(
                    403,
                    json={
                        "error": {
                            "code": "scope_required",
                            "scope": "secrets",
                            "message": f"denied env={SECRET} rule={rule_secret} ph={placeholder}",
                        }
                    },
                )
            return httpx.Response(201, json=INFO)
        if req.method == "PUT" and req.url.path.endswith("/secret-rules/OPENAI_API_KEY"):
            return httpx.Response(
                403,
                json={
                    "error": {
                        "code": "scope_required",
                        "scope": "secrets",
                        "message": f"missing env={SECRET} rule={rule_secret} ph={placeholder}",
                    }
                },
            )
        return httpx.Response(404, json={})

    c = SandboxClient("https://c.example", API_KEY, transport=httpx.MockTransport(handler), retries=0, direct_data_plane="never")
    with pytest.raises(SandboxError) as ce:
        c.create(
            secrets={"K": SECRET},
            secret_rules=[{"name": "OPENAI_API_KEY", "value": rule_secret, "hosts": ["api.openai.com"]}],
        )
    assert ce.value.code == "scope_required" and ce.value.scope == "secrets"
    assert SECRET not in str(ce.value) and rule_secret not in str(ce.value) and placeholder in str(ce.value)

    mode[0] = "ok"
    sbx = c.create(secrets={"K": SECRET})
    with pytest.raises(SandboxError) as re_exc:
        sbx.set_secret_rule("OPENAI_API_KEY", value=rule_secret, hosts=["api.openai.com"])
    assert re_exc.value.code == "scope_required" and re_exc.value.scope == "secrets"
    assert SECRET not in str(re_exc.value) and rule_secret not in str(re_exc.value) and placeholder in str(re_exc.value)

    async def go():
        ac = AsyncSandboxClient("https://c.example", API_KEY, transport=httpx.MockTransport(handler), retries=0, direct_data_plane="never")
        mode[0] = "create-err"
        with pytest.raises(SandboxError) as ace:
            await ac.create(
                secrets={"K": SECRET},
                secret_rules=[{"name": "OPENAI_API_KEY", "value": rule_secret, "hosts": ["api.openai.com"]}],
            )
        assert ace.value.code == "scope_required" and ace.value.scope == "secrets"
        assert SECRET not in str(ace.value) and rule_secret not in str(ace.value) and placeholder in str(ace.value)

        mode[0] = "ok"
        asbx = await ac.create(secrets={"K": SECRET})
        with pytest.raises(SandboxError) as are_exc:
            await asbx.set_secret_rule("OPENAI_API_KEY", value=rule_secret, hosts=["api.openai.com"])
        assert are_exc.value.code == "scope_required" and are_exc.value.scope == "secrets"
        assert SECRET not in str(are_exc.value) and rule_secret not in str(are_exc.value) and placeholder in str(are_exc.value)
        await ac.aclose()

    asyncio.run(go())
