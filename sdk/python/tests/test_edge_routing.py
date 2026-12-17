from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

import httpx
import pytest

import blinkvm._sandbox as _sbx_mod
from blinkvm import AsyncSandbox, AsyncSandboxClient, Sandbox, SandboxClient, SandboxError

CTRL = "https://api.example.test"
EDGE = "https://usw2.edge.example.test"


def _iso(offset_s: float) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=offset_s)).isoformat().replace("+00:00", "Z")


def _edge(token: str, renew_s: float = 45.0, exp_s: float = 60.0, domain: str = "usw2.example.test") -> Dict[str, Any]:
    return {
        "url": EDGE,
        "region": "us-west-2",
        "token": token,
        "expiresAt": _iso(exp_s),
        "renewAfter": _iso(renew_s),
        "domain": domain,
    }


def _info(**overrides: Any) -> Dict[str, Any]:
    base: Dict[str, Any] = {
        "id": "h-aabb-0011",
        "status": "running",
        "size": "default",
        "image": "template:default",
        "labels": {},
        "metadata": {},
        "network": {"mode": "open"},
        "createdAt": "2026-12-15T00:00:00Z",
        "expiresAt": "2026-12-15T00:10:00Z",
        "envNames": [],
        "dataPlane": None,
        "memorySnapshots": True,
        "usage": {"seconds": 0, "costUsd": 0},
        "timings": {},
        "backend": "microvm",
        "host": "h-aabb",
        "path": "host-via-controller",
    }
    base.update(overrides)
    return base


def _ndjson(*events: Dict[str, Any]) -> httpx.Response:
    body = "".join(json.dumps(e) + "\n" for e in events).encode("utf-8")
    return httpx.Response(200, content=body, headers={"content-type": "application/x-ndjson"})


def test_sync_client_routes_to_regional_edge_streams_with_call_id_and_renews_idempotent_401() -> None:
    seen: List[Dict[str, Any]] = []
    tok1 = "v2.py_sync_edge_tok_11111.sig"
    tok2 = "v2.py_sync_edge_tok_22222.sig"
    fail_once = {"flag": True}

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append({
            "origin": f"{req.url.scheme}://{req.url.host}",
            "method": req.method,
            "path": req.url.path,
            "query": str(req.url.query, "utf-8"),
            "auth": req.headers.get("authorization"),
        })
        if req.url.host == "api.example.test" and req.method == "POST" and req.url.path == "/v1/sandboxes":
            return httpx.Response(201, json=_info(edgeDataPlane=_edge(tok1)))
        if req.url.host == "api.example.test" and req.url.path == "/v1/sandboxes/h-aabb-0011/token":
            return httpx.Response(201, json=_edge(tok2))
        if req.url.host == "usw2.edge.example.test" and req.url.path == "/v1/sandboxes/h-aabb-0011/exec":
            if req.url.params.get("stream") == "1":
                payload = json.loads(req.content)
                assert payload.get("callId")
                return _ndjson(
                    {"type": "start", "pid": 12},
                    {"type": "stdout", "data": "sync-edge-stream\n", "seq": 1},
                    {"type": "exit", "exitCode": 0, "seq": 2},
                )
            return httpx.Response(200, json={"exitCode": 0, "stdout": "sync-edge-unary\n", "stderr": "", "pid": 3})
        if req.url.host == "usw2.edge.example.test" and req.url.path == "/v1/sandboxes/h-aabb-0011/files":
            if fail_once["flag"]:
                fail_once["flag"] = False
                return httpx.Response(401, json={"error": {"code": "token_expired", "message": "expired"}})
            return httpx.Response(200, content=b"file-ok")
        return httpx.Response(404, json={"error": {"code": "not_found", "message": str(req.url)}})

    with SandboxClient(CTRL, "odr_sk_ctrl", transport=httpx.MockTransport(handler), retries=0) as client:
        sbx = client.create()
        seen.clear()
        # Default exec streams with callId directly to regional edge.
        r = sbx.exec("echo hi")
        assert r.stdout == "sync-edge-stream\n"
        assert seen[0]["origin"] == EDGE
        assert seen[0]["query"] == "stream=1"
        assert seen[0]["auth"] == f"Bearer {tok1}"

        # Idempotent GET /files retries once after 401 token_expired -> POST /token -> tok2.
        seen.clear()
        assert sbx.files.read("/tmp/x") == b"file-ok"
        assert seen[0]["origin"] == EDGE
        assert seen[0]["auth"] == f"Bearer {tok1}"
        assert seen[1]["origin"] == CTRL
        assert seen[1]["path"] == "/v1/sandboxes/h-aabb-0011/token"
        assert seen[2]["origin"] == EDGE
        assert seen[2]["auth"] == f"Bearer {tok2}"


def test_sync_exec_outlives_grant_expiry_and_never_resends_unary_exec_on_401() -> None:
    tok1 = "v2.py_short_tok_111.sig"
    tok2 = "v2.py_fresh_tok_222.sig"
    counts = {"exec_posts": 0, "reattach": 0, "mints": 0}

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.host == "api.example.test" and req.method == "POST" and req.url.path == "/v1/sandboxes":
            return httpx.Response(201, json=_info(edgeDataPlane=_edge(tok1)))
        if req.url.host == "api.example.test" and req.url.path == "/v1/sandboxes/h-aabb-0011/token":
            counts["mints"] += 1
            return httpx.Response(201, json=_edge(tok2))
        if req.url.host == "usw2.edge.example.test" and req.url.path == "/v1/sandboxes/h-aabb-0011/exec":
            counts["exec_posts"] += 1
            if req.url.params.get("stream") == "1":
                return _ndjson(
                    {"type": "start", "pid": 55},
                    {"type": "stdout", "data": "first-", "seq": 1},
                    {"type": "error", "code": "token_expired", "message": "token has expired"},
                )
            return httpx.Response(401, json={"error": {"code": "token_expired", "message": "token has expired"}})
        if req.url.host == "usw2.edge.example.test" and req.url.path == "/v1/sandboxes/h-aabb-0011/processes/55/output":
            counts["reattach"] += 1
            assert req.headers.get("authorization") == f"Bearer {tok2}"
            assert req.url.params.get("from") == "1"
            return _ndjson(
                {"type": "stdout", "data": "second\n", "seq": 2},
                {"type": "exit", "exitCode": 0, "seq": 3},
            )
        return httpx.Response(404)

    with SandboxClient(CTRL, "odr_sk_ctrl", transport=httpx.MockTransport(handler), retries=0) as client:
        sbx = client.create()
        # 1. Streaming exec survives mid-stream token_expired: renews grant and reattaches; POST /exec sent ONCE.
        r = sbx.exec("npm ci && npm run build")
        assert r.stdout == "first-second\n"
        assert counts == {"exec_posts": 1, "reattach": 1, "mints": 1}

        # 2. Unary POST /exec (reconnect=False, no callId) NEVER re-sends on 401.
        counts["exec_posts"] = 0
        with pytest.raises(SandboxError) as exc:
            sbx.exec("echo once", reconnect=False)
        assert exc.value.status == 401
        assert exc.value.code == "token_expired"
        assert counts["exec_posts"] == 1


def test_sync_network_error_on_post_respects_connect_vs_midflight_and_reattaches() -> None:
    tok1 = "v2.py_net_tok_111.sig"
    mode = {"err": "read"}
    counts = {"edge_exec": 0, "ctrl_exec": 0, "ctrl_find": 0, "ctrl_out": 0}

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.host == "api.example.test" and req.method == "POST" and req.url.path == "/v1/sandboxes":
            return httpx.Response(201, json=_info(edgeDataPlane=_edge(tok1)))
        if req.url.host == "api.example.test" and req.method == "GET" and req.url.path == "/v1/sandboxes/h-aabb-0011":
            return httpx.Response(200, json=_info(edgeDataPlane=_edge(tok1)))
        if req.url.host == "usw2.edge.example.test" and req.url.path == "/v1/sandboxes/h-aabb-0011/exec":
            counts["edge_exec"] += 1
            if mode["err"] == "read":
                raise httpx.ReadError("connection reset mid-exec")
            raise httpx.ConnectError("edge refused")
        if req.url.host == "api.example.test" and req.url.path == "/v1/sandboxes/h-aabb-0011/exec":
            counts["ctrl_exec"] += 1
            return httpx.Response(200, json={"exitCode": 0, "stdout": "ctrl-connect\n", "stderr": "", "pid": 4})
        if req.url.host == "api.example.test" and req.url.path == "/v1/sandboxes/h-aabb-0011/processes":
            counts["ctrl_find"] += 1
            return httpx.Response(200, json={"callOnce": True, "processes": [{"pid": 91, "callId": req.url.params.get("callId")}]})
        if req.url.host == "api.example.test" and req.url.path == "/v1/sandboxes/h-aabb-0011/processes/91/output":
            counts["ctrl_out"] += 1
            return _ndjson({"type": "stdout", "data": "ctrl-reattach\n", "seq": 1}, {"type": "exit", "exitCode": 0, "seq": 2})
        return httpx.Response(404)

    with SandboxClient(CTRL, "odr_sk_ctrl", transport=httpx.MockTransport(handler), retries=0) as client:
        sbx = client.create()
        # 1. Mid-flight ReadError on unary POST /exec MUST NOT resend to controller.
        with pytest.raises(httpx.ReadError):
            sbx.exec("echo dangerous", reconnect=False)
        assert counts["edge_exec"] == 1
        assert counts["ctrl_exec"] == 0

        # 2. Refresh -> mid-flight ReadError on streaming exec (with callId) checks findCall over controller and reattaches.
        sbx.refresh()
        r = sbx.exec("npm run migrate")
        assert r.stdout == "ctrl-reattach\n"
        assert counts["ctrl_exec"] == 0
        assert counts["ctrl_find"] == 1
        assert counts["ctrl_out"] == 1

        # 3. Refresh -> connect-phase ConnectError falls back even for unary POST /exec.
        sbx.refresh()
        mode["err"] = "connect"
        r2 = sbx.exec("echo safe-connect", reconnect=False)
        assert r2.stdout == "ctrl-connect\n"
        assert counts["ctrl_exec"] == 1


def test_sync_edge_down_404_and_503_502_fallback_to_controller() -> None:
    tok1 = "v2.py_down_tok_111.sig"
    mode = {"edge": "route404", "ctrl_deny": False}
    seen: List[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.host == "api.example.test" and req.method == "POST" and req.url.path == "/v1/sandboxes":
            return httpx.Response(201, json=_info(edgeDataPlane=_edge(tok1)))
        if req.url.host == "api.example.test" and req.method == "GET" and req.url.path == "/v1/sandboxes/h-aabb-0011":
            return httpx.Response(200, json=_info(edgeDataPlane=_edge(tok1)))
        origin = f"{req.url.scheme}://{req.url.host}"
        if req.url.path.endswith("/files"):
            seen.append(f"{req.method}:{origin}")
            if req.url.host == "usw2.edge.example.test":
                if mode["edge"] == "route404":
                    return httpx.Response(404, json={"error": {"code": "not_found", "message": "sandbox not found in this region"}})
                if mode["edge"] == "file404":
                    return httpx.Response(404, json={"error": {"code": "not_found", "message": "file not found"}})
                if mode["edge"] == "policy503":
                    return httpx.Response(503, json={"error": {"code": "policy_unavailable", "message": "lease expired"}})
                if mode["edge"] == "alb502":
                    return httpx.Response(502, text="502 Bad Gateway")
            if mode["ctrl_deny"]:
                return httpx.Response(403, json={"error": {"code": "forbidden", "message": "denied by controller"}})
            return httpx.Response(200, content=b"ctrl-file")
        if req.url.path.endswith("/exec"):
            seen.append(f"{req.method}:{origin}")
            if req.url.host == "usw2.edge.example.test":
                if mode["edge"] == "route404":
                    return httpx.Response(404, json={"error": {"code": "not_found", "message": "sandbox not found in this region"}})
                if mode["edge"] == "policy503":
                    return httpx.Response(503, json={"error": {"code": "policy_unavailable", "message": "lease expired"}})
                if mode["edge"] == "alb502":
                    return httpx.Response(502, text="502 Bad Gateway")
            return httpx.Response(200, json={"exitCode": 0, "stdout": "ctrl-exec\n", "stderr": "", "pid": 8})
        return httpx.Response(404)

    with SandboxClient(CTRL, "odr_sk_ctrl", transport=httpx.MockTransport(handler), retries=0) as client:
        sbx = client.create()
        # 1. Edge 404 ("sandbox not found in this region") falls back to controller for POST /exec.
        assert sbx.exec("echo hi", reconnect=False).stdout == "ctrl-exec\n"
        assert seen == [f"POST:{EDGE}", f"POST:{CTRL}"]

        # 2. Host 404 ("file not found") stays direct and does NOT fall back.
        seen.clear()
        mode["edge"] = "file404"
        with pytest.raises(SandboxError) as exc_nf:
            sbx.files.read("/missing")
        assert exc_nf.value.status == 404
        assert seen == [f"GET:{EDGE}"]

        # 3. Edge 404 with controller enforcing auth surfaces controller's 403.
        seen.clear()
        mode["edge"] = "route404"
        mode["ctrl_deny"] = True
        with pytest.raises(SandboxError) as exc_403:
            sbx.files.read("/secret")
        assert exc_403.value.status == 403
        assert seen == [f"GET:{EDGE}", f"GET:{CTRL}"]
        mode["ctrl_deny"] = False

        # 4. Edge 503 policy_unavailable falls back to controller for POST /exec too.
        sbx.refresh()
        seen.clear()
        mode["edge"] = "policy503"
        assert sbx.exec("echo after-503", reconnect=False).stdout == "ctrl-exec\n"
        assert seen == [f"POST:{EDGE}", f"POST:{CTRL}"]

        # 5. ALB 502 falls back for idempotent GET, and does NOT resend unary POST /exec.
        sbx.refresh()
        seen.clear()
        mode["edge"] = "alb502"
        assert sbx.files.read("/ok") == b"ctrl-file"
        assert seen == [f"GET:{EDGE}", f"GET:{CTRL}"]

        sbx.refresh()
        seen.clear()
        with pytest.raises(SandboxError) as exc_502:
            sbx.exec("echo no-dup", reconnect=False)
        assert exc_502.value.status == 502
        assert seen == [f"POST:{EDGE}"]


def test_sync_client_never_falls_back_on_token_revoked_and_masks_edge_token() -> None:
    edge_tok = "v2.py_secret_revoked_tok_xyz99.sig"
    ctrl_dp = {"count": 0}

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.host == "api.example.test" and req.url.path == "/v1/sandboxes":
            return httpx.Response(201, json=_info(edgeDataPlane=_edge(edge_tok)))
        if req.url.host == "api.example.test" and "/exec" in req.url.path:
            ctrl_dp["count"] += 1
            return httpx.Response(200, json={"exitCode": 0, "stdout": "bad", "stderr": ""})
        if req.url.host == "usw2.edge.example.test":
            return httpx.Response(401, json={"error": {"code": "token_revoked", "message": f"revoked {edge_tok}"}})
        return httpx.Response(404)

    with SandboxClient(CTRL, "odr_sk_ctrl", transport=httpx.MockTransport(handler), retries=0) as client:
        sbx = client.create()
        with pytest.raises(SandboxError) as exc:
            sbx.exec("echo nope")
        assert exc.value.code == "token_revoked"
        assert edge_tok not in str(exc.value)
        assert "[REDACTED]" in str(exc.value)
        assert ctrl_dp["count"] == 0


def test_async_client_fallback_on_501_and_transport_error() -> None:
    tok1 = "v2.py_async_edge_tok_111.sig"
    tok2 = "v2.py_async_edge_tok_222.sig"
    origins: List[str] = []
    mode = {"v": "501"}

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.host == "api.example.test" and req.method == "POST" and req.url.path == "/v1/sandboxes":
            return httpx.Response(201, json=_info(edgeDataPlane=_edge(tok1, renew_s=-10.0, exp_s=0.5)))
        if req.url.host == "api.example.test" and req.method == "GET" and req.url.path == "/v1/sandboxes/h-aabb-0011":
            return httpx.Response(200, json=_info(edgeDataPlane=_edge(tok2, renew_s=45.0, exp_s=60.0)))
        if req.url.host == "api.example.test" and req.url.path == "/v1/sandboxes/h-aabb-0011/token":
            return httpx.Response(501, json={"error": {"code": "not_configured", "message": "edge off"}})
        if req.url.path.endswith("/files"):
            origins.append(f"{req.url.scheme}://{req.url.host}")
            if req.url.host == "usw2.edge.example.test" and mode["v"] == "transport":
                raise httpx.ConnectError("edge unreachable")
            return httpx.Response(200, content=b"ok-bytes")
        return httpx.Response(404)

    async def run() -> None:
        async with AsyncSandboxClient(CTRL, "odr_sk_ctrl", transport=httpx.MockTransport(handler), retries=0) as client:
            sbx = await client.create()
            # 1. 501 not_configured falls back cleanly to controller.
            assert await sbx.read_file("/a") == b"ok-bytes"
            assert origins == [CTRL]
            # 2. refresh() re-enables edge; transport failure falls back to controller.
            sbx._set(await client._json("GET", f"/v1/sandboxes/{sbx.id}"))
            mode["v"] = "transport"
            assert await sbx.read_file("/b") == b"ok-bytes"
            assert origins == [CTRL, EDGE, CTRL]
            # 3. Subsequent call stays on controller until next refresh.
            assert await sbx.read_file("/c") == b"ok-bytes"
            assert origins == [CTRL, EDGE, CTRL, CTRL]

    asyncio.run(run())


def test_high_level_async_and_sync_sandbox_edge_routing_reattach_and_domain(monkeypatch: pytest.MonkeyPatch) -> None:
    tok1 = "v2.py_hi_edge_tok_111.sig"
    tok2 = "v2.py_hi_edge_tok_222.sig"
    tok3 = "v2.py_hi_edge_tok_333.sig"
    seen: List[Dict[str, Any]] = []
    counts = {"fg_exec": 0, "bg_out": 0}

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append({
            "origin": f"{req.url.scheme}://{req.url.host}",
            "method": req.method,
            "path": req.url.path,
            "query": str(req.url.query, "utf-8"),
            "auth": req.headers.get("authorization"),
        })
        if req.url.host == "api.example.test" and req.method == "POST" and req.url.path == "/v1/sandboxes":
            return httpx.Response(201, json=_info(edgeDataPlane=_edge(tok1, domain="usw2.example.test")))
        if req.url.host == "api.example.test" and req.method == "POST" and req.url.path == "/v1/sandboxes/h-aabb-0011/token":
            return httpx.Response(201, json=_edge(tok2, domain="usw2.example.test"))
        if req.url.host == "api.example.test" and req.method == "GET" and req.url.path == "/v1/sandboxes/h-aabb-0011":
            return httpx.Response(200, json=_info(status="paused"))
        if req.url.host == "api.example.test" and req.method == "POST" and req.url.path == "/v1/sandboxes/h-aabb-0011/resume":
            return httpx.Response(200, json=_info(edgeDataPlane=_edge(tok3, domain="use2.example.test")))
        if req.url.host == "api.example.test" and req.method == "POST" and req.url.path == "/v1/sandboxes/h-aabb-0011/connect":
            return httpx.Response(200, json=_info(edgeDataPlane=_edge(tok3, domain="use2.example.test")))
        if req.url.host == "usw2.edge.example.test" and req.url.path == "/v1/sandboxes/h-aabb-0011/exec":
            payload = json.loads(req.content)
            if payload.get("background"):
                return httpx.Response(200, json={"pid": 66})
            counts["fg_exec"] += 1
            assert req.url.params.get("stream") == "1"
            assert payload.get("callId")
            return _ndjson(
                {"type": "start", "pid": 44},
                {"type": "stdout", "data": "hi-", "seq": 1},
                {"type": "error", "code": "token_expired", "message": "expired"},
            )
        if req.url.host == "usw2.edge.example.test" and req.url.path == "/v1/sandboxes/h-aabb-0011/processes/44/output":
            assert req.headers.get("authorization") == f"Bearer {tok2}"
            return _ndjson({"type": "stdout", "data": "edge\n", "seq": 2}, {"type": "exit", "exitCode": 0, "seq": 3})
        if req.url.host == "usw2.edge.example.test" and req.url.path == "/v1/sandboxes/h-aabb-0011/processes/66/output":
            counts["bg_out"] += 1
            if counts["bg_out"] == 1:
                return _ndjson(
                    {"type": "stdout", "data": "bg1-", "seq": 1},
                    {"type": "error", "code": "token_expired", "message": "expired"},
                )
            return _ndjson({"type": "stdout", "data": "bg2\n", "seq": 2}, {"type": "exit", "exitCode": 0, "seq": 3})
        return httpx.Response(404, json={"error": {"code": "not_found", "message": str(req.url)}})

    monkeypatch.setattr(
        _sbx_mod._Http,
        "client",
        lambda self: httpx.AsyncClient(
            base_url=self.conn.api_url,
            transport=httpx.MockTransport(handler),
            headers={"authorization": f"Bearer {self.conn.api_key}"},
        ),
    )

    async def run() -> None:
        sbx = await AsyncSandbox.create(api_key="odr_sk_ctrl", api_url=CTRL)
        assert sbx.sandbox_domain == "usw2.example.test"
        assert sbx.ports.host(3000) == "3000-h-aabb-0011.usw2.example.test"

        # Foreground streaming commands.run survives grant expiry without re-running POST /exec.
        # Each command names its user: the default user's one-time read is test_default_user.py's.
        r = await sbx.commands.run("echo hi", user="user")
        assert r.stdout == "hi-edge\n"
        assert counts["fg_exec"] == 1

        # Background handle.wait() survives mid-stream token_expired by renewing and reattaching from seq=1.
        h = await sbx.commands.run("sleep 70", background=True, user="user")
        bg = await h.wait()
        assert bg.stdout == "bg1-bg2\n"
        assert counts["bg_out"] == 2

        # Explicit domain overrides edge.domain.
        sbx_explicit = await AsyncSandbox.create(api_key="odr_sk_ctrl", api_url=CTRL, domain="override.example.test")
        assert sbx_explicit.sandbox_domain == "override.example.test"

        # Resuming a paused sandbox updates sandbox_domain to the resumed region's edge.domain!
        resumed = await AsyncSandbox.connect("h-aabb-0011", api_key="odr_sk_ctrl", api_url=CTRL)
        assert resumed.sandbox_domain == "use2.example.test"

    asyncio.run(run())

    # Sync wrapper delegates sandbox_domain cleanly too.
    sync_sbx = Sandbox.create(api_key="odr_sk_ctrl", api_url=CTRL)
    assert sync_sbx.sandbox_domain == "usw2.example.test"


def test_p2_post_forward_503_non_replayable_streams_and_non_connect_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    tok1 = "v2.py_p2_edge_tok_111.sig"
    mode = {"edge": "interrupted503"}
    origins: List[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.host == "api.example.test" and req.method == "POST" and req.url.path == "/v1/sandboxes":
            return httpx.Response(201, json=_info(edgeDataPlane=_edge(tok1)))
        if req.url.host == "api.example.test" and req.method == "GET" and req.url.path == "/v1/sandboxes/h-aabb-0011":
            return httpx.Response(200, json=_info(edgeDataPlane=_edge(tok1)))
        origin = f"{req.url.scheme}://{req.url.host}"
        if req.url.path.endswith("/exec"):
            origins.append(f"{req.method}:{origin}")
            if req.url.host == "usw2.edge.example.test":
                if mode["edge"] == "interrupted503":
                    return httpx.Response(503, json={"error": {"code": "policy_interrupted", "message": "lease lapsed"}})
                if mode["edge"] == "serviceInterrupted503":
                    return httpx.Response(503, json={"error": {"code": "service_interrupted", "message": "service paused"}})
                if mode["edge"] == "readTimeout":
                    raise httpx.ReadTimeout("slow command timed out")
                return httpx.Response(200, json={"exitCode": 0, "stdout": "edge-still-on\n", "stderr": "", "pid": 7})
            return httpx.Response(200, json={"exitCode": 0, "stdout": "ctrl-exec\n", "stderr": "", "pid": 8})
        if req.url.path.endswith("/files"):
            origins.append(f"{req.method}:{origin}")
            if req.url.host == "usw2.edge.example.test":
                if mode["edge"] == "route404":
                    return httpx.Response(404, json={"error": {"code": "not_found", "message": "sandbox not found in this region"}})
                if mode["edge"] == "policy503":
                    return httpx.Response(503, json={"error": {"code": "policy_unavailable", "message": "lease expired"}})
            return httpx.Response(200, content=b"ctrl-ok")
        return httpx.Response(404)

    # 1. Sync SandboxClient: post-forward 503 policy_interrupted/service_interrupted MUST NOT resend unary POST /exec.
    with SandboxClient(CTRL, "odr_sk_ctrl", transport=httpx.MockTransport(handler), retries=0) as client:
        sbx = client.create()
        with pytest.raises(SandboxError) as exc_pi:
            sbx.exec("echo once", reconnect=False)
        assert exc_pi.value.status == 503
        assert exc_pi.value.code == "policy_interrupted"
        assert origins == [f"POST:{EDGE}"]

        sbx.refresh()
        origins.clear()
        mode["edge"] = "serviceInterrupted503"
        with pytest.raises(SandboxError) as exc_si:
            sbx.exec("echo once2", reconnect=False)
        assert exc_si.value.status == 503
        assert exc_si.value.code == "service_interrupted"
        assert origins == [f"POST:{EDGE}"]

        # 2. Non-replayable iterator body on PUT /files MUST NOT replay/fallback on edge 404 or 503.
        def _chunks():
            yield b"chunk1"
            yield b"chunk2"

        sbx.refresh()
        origins.clear()
        mode["edge"] = "route404"
        with pytest.raises(SandboxError) as exc_404:
            sbx._call("PUT", "/files", params={"path": "/tmp/s1"}, content=_chunks())
        assert exc_404.value.status == 404
        assert origins == [f"PUT:{EDGE}"]

        sbx.refresh()
        origins.clear()
        mode["edge"] = "policy503"
        with pytest.raises(SandboxError) as exc_503:
            sbx._call("PUT", "/files", params={"path": "/tmp/s2"}, content=_chunks())
        assert exc_503.value.status == 503
        assert origins == [f"PUT:{EDGE}"]

        # 2b. Sync SandboxClient: ReadTimeout MUST NOT disable edge or replay to controller.
        sbx.refresh()
        origins.clear()
        mode["edge"] = "readTimeout"
        with pytest.raises(httpx.ReadTimeout):
            sbx.exec("sleep 99", reconnect=False)
        assert origins == [f"POST:{EDGE}"]
        origins.clear()
        mode["edge"] = "ok"
        assert sbx.exec("echo still-edge", reconnect=False).stdout == "edge-still-on\n"
        assert origins == [f"POST:{EDGE}"]

    # 3. High-level AsyncSandbox: ReadTimeout (non-ConnectTimeout) MUST NOT disable edge for subsequent calls.
    monkeypatch.setattr(
        _sbx_mod._Http,
        "client",
        lambda self: httpx.AsyncClient(
            base_url=self.conn.api_url,
            transport=httpx.MockTransport(handler),
            headers={"authorization": f"Bearer {self.conn.api_key}"},
        ),
    )

    async def run_timeout_check() -> None:
        sbx = await AsyncSandbox.create(api_key="odr_sk_ctrl", api_url=CTRL)
        origins.clear()
        mode["edge"] = "readTimeout"
        with pytest.raises(_sbx_mod.TimeoutException):
            await sbx._req("POST", "/exec", json_body={"cmd": "sleep 99"})
        assert origins == [f"POST:{EDGE}"]
        # Edge MUST still be enabled on the next call!
        origins.clear()
        mode["edge"] = "ok"
        res = await sbx._req("POST", "/exec", json_body={"cmd": "echo hi"})
        assert res.json()["stdout"] == "edge-still-on\n"
        assert origins == [f"POST:{EDGE}"]

    asyncio.run(run_timeout_check())


def test_async_sandbox_raw_401_503_and_504_edge_handling(monkeypatch: pytest.MonkeyPatch) -> None:
    tok1 = "v2.py_raw_tok_111.sig"
    tok2 = "v2.py_raw_tok_222.sig"
    mode = {"v": "expired401"}
    seen: List[str] = []

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.host == "api.example.test" and req.method == "POST" and req.url.path == "/v1/sandboxes":
            return httpx.Response(201, json=_info(edgeDataPlane=_edge(tok1)))
        if req.url.host == "api.example.test" and req.method == "POST" and req.url.path == "/v1/sandboxes/h-aabb-0011/token":
            return httpx.Response(201, json=_edge(tok2))
        origin = f"{req.url.scheme}://{req.url.host}"
        if "/ports/49999/" in req.url.path:
            seen.append(f"{req.method}:{origin}:{req.headers.get('authorization')}")
            if req.url.host == "usw2.edge.example.test":
                if mode["v"] == "expired401" and req.headers.get("authorization") == f"Bearer {tok1}":
                    return httpx.Response(401, json={"error": {"code": "token_expired", "message": "expired"}})
                if mode["v"] == "userApp401":
                    return httpx.Response(401, json={"error": {"code": "invalid_app_key", "message": "app denied"}})
                if mode["v"] == "policy503":
                    return httpx.Response(503, json={"error": {"code": "policy_unavailable", "message": "lease expired"}})
                return httpx.Response(200, json={"ok": True, "via": "edge"})
            return httpx.Response(200, json={"ok": True, "via": "ctrl"})
        if req.url.path.endswith("/files"):
            seen.append(f"{req.method}:{origin}")
            if req.url.host == "usw2.edge.example.test" and mode["v"] == "alb504":
                return httpx.Response(504, text="504 Gateway Timeout")
            return httpx.Response(200, content=b"ctrl-after-504")
        return httpx.Response(404)

    monkeypatch.setattr(
        _sbx_mod._Http,
        "client",
        lambda self: httpx.AsyncClient(
            base_url=self.conn.api_url,
            transport=httpx.MockTransport(handler),
            headers={"authorization": f"Bearer {self.conn.api_key}"},
        ),
    )

    async def run() -> None:
        sbx = await AsyncSandbox.create(api_key="odr_sk_ctrl", api_url=CTRL)

        # 1. raw=True hitting exact 401 token_expired renews grant and retries on edge.
        res1 = await sbx._req("POST", "/ports/49999/execute", json_body={"code": "1+1"}, raw=True, redact=False)
        assert res1.status_code == 200
        assert res1.json()["via"] == "edge"
        assert seen == [f"POST:{EDGE}:Bearer {tok1}", f"POST:{EDGE}:Bearer {tok2}"]

        # 2. raw=True hitting a user-app 401 (non-token_expired) passes through untouched without retrying.
        seen.clear()
        mode["v"] = "userApp401"
        res2 = await sbx._req("POST", "/ports/49999/execute", json_body={"code": "1+1"}, raw=True, redact=False)
        assert res2.status_code == 401
        assert res2.json()["error"]["code"] == "invalid_app_key"
        assert seen == [f"POST:{EDGE}:Bearer {tok2}"]

        # 3. raw=True hitting 503 policy_unavailable disables edge and falls back to controller.
        seen.clear()
        mode["v"] = "policy503"
        res3 = await sbx._req("POST", "/ports/49999/execute", json_body={"code": "1+1"}, raw=True, redact=False)
        assert res3.status_code == 200
        assert res3.json()["via"] == "ctrl"
        assert seen == [f"POST:{EDGE}:Bearer {tok2}", f"POST:{CTRL}:Bearer odr_sk_ctrl"]

        # 4. Edge HTTP 504 (mapped to TimeoutException) disables edge and falls back on idempotent GET.
        sbx._apply_edge(_edge(tok2), reset_disabled=True)
        seen.clear()
        mode["v"] = "alb504"
        res4 = await sbx._req("GET", "/files", params={"path": "/a"}, idempotent=True)
        assert res4.content == b"ctrl-after-504"
        assert seen == [f"GET:{EDGE}", f"GET:{CTRL}"]

    asyncio.run(run())
