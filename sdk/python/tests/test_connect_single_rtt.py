"""Tests for single-RTT POST /v1/sandboxes/{id}/connect in Python SDK (async + sync + client)."""

import asyncio
import json

import httpx
import pytest

from blinkvm import AsyncSandbox, AsyncSandboxClient, Sandbox, SandboxClient, SandboxNotFoundException
import blinkvm._sandbox as A

INFO = {
    "id": "h-ab12-0123456789abcdef",
    "status": "running",
    "size": "small",
    "image": "template:default",
    "labels": {},
    "metadata": {},
    "network": {"mode": "open"},
    "createdAt": "2026-12-15T00:00:00Z",
    "expiresAt": "2026-12-15T01:00:00Z",
    "envNames": [],
    "dataPlane": None,
    "memorySnapshots": True,
    "usage": {"seconds": 0, "costUsd": 0},
    "timings": {},
    "vcpus": 2,
    "memoryMB": 2048,
}

CONN = dict(api_key="odr_x", api_url="https://api.example.test")


def test_async_and_sync_connect_single_rtt(monkeypatch):
    seen = []

    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content.decode()) if req.content else None
        seen.append((req.method, req.url.path, body))
        if req.method == "POST" and req.url.path == f"/v1/sandboxes/{INFO['id']}/connect":
            return httpx.Response(200, json={**INFO, "alreadyRunning": True})
        return httpx.Response(404, json={"error": {"code": "not_found", "message": f"no route {req.method} {req.url.path}"}})

    monkeypatch.setattr(
        A._Http,
        "client",
        lambda self: httpx.AsyncClient(base_url=self.conn.api_url, transport=httpx.MockTransport(handler)),
    )

    sbx = asyncio.run(AsyncSandbox.connect(INFO["id"], timeout=300, **CONN))
    assert sbx.sandbox_id == INFO["id"]
    assert seen == [("POST", f"/v1/sandboxes/{INFO['id']}/connect", {"wait": True, "ttlSeconds": 300})]

    seen.clear()
    sync_sbx = Sandbox.connect(INFO["id"], timeout=120, **CONN)
    assert sync_sbx.sandbox_id == INFO["id"]
    assert seen == [("POST", f"/v1/sandboxes/{INFO['id']}/connect", {"wait": True, "ttlSeconds": 120})]


@pytest.mark.parametrize(
    ("status", "code", "msg"),
    [
        (404, "not_found", f"no route POST /v1/sandboxes/{INFO['id']}/connect"),
        (405, "method_not_allowed", "method not allowed"),
        (501, "not_implemented", "not implemented"),
    ],
)
def test_connect_falls_back_to_legacy_on_unsupported_route(monkeypatch, status, code, msg):
    seen = []

    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content.decode()) if req.content else None
        seen.append((req.method, req.url.path, body))
        if req.method == "POST" and req.url.path.endswith("/connect"):
            return httpx.Response(status, json={"error": {"code": code, "message": msg}})
        if req.method == "GET" and req.url.path == f"/v1/sandboxes/{INFO['id']}":
            return httpx.Response(200, json=INFO)
        if req.method == "POST" and req.url.path == f"/v1/sandboxes/{INFO['id']}/timeout":
            return httpx.Response(200, json=INFO)
        return httpx.Response(404, json={"error": {"code": "not_found", "message": "unexpected"}})

    monkeypatch.setattr(
        A._Http,
        "client",
        lambda self: httpx.AsyncClient(base_url=self.conn.api_url, transport=httpx.MockTransport(handler)),
    )

    sbx = asyncio.run(AsyncSandbox.connect(INFO["id"], timeout=90, **CONN))
    assert sbx.sandbox_id == INFO["id"]
    assert seen == [
        ("POST", f"/v1/sandboxes/{INFO['id']}/connect", {"wait": True, "ttlSeconds": 90}),
        ("GET", f"/v1/sandboxes/{INFO['id']}", None),
        ("POST", f"/v1/sandboxes/{INFO['id']}/timeout", {"ttlSeconds": 90, "extendOnly": True}),
    ]


def test_connect_does_not_fall_back_on_sandbox_not_found_or_501_not_configured(monkeypatch):
    seen = []

    def handler_404(req: httpx.Request) -> httpx.Response:
        seen.append((req.method, req.url.path))
        return httpx.Response(404, json={"error": {"code": "not_found", "message": "sandbox not found"}})

    monkeypatch.setattr(
        A._Http,
        "client",
        lambda self: httpx.AsyncClient(base_url=self.conn.api_url, transport=httpx.MockTransport(handler_404)),
    )
    with pytest.raises(SandboxNotFoundException):
        asyncio.run(AsyncSandbox.connect("h-missing-0000", **CONN))
    assert seen == [("POST", "/v1/sandboxes/h-missing-0000/connect")]

    seen.clear()

    def handler_501(req: httpx.Request) -> httpx.Response:
        seen.append((req.method, req.url.path))
        return httpx.Response(
            501,
            json={"error": {"code": "not_configured", "message": "cross-host recovery is not enabled"}},
        )

    monkeypatch.setattr(
        A._Http,
        "client",
        lambda self: httpx.AsyncClient(base_url=self.conn.api_url, transport=httpx.MockTransport(handler_501)),
    )
    with pytest.raises(Exception) as exc:
        asyncio.run(AsyncSandbox.connect(INFO["id"], **CONN))
    assert getattr(exc.value, "status", None) == 501
    assert getattr(exc.value, "code", None) == "not_configured"
    assert seen == [("POST", f"/v1/sandboxes/{INFO['id']}/connect")]


def test_connect_falls_back_on_scope_required_for_child_tokens(monkeypatch):
    seen = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append((req.method, req.url.path))
        if req.method == "POST" and (req.url.path.endswith("/connect") or req.url.path.endswith("/timeout")):
            return httpx.Response(403, json={"error": {"code": "scope_required", "message": "missing lifecycle"}})
        if req.method == "GET" and req.url.path == f"/v1/sandboxes/{INFO['id']}":
            return httpx.Response(200, json=INFO)
        return httpx.Response(404, json={"error": {"code": "not_found", "message": "unexpected"}})

    monkeypatch.setattr(
        A._Http,
        "client",
        lambda self: httpx.AsyncClient(base_url=self.conn.api_url, transport=httpx.MockTransport(handler)),
    )

    # Running sandbox without timeout succeeds for child/read-only token via GET fallback.
    sbx = asyncio.run(AsyncSandbox.connect(INFO["id"], **CONN))
    assert sbx.sandbox_id == INFO["id"]
    assert seen == [
        ("POST", f"/v1/sandboxes/{INFO['id']}/connect"),
        ("GET", f"/v1/sandboxes/{INFO['id']}"),
    ]

    # With timeout, still raises 403 scope_required.
    with pytest.raises(Exception) as exc:
        asyncio.run(AsyncSandbox.connect(INFO["id"], timeout=60, **CONN))
    assert getattr(exc.value, "status", None) == 403
    assert getattr(exc.value, "code", None) == "scope_required"


def test_client_connect_sync_and_async():
    seen = []

    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content.decode()) if req.content else None
        seen.append((req.method, req.url.path, body))
        return httpx.Response(200, json={**INFO, "alreadyRunning": True})

    sync_client = SandboxClient(
        base_url="https://api.example.test",
        api_key="odr_x",
        transport=httpx.MockTransport(handler),
    )
    sbx = sync_client.connect(INFO["id"], ttl_seconds=600)
    assert sbx.id == INFO["id"]
    assert seen == [("POST", f"/v1/sandboxes/{INFO['id']}/connect", {"wait": True, "ttlSeconds": 600})]

    seen.clear()

    async def _run_async():
        async with AsyncSandboxClient(
            base_url="https://api.example.test",
            api_key="odr_x",
            transport=httpx.MockTransport(handler),
        ) as async_client:
            asbx = await async_client.connect(INFO["id"], ttl_seconds=300, wait=False)
            assert asbx.id == INFO["id"]

    asyncio.run(_run_async())
    assert seen == [("POST", f"/v1/sandboxes/{INFO['id']}/connect", {"wait": False, "ttlSeconds": 300})]
