"""Tests for Idempotency-Key generation/reuse, fail_fast, X-Retryable and Retry-After in sync and async clients."""
import asyncio
import json
import re
from typing import Dict, List

import httpx
import pytest

from blinkvm import AsyncSandboxClient, SandboxClient, SandboxError

UUID_V4_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$", re.IGNORECASE)


def _info(sbx_id: str) -> dict:
    return {"id": sbx_id, "status": "running", "size": "small", "image": "python", "dataPlane": None, "timings": {}}


def test_sync_idempotency_key_auto_reuse_and_override(monkeypatch):
    seen: Dict[str, List[str]] = {}
    bodies: Dict[str, dict] = {}
    sleeps: List[float] = []
    monkeypatch.setattr("blinkvm._client.time.sleep", sleeps.append)

    def handler(req: httpx.Request) -> httpx.Response:
        path = req.url.path
        seen.setdefault(path, []).append(req.headers.get("idempotency-key", ""))
        bodies[path] = json.loads(req.content) if req.content else {}
        if len(seen[path]) == 1:
            return httpx.Response(
                503,
                json={"error": {"code": "capacity", "message": "retry", "retryable": True}},
                headers={"Retry-After": "2", "X-Retryable": "true"},
            )
        if path.endswith("/fork"):
            return httpx.Response(201, json=_info("sbx_forked"))
        if path.endswith("/resume"):
            return httpx.Response(200, json=_info("sbx_1"))
        return httpx.Response(201, json=_info("sbx_1"))

    with SandboxClient("https://c.example", "odr_sk_t", transport=httpx.MockTransport(handler),
                       retries=2, direct_data_plane="never") as c:
        sb = c.create(size="small")
        assert len(seen["/v1/sandboxes"]) == 2
        assert UUID_V4_RE.match(seen["/v1/sandboxes"][0])
        assert seen["/v1/sandboxes"][0] == seen["/v1/sandboxes"][1]
        assert bodies["/v1/sandboxes"] == {"size": "small"}

        sb.fork(idempotency_key="py-fork-key")
        assert seen["/v1/sandboxes/sbx_1/fork"] == ["py-fork-key", "py-fork-key"]
        assert bodies["/v1/sandboxes/sbx_1/fork"] == {}

        sb.resume(ttl_seconds=600)
        assert len(seen["/v1/sandboxes/sbx_1/resume"]) == 2
        assert UUID_V4_RE.match(seen["/v1/sandboxes/sbx_1/resume"][0])
        assert seen["/v1/sandboxes/sbx_1/resume"][0] == seen["/v1/sandboxes/sbx_1/resume"][1]
        assert bodies["/v1/sandboxes/sbx_1/resume"] == {"ttlSeconds": 600}
    assert sleeps == [2.0, 2.0, 2.0]


def test_sync_fail_fast_and_x_retryable_headers():
    calls = []
    mode = {"v": "fail_fast"}

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append((json.loads(req.content), req.headers.get("idempotency-key")))
        if mode["v"] == "fail_fast":
            return httpx.Response(
                503,
                json={"error": {"code": "no_warm_capacity", "message": "none warm", "retryable": True}},
                headers={"Retry-After": "5", "X-Retryable": "true"},
            )
        return httpx.Response(
            429,
            json={"error": {"code": "quota_sandboxes", "message": "quota reached"}},
            headers={"Retry-After": "12", "X-Retryable": "false"},
        )

    with SandboxClient("https://c.example", "odr_sk_t", transport=httpx.MockTransport(handler),
                       retries=3, direct_data_plane="never") as c:
        with pytest.raises(SandboxError) as ff:
            c.create(size="small", fail_fast=True)
        assert (ff.value.status, ff.value.code, ff.value.retryable, ff.value.retry_after) == (
            503, "no_warm_capacity", True, 5.0
        )
        assert len(calls) == 1
        assert calls[0][0] == {"size": "small", "failFast": True}
        assert UUID_V4_RE.match(calls[0][1] or "")

        mode["v"] = "non_retryable"
        with pytest.raises(SandboxError) as nr:
            c.create(size="small", idempotency_key="py-nr-key")
        assert (nr.value.status, nr.value.code, nr.value.retryable, nr.value.retry_after) == (
            429, "quota_sandboxes", False, 12.0
        )
        assert len(calls) == 2
        assert calls[1][1] == "py-nr-key"


def test_async_idempotency_key_reuse_and_fail_fast(monkeypatch):
    seen: Dict[str, List[str]] = {}
    sleeps: List[float] = []

    async def fake_sleep(s: float) -> None:
        sleeps.append(s)

    monkeypatch.setattr("blinkvm._client.asyncio.sleep", fake_sleep)

    def handler(req: httpx.Request) -> httpx.Response:
        path = req.url.path
        body = json.loads(req.content) if req.content else {}
        if body.get("failFast") is True:
            return httpx.Response(
                503,
                json={"error": {"code": "no_warm_capacity", "message": "none warm", "retryable": True}},
                headers={"Retry-After": "4", "X-Retryable": "true"},
            )
        seen.setdefault(path, []).append(req.headers.get("idempotency-key", ""))
        if len(seen[path]) == 1:
            return httpx.Response(
                409,
                json={"error": {"code": "idempotency_in_progress", "message": "busy", "retryable": True}},
                headers={"Retry-After": "1", "X-Retryable": "true"},
            )
        if path.endswith("/fork"):
            return httpx.Response(201, json=_info("sbx_afork"))
        if path.endswith("/resume"):
            return httpx.Response(200, json=_info("sbx_a1"))
        return httpx.Response(201, json=_info("sbx_a1"))

    async def run() -> None:
        async with AsyncSandboxClient("https://c.example", "odr_sk_t", transport=httpx.MockTransport(handler),
                                      retries=2, direct_data_plane="never") as c:
            sb = await c.create(size="small")
            assert len(seen["/v1/sandboxes"]) == 2
            assert seen["/v1/sandboxes"][0] == seen["/v1/sandboxes"][1]
            assert UUID_V4_RE.match(seen["/v1/sandboxes"][0])

            await sb.fork(idempotency_key="async-fork-key")
            assert seen["/v1/sandboxes/sbx_a1/fork"] == ["async-fork-key", "async-fork-key"]

            await sb.resume(idempotency_key="async-resume-key")
            assert seen["/v1/sandboxes/sbx_a1/resume"] == ["async-resume-key", "async-resume-key"]

            with pytest.raises(SandboxError) as ff:
                await c.create(size="small", fail_fast=True)
            assert (ff.value.status, ff.value.code, ff.value.retryable, ff.value.retry_after) == (
                503, "no_warm_capacity", True, 4.0
            )

    asyncio.run(run())
    assert sleeps == [1.0, 1.0, 1.0]


def test_direct_host_fork_does_not_retry_and_preserves_defaults_sync_and_async(monkeypatch):
    sleeps: List[float] = []
    monkeypatch.setattr("blinkvm._client.time.sleep", sleeps.append)

    async def fake_asleep(s: float) -> None:
        sleeps.append(s)

    monkeypatch.setattr("blinkvm._client.asyncio.sleep", fake_asleep)

    HOST = "https://10.0.0.1:7443"
    CA = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
    fork_calls: List[tuple] = []
    mode = {"v": "ok"}

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/v1/sessions":
            return httpx.Response(201, json={
                "session": "ses_direct",
                "token": "host-tok",
                "expiresAt": "2099-01-01T00:05:00Z",
                "renewAfter": "2099-01-01T00:03:00Z",
                "ca": CA,
                "cells": [{"id": "c1", "hosts": [{"url": HOST}]}],
            })
        if req.url.path.startswith("/v1/sessions/"):
            return httpx.Response(200, json={"session": "ses_direct"})
        if str(req.url).startswith(HOST) and req.url.path == "/v1/sandboxes" and req.method == "POST":
            return httpx.Response(201, json={"id": "h1-par1", "readyMs": 1, "serverMs": 1})
        if str(req.url).startswith(HOST) and req.url.path == "/v1/sandboxes/h1-par1/fork" and req.method == "POST":
            fork_calls.append((json.loads(req.content), req.headers.get("idempotency-key")))
            if mode["v"] == "stopping":
                return httpx.Response(503, json={"error": "host_stopping: stopping"}, headers={"Retry-After": "1"})
            return httpx.Response(201, json={"id": "h1-chd1", "template": "python", "forkedFrom": "h1-par1"})
        return httpx.Response(200, json={"sandboxes": []})

    with SandboxClient("https://c.example", "odr_sk_t", transport=httpx.MockTransport(handler), retries=2) as c:
        c._pinned_host_http = lambda ca: httpx.Client(transport=c._transport)
        parent = c.create(template="python")
        assert parent.path == "host"
        child = parent.fork(idle_seconds=90, env={"ROLE": "worker"})
        assert child.path == "host"
        assert child.info.forked_from == "h1-par1"
        assert fork_calls[-1] == ({"ttlSeconds": 3600, "idleSeconds": 90, "env": {"ROLE": "worker"}}, None)

        mode["v"] = "stopping"
        with pytest.raises(SandboxError) as err:
            parent.fork()
        assert (err.value.status, err.value.code) == (503, "host_stopping")
        assert len(fork_calls) == 2
        assert fork_calls[-1] == ({"ttlSeconds": 3600}, None)

    async def run_async() -> None:
        mode["v"] = "ok"
        async with AsyncSandboxClient("https://c.example", "odr_sk_t", transport=httpx.MockTransport(handler),
                                      retries=2) as ac:
            ac._pinned_host_http = lambda ca: httpx.AsyncClient(transport=ac._transport)
            ap = await ac.create(template="python")
            assert ap.path == "host"
            achild = await ap.fork(idle_seconds=45, env={"A": "2"})
            assert achild.path == "host"
            assert achild.info.forked_from == "h1-par1"
            assert fork_calls[-1] == ({"ttlSeconds": 3600, "idleSeconds": 45, "env": {"A": "2"}}, None)

            mode["v"] = "stopping"
            with pytest.raises(SandboxError) as aerr:
                await ap.fork()
            assert (aerr.value.status, aerr.value.code) == (503, "host_stopping")
            assert len(fork_calls) == 4
            assert fork_calls[-1] == ({"ttlSeconds": 3600}, None)

    asyncio.run(run_async())
    assert sleeps == []


def test_via_controller_fork_attaches_idempotency_key_and_retries(monkeypatch):
    sleeps: List[float] = []
    monkeypatch.setattr("blinkvm._client.time.sleep", sleeps.append)
    fork_keys: List[str] = []
    fork_bodies: List[dict] = []

    via_parent = {**_info("h1-via1"), "backend": "microvm", "host": "h1", "path": "host-via-controller"}
    via_child = {**_info("h1-via2"), "backend": "microvm", "host": "h1", "path": "host-via-controller",
                 "forkedFrom": "h1-via1"}

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/v1/sessions":
            return httpx.Response(501, json={"error": {"code": "not_configured", "message": "via"}})
        if req.url.path == "/v1/sandboxes" and req.method == "POST":
            return httpx.Response(201, json=via_parent)
        if req.url.path == "/v1/sandboxes/h1-via1/fork" and req.method == "POST":
            fork_keys.append(req.headers.get("idempotency-key", ""))
            fork_bodies.append(json.loads(req.content) if req.content else {})
            if len(fork_keys) == 1:
                return httpx.Response(
                    503,
                    json={"error": {"code": "service_unavailable", "message": "retry", "retryable": True}},
                    headers={"Retry-After": "1"},
                )
            return httpx.Response(201, json=via_child)
        return httpx.Response(200, json={})

    with SandboxClient("https://c.example", "odr_sk_t", transport=httpx.MockTransport(handler), retries=2) as c:
        parent = c.create(template="python")
        assert parent.path == "host-via-controller"
        child = parent.fork(idle_seconds=60)
        assert child.path == "host-via-controller"
        assert child.info.forked_from == "h1-via1"
        assert len(fork_keys) == 2
        assert UUID_V4_RE.match(fork_keys[0])
        assert fork_keys[0] == fork_keys[1]
        assert fork_bodies[0] == {"idleSeconds": 60}
    assert sleeps == [1.0]


def test_python_sdk_sends_idempotency_attempt_on_retries(monkeypatch):
    sleeps: List[float] = []
    monkeypatch.setattr("blinkvm._client.time.sleep", sleeps.append)
    sync_seen: List[tuple] = []

    def handler(req: httpx.Request) -> httpx.Response:
        sync_seen.append((req.headers.get("idempotency-key"), req.headers.get("idempotency-attempt")))
        if len(sync_seen) < 3:
            return httpx.Response(
                503,
                json={"error": {"code": "capacity", "message": "retry", "retryable": True}},
                headers={"Retry-After": "1", "X-Retryable": "true"},
            )
        return httpx.Response(201, json=_info("sbx_py_retry"))

    with SandboxClient("https://c.example", "odr_sk_t", transport=httpx.MockTransport(handler),
                       retries=3, direct_data_plane="never") as c:
        sb = c.create(size="small")
        assert sb.id == "sbx_py_retry"
    assert len(sync_seen) == 3
    assert sync_seen[0][0] == sync_seen[1][0] == sync_seen[2][0]
    assert [a for _, a in sync_seen] == [None, "2", "3"]

    async_seen: List[tuple] = []

    async def run_async() -> None:
        async def noop_sleep(_s: float) -> None:
            return None

        monkeypatch.setattr("blinkvm._client.asyncio.sleep", noop_sleep)

        def ahandler(req: httpx.Request) -> httpx.Response:
            async_seen.append((req.headers.get("idempotency-key"), req.headers.get("idempotency-attempt")))
            if len(async_seen) < 2:
                return httpx.Response(
                    503,
                    json={"error": {"code": "capacity", "message": "retry", "retryable": True}},
                    headers={"Retry-After": "1", "X-Retryable": "true"},
                )
            return httpx.Response(201, json=_info("sbx_py_async_retry"))

        async with AsyncSandboxClient("https://c.example", "odr_sk_t", transport=httpx.MockTransport(ahandler),
                                      retries=2, direct_data_plane="never") as ac:
            asb = await ac.create(size="small")
            assert asb.id == "sbx_py_async_retry"

    asyncio.run(run_async())
    assert len(async_seen) == 2
    assert async_seen[0][0] == async_seen[1][0]
    assert [a for _, a in async_seen] == [None, "2"]

    # Default high-level AsyncSandbox.create() (_sandbox.py _Http._request) must also send Idempotency-Attempt >= 2 on resends.
    from blinkvm import AsyncSandbox
    from blinkvm import _sandbox as _sbx_mod

    sbx_seen: List[tuple] = []

    async def run_async_sandbox() -> None:
        async def noop_sleep(_s: float) -> None:
            return None

        monkeypatch.setattr(_sbx_mod.asyncio, "sleep", noop_sleep)

        def sbx_handler(req: httpx.Request) -> httpx.Response:
            if req.method == "POST" and req.url.path == "/v1/sandboxes":
                sbx_seen.append((req.headers.get("idempotency-key"), req.headers.get("idempotency-attempt")))
                if len(sbx_seen) < 3:
                    return httpx.Response(
                        503,
                        json={"error": {"code": "capacity", "message": "retry", "retryable": True}},
                        headers={"Retry-After": "0", "X-Retryable": "true"},
                    )
                return httpx.Response(201, json=_info("sbx_py_highlevel"))
            return httpx.Response(404, json={"error": {"code": "not_found", "message": req.url.path}})

        def fake_client(self):
            return httpx.AsyncClient(base_url=self.conn.api_url, transport=httpx.MockTransport(sbx_handler))

        monkeypatch.setattr(_sbx_mod._Http, "client", fake_client)
        sbx = await AsyncSandbox.create(api_key="odr_sk_t", api_url="https://c.example")
        assert sbx.sandbox_id == "sbx_py_highlevel"

    asyncio.run(run_async_sandbox())
    assert len(sbx_seen) == 3
    assert sbx_seen[0][0] == sbx_seen[1][0] == sbx_seen[2][0]
    assert [a for _, a in sbx_seen] == [None, "2", "3"]


