"""Tests for periodic checkpoint options and cross-host recovery in the Python SDK (sync & async)."""

import json
import pytest
import httpx

from blinkvm import AsyncSandboxClient, SandboxClient, SandboxError
from blinkvm import NativeSandboxInfo as SandboxInfo
from blinkvm._client import AsyncSandbox, Sandbox, _HostSession, _host_body


def _sbx_json(**overrides):
    base = {
        "id": "vm_py1",
        "status": "running",
        "size": "small",
        "image": "template:default",
        "labels": {},
        "metadata": {"task": "t1"},
        "expiresAt": "2026-12-10T19:00:00Z",
        "dataPlane": None,
        "timings": {},
        "usage": {"seconds": 0, "costUsd": 0},
        "backend": "microvm",
        "host": "h1",
        "state": "active",
        "stored": True,
        "checkpointSeconds": 30,
        "autoRecover": True,
        "checkpointRevision": 1,
        "lastCheckpointAt": "2026-12-10T18:01:00Z",
    }
    base.update(overrides)
    return base


def test_sandbox_info_parses_checkpoint_and_interrupted_fields():
    info = SandboxInfo.from_json(
        _sbx_json(
            status="interrupted",
            state="interrupted",
            checkpointSeconds=60,
            autoRecover=False,
            checkpointRevision=4,
            lastCheckpointAt="2026-12-10T18:04:00Z",
        )
    )
    assert info.status == "interrupted"
    assert info.state == "interrupted"
    assert info.stored is True
    assert info.checkpoint_seconds == 60
    assert info.auto_recover is False
    assert info.checkpoint_revision == 4
    assert info.last_checkpoint_at == "2026-12-10T18:04:00Z"


def test_sync_create_with_checkpoint_options_and_recover():
    calls = []

    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content) if req.content else None
        calls.append((req.method, req.url.path, body))
        if req.url.path == "/v1/sandboxes" and req.method == "POST":
            return httpx.Response(201, json=_sbx_json())
        if req.url.path == "/v1/sandboxes/vm_py1/recover" and req.method == "POST":
            return httpx.Response(
                200,
                json=_sbx_json(
                    status="running",
                    host="h2",
                    checkpointRevision=2,
                    lastCheckpointAt="2026-12-10T18:02:00Z",
                ),
            )
        return httpx.Response(404, json={"error": {"code": "not_found", "message": "not found"}})

    client = SandboxClient(
        "https://ctrl.example",
        "odr_sk_acme_1",
        direct_data_plane="never",
        transport=httpx.MockTransport(handler),
        retries=0,
    )
    sb = client.create(template="default", checkpoint_seconds=30, auto_recover=True)
    assert sb.info.checkpoint_seconds == 30
    assert sb.info.auto_recover is True
    assert calls[0] == ("POST", "/v1/sandboxes", {"template": "default", "checkpointSeconds": 30, "autoRecover": True})

    recovered = sb.recover(target_host="h2", ttl_seconds=1800)
    assert recovered.status == "running"
    assert recovered.checkpoint_revision == 2
    assert recovered.raw["host"] == "h2"
    assert calls[1] == (
        "POST",
        "/v1/sandboxes/vm_py1/recover",
        {"ttlSeconds": 1800, "targetHost": "h2"},
    )
    client.close()


@pytest.mark.anyio
async def test_async_create_with_checkpoint_options_and_recover():
    calls = []

    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content) if req.content else None
        calls.append((req.method, req.url.path, body))
        if req.url.path == "/v1/sandboxes" and req.method == "POST":
            return httpx.Response(201, json=_sbx_json(status="interrupted", state="interrupted"))
        if req.url.path == "/v1/sandboxes/vm_py1/recover" and req.method == "POST":
            return httpx.Response(
                200,
                json=_sbx_json(status="running", host="h2", checkpointRevision=3),
            )
        return httpx.Response(404, json={"error": {"code": "not_found", "message": "not found"}})

    async with AsyncSandboxClient(
        "https://ctrl.example",
        "odr_sk_acme_1",
        direct_data_plane="never",
        transport=httpx.MockTransport(handler),
        retries=0,
    ) as client:
        sb = await client.create(template="default", checkpoint_seconds=30, auto_recover=True)
        assert sb.info.status == "interrupted"
        recovered = await sb.recover(wait=True, target_host="h2")
        assert recovered.status == "running"
        assert recovered.checkpoint_revision == 3
        assert calls[1] == (
            "POST",
            "/v1/sandboxes/vm_py1/recover",
            {"wait": True, "targetHost": "h2"},
        )


def test_host_body_rejects_non_int_checkpoint_seconds_and_non_bool_auto_recover():
    assert _host_body("default", {"checkpoint_seconds": 30, "auto_recover": True}) == {
        "template": "default",
        "ttlSeconds": 3600,
        "checkpointSeconds": 30,
        "autoRecover": True,
    }
    for bad_cs in (True, False, 12.5, "30"):
        with pytest.raises(ValueError, match="checkpoint_seconds must be an integer"):
            _host_body("default", {"checkpoint_seconds": bad_cs})
    for bad_ar in (1, 0, "yes"):
        with pytest.raises(ValueError, match="auto_recover must be a bool"):
            _host_body("default", {"auto_recover": bad_ar})


def test_sync_direct_host_recover_refreshes_host_url_or_switches_to_controller():
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/v1/sandboxes/vm_py1/recover":
            return httpx.Response(200, json=_sbx_json(status="running", host="h2"))
        if req.url.path == "/v1/sandboxes/vm_via/recover":
            return httpx.Response(200, json=_sbx_json(id="vm_via", status="running", host="h2", path="host-via-controller"))
        return httpx.Response(404)

    client = SandboxClient(
        "https://ctrl.example",
        "odr_sk_acme_1",
        direct_data_plane="always",
        transport=httpx.MockTransport(handler),
        retries=0,
    )
    client._host = _HostSession(
        "ses_1",
        "tok_1",
        9_999_999_999.0,
        "https://h1.internal:8443",
        [
            {"id": "h1", "url": "https://h1.internal:8443"},
            {"id": "h2", "url": "https://h2.internal:8443"},
        ],
    )
    direct_sb = Sandbox(client, SandboxInfo.from_json(_sbx_json(status="interrupted", host="h1")), host_url="https://h1.internal:8443")
    direct_sb.recover(target_host="h2")
    assert direct_sb.path == "host"
    assert direct_sb._host_url == "https://h2.internal:8443"

    via_sb = Sandbox(client, SandboxInfo.from_json(_sbx_json(id="vm_via", status="interrupted", host="h1")), host_url="https://h1.internal:8443")
    via_sb.recover(target_host="h2")
    assert via_sb.path == "host-via-controller"
    assert via_sb._host_url is None
    client.close()


@pytest.mark.anyio
async def test_async_direct_host_recover_refreshes_host_url():
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/v1/sandboxes/vm_py1/recover":
            return httpx.Response(200, json=_sbx_json(status="running", host="h2"))
        return httpx.Response(404)

    async with AsyncSandboxClient(
        "https://ctrl.example",
        "odr_sk_acme_1",
        direct_data_plane="always",
        transport=httpx.MockTransport(handler),
        retries=0,
    ) as client:
        client._host = _HostSession(
            "ses_1",
            "tok_1",
            9_999_999_999.0,
            "https://h1.internal:8443",
            [
                {"id": "h1", "url": "https://h1.internal:8443"},
                {"id": "h2", "url": "https://h2.internal:8443"},
            ],
        )
        sb = AsyncSandbox(client, SandboxInfo.from_json(_sbx_json(status="interrupted", host="h1")), host_url="https://h1.internal:8443")
        await sb.recover(target_host="h2")
        assert sb.path == "host"
        assert sb._host_url == "https://h2.internal:8443"


def test_sync_direct_host_recover_wait_false_refreshes_on_next_call():
    state = {"status": "resuming", "host": "h1"}

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/v1/sandboxes/vm_py1/recover":
            return httpx.Response(200, json=_sbx_json(status="resuming", host="h1"))
        if req.url.path == "/v1/sandboxes/vm_py1" and req.method == "GET":
            return httpx.Response(200, json=_sbx_json(**state))
        return httpx.Response(404)

    client = SandboxClient(
        "https://ctrl.example",
        "odr_sk_acme_1",
        direct_data_plane="always",
        transport=httpx.MockTransport(handler),
        retries=0,
    )
    client._host = _HostSession(
        "ses_1",
        "tok_1",
        9_999_999_999.0,
        "https://h1.internal:8443",
        [
            {"id": "h1", "url": "https://h1.internal:8443"},
            {"id": "h2", "url": "https://h2.internal:8443"},
        ],
    )
    sb = Sandbox(client, SandboxInfo.from_json(_sbx_json(status="interrupted", host="h1")), host_url="https://h1.internal:8443")
    sb.recover(wait=False)
    assert sb.path == "host"
    assert sb._host_url is None

    with pytest.raises(SandboxError) as exc:
        sb._require_host_url()
    assert exc.value.status == 503
    assert sb._host_url is None

    state.update({"status": "running", "host": "h2"})
    assert sb._require_host_url() == "https://h2.internal:8443"
    assert sb._host_url == "https://h2.internal:8443"

    # Controller switching to host-via-controller updates path cleanly when unset.
    sb._host_url = None
    state.update({"status": "running", "host": "h2", "path": "host-via-controller"})
    assert sb._refresh_direct_host() is None
    assert sb.path == "host-via-controller"
    client.close()


@pytest.mark.anyio
async def test_async_direct_host_recover_wait_false_refreshes_on_next_call():
    state = {"status": "resuming", "host": "h1"}

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/v1/sandboxes/vm_py1/recover":
            return httpx.Response(200, json=_sbx_json(status="resuming", host="h1"))
        if req.url.path == "/v1/sandboxes/vm_py1" and req.method == "GET":
            return httpx.Response(200, json=_sbx_json(**state))
        return httpx.Response(404)

    async with AsyncSandboxClient(
        "https://ctrl.example",
        "odr_sk_acme_1",
        direct_data_plane="always",
        transport=httpx.MockTransport(handler),
        retries=0,
    ) as client:
        client._host = _HostSession(
            "ses_1",
            "tok_1",
            9_999_999_999.0,
            "https://h1.internal:8443",
            [
                {"id": "h1", "url": "https://h1.internal:8443"},
                {"id": "h2", "url": "https://h2.internal:8443"},
            ],
        )
        sb = AsyncSandbox(client, SandboxInfo.from_json(_sbx_json(status="interrupted", host="h1")), host_url="https://h1.internal:8443")
        await sb.recover(wait=False)
        assert sb.path == "host"
        assert sb._host_url is None

        with pytest.raises(SandboxError) as exc:
            await sb._require_host_url()
        assert exc.value.status == 503
        assert sb._host_url is None

        state.update({"status": "running", "host": "h2"})
        assert await sb._require_host_url() == "https://h2.internal:8443"
        assert sb._host_url == "https://h2.internal:8443"


def test_sync_port_fetch_after_recover_wait_false_refreshes_and_handles_controller_fallback():
    state = {"status": "resuming", "host": "h1"}
    seen_urls = []

    def ctrl_handler(req: httpx.Request) -> httpx.Response:
        seen_urls.append(str(req.url))
        if req.url.path == "/v1/sandboxes/vm_py1/recover":
            return httpx.Response(200, json=_sbx_json(status="resuming", host="h1"))
        if req.url.path == "/v1/sandboxes/vm_py1" and req.method == "GET":
            return httpx.Response(200, json=_sbx_json(**state))
        if req.url.path == "/v1/sandboxes/vm_py1/ports/8080/health":
            return httpx.Response(200, text="via-controller")
        return httpx.Response(404)

    def host_handler(req: httpx.Request) -> httpx.Response:
        seen_urls.append(str(req.url))
        if str(req.url) == "https://h2.internal:8443/v1/sandboxes/vm_py1/ports/8080/health":
            return httpx.Response(200, text="direct-h2")
        return httpx.Response(404)

    client = SandboxClient(
        "https://ctrl.example",
        "odr_sk_acme_1",
        direct_data_plane="always",
        transport=httpx.MockTransport(ctrl_handler),
        retries=0,
    )
    client._host_http = httpx.Client(transport=httpx.MockTransport(host_handler))
    client._host = _HostSession(
        "ses_1",
        "tok_1",
        9_999_999_999.0,
        "https://h1.internal:8443",
        [
            {"id": "h1", "url": "https://h1.internal:8443"},
            {"id": "h2", "url": "https://h2.internal:8443"},
        ],
    )
    sb = Sandbox(client, SandboxInfo.from_json(_sbx_json(status="interrupted", host="h1")), host_url="https://h1.internal:8443")
    sb.recover(wait=False)
    assert sb._host_url is None

    # While still resuming, port_fetch refuses with 503 and never calls None or dying h1.
    with pytest.raises(SandboxError) as exc:
        sb.port_fetch(8080, "/health")
    assert exc.value.status == 503
    assert all("None" not in u and "h1.internal" not in u for u in seen_urls)

    # Once running on h2, port_fetch resolves h2 and sends directly to h2.
    state.update({"status": "running", "host": "h2"})
    res_direct = sb.port_fetch(8080, "/health")
    assert res_direct.status_code == 200
    assert res_direct.text == "direct-h2"
    assert sb._host_url == "https://h2.internal:8443"

    # When transitioned to host-via-controller, port_fetch falls through to the controller path.
    sb._host_url = None
    state.update({"status": "running", "host": "h2", "path": "host-via-controller"})
    res_via = sb.port_fetch(8080, "/health")
    assert res_via.status_code == 200
    assert res_via.text == "via-controller"
    assert sb.path == "host-via-controller"
    client.close()
