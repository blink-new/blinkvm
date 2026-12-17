"""A planned stop of a microVM host's daemon answers 503 host_stopping for up to about 130 s: from the host itself
({"error": "host_stopping: ..."}), or from the controller once the host's link said goodbye
({"error": {"code": "host_stopping", "retryable": true}} with Retry-After). Time here is a fake clock."""
import asyncio
import time

import httpx
import pytest

import blinkvm._client as mod
from blinkvm import AsyncNativeSandbox as AsyncSandbox
from blinkvm import AsyncSandboxClient, SandboxClient, SandboxError
from blinkvm import NativeSandbox as Sandbox

INFO = {"id": "h1-ab12", "status": "running", "backend": "microvm", "host": "h1", "dataPlane": None, "timings": {}}
HOST = "https://10.0.0.5:7443"


def via_controller() -> httpx.Response:
    return httpx.Response(503, headers={"retry-after": "5"},
                          json={"error": {"code": "host_stopping", "message": "the sandbox's host is stopping", "fix": "f",
                                          "retryable": True}})


def from_host() -> httpx.Response:
    return httpx.Response(503, json={"error": "host_stopping: this host's daemon is stopping; retry in a few seconds"})


class Clock:
    """A fake clock: sleeping moves it on at once."""

    def __init__(self, monkeypatch) -> None:
        self.t = 1000.0
        self.slept = []
        monkeypatch.setattr(mod, "_now", lambda: self.t)
        monkeypatch.setattr(mod, "_sleep", self.sleep)
        monkeypatch.setattr(mod, "_asleep", self.asleep)
        # The client's own retries between other errors sleep too; they move the clock the same way.
        monkeypatch.setattr(mod.time, "sleep", self.sleep)

    def sleep(self, s: float) -> None:
        self.slept.append(s)
        self.t += s

    async def asleep(self, s: float) -> None:
        self.sleep(s)


def relay_client(handler, retries=2) -> SandboxClient:
    return SandboxClient("https://c.example", "k", transport=httpx.MockTransport(handler), retries=retries,
                         direct_data_plane="never")


def on_host(host_handler, retries=2) -> Sandbox:
    """A sandbox created on a host directly, with a session that does not expire during the test."""
    c = SandboxClient("https://c.example", "k", transport=httpx.MockTransport(lambda r: httpx.Response(404)),
                      retries=retries)
    c._host = mod._HostSession("ses_1", "v1.t.s", time.time() + 3600, HOST, [{"url": HOST}])
    c._host_http = httpx.Client(transport=httpx.MockTransport(host_handler))
    return Sandbox(c, mod.SandboxInfo.from_json(dict(INFO, id="vm_1")), host_url=HOST)


def test_an_idempotent_call_through_the_controller_rides_out_a_100_s_stop(monkeypatch):
    clock = Clock(monkeypatch)
    t0 = clock.t
    reads = []

    def handler(req):
        if req.url.path.endswith("/files"):
            reads.append(clock.t)
            return via_controller() if clock.t - t0 < 100 else httpx.Response(200, content=b"hello")
        return httpx.Response(200, json=INFO)

    sb = relay_client(handler).get("h1-ab12")
    assert sb.files.read_text("/a.txt") == "hello"
    # Retry-After (5 s) paces the tries; the client's own retries (2) do not cap them.
    assert len(reads) > 15 and reads[1] - reads[0] == 5
    assert reads[-1] - t0 >= 100


def test_a_call_on_a_host_rides_out_its_503s_and_the_restarts_refused_connections(monkeypatch):
    clock = Clock(monkeypatch)
    t0 = clock.t
    n = {"calls": 0}

    def host(req):
        n["calls"] += 1
        assert (req.method, req.url.path) == ("DELETE", "/v1/sandboxes/vm_1")
        if clock.t - t0 < 60:
            return from_host()
        if clock.t - t0 < 100:
            # The daemon has exited and not yet restarted: the host refuses connections.
            raise httpx.ConnectError("connection refused", request=req)
        return httpx.Response(204)

    sb = on_host(host)
    sb.delete()
    assert sb.info.status == "deleted" and n["calls"] > 10 and clock.t - t0 >= 100


def test_a_call_that_is_not_idempotent_is_never_retried(monkeypatch):
    Clock(monkeypatch)
    execs = []

    def handler(req):
        if req.url.path.endswith("/exec"):
            execs.append(1)
            return via_controller()
        return httpx.Response(200, json=INFO)

    sb = relay_client(handler).get("h1-ab12")
    with pytest.raises(SandboxError) as e:
        sb.exec(["echo", "hi"])
    assert (e.value.status, e.value.code, e.value.retryable, e.value.fix) == (503, "host_stopping", True, "f")
    assert "this call is not retried" in str(e.value)
    assert len(execs) == 1

    # On a host directly: a pause (a POST) fails at once too.
    pauses = []

    def host(req):
        pauses.append(1)
        return from_host()

    with pytest.raises(SandboxError) as e:
        on_host(host).pause()
    assert e.value.code == "host_stopping" and "planned restart" in (e.value.fix or "")
    assert len(pauses) == 1


def test_a_stop_that_outlasts_the_wait_ends_with_a_clear_error(monkeypatch):
    clock = Clock(monkeypatch)
    t0 = clock.t
    reads = []

    def handler(req):
        if req.url.path.endswith("/files"):
            reads.append(clock.t)
            return from_host()
        return httpx.Response(200, json=INFO)

    sb = relay_client(handler).get("h1-ab12")
    with pytest.raises(SandboxError) as e:
        sb.files.read("/a.txt")
    assert (e.value.status, e.value.code, e.value.retryable) == (503, "host_stopping", True)
    assert "was not back after 180 s" in str(e.value) and "Call again in a minute" in (e.value.fix or "")
    assert reads[-1] - t0 <= mod.HOST_STOP_WAIT_S


def test_host_full_is_never_taken_for_a_stop(monkeypatch):
    clock = Clock(monkeypatch)
    t0 = clock.t
    reads = []

    def handler(req):
        if req.url.path.endswith("/files"):
            reads.append(1)
            return httpx.Response(503, json={"error": {"code": "host_full", "message": "no room"}})
        return httpx.Response(200, json=INFO)

    with pytest.raises(SandboxError) as e:
        relay_client(handler).get("h1-ab12").files.read("/a.txt")
    # The first try and the client's 2 retries, about a second apart: not the stop's three minutes.
    assert e.value.code == "host_full" and len(reads) == 3 and clock.t - t0 < 10

    for error in ("host_full: this host has no memory for another sandbox; try another host", "host is full"):
        calls = []

        def host(req):
            calls.append(1)
            return httpx.Response(503, json={"error": error})

        with pytest.raises(SandboxError) as e:
            on_host(host).delete()
        assert (e.value.status, e.value.code, e.value.message) == (503, "host_full", error)
        assert len(calls) == 1


def test_async_calls_ride_out_a_stop_and_never_retry_what_is_not_idempotent(monkeypatch):
    clock = Clock(monkeypatch)
    t0 = clock.t
    seen = {"files": 0, "exec": 0, "host": 0}

    def handler(req):
        if req.url.path.endswith("/files"):
            seen["files"] += 1
            return via_controller() if clock.t - t0 < 100 else httpx.Response(200, content=b"hello")
        if req.url.path.endswith("/exec"):
            seen["exec"] += 1
            return via_controller()
        return httpx.Response(200, json=INFO)

    def host(req):
        seen["host"] += 1
        return from_host() if clock.t - t0 < 200 else httpx.Response(204)

    async def go():
        c = AsyncSandboxClient("https://c.example", "k", transport=httpx.MockTransport(handler), retries=2,
                               direct_data_plane="never")
        sb = await c.get("h1-ab12")
        assert await sb.read_file("/a.txt") == b"hello"
        with pytest.raises(SandboxError) as e:
            await sb.exec(["echo", "hi"])
        assert e.value.code == "host_stopping" and seen["exec"] == 1
        await c.aclose()

        d = AsyncSandboxClient("https://c.example", "k", transport=httpx.MockTransport(lambda r: httpx.Response(404)),
                               retries=2)
        d._host = mod._HostSession("ses_1", "v1.t.s", time.time() + 3600, HOST, [{"url": HOST}])
        d._host_http = httpx.AsyncClient(transport=httpx.MockTransport(host))
        hs = AsyncSandbox(d, mod.SandboxInfo.from_json(dict(INFO, id="vm_1")), host_url=HOST)
        await hs.delete()
        await d.aclose()

    asyncio.run(go())
    assert seen["files"] > 15 and seen["host"] > 10
