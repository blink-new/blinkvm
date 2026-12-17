"""A connect that meets a sandbox still pausing or resuming reads its status again after 100 ms, then each wait doubles
up to 1 s, for at most 60 s in all, as the TypeScript SDK's waitForStatusSettle does (a fixed 1 s wait made a connect
that met a short pause wait a whole second)."""

import asyncio
import json
import time

import httpx

from blinkvm import AsyncSandbox
import blinkvm._sandbox as A

ID = "h-ab12-0123456789abcdef"
INFO = {"id": ID, "status": "running", "image": "template:default", "labels": {}, "dataPlane": None}
CONN = dict(api_key="odr_x", api_url="https://api.example.test")


def fake(monkeypatch, connect_status, statuses):
    """POST /connect answers ``connect_status``; each GET answers the next of ``statuses`` (the last one repeats)."""
    seen = []
    left = list(statuses)

    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content.decode()) if req.content else None
        seen.append((req.method, req.url.path, body))
        if req.method == "POST" and req.url.path == f"/v1/sandboxes/{ID}/connect":
            return httpx.Response(200, json={**INFO, "status": connect_status})
        if req.method == "GET" and req.url.path == f"/v1/sandboxes/{ID}":
            st = left.pop(0) if len(left) > 1 else left[0]
            return httpx.Response(200, json={**INFO, "status": st})
        if req.method == "POST" and req.url.path == f"/v1/sandboxes/{ID}/resume":
            return httpx.Response(200, json={**INFO, "status": "running"})
        return httpx.Response(404, json={"error": {"code": "not_found", "message": req.url.path}})

    monkeypatch.setattr(A._Http, "client", lambda self: httpx.AsyncClient(
        base_url=self.conn.api_url, transport=httpx.MockTransport(handler)))
    waits = []

    class Asyncio:
        """The SDK module's asyncio with its waits recorded and skipped (the test's own asyncio is untouched)."""

        def __getattr__(self, name):
            return getattr(asyncio, name)

        @staticmethod
        async def sleep(s):
            waits.append(round(s, 3))
            await asyncio.sleep(0)
    monkeypatch.setattr(A, "asyncio", Asyncio())
    return seen, waits


def test_connect_meeting_a_pause_reads_again_after_100_ms_then_doubles(monkeypatch):
    seen, waits = fake(monkeypatch, "pausing", ["pausing", "pausing", "pausing", "pausing", "pausing", "paused"])
    sbx = asyncio.run(AsyncSandbox.connect(ID, **CONN))
    assert waits == [0.1, 0.2, 0.4, 0.8, 1.0, 1.0]
    assert sbx._raw["status"] == "running"
    assert [(m, p) for m, p, _ in seen][-1] == ("POST", f"/v1/sandboxes/{ID}/resume")


def test_connect_meeting_a_short_resume_waits_100_ms_not_a_second(monkeypatch):
    seen, waits = fake(monkeypatch, "resuming", ["running"])
    asyncio.run(AsyncSandbox.connect(ID, **CONN))
    assert waits == [0.1]


def test_the_waits_stop_at_60_seconds_in_all(monkeypatch):
    seen, waits = fake(monkeypatch, "pausing", ["pausing"])
    clock = [1000.0]
    recorded = A.asyncio.sleep

    class Time:
        """The SDK module's clock, moved on by each skipped wait."""

        def __getattr__(self, name):
            return getattr(time, name)

        @staticmethod
        def monotonic():
            return clock[0]

    async def advancing(s):
        clock[0] += s
        await recorded(s)
    monkeypatch.setattr(A, "time", Time())
    monkeypatch.setattr(A.asyncio, "sleep", advancing, raising=False)
    asyncio.run(AsyncSandbox.connect(ID, **CONN))
    assert round(sum(waits), 3) == 60.0
    assert max(waits) == 1.0


def test_the_legacy_attach_waits_out_a_pause_the_same_way(monkeypatch):
    seen, waits = fake(monkeypatch, "pausing", ["pausing", "pausing", "paused"])
    sbx = AsyncSandbox({**INFO, "status": "pausing"}, A._resolve(**CONN))
    asyncio.run(sbx._connect())
    assert waits == [0.1, 0.2, 0.4]
    assert sbx._raw["status"] == "running"
