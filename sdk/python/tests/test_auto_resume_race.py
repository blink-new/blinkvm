"""A call on a sandbox with auto_resume that meets "sandbox is paused" resumes it and goes again. The server resumes such
a sandbox by itself too, so the SDK's own resume can meet that resume in flight (409 resume_in_progress) or a pause
still finishing (409 pausing): it asks again until the API says it resumed or runs (409 "sandbox is not paused"),
never surfaced, and never sent back through the paused-call handler (which looped on "not paused")."""

import asyncio
import json

import httpx
import pytest

from blinkvm import AsyncSandbox, SandboxError
import blinkvm._sandbox as A

ID = "h-ab12-0123456789abcdef"
INFO = {"id": ID, "status": "running", "image": "template:default", "labels": {}, "dataPlane": None}
CONN = dict(api_key="odr_x", api_url="https://api.example.test")


def err(status, code, message, **headers):
    return lambda: httpx.Response(status, json={"error": {"code": code, "message": message}}, headers=headers)


def fake(monkeypatch, resume_answers, statuses):
    """The first file read answers paused, later ones "hello"; each POST /resume answers the next of ``resume_answers``
    (then 200 running); each GET answers the next of ``statuses`` (the last one repeats)."""
    seen = []
    left = list(statuses)
    resumes = list(resume_answers)
    reads = [0]

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append((req.method, req.url.path))
        if req.method == "POST" and req.url.path == f"/v1/sandboxes/{ID}/connect":
            return httpx.Response(200, json=INFO)
        if req.method == "POST" and req.url.path == f"/v1/sandboxes/{ID}/resume":
            return resumes.pop(0)() if resumes else httpx.Response(200, json={**INFO, "status": "running"})
        if req.method == "GET" and req.url.path == f"/v1/sandboxes/{ID}":
            st = left.pop(0) if len(left) > 1 else left[0]
            return httpx.Response(200, json={**INFO, "status": st})
        if req.method == "GET" and req.url.path == f"/v1/sandboxes/{ID}/files":
            reads[0] += 1
            if reads[0] == 1:
                return httpx.Response(409, json={"error": {"code": "conflict", "message": "sandbox is paused"}})
            return httpx.Response(200, content=b"hello")
        return httpx.Response(404, json={"error": {"code": "not_found", "message": req.url.path}})

    monkeypatch.setattr(A._Http, "client", lambda self: httpx.AsyncClient(
        base_url=self.conn.api_url, transport=httpx.MockTransport(handler)))

    class Asyncio:
        """The SDK module's asyncio with its waits skipped (the test's own asyncio is untouched)."""

        def __getattr__(self, name):
            return getattr(asyncio, name)

        @staticmethod
        async def sleep(s):
            await asyncio.sleep(0)
    monkeypatch.setattr(A, "asyncio", Asyncio())
    return seen


async def read(seen):
    sbx = await AsyncSandbox.connect(ID, **CONN)
    sbx._auto_resume = True
    return await sbx.files.read("/x")


def resumes(seen):
    return [p for m, p in seen if m == "POST" and p.endswith("/resume")]


def test_a_resume_already_in_flight_is_asked_again_never_trusting_a_shown_status(monkeypatch):
    # The shown status lags its host: running while the server's resume is still under way.
    seen = fake(monkeypatch, [err(409, "resume_in_progress", f"sandbox {ID} is already resuming", **{"retry-after": "5"})] * 2,
                ["running"])
    assert asyncio.run(read(seen)) == "hello"
    assert len(resumes(seen)) == 3
    assert [p for m, p in seen if p.endswith("/files")] == [f"/v1/sandboxes/{ID}/files"] * 2


def test_a_sandbox_already_running_again_counts_as_resumed_and_never_loops(monkeypatch):
    seen = fake(monkeypatch, [err(409, "conflict", "sandbox is not paused")] * 5, ["running"])
    assert asyncio.run(read(seen)) == "hello"
    assert len(resumes(seen)) == 1


def test_a_pause_still_finishing_is_waited_out_then_resumed(monkeypatch):
    seen = fake(monkeypatch, [err(409, "pausing", "sandbox is pausing, not paused", **{"retry-after": "30"})],
                ["pausing", "paused"])
    assert asyncio.run(read(seen)) == "hello"
    assert len(resumes(seen)) == 2


def test_any_other_resume_refusal_is_raised(monkeypatch):
    seen = fake(monkeypatch, [err(409, "no_checkpoint", "sandbox has no checkpoint")], ["paused"])
    with pytest.raises(SandboxError) as e:
        asyncio.run(read(seen))
    assert e.value.code == "no_checkpoint"
    assert len(resumes(seen)) == 1
