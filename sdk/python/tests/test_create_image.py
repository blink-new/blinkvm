"""AsyncSandbox.create(image=...): an OCI image sent as the native create's ``image``, never with a template or
snapshot."""

import asyncio

import httpx
import pytest

from blinkvm import AsyncSandbox, InvalidArgumentException
from blinkvm import _sandbox as A


@pytest.fixture
def bodies(monkeypatch):
    sent = []

    def handler(req: httpx.Request) -> httpx.Response:
        if req.method == "POST" and req.url.path == "/v1/sandboxes":
            import json
            b = json.loads(req.content)
            sent.append(b)
            return httpx.Response(201, json={"id": "sbx_img", "status": "running", "image": b.get("image"), "labels": {}})
        return httpx.Response(404, json={"error": {"code": "not_found", "message": req.url.path}})

    def client(self):
        return httpx.AsyncClient(base_url=self.conn.api_url, transport=httpx.MockTransport(handler))
    monkeypatch.setattr(A._Http, "client", client)
    return sent


def create(**kw):
    return asyncio.run(AsyncSandbox.create(api_key="odr_x", api_url="https://api.example.test", **kw))


def test_sends_the_image_and_no_template(bodies):
    sbx = create(image="ubuntu:24.04")
    assert sbx.sandbox_id == "sbx_img"
    assert bodies[0]["image"] == "ubuntu:24.04" and "template" not in bodies[0]


def test_refused_with_a_template_or_snapshot_before_any_call(bodies):
    for extra in ({"template": "web"}, {"snapshot": "base"}, {"image": ""}):
        with pytest.raises(InvalidArgumentException):
            create(**{"image": "ubuntu:24.04", **extra})
    assert bodies == []
    create(template="default", image="ubuntu:24.04")
    assert len(bodies) == 1


def test_refused_before_any_call_as_a_400(bodies, monkeypatch):
    calls = []

    async def no_call(*a, **k):
        calls.append(a)
        raise AssertionError("no call before the image is checked")
    monkeypatch.setattr(A._Http, "json", no_call)
    for extra in ({"template": "web"}, {"snapshot": "base"}, {"image": ""}, {"template": "web", "cpu_count": 2}):
        with pytest.raises(InvalidArgumentException) as e:
            create(**{"image": "ubuntu:24.04", **extra})
        assert (e.value.status, e.value.code) == (400, "bad_request")
    assert bodies == [] and calls == []


def test_template_images_and_an_empty_template_go_as_sent(bodies):
    create(image="template:web")
    create(template="", image="ubuntu:24.04")
    assert [b["image"] for b in bodies] == ["template:web", "ubuntu:24.04"]
    assert all("template" not in b for b in bodies)
