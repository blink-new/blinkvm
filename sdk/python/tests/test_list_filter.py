"""Sandbox.list sends its filters: the label, status and cursor reach the API, so a cleanup by label lists only those."""

import asyncio

import httpx
import pytest

from blinkvm import AsyncSandbox, Sandbox, SandboxQuery
from blinkvm import _sandbox as A

ROW = {"status": "running", "image": "default", "createdAt": "2026-12-13T00:00:00.000Z"}
BOXES = [
    {**ROW, "id": "sbx_mine", "labels": {"template": "mine"}},
    {**ROW, "id": "sbx_other", "labels": {"template": "other"}},
]


@pytest.fixture
def seen(monkeypatch):
    urls = []

    def handler(req: httpx.Request) -> httpx.Response:
        urls.append(req.url)
        want = [tuple(x.split(":", 1)) for x in req.url.params.get_list("label")]
        rows = [b for b in BOXES if all(b["labels"].get(k) == v for k, v in want)]
        return httpx.Response(200, json={"sandboxes": rows})

    def client(self):
        return httpx.AsyncClient(base_url=self.conn.api_url, transport=httpx.MockTransport(handler))
    monkeypatch.setattr(A._Http, "client", client)
    return urls


CONN = {"api_key": "odr_x", "api_url": "https://api.example.test"}


def test_label_filter_reaches_the_api(seen):
    got = [s.sandbox_id for s in Sandbox.list(query=SandboxQuery(metadata={"template": "mine"}), limit=100, **CONN)]
    assert got == ["sbx_mine"]
    assert seen[0].params.get_list("label") == ["template:mine"]
    assert seen[0].params.get("limit") == "100"


def test_status_and_cursor_reach_the_api(seen):
    p = AsyncSandbox.list(query=SandboxQuery(metadata={"a": "1", "b": "2"}, state=["paused"]), limit=5,
                          next_token="1:sbx_x", **CONN)
    asyncio.run(p.next_items())
    q = seen[0].params
    assert q.get_list("label") == ["a:1", "b:2"]
    assert (q.get("limit"), q.get("after")) == ("5", "1:sbx_x")
    # A state is matched on the row (paused covers pausing): it never narrows the API's exact status.
    assert q.get("status") is None


def test_state_paused_keeps_pausing(monkeypatch):
    rows = [{**ROW, "id": "sbx_p", "status": "pausing", "labels": {}}, {**ROW, "id": "sbx_r", "labels": {}}]

    def client(self):
        return httpx.AsyncClient(base_url=self.conn.api_url,
                                 transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"sandboxes": rows})))
    monkeypatch.setattr(A._Http, "client", client)
    got = [s.sandbox_id for s in Sandbox.list(query=SandboxQuery(state=["paused"]), **CONN)]
    assert got == ["sbx_p"]


def test_query_in_path_and_params_are_merged():
    async def go():
        urls = []

        def handler(req):
            urls.append(req.url)
            return httpx.Response(200, json={})
        h = A._Http(A._resolve(**CONN))
        h.client = lambda: httpx.AsyncClient(base_url=h.conn.api_url, transport=httpx.MockTransport(handler))
        await h.json("GET", "/v1/x?label=a%3A1&label=b%3A2", params={"wait": 3, "follow": False, "skip": None})
        await h.json("GET", "/v1/y?limit=1")
        return urls
    a, b = asyncio.run(go())
    assert a.params.multi_items() == [("label", "a:1"), ("label", "b:2"), ("wait", "3"), ("follow", "false")]
    assert b.params.multi_items() == [("limit", "1")]


def test_an_ended_sandbox_is_gone(monkeypatch):
    """Issue 1809: ``ended`` (lifetime over, kept only for an operator's recovery) is gone: connect refuses it without
    a resume, and the list skips it."""
    ended = {**ROW, "id": "sbx_end", "status": "ended", "labels": {}}
    posts = []

    def handler(req: httpx.Request) -> httpx.Response:
        if req.method == "POST":
            posts.append(req.url.path)
        if req.method == "POST" and req.url.path.endswith("/sbx_end/connect"):
            return httpx.Response(404, json={"error": {"code": "not_found", "message": "sandbox not found"}})
        if req.url.path.endswith("/sbx_end"):
            return httpx.Response(200, json=ended)
        return httpx.Response(200, json={"sandboxes": [ended, {**ROW, "id": "sbx_run", "labels": {}}]})

    def client(self):
        return httpx.AsyncClient(base_url=self.conn.api_url, transport=httpx.MockTransport(handler))
    monkeypatch.setattr(A._Http, "client", client)
    with pytest.raises(Exception) as e:
        Sandbox.connect("sbx_end", **CONN)
    assert type(e.value).__name__ == "SandboxNotFoundException"
    assert not any(p.endswith("/resume") for p in posts)
    assert [s.sandbox_id for s in Sandbox.list(limit=100, **CONN)] == ["sbx_run"]
