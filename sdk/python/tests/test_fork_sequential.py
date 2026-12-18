"""fork(count=N) returns N forks: the forks go one after another, since a fork holds its parent's network lock while it
copies the parent and forks sent together refuse each other (409 conflict). A fork refused by that lock (nothing made)
is asked again as a new fork; one whose outcome is unknown is asked again with the same Idempotency-Key, so it never
makes a second child. The first fork that fails for good ends the run; a timeout or a cancel ends it at once, with the
forks already made in the error's ``forks``."""

import asyncio

import httpx
import pytest

from blinkvm import AsyncSandbox, InvalidArgumentException, SandboxError
import blinkvm._sandbox as A

ID = "h1-parent0123456789"
INFO = {"id": ID, "status": "running", "image": "template:default", "labels": {}, "dataPlane": None}
CONN = dict(api_key="odr_x", api_url="https://api.example.test")
BUSY = {"error": {"code": "network_change_in_progress",
                  "message": "another network policy change is in progress for this sandbox"}}
IN_PROGRESS = {"error": {"code": "idempotency_in_progress",
                         "message": "a request with this Idempotency-Key is already in progress"}}
GONE = {"error": {"code": "parent_deleted", "message": f"parent sandbox {ID} is deleted"}}


def server(monkeypatch, first=None, again=None, hold=0.01):
    """A controller with the parent's network lock (each fork holds it ``hold`` seconds; a fork asked while another
    holds it is refused 409 conflict) and the API's idempotency: a key names one child, and the same key asked again
    answers ``again(ask)`` (default: that child again). ``first(n)`` answers the n-th new key's first ask instead:
    a (status, body) pair, "make" (default) or "lost" (made, and the answer lost: 504)."""
    st = {"held": 0, "max": 0, "asks": 0, "keys": 0, "children": {}, "seen": {}}

    async def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path != f"/v1/sandboxes/{ID}/fork":
            return httpx.Response(200, json=INFO)
        st["asks"] += 1
        key = req.headers.get("idempotency-key", "")
        st["seen"][key] = st["seen"].get(key, 0) + 1
        if st["seen"][key] > 1:
            a = again(st["seen"][key]) if again else "replay"
            if a != "replay":
                return httpx.Response(a[0], json=a[1])
            cid = st["children"].get(key)
            return httpx.Response(201, json={**INFO, "id": cid}) if cid else httpx.Response(409, json=BUSY)
        st["keys"] += 1
        f = first(st["keys"]) if first else "make"
        if isinstance(f, tuple):
            return httpx.Response(f[0], json=f[1])
        if st["held"]:
            return httpx.Response(409, json=BUSY)
        st["held"] += 1
        st["max"] = max(st["max"], st["held"])
        try:
            await asyncio.sleep(hold)
            cid = f"h1-child{len(st['children']) + 1:011d}"
            st["children"][key] = cid
            if f == "lost":
                return httpx.Response(504, json={"error": {"code": "gateway_timeout", "message": "lost"}})
            return httpx.Response(201, json={**INFO, "id": cid, "forkedFrom": ID})
        finally:
            st["held"] -= 1

    monkeypatch.setattr(A._Http, "client", lambda self: httpx.AsyncClient(
        base_url=self.conn.api_url, transport=httpx.MockTransport(handler)))
    monkeypatch.setattr(A, "FORK_RETRY_DELAYS", (0.0, 0.0, 0.0, 0.0, 0.0))
    return st


@pytest.mark.parametrize("n", [2, 5, 10])
def test_fork_count_returns_n_forks_one_at_a_time(monkeypatch, n):
    st = server(monkeypatch)
    kids = asyncio.run(AsyncSandbox.fork(ID, count=n, **CONN))
    assert [k for k in kids if isinstance(k, BaseException)] == []
    assert len({k.sandbox_id for k in kids}) == n
    # One at a time and each asked once: no fork was refused, none was sent twice.
    assert (st["max"], st["asks"], len(st["children"])) == (1, n, n)


def test_a_fork_refused_by_the_lock_is_asked_again_as_a_new_fork(monkeypatch):
    st = server(monkeypatch, first=lambda n: (409, BUSY) if n <= 2 else "make")
    kids = asyncio.run(AsyncSandbox.fork(ID, count=1, **CONN))
    assert not isinstance(kids[0], BaseException)
    assert (st["asks"], st["keys"], len(st["children"])) == (3, 3, 1)


def test_the_asks_are_bounded(monkeypatch):
    st = server(monkeypatch, first=lambda n: (409, BUSY))
    kids = asyncio.run(AsyncSandbox.fork(ID, count=1, **CONN))
    assert isinstance(kids[0], SandboxError) and kids[0].code == "network_change_in_progress"
    assert st["asks"] == len(A.FORK_RETRY_DELAYS) + 1


def test_a_lost_answer_then_in_progress_is_asked_with_the_same_key_exactly_n_children(monkeypatch):
    # Each fork's first ask makes its child and loses the answer; the same key answers in progress four more times
    # (past the client's own retries), then the controller replays the child.
    st = server(monkeypatch, first=lambda n: "lost", again=lambda ask: (409, IN_PROGRESS) if ask <= 5 else "replay")
    kids = asyncio.run(AsyncSandbox.fork(ID, count=3, retries=1, **CONN))
    assert [k for k in kids if isinstance(k, BaseException)] == []
    assert len(st["children"]) == 3
    assert {k.sandbox_id for k in kids} == set(st["children"].values())


def test_success_then_a_refusal_for_good_ends_the_run(monkeypatch):
    st = server(monkeypatch, first=lambda n: "make" if n == 1 else (409, GONE))
    kids = asyncio.run(AsyncSandbox.fork(ID, count=4, **CONN))
    assert not isinstance(kids[0], BaseException)
    assert all(isinstance(k, SandboxError) and k.code == "parent_deleted" for k in kids[1:])
    assert st["asks"] == 2


def test_a_cancel_mid_run_ends_it_at_once_with_the_forks_made(monkeypatch):
    st = server(monkeypatch, hold=0.05)

    async def run():
        task = asyncio.ensure_future(AsyncSandbox.fork(ID, count=5, **CONN))
        while len(st["children"]) < 1:
            await asyncio.sleep(0.005)
        await asyncio.sleep(0.01)
        task.cancel()
        with pytest.raises(asyncio.CancelledError) as e:
            await task
        return e.value

    err = asyncio.run(run())
    assert len(getattr(err, "forks", [])) >= 1
    assert st["asks"] <= 2


def test_request_timeout_bounds_the_whole_run(monkeypatch):
    # Each fork takes 60 ms; 0.15 s in all: two forks, the third cut off.
    st = server(monkeypatch, hold=0.06)
    with pytest.raises(SandboxError) as e:
        asyncio.run(AsyncSandbox.fork(ID, count=5, request_timeout=0.15, **CONN))
    assert len(e.value.forks) == 2
    assert st["asks"] <= 3


@pytest.mark.parametrize("count", [1.5, float("inf"), 0, -1, True, "2"])
def test_count_is_checked_before_anything_is_sent(monkeypatch, count):
    calls = []
    monkeypatch.setattr(A._Http, "client", lambda self: httpx.AsyncClient(
        base_url=self.conn.api_url, transport=httpx.MockTransport(lambda req: calls.append(req) or httpx.Response(200, json=INFO))))
    with pytest.raises(InvalidArgumentException):
        asyncio.run(AsyncSandbox.fork(ID, count=count, **CONN))
    with pytest.raises(InvalidArgumentException):
        asyncio.run(AsyncSandbox.fork(ID, count=2, idempotency_key="k", **CONN))
    assert calls == []


def test_only_the_network_locks_own_code_is_a_new_fork_a_plain_conflict_is_final(monkeypatch):
    st = server(monkeypatch, first=lambda n: (409, {"error": {"code": "conflict", "message": "wrong state"}}))
    kids = asyncio.run(AsyncSandbox.fork(ID, count=2, **CONN))
    assert all(isinstance(k, SandboxError) for k in kids)
    assert st["asks"] == 1


def test_a_cancel_while_a_made_forks_answer_is_on_its_way_gives_its_pending_key(monkeypatch):
    # The first fork is made as its ask arrives; its answer takes 0.5 s, and the caller cancels before it.
    st = server(monkeypatch, hold=0.5)

    async def run():
        task = asyncio.ensure_future(AsyncSandbox.fork(ID, count=2, **CONN))
        while st["asks"] < 1:
            await asyncio.sleep(0.005)
        await asyncio.sleep(0.05)
        task.cancel()
        with pytest.raises(asyncio.CancelledError) as e:
            await task
        return e.value

    err = asyncio.run(run())
    assert err.forks == [] and isinstance(err.pending_key, str)
    # The held answer made its child; asked again with that key, the controller answers that one child.
    st["children"].setdefault(err.pending_key, "h1-child00000000001")
    kids = asyncio.run(AsyncSandbox.fork(ID, count=1, idempotency_key=err.pending_key, **CONN))
    assert [k.sandbox_id for k in kids] == [st["children"][err.pending_key]]
    assert len(st["children"]) == 1


def test_a_retry_after_wait_ends_at_the_runs_deadline_and_nothing_is_sent_after_it(monkeypatch):
    asks = []

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path != f"/v1/sandboxes/{ID}/fork":
            return httpx.Response(200, json=INFO)
        asks.append(req)
        return httpx.Response(429, json={"error": {"code": "rate_limited", "message": "slow down"}},
                              headers={"retry-after": "30"})

    monkeypatch.setattr(A._Http, "client", lambda self: httpx.AsyncClient(
        base_url=self.conn.api_url, transport=httpx.MockTransport(handler)))

    async def run():
        t0 = asyncio.get_running_loop().time()
        with pytest.raises(SandboxError):
            await asyncio.wait_for(AsyncSandbox.fork(ID, count=1, request_timeout=0.3, **CONN), 5)
        took = asyncio.get_running_loop().time() - t0
        n = len(asks)
        await asyncio.sleep(0.5)
        return took, n

    took, n = asyncio.run(run())
    assert took < 2 and len(asks) == n == 1


def test_auto_resume_of_a_paused_parent_stays_within_the_runs_deadline(monkeypatch):
    seen = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append((req.method, req.url.path))
        if req.url.path == f"/v1/sandboxes/{ID}/fork":
            return httpx.Response(409, json={"error": {"code": "conflict", "message": "sandbox is paused"}})
        if req.url.path == f"/v1/sandboxes/{ID}/resume":
            return httpx.Response(409, json={"error": {"code": "resume_in_progress", "message": "resuming"}})
        return httpx.Response(200, json={**INFO, "status": "paused"})

    monkeypatch.setattr(A._Http, "client", lambda self: httpx.AsyncClient(
        base_url=self.conn.api_url, transport=httpx.MockTransport(handler)))

    async def run():
        sbx = AsyncSandbox(INFO, A._resolve(**CONN), auto_resume=True)
        t0 = asyncio.get_running_loop().time()
        with pytest.raises(SandboxError):
            await asyncio.wait_for(sbx.fork(count=1, request_timeout=0.4), 5)
        took = asyncio.get_running_loop().time() - t0
        n = len(seen)
        await asyncio.sleep(0.5)
        return took, n

    took, n = asyncio.run(run())
    assert took < 2
    assert len(seen) == n


def test_the_blocking_api_gives_blocking_sandboxes_in_a_cut_short_runs_forks(monkeypatch):
    from blinkvm import Sandbox
    server(monkeypatch, hold=0.06)
    with pytest.raises(SandboxError) as e:
        Sandbox.fork(ID, count=5, request_timeout=0.15, **CONN)
    assert len(e.value.forks) == 2
    assert all(isinstance(k, Sandbox) for k in e.value.forks)
