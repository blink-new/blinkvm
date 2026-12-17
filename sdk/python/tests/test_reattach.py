"""Re-attach after a session reset (issue 589): a fake controller whose session object goes away mid-stream.

The SDK must re-attach by pid and offset with nothing lost or repeated, never start a command twice, and say clearly
what it could not continue. No network: httpx.MockTransport.
"""
import asyncio
import base64
import json
import time

import httpx
import pytest

from blinkvm import AsyncSandboxClient, Process, SandboxClient, SandboxError

INFO = {"id": "sbx_abc", "status": "running", "size": "small", "image": "x", "dataPlane": None, "timings": {}}
CHUNKS = ["one\n", "two\n", "three\n", "four\n"]
PID = 7
FULL = "".join(CHUNKS)


def offset_after(n):
    return len("".join(CHUNKS[:n]))


def lines(start_from, up_to, cut, exit_code=3):
    """NDJSON for the process's output from byte start_from, at most up_to chunks, then the cut."""
    out = [{"type": "start", "pid": PID, "offset": start_from, "dropped": 0}]
    seq, sent, complete = 0, 0, True
    for c in CHUNKS:
        begin, seq = seq, seq + len(c)
        if seq <= start_from:
            continue
        if sent == up_to:
            complete = False
            break
        out.append({"type": "stdout", "seq": seq, "data": c[max(0, start_from - begin):]})
        sent += 1
    if complete and cut == "none":
        out.append({"type": "exit", "seq": seq, "exitCode": exit_code})
    if cut == "error":
        out.append({"type": "error", "code": "session_reset", "message": "reset", "retryable": True})
    return "".join(json.dumps(x) + "\n" for x in out).encode()


class Body(httpx.SyncByteStream):
    """A body that sends its lines, then ends, breaks, or goes silent (the read times out, as the SDK's silence limit
    makes it on a stream through the controller)."""

    def __init__(self, data, cut):
        self.data, self.cut = data, cut

    def __iter__(self):
        yield self.data
        if self.cut == "silent":
            raise httpx.ReadTimeout("silent")
        if self.cut == "network":
            raise httpx.RemoteProtocolError("peer closed connection without sending complete message body")


class ABody(httpx.AsyncByteStream):
    def __init__(self, data, cut):
        self.data, self.cut = data, cut

    async def __aiter__(self):
        yield self.data
        if self.cut == "silent":
            raise httpx.ReadTimeout("silent")
        if self.cut == "network":
            raise httpx.RemoteProtocolError("cut")


def stream(start_from, up_to, cut, exit_code=3, is_async=False):
    data = lines(start_from, up_to, cut, exit_code)
    body = ABody(data, cut) if is_async else Body(data, cut)
    return httpx.Response(200, stream=body, headers={"content-type": "application/x-ndjson",
                                                      "x-stream-heartbeat": "5"})


def err(status, code):
    return httpx.Response(status, json={"error": {"code": code, "message": code, "retryable": True}})


class Fake:
    """A relay sandbox whose agent starts a command once per call id (call_once) or not."""

    def __init__(self, on_exec, on_output=None, call_once=True, extra=None, is_async=False, **client_kw):
        self.calls, self.execs, self.outputs, self.ids = [], 0, 0, set()
        self.on_exec, self.on_output, self.call_once, self.extra = on_exec, on_output, call_once, extra
        self.is_async = is_async
        kw = {"retries": 2, "direct_data_plane": "never", "reattach_budget": 3.0, "stream_silence": 5.0, **client_kw}
        if is_async:
            self.client = AsyncSandboxClient("https://c.example", "k", **kw)
            self.client._http = httpx.AsyncClient(transport=httpx.MockTransport(self.handle))
        else:
            self.client = SandboxClient("https://c.example", "k", transport=httpx.MockTransport(self.handle), **kw)

    def handle(self, req):
        q = req.url.query.decode()
        self.calls.append(f"{req.method} {req.url.path}" + (f"?{q}" if q else ""))
        if self.extra:
            r = self.extra(req)
            if r is not None:
                return r
        p = req.url.path
        if p == "/v1/sandboxes/sbx_abc":
            return httpx.Response(200, json=INFO)
        if p.endswith("/exec"):
            self.execs += 1
            self.ids.add(json.loads(req.content).get("callId"))
            return self.on_exec(self.execs)
        if p == "/v1/sandboxes/sbx_abc/processes":
            cid = req.url.params.get("callId")
            if not self.call_once:
                return httpx.Response(200, json={"processes": []})
            found = [{"pid": PID, "callId": cid}] if self.found(cid) else []
            return httpx.Response(200, json={"processes": found, "callOnce": True})
        if p == f"/v1/sandboxes/sbx_abc/processes/{PID}/output" and self.on_output:
            self.outputs += 1
            return self.on_output(int(req.url.params.get("from", 0)), self.outputs)
        return err(404, "not_found")

    def found(self, cid):
        return False


def get(f):
    return f.client.get("sbx_abc")


@pytest.mark.parametrize("cut", ["error", "end", "silent", "network"])
def test_exec_stream_reattaches_by_pid_and_offset(cut):
    f = Fake(lambda n: stream(0, 2, cut), lambda frm, n: stream(frm, 99, "none"))
    events = list(get(f).exec_stream("x"))
    assert "".join(e.data for e in events if e.type == "stdout") == FULL  # nothing lost, nothing repeated
    assert (events[-1].type, events[-1].exit_code) == ("exit", 3)
    assert len([e for e in events if e.type == "start"]) == 1
    assert f"GET /v1/sandboxes/sbx_abc/processes/{PID}/output?from={offset_after(2)}" in f.calls
    assert f.execs == 1


def test_exec_returns_the_full_output_and_real_exit_code_of_a_command_that_finished_in_the_gap():
    f = Fake(lambda n: stream(0, 1, "error"), lambda frm, n: stream(frm, 99, "none", exit_code=42))
    r = get(f).exec("x")
    assert (r.exit_code, r.stdout, r.pid, r.truncated) == (42, FULL, PID, False)


def test_a_cut_before_the_start_reattaches_to_the_process_the_call_id_started():
    def boom(n):
        raise httpx.RemoteProtocolError("cut before any answer")

    f = Fake(boom, lambda frm, n: stream(frm, 99, "none"))
    f.found = lambda cid: cid in f.ids  # the agent got the call and started it
    r = get(f).exec("x")
    assert (r.exit_code, r.stdout) == (3, FULL)
    assert f.execs == 1  # never sent twice
    assert any(c.startswith("GET /v1/sandboxes/sbx_abc/processes?callId=") for c in f.calls)


def test_a_cut_before_the_call_arrived_is_sent_again_with_the_same_call_id():
    def first_fails(n):
        if n == 1:
            raise httpx.ConnectError("refused")
        return stream(0, 99, "none")

    f = Fake(first_fails)
    r = get(f).exec("x")
    assert r.stdout == FULL and f.execs == 2
    assert len(f.ids) == 1  # the resend carries the same id, so a late first copy could not start it again


def test_an_older_agent_gets_exec_interrupted_and_the_command_is_not_sent_again():
    def boom(n):
        raise httpx.RemoteProtocolError("cut")

    f = Fake(boom, call_once=False)
    with pytest.raises(SandboxError) as e:
        get(f).exec("x")
    assert (e.value.code, e.value.retryable) == ("exec_interrupted", True)
    assert "may or may not have run" in str(e.value)
    assert f.execs == 1


def test_503_before_the_call_reached_the_sandbox_is_sent_again_without_asking():
    f = Fake(lambda n: err(503, "agent_disconnected") if n < 3 else stream(0, 99, "none"))
    assert get(f).exec("x").stdout == FULL
    assert f.execs == 3 and not any("callId=" in c for c in f.calls)


def test_reattach_waits_out_503s_while_the_agent_reconnects():
    f = Fake(lambda n: stream(0, 2, "error"),
             lambda frm, n: err(503, "agent_disconnected") if n < 3 else stream(frm, 99, "none"))
    assert get(f).exec("x").stdout == FULL


def test_the_budget_runs_out_with_the_pid_and_offset():
    def down(frm, n):
        raise httpx.ConnectError("down")

    f = Fake(lambda n: stream(0, 2, "error"), down, reattach_budget=0.6)
    with pytest.raises(SandboxError) as e:
        get(f).exec("x")
    assert (e.value.code, e.value.pid, e.value.seq, e.value.retryable) == ("reattach_failed", PID, offset_after(2), True)


def test_a_process_the_sandbox_no_longer_has_is_process_lost():
    f = Fake(lambda n: stream(0, 1, "error"), lambda frm, n: err(404, "not_found"))
    with pytest.raises(SandboxError) as e:
        get(f).exec("x")
    assert e.value.code == "process_lost"


def test_output_dropped_in_the_gap_shows_as_a_start_with_dropped_and_truncated():
    f = Fake(lambda n: stream(0, 1, "error"), lambda frm, n: stream(offset_after(2), 99, "none"))
    s = get(f)
    starts = [e for e in s.exec_stream("x") if e.type == "start"]
    assert (starts[1].offset, starts[1].dropped) == (offset_after(2), offset_after(2) - offset_after(1))
    r = s.exec("x")
    assert r.truncated and r.stdout == CHUNKS[0] + CHUNKS[2] + CHUNKS[3]


def test_reconnect_false_keeps_the_old_behaviour():
    f = Fake(lambda n: stream(0, 2, "error"), reconnect=False)
    seen = []
    with pytest.raises(SandboxError) as e:
        for ev in get(f).exec_stream("x"):
            if ev.type == "stdout":
                seen.append(ev.data)
    assert e.value.code == "session_reset" and seen == CHUNKS[:2]
    assert not any("/output" in c for c in f.calls)


def test_process_output_and_wait_reattach_from_the_last_offset():
    f = Fake(lambda n: err(500, "x"), lambda frm, n: stream(frm, 3, "silent") if n == 1 else stream(frm, 99, "none"))
    r = Process(get(f), PID).wait()
    assert (r.exit_code, r.stdout) == (3, FULL)
    assert f.calls[-1] == f"GET /v1/sandboxes/sbx_abc/processes/{PID}/output?from={offset_after(3)}"


def test_a_read_is_repeated_and_a_move_is_reported():
    reads = [0]

    def extra(req):
        if req.url.path.endswith("/files") and req.method == "GET":
            reads[0] += 1
            return err(502, "session_reset") if reads[0] <= 4 else httpx.Response(200, content=b"data")
        if req.url.path.endswith("/files/move"):
            return err(502, "session_reset")
        return None

    f = Fake(lambda n: err(500, "x"), extra=extra)
    s = get(f)
    # More session_reset answers than retries (2): a read is repeated within the re-attach budget.
    assert s.files.read("/a") == b"data" and reads[0] == 5
    with pytest.raises(SandboxError) as e:
        s.files.move("/a", "/b")
    assert (e.value.code, e.value.retryable) == ("session_reset", True)
    assert len([c for c in f.calls if c.endswith("/files/move")]) == 1


def test_stdin_writes_are_resent_after_a_cut_in_order():
    got, n = [], [0]

    def extra(req):
        if not req.url.path.endswith("/stdin"):
            return None
        n[0] += 1
        if n[0] == 1:
            return err(503, "agent_disconnected")
        got.append(req.content.decode())
        return httpx.Response(204)

    p = Process(get(Fake(lambda n: err(500, "x"), extra=extra)), PID)
    for d in ("a", "b", "c"):
        p.write_stdin(d)
    assert got == ["a", "b", "c"]


@pytest.mark.parametrize("cut", ["error", "silent", "network"])
def test_async_exec_reattaches(cut):
    async def run():
        f = Fake(lambda n: stream(0, 2, cut, is_async=True), lambda frm, n: stream(frm, 99, "none", is_async=True),
                 is_async=True)
        s = await f.client.get("sbx_abc")
        r = await s.exec("x")
        assert (r.exit_code, r.stdout) == (3, FULL)
        assert f.execs == 1
        events = [e async for e in s.exec_stream("x")]
        assert "".join(e.data for e in events if e.type == "stdout") == FULL
        await f.client.aclose()

    asyncio.run(run())


def test_async_older_agent_gets_exec_interrupted():
    async def run():
        def boom(n):
            raise httpx.RemoteProtocolError("cut")

        f = Fake(boom, call_once=False, is_async=True)
        s = await f.client.get("sbx_abc")
        with pytest.raises(SandboxError) as e:
            await s.exec("x")
        assert e.value.code == "exec_interrupted" and f.execs == 1
        await f.client.aclose()

    asyncio.run(run())


# ---- Review fixes for issue 589 (PR 592 and PR 594 reviews): one test per item, each fails without its fix.


def test_a_stream_cut_inside_a_json_line_reattaches():
    def half(n):
        # Two whole lines, then half of the third, then the end: the cut came in the middle of a line.
        data = lines(0, 2, "none") + b'{"type":"stdout","seq":9,"da'
        return httpx.Response(200, stream=Body(data, "end"), headers={"x-stream-heartbeat": "5"})

    f = Fake(half, lambda frm, n: stream(frm, 99, "none"))
    r = get(f).exec("x")
    assert (r.exit_code, r.stdout) == (3, FULL)


def test_a_controller_that_cuts_every_reattach_after_its_start_still_runs_out_of_budget():
    import threading

    f = Fake(lambda n: stream(0, 1, "error"), lambda frm, n: stream(frm, 0, "error"), reattach_budget=0.6)
    s, got = get(f), []

    def run():
        try:
            s.exec("x")
        except SandboxError as e:
            got.append(e)

    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(2.5)  # without the fix it never ends: fail instead of hanging
    assert not t.is_alive(), "still re-attaching after 2.5 s: the budget never ran out"
    assert got and got[0].code == "reattach_failed"


def test_a_character_split_between_output_and_across_a_reattach_is_decoded_whole():
    raw = "é€".encode()  # c3 a9 | e2 82 ac
    b64 = lambda b: base64.b64encode(b).decode()  # noqa: E731

    def first(n):
        data = (json.dumps({"type": "start", "pid": PID}) + "\n" +
                json.dumps({"type": "stdout", "seq": 3, "base64": b64(raw[:3])}) + "\n").encode()
        return httpx.Response(200, stream=Body(data, "network"), headers={"x-stream-heartbeat": "5"})

    def rest(frm, n):
        data = (json.dumps({"type": "start", "pid": PID, "offset": 3}) + "\n" +
                json.dumps({"type": "stdout", "seq": 5, "base64": b64(raw[3:])}) + "\n" +
                json.dumps({"type": "exit", "seq": 5, "exitCode": 0}) + "\n").encode()
        return httpx.Response(200, stream=Body(data, "none"), headers={"x-stream-heartbeat": "5"})

    assert get(Fake(first, rest)).exec("x").stdout == "é€"


@pytest.mark.parametrize("beats", [False, True])
def test_a_quiet_command_on_an_older_controller_is_left_running(beats):
    """A real socket: the stream says nothing for longer than the silence limit (0.3 s here). Without the controller's
    heartbeat header (an older controller) the command is left running; with it, the silence is a cut."""
    import http.server
    import threading

    outputs = []

    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def chunked(self, parts, pause, beat):
            self.send_response(200)
            self.send_header("content-type", "application/x-ndjson")
            if beat:
                self.send_header("x-stream-heartbeat", "5")
            self.send_header("transfer-encoding", "chunked")
            self.end_headers()
            for i, part in enumerate(parts):
                if i and pause:
                    time.sleep(pause)
                self.wfile.write(b"%x\r\n%s\r\n" % (len(part), part))
                self.wfile.flush()
            self.wfile.write(b"0\r\n\r\n")

        def do_GET(self):
            if self.path.startswith("/v1/sandboxes/sbx_abc/processes/7/output"):
                outputs.append(self.path)
                return self.chunked([b'{"type":"start","pid":7,"offset":0}\n{"type":"exit","seq":0,"exitCode":0}\n'],
                                    0, beats)
            body = json.dumps(INFO).encode()
            self.send_response(200)
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            self.rfile.read(int(self.headers["content-length"]))
            self.chunked([b'{"type":"start","pid":7}\n', b'{"type":"exit","seq":0,"exitCode":0}\n'], 0.9, beats)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        c = SandboxClient(f"http://127.0.0.1:{srv.server_port}", "k", direct_data_plane="never", stream_silence=0.3)
        assert c.get("sbx_abc").exec("x").exit_code == 0
        assert bool(outputs) == beats
    finally:
        srv.shutdown()


def test_the_first_send_says_so_and_a_repeat_carries_its_age():
    bodies = []

    def extra(req):
        if req.url.path.endswith("/exec"):
            bodies.append(json.loads(req.content))
        return None

    def first_fails(n):
        if n == 1:
            raise httpx.ConnectError("refused")
        return stream(0, 99, "none")

    get(Fake(first_fails, extra=extra)).exec("x")
    assert len(bodies) == 2
    assert bodies[0].get("callFirst") is True and "callAgeMs" not in bodies[0]
    assert "callFirst" not in bodies[1] and bodies[1]["callAgeMs"] >= 150  # at least the first wait
    assert all("callAt" not in b for b in bodies)


def test_410_call_expired_on_a_resend_is_exec_interrupted():
    def ex(n):
        if n == 1:
            raise httpx.ConnectError("refused")
        return err(410, "call_expired")

    f = Fake(ex)
    with pytest.raises(SandboxError) as e:
        get(f).exec("x")
    assert (e.value.code, e.value.retryable, f.execs) == ("exec_interrupted", True, 2)


def test_a_reattach_try_ends_with_the_budget():
    t0 = [0.0]

    def out(frm, n):
        if time.monotonic() - t0[0] < 0.8:
            raise httpx.ConnectError("down")
        return err(502, "session_reset")

    f = Fake(lambda n: stream(0, 1, "error"), out, reattach_budget=1.0)
    s = get(f)
    t0[0] = time.monotonic()
    with pytest.raises(SandboxError) as e:
        s.exec("x")
    assert e.value.code == "reattach_failed"
    assert time.monotonic() - t0[0] < 1.6


def test_after_a_stdin_write_gives_up_later_writes_fail_and_send_nothing():
    sent = [0]

    def extra(req):
        if req.url.path.endswith("/stdin"):
            sent[0] += 1
            raise httpx.ConnectError("down")
        return None

    p = Process(get(Fake(lambda n: err(500, "x"), extra=extra, reattach_budget=0.3)), PID)
    with pytest.raises(httpx.ConnectError) as first:
        p.write_stdin("a")
    before = sent[0]
    with pytest.raises(httpx.ConnectError) as second:
        p.write_stdin("b")
    assert second.value is first.value and sent[0] == before


def test_async_a_stream_cut_inside_a_json_line_reattaches():
    async def run():
        def half(n):
            data = lines(0, 2, "none") + b'{"type":"stdout","seq":9,"da'
            return httpx.Response(200, stream=ABody(data, "end"), headers={"x-stream-heartbeat": "5"})

        f = Fake(half, lambda frm, n: stream(frm, 99, "none", is_async=True), is_async=True)
        s = await f.client.get("sbx_abc")
        r = await s.exec("x")
        assert (r.exit_code, r.stdout) == (3, FULL)
        await f.client.aclose()

    asyncio.run(run())


# ---- Re-check of PR 594: a quiet command cut twice, a refused first send, the budget cap and the async quiet stream.


class BeatBody(httpx.SyncByteStream):
    """A re-attached stream that stays quiet but healthy (a blank-line heartbeat every 0.1 s for 1 s), then breaks."""

    def __init__(self, start_from):
        self.start_from = start_from

    def __iter__(self):
        yield (json.dumps({"type": "start", "pid": PID, "offset": self.start_from}) + "\n").encode()
        for _ in range(10):
            time.sleep(0.1)
            yield b"\n"
        raise httpx.RemoteProtocolError("cut again")


class ABeatBody(httpx.AsyncByteStream):
    def __init__(self, start_from):
        self.start_from = start_from

    async def __aiter__(self):
        yield (json.dumps({"type": "start", "pid": PID, "offset": self.start_from}) + "\n").encode()
        for _ in range(10):
            await asyncio.sleep(0.1)
            yield b"\n"
        raise httpx.RemoteProtocolError("cut again")


def _done(frm):
    return (json.dumps({"type": "start", "pid": PID, "offset": frm}) + "\n" +
            json.dumps({"type": "exit", "seq": frm, "exitCode": 0}) + "\n").encode()


def test_a_quiet_command_cut_twice_more_than_a_budget_apart_reattaches_both_times():
    outs = [0]

    def out(frm, n):
        outs[0] += 1
        if outs[0] == 1:
            return httpx.Response(200, stream=BeatBody(frm), headers={"x-stream-heartbeat": "5"})
        return httpx.Response(200, content=_done(frm), headers={"x-stream-heartbeat": "5"})

    f = Fake(lambda n: stream(0, 0, "error"), out, reattach_budget=0.6)
    assert get(f).exec("sleep 60").exit_code == 0 and outs[0] == 2


def test_async_a_quiet_command_cut_twice_more_than_a_budget_apart_reattaches_both_times():
    async def run():
        outs = [0]

        def out(frm, n):
            outs[0] += 1
            if outs[0] == 1:
                return httpx.Response(200, stream=ABeatBody(frm), headers={"x-stream-heartbeat": "5"})
            return httpx.Response(200, content=_done(frm), headers={"x-stream-heartbeat": "5"})

        f = Fake(lambda n: stream(0, 0, "error", is_async=True), out, reattach_budget=0.6, is_async=True)
        s = await f.client.get("sbx_abc")
        assert (await s.exec("sleep 60")).exit_code == 0 and outs[0] == 2
        await f.client.aclose()

    asyncio.run(run())


def test_a_send_refused_before_the_sandbox_saw_it_is_followed_by_a_first_send():
    bodies = []

    def extra(req):
        if req.url.path.endswith("/exec"):
            bodies.append(json.loads(req.content))
        return None

    f = Fake(lambda n: err(503, "agent_disconnected") if n == 1 else stream(0, 99, "none"), extra=extra)
    get(f).exec("x")
    assert len(bodies) == 2 and bodies[1].get("callFirst") is True and "callAgeMs" not in bodies[1]


def _serve(handler_cls):
    import http.server
    import threading

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def test_a_reattach_whose_answer_never_comes_ends_at_the_budget():
    """A real socket: the read by offset answers only after 3 s, and the budget is 0.6 s."""
    import http.server

    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def do_GET(self):
            if "/output" in self.path:
                time.sleep(3)
            body = json.dumps(INFO).encode()
            self.send_response(200)
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            self.rfile.read(int(self.headers["content-length"]))
            data = lines(0, 1, "error")
            self.send_response(200)
            self.send_header("content-type", "application/x-ndjson")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    srv = _serve(H)
    try:
        c = SandboxClient(f"http://127.0.0.1:{srv.server_port}", "k", direct_data_plane="never", reattach_budget=0.6)
        t0 = time.monotonic()
        with pytest.raises(SandboxError) as e:
            c.get("sbx_abc").exec("x")
        assert e.value.code == "reattach_failed"
        assert time.monotonic() - t0 < 1.6
    finally:
        srv.shutdown()


@pytest.mark.parametrize("beats", [False, True])
def test_async_a_quiet_command_on_an_older_controller_is_left_running(beats):
    """As the sync test: without the heartbeat header a quiet command is left running; with it, silence is a cut."""
    import http.server

    outputs = []

    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def chunked(self, parts, pause):
            self.send_response(200)
            self.send_header("content-type", "application/x-ndjson")
            if beats:
                self.send_header("x-stream-heartbeat", "5")
            self.send_header("transfer-encoding", "chunked")
            self.end_headers()
            for i, part in enumerate(parts):
                if i and pause:
                    time.sleep(pause)
                self.wfile.write(b"%x\r\n%s\r\n" % (len(part), part))
                self.wfile.flush()
            self.wfile.write(b"0\r\n\r\n")

        def do_GET(self):
            if "/output" in self.path:
                outputs.append(self.path)
                return self.chunked([b'{"type":"start","pid":7,"offset":0}\n{"type":"exit","seq":0,"exitCode":0}\n'], 0)
            body = json.dumps(INFO).encode()
            self.send_response(200)
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            self.rfile.read(int(self.headers["content-length"]))
            self.chunked([b'{"type":"start","pid":7}\n', b'{"type":"exit","seq":0,"exitCode":0}\n'], 0.9)

    srv = _serve(H)

    async def run():
        c = AsyncSandboxClient(f"http://127.0.0.1:{srv.server_port}", "k", direct_data_plane="never",
                               stream_silence=0.3)
        s = await c.get("sbx_abc")
        assert (await s.exec("x")).exit_code == 0
        await c.aclose()

    try:
        asyncio.run(run())
        assert bool(outputs) == beats
    finally:
        srv.shutdown()


def test_a_resend_after_a_send_that_may_have_reached_the_sandbox_keeps_its_age():
    bodies = []

    def extra(req):
        if req.url.path.endswith("/exec"):
            bodies.append(json.loads(req.content))
        return None

    def ex(n):
        if n == 1:
            raise httpx.RemoteProtocolError("cut after sending")  # may have reached it
        if n == 2:
            return err(503, "agent_disconnected")
        return stream(0, 99, "none")

    get(Fake(ex, extra=extra)).exec("x")
    assert len(bodies) == 3 and bodies[0].get("callFirst") is True
    for b in bodies[1:]:
        assert "callFirst" not in b and b["callAgeMs"] > 0
