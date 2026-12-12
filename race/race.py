# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Time BlinkVM sandboxes on your own key: create, run a command, write and read a file, pause, resume and delete.

    BLINKVM_API_KEY=odr_sk_... uv run https://raw.githubusercontent.com/blink-new/blinkvm/main/race/race.py
    BLINKVM_API_KEY=odr_sk_... python3 race/race.py --runs 20

Every step is timed live on your machine through BlinkVM's HTTP API, with Python's standard library only. Failed steps
are counted and shown. Each sandbox this script creates carries the label `blinkvm-race=<run id>` and is deleted by its
ID, also after an error or Ctrl-C; one whose create answer never arrived is found by that label and deleted.
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import datetime as dt
import json
import math
import os
import platform
import secrets
import signal
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

STEPS = ["create", "command", "write", "read", "pause", "resume", "delete"]

# BlinkVM's list price, USD per second of a running sandbox; a paused sandbox pays no CPU or memory. --price overrides
# one if the page changes.
PRICE = {"vcpu_s": 0.000006, "gib_s": 0.000002, "source": "https://blinkvm.dev/pricing/"}

FILE_PATH = "/tmp/blinkvm-race.txt"
FILE_BYTES = 1024
TIMEOUT_S = 120


class ApiError(Exception):
    pass


class Api:
    """BlinkVM's HTTP API, one JSON call at a time."""

    def __init__(self, base: str, key: str) -> None:
        self.base = base.rstrip("/")
        self.key = key

    def call(self, method: str, path: str, body=None, raw: bytes | None = None, query=None, headers=None):
        url = f"{self.base}{path}"
        if query:
            url += "?" + urllib.parse.urlencode(query, doseq=True)
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Authorization", f"Bearer {self.key}")
        req.add_header("User-Agent", "blinkvm-race/1")
        if raw is not None:
            req.add_header("Content-Type", "application/octet-stream")
        elif body is not None:
            req.add_header("Content-Type", "application/json")
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT_S) as res:
                text = res.read()
        except urllib.error.HTTPError as e:
            detail = e.read().decode(errors="replace")[:200]
            raise ApiError(f"HTTP {e.code}: {detail}") from None
        except (urllib.error.URLError, TimeoutError) as e:
            raise ApiError(str(e)) from None
        return text


@dataclass
class Result:
    ms: dict[str, list[float]] = field(default_factory=lambda: {s: [] for s in STEPS})
    errors: dict[str, list[str]] = field(default_factory=lambda: {s: [] for s in STEPS})
    running_s: float = 0.0


class Race:
    def __init__(self, api: Api, run_id: str, template: str | None) -> None:
        self.api = api
        self.run_id = run_id
        self.template = template
        self.live: set[str] = set()
        self.lock = threading.Lock()

    def one(self, res: Result) -> None:
        """One run: each step timed; a failed step skips the ones that need it and is counted."""
        sid = None
        started = None
        try:
            t0 = time.perf_counter()
            body = {"ttlSeconds": 300, "labels": {"blinkvm-race": self.run_id}}
            if self.template:
                body["template"] = self.template
            created = json.loads(
                self.api.call("POST", "/v1/sandboxes", body, headers={"Idempotency-Key": secrets.token_hex(16)})
            )
            sid = created["id"]
            with self.lock:
                self.live.add(sid)
            started = time.perf_counter()
            self._ok(res, "create", t0)
        except (ApiError, KeyError, ValueError) as e:
            self._fail(res, "create", e)
            return
        paused_at = None
        step = "command"
        try:
            t0 = time.perf_counter()
            out = json.loads(self.api.call("POST", f"/v1/sandboxes/{sid}/exec", {"cmd": "echo ok"}))
            if out.get("exitCode") != 0 or out.get("stdout", "").strip() != "ok":
                raise ApiError(f"unexpected output: {out.get('stdout', '')[:40]!r}")
            self._ok(res, "command", t0)
            step = "write"
            data = secrets.token_bytes(FILE_BYTES)
            t0 = time.perf_counter()
            self.api.call("PUT", f"/v1/sandboxes/{sid}/files", raw=data, query={"path": FILE_PATH})
            self._ok(res, "write", t0)
            step = "read"
            t0 = time.perf_counter()
            back = self.api.call("GET", f"/v1/sandboxes/{sid}/files", query={"path": FILE_PATH})
            if back != data:
                raise ApiError("the file read back differs from the one written")
            self._ok(res, "read", t0)
            step = "pause"
            t0 = time.perf_counter()
            self.api.call("POST", f"/v1/sandboxes/{sid}/pause", {})
            paused_at = time.perf_counter()
            self._ok(res, "pause", t0)
            step = "resume"
            t0 = time.perf_counter()
            self.api.call("POST", f"/v1/sandboxes/{sid}/resume", {"ttlSeconds": 300})
            out = json.loads(self.api.call("POST", f"/v1/sandboxes/{sid}/exec", {"cmd": f"wc -c < {FILE_PATH}"}))
            if out.get("stdout", "").strip() != str(FILE_BYTES):
                raise ApiError("the file written before the pause is not there after the resume")
            res.running_s += paused_at - started
            started = time.perf_counter()
            paused_at = None
            self._ok(res, "resume", t0)
        except (ApiError, ValueError) as e:
            self._fail(res, step, e)
        finally:
            if started is not None and paused_at is None:
                res.running_s += time.perf_counter() - started
            t0 = time.perf_counter()
            try:
                self.api.call("DELETE", f"/v1/sandboxes/{sid}")
                with self.lock:
                    self.live.discard(sid)
                self._ok(res, "delete", t0)
            except ApiError as e:
                self._fail(res, "delete", e)

    def _ok(self, res: Result, step: str, t0: float) -> None:
        with self.lock:
            res.ms[step].append((time.perf_counter() - t0) * 1000)

    def _fail(self, res: Result, step: str, err: Exception) -> None:
        with self.lock:
            res.errors[step].append(str(err)[:160])

    def cleanup(self) -> int:
        """Deletes every sandbox this run made: the recorded IDs, then any other carrying this run's own label."""
        left = 0
        ids = set(self.live)
        try:
            listed = json.loads(
                self.api.call("GET", "/v1/sandboxes", query={"label": f"blinkvm-race:{self.run_id}", "limit": "100"})
            )
            for s in listed.get("sandboxes", []):
                if s.get("labels", {}).get("blinkvm-race") == self.run_id and s.get("status") != "deleted":
                    ids.add(s["id"])
        except (ApiError, ValueError):
            pass
        for sid in ids:
            try:
                self.api.call("DELETE", f"/v1/sandboxes/{sid}")
                self.live.discard(sid)
            except ApiError:
                left += 1
        return left


def percentile(samples: list[float], p: float) -> float | None:
    """Nearest rank: always a time that was measured."""
    if not samples:
        return None
    s = sorted(samples)
    return s[min(len(s), max(1, math.ceil(p / 100 * len(s)))) - 1]


def fmt_ms(ms: float | None) -> str:
    if ms is None:
        return "-"
    return f"{ms / 1000:.2f} s" if ms >= 1000 else f"{ms:.0f} ms"


def table(res: Result) -> str:
    rows = [f"{'step':<9} {'p50':>9} {'p95':>9} {'ok':>5} {'failed':>7}"]
    for s in STEPS:
        ok = res.ms[s]
        rows.append(
            f"{s:<9} {fmt_ms(percentile(ok, 50)):>9} {fmt_ms(percentile(ok, 95)):>9} {len(ok):>5} {len(res.errors[s]):>7}"
        )
    return "\n".join(rows)


def cost(res: Result, vcpus: float, gib: float, price: dict) -> float:
    return res.running_s * (vcpus * price["vcpu_s"] + gib * price["gib_s"])


def parse_args(argv: list[str]) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--runs", type=int, default=20, help="sandboxes to time (default 20)")
    ap.add_argument("--parallel", type=int, default=1, help="runs at once (default 1)")
    ap.add_argument("--template", default=None, help="a template to start from (default: the account's default)")
    ap.add_argument("--api", default=os.environ.get("BLINKVM_API_URL", "https://api.blinkvm.dev"))
    ap.add_argument("--json", default=None, help="also write the results to this file")
    ap.add_argument(
        "--price", action="append", default=[], help="override the list price, e.g. vcpu_s=0.000006 or gib_s=0.000002"
    )
    a = ap.parse_args(argv)
    if a.runs < 1 or a.parallel < 1:
        ap.error("--runs and --parallel must be at least 1")
    return a


def main(argv: list[str]) -> int:
    a = parse_args(argv)
    key = os.environ.get("BLINKVM_API_KEY", "")
    if not key:
        print("Set BLINKVM_API_KEY to a BlinkVM sandbox key (https://blinkvm.dev/docs/api-keys/).", file=sys.stderr)
        return 2
    price = dict(PRICE)
    for p in a.price:
        k, _, v = p.partition("=")
        if k not in ("vcpu_s", "gib_s"):
            print(f"--price takes vcpu_s=... or gib_s=..., not {p!r}", file=sys.stderr)
            return 2
        price[k] = float(v)
    api = Api(a.api, key)
    run_id = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d%H%M%S") + "-" + secrets.token_hex(3)
    race = Race(api, run_id, a.template)
    try:
        sizes = json.loads(api.call("GET", "/v1/sizes"))
        size = next(s for s in sizes.get("sizes", []) if s.get("name") == sizes.get("default"))
        vcpus, gib = float(size["vcpus"]), float(size["memoryGb"])
    except (ApiError, StopIteration, KeyError, ValueError) as e:
        print(f"Could not read the account's default size: {e}", file=sys.stderr)
        return 1

    stopping = threading.Event()

    def stop(signum, _frame):
        if stopping.is_set():
            os._exit(130)
        stopping.set()
        print("\nStopping after the runs in flight; Ctrl-C again to quit at once.", file=sys.stderr)

    for sig in (signal.SIGINT, signal.SIGTERM) + ((signal.SIGHUP,) if hasattr(signal, "SIGHUP") else ()):
        signal.signal(sig, stop)

    res = Result()
    print(f"Run {run_id}: {a.runs} sandboxes at {vcpus:g} vCPU / {gib:g} GiB, {a.parallel} at a time, from {platform.node()}.")
    with cf.ThreadPoolExecutor(max_workers=a.parallel) as pool:
        futures = []
        for _ in range(a.runs):
            if stopping.is_set():
                break
            futures.append(pool.submit(race.one, res))
        for f in futures:
            f.result()
    left = race.cleanup()
    print(table(res))
    errors = [(s, e) for s in STEPS for e in res.errors[s]]
    for s, e in errors[:10]:
        print(f"  {s} failed: {e}")
    usd = cost(res, vcpus, gib, price)
    print(
        f"Running time {res.running_s:.0f} s, about ${usd:.6f} at ${price['vcpu_s']:.6f}/vCPU-s + "
        f"${price['gib_s']:.6f}/GiB-s ({price['source']})."
    )
    if left:
        print(f"{left} sandbox(es) of this run could not be deleted: delete those labelled blinkvm-race={run_id}.", file=sys.stderr)
    if a.json:
        with open(a.json, "w") as f:
            json.dump({"run": run_id, "size": {"vcpus": vcpus, "memoryGb": gib}, "ms": res.ms, "errors": res.errors,
                       "runningSeconds": res.running_s, "usd": usd}, f, indent=2)
    return 1 if errors or left else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
