# /// script
# requires-python = ">=3.10"
# dependencies = [
#   "e2b>=2.3,<3",
#   "daytona[v0-sdk]>=2.12,<3",
# ]
# ///
"""Race the same sandbox workload on BlinkVM, E2B and (optionally) Daytona, with your own keys.

    BLINKVM_API_KEY=odr_sk_... E2B_API_KEY=e2b_... \\
      uv run https://raw.githubusercontent.com/blink-new/blinkvm/main/race/race.py

Each run creates a sandbox (BlinkVM and E2B from the same template; Daytona from its default snapshot), runs a command, writes and reads a file, pauses and resumes it,
and kills it. Every step is timed live on your machine; nothing is precomputed. Failed steps are counted and shown.
Each sandbox this script creates carries the metadata `blinkvm-race=<run id>` and is killed by its ID, also after an
error or Ctrl-C.
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import datetime as dt
import importlib.metadata
import json
import math
import os
import platform
import secrets
import signal
import sys
import threading
import time
import traceback
from dataclasses import dataclass, field

STEPS = ["create", "command", "write", "read", "pause", "resume", "kill"]

# Public list prices, USD per second of a running sandbox. Paused sandboxes pay no CPU or memory on any of the three.
# Pass --price to override one if a provider changes its page.
PRICES = {
    "blinkvm": {
        "vcpu_s": 0.000012,
        "gib_s": 0.000004,
        "source": "https://blinkvm.dev/docs/billing/",
    },
    "e2b": {
        "vcpu_s": 0.000014,
        "gib_s": 0.0000045,
        "source": "https://e2b.dev/pricing",
    },
    "daytona": {
        "vcpu_s": 0.000014,
        "gib_s": 0.0000045,
        "source": "https://www.daytona.io/pricing",
    },
}
NAMES = {"blinkvm": "BlinkVM", "e2b": "E2B", "daytona": "Daytona"}

FILE_PATH = "/tmp/blinkvm-race.txt"
PAYLOAD = "blinkvm-race " + "x" * (1024 - len("blinkvm-race "))  # exactly 1 KiB


def pct(values: list[float], p: float) -> float | None:
    """Nearest-rank percentile."""
    if not values:
        return None
    s = sorted(values)
    return s[max(0, math.ceil(p / 100 * len(s)) - 1)]


@dataclass
class Result:
    provider: str
    times: dict[str, list[float]] = field(default_factory=lambda: {s: [] for s in STEPS})
    errors: dict[str, list[str]] = field(default_factory=lambda: {s: [] for s in STEPS})
    running_s: float = 0.0  # seconds from each create's answer to its kill's answer, pause and resume included
    vcpus: float | None = None
    memory_gib: float | None = None
    runs_ok: int = 0
    runs: int = 0


class Scrubber:
    """Removes every key from text before it is printed or saved."""

    def __init__(self, keys: list[str]):
        self.keys = [k for k in keys if k]

    def __call__(self, text: str) -> str:
        for k in self.keys:
            text = text.replace(k, "<key>")
        return text


# ---------------------------------------------------------------------------------------------------------------------
# Providers. Each returns a handle with the same six operations, through the provider's own official SDK.


class E2BLike:
    """E2B, and BlinkVM through the official e2b SDK (only the domain and key differ)."""

    def __init__(self, provider: str, api_key: str, domain: str | None, template: str, tag: dict[str, str]):
        from e2b import Sandbox

        self.Sandbox = Sandbox
        self.provider = provider
        self.opts = {"api_key": api_key}
        if domain:
            self.opts["domain"] = domain
        self.template = template
        self.tag = tag

    def create(self, on_id):
        sbx = self.Sandbox.create(template=self.template, timeout=600, metadata=self.tag, **self.opts)
        on_id(sbx.sandbox_id)
        return sbx

    def shape(self, sbx):
        info = sbx.get_info()
        return float(info.cpu_count), float(info.memory_mb) / 1024

    def command(self, sbx):
        r = sbx.commands.run("echo hello")
        if r.stdout.strip() != "hello":
            raise RuntimeError(f"command printed {r.stdout!r}, expected 'hello'")

    def write(self, sbx):
        sbx.files.write(FILE_PATH, PAYLOAD)

    def read(self, sbx):
        got = sbx.files.read(FILE_PATH)
        if got != PAYLOAD:
            raise RuntimeError(f"read back {len(got)} bytes that differ from the {len(PAYLOAD)} written")

    def pause(self, sbx):
        sbx.pause()

    def resume(self, sbx):
        sbx2 = self.Sandbox.connect(sbx.sandbox_id, **self.opts)
        # The resumed sandbox must still hold the file: proves memory/disk survived.
        if sbx2.files.read(FILE_PATH) != PAYLOAD:
            raise RuntimeError("file differs after resume")
        return sbx2

    def kill(self, sbx):
        sbx.kill()

    def kill_by_id(self, sandbox_id: str):
        self.Sandbox.kill(sandbox_id, **self.opts)

    def sweep(self) -> list[str]:
        from e2b import SandboxQuery

        ids: list[str] = []
        pager = self.Sandbox.list(query=SandboxQuery(metadata=self.tag), **self.opts)
        while True:
            items = pager.next_items()
            ids += [s.sandbox_id for s in items]
            if not pager.has_next:
                break
        return ids


class DaytonaP:
    """Daytona through its official SDK (the `v0` platform namespace that its default sandboxes run on). Pause keeps
    memory where Daytona offers it; where it answers that pause is not available, the run stops and starts the sandbox
    instead (disk kept, memory lost), and the report says which one ran."""

    def __init__(self, api_key: str, tag: dict[str, str], snapshot: str | None):
        from daytona import Daytona, DaytonaConfig

        self.d = Daytona(DaytonaConfig(api_key=api_key)).v0
        self.tag = tag
        self.snapshot = snapshot
        self.pause_kind: set[str] = set()
        self.pause_refused = ""
        self.stop_instead = False  # set after the first refused pause, so later runs don't time a call that fails

    def create(self, on_id):
        from daytona.v0 import CreateSandboxFromSnapshotParams

        # If this script is killed before cleanup, Daytona stops the sandbox after 15 idle minutes and deletes it
        # 60 minutes after that, so nothing is kept for good.
        params = CreateSandboxFromSnapshotParams(
            labels=self.tag, auto_stop_interval=15, auto_delete_interval=60, snapshot=self.snapshot
        )
        sb = self.d.create(params, timeout=180)
        on_id(sb.id)
        return sb

    def shape(self, sb):
        return float(sb.cpu), float(sb.memory)

    def command(self, sb):
        r = sb.process.exec("echo hello")
        if (r.result or "").strip() != "hello":
            raise RuntimeError(f"command printed {r.result!r}, expected 'hello'")

    def write(self, sb):
        sb.fs.upload_file(PAYLOAD.encode(), FILE_PATH)

    def read(self, sb):
        got = sb.fs.download_file(FILE_PATH)
        if got.decode() != PAYLOAD:
            raise RuntimeError("read back bytes that differ from those written")

    def pause(self, sb):
        if not self.stop_instead:
            try:
                sb.pause(timeout=120)
                self.pause_kind.add("pause (memory kept)")
                return
            except Exception as e:  # noqa: BLE001
                # The sandbox class has no memory pause: stop instead, from now on without trying pause first.
                self.stop_instead = True
                self.pause_refused = str(e)[:120]
        sb.stop(timeout=120)
        self.pause_kind.add("stop (disk kept, memory lost)")

    def resume(self, sb):
        sb.start(timeout=180)
        if sb.fs.download_file(FILE_PATH).decode() != PAYLOAD:
            raise RuntimeError("file differs after start")
        return sb

    def kill(self, sb):
        sb.delete(timeout=60)

    def kill_by_id(self, sandbox_id: str):
        # A sandbox still stopping or starting refuses a delete; wait for it to settle.
        for attempt in range(12):
            try:
                self.d.get(sandbox_id).delete(timeout=60, wait=True)
                return
            except Exception as e:  # noqa: BLE001
                if "in progress" not in str(e).lower() or attempt == 11:
                    raise
                time.sleep(5)

    def sweep(self) -> list[str]:
        from daytona.v0 import ListSandboxesQuery

        gone = ("destroyed", "destroying")
        return [
            s.id
            for s in self.d.list(ListSandboxesQuery(labels=self.tag))
            if str(getattr(s.state, "value", s.state)).lower() not in gone
        ]


# ---------------------------------------------------------------------------------------------------------------------


class Runner:
    def __init__(self, name: str, impl, n: int, scrub: Scrubber, verbose: bool, out_lock: threading.Lock):
        self.name = name
        self.impl = impl
        self.n = n
        self.scrub = scrub
        self.verbose = verbose
        self.lock = out_lock
        self.live: set[str] = set()
        self.live_lock = threading.Lock()
        self.res = Result(provider=name)
        self.stop = threading.Event()

    def log(self, msg: str):
        with self.lock:
            print(f"[{NAMES[self.name]:>7}] {self.scrub(msg)}", file=sys.stderr, flush=True)

    def _err(self, step: str, e: BaseException):
        msg = f"{type(e).__name__}: {e}".splitlines()[0][:300]
        self.res.errors[step].append(self.scrub(msg))
        self.log(f"{step} failed: {msg}")
        if self.verbose:
            self.log(traceback.format_exc())

    def one(self, i: int):
        self.res.runs += 1
        sbx = None
        sid: list[str] = []

        def on_id(x: str):
            sid.append(x)
            with self.live_lock:
                self.live.add(x)

        def timed(step: str, fn):
            t = time.perf_counter()
            try:
                out = fn()
            except BaseException as e:  # noqa: BLE001 - every failure counts and is shown
                self._err(step, e)
                return False, None, time.perf_counter() - t
            dt_ = time.perf_counter() - t
            self.res.times[step].append(dt_ * 1000)
            return True, out, dt_

        ok, sbx, _ = timed("create", lambda: self.impl.create(on_id))
        if not ok:
            # A create whose answer was lost may still have made a sandbox: the tag sweep at the end finds it.
            return
        born = time.perf_counter()
        if self.res.vcpus is None:
            try:
                self.res.vcpus, self.res.memory_gib = self.impl.shape(sbx)
            except Exception as e:  # noqa: BLE001
                self.log(f"could not read the sandbox's size: {self.scrub(str(e))[:200]}")
        all_ok = True
        for step in ("command", "write", "read"):
            ok, _, _ = timed(step, lambda s=step: getattr(self.impl, s)(sbx))
            all_ok &= ok
        ok, _, pause_dt = timed("pause", lambda: self.impl.pause(sbx))
        all_ok &= ok
        if ok:
            # The resume is asked as soon as the pause answers, so no paused time is left out of the running time.
            ok, sbx2, _ = timed("resume", lambda: self.impl.resume(sbx))
            all_ok &= ok
            if ok and sbx2 is not None:
                sbx = sbx2
        ok, _, _ = timed("kill", lambda: self.impl.kill(sbx))
        all_ok &= ok
        if ok:
            with self.live_lock:
                self.live.discard(sid[0])
        self.res.running_s += time.perf_counter() - born
        if all_ok:
            self.res.runs_ok += 1
        self.log(f"run {i + 1}/{self.n} {'ok' if all_ok else 'had errors'}")

    def run(self):
        for i in range(self.n):
            if self.stop.is_set():
                break
            self.one(i)

    def cleanup(self) -> list[str]:
        """Kills every sandbox this run made and did not see killed: first by ID, then whatever the tag sweep finds."""
        left: list[str] = []
        with self.live_lock:
            ids = list(self.live)
        try:
            ids += [x for x in self.impl.sweep() if x not in ids]
        except Exception as e:  # noqa: BLE001
            self.log(f"tag sweep failed: {self.scrub(str(e))[:200]}")
        for x in ids:
            try:
                self.impl.kill_by_id(x)
                self.log(f"cleaned up {x}")
            except Exception as e:  # noqa: BLE001
                msg = str(e).lower()
                if "not found" in msg or "404" in msg:
                    continue
                left.append(x)
                self.log(f"could not kill {x}: {self.scrub(str(e))[:200]}")
        return left


# ---------------------------------------------------------------------------------------------------------------------


def fmt_ms(v: float | None) -> str:
    if v is None:
        return "-"
    return f"{v / 1000:.2f} s" if v >= 1000 else f"{v:.0f} ms"


def cost_of(res: Result, price: dict) -> tuple[float | None, float | None]:
    """(cost of this run's running seconds, price per hour of one sandbox) at the provider's list price."""
    if res.vcpus is None or res.memory_gib is None:
        return None, None
    per_s = res.vcpus * price["vcpu_s"] + res.memory_gib * price["gib_s"]
    return res.running_s * per_s, per_s * 3600


def report(results: list[Result], meta: dict) -> str:
    lines = []
    lines.append(f"## Sandbox race, {meta['date']}")
    lines.append("")
    lines.append(
        f"{meta['n']} runs per provider, template `{meta['template']}`"
        + (f" (Daytona: snapshot `{meta['daytona_snapshot'] or 'its default'}`)" if "daytona" in meta["providers"] else "")
        + f", run from {meta['client']}. "
        f"SDKs: {meta['sdks']}. Times are p50 / p95 of successful steps; errors are counted, not hidden."
    )
    lines.append("")
    head = "| Step | " + " | ".join(NAMES[r.provider] for r in results) + " |"
    lines.append(head)
    lines.append("|" + " --- |" * (len(results) + 1))
    for step in STEPS:
        cells = []
        for r in results:
            t = r.times[step]
            e = len(r.errors[step])
            c = f"{fmt_ms(pct(t, 50))} / {fmt_ms(pct(t, 95))}" if t else "-"
            if e:
                c += f" ({e} failed)"
            cells.append(c)
        lines.append(f"| {step} | " + " | ".join(cells) + " |")
    cells = [f"{r.runs_ok}/{r.runs}" for r in results]
    lines.append("| runs with no error | " + " | ".join(cells) + " |")
    cells = []
    for r in results:
        cells.append(f"{r.vcpus:g} vCPU / {r.memory_gib:g} GiB" if r.vcpus is not None else "unknown")
    lines.append("| sandbox size | " + " | ".join(cells) + " |")
    cells, hourly = [], []
    for r in results:
        c, h = cost_of(r, meta["prices"][r.provider])
        cells.append(f"${c:.5f}" if c is not None else "-")
        hourly.append(f"${h:.4f}" if h is not None else "-")
    lines.append("| list price per hour, at that size | " + " | ".join(hourly) + " |")
    lines.append("| cost of this run's running time | " + " | ".join(cells) + " |")
    # Same-size comparison: every provider priced at 2 vCPU / 2 GiB, so a smaller default does not look cheaper.
    same = []
    for r in results:
        p = meta["prices"][r.provider]
        same.append(f"${(2 * p['vcpu_s'] + 2 * p['gib_s']) * 3600:.4f}")
    lines.append("| list price per hour at 2 vCPU / 2 GiB | " + " | ".join(same) + " |")
    lines.append("")
    errs = [(r, s, m) for r in results for s in STEPS for m in r.errors[s]]
    if errs:
        lines.append("Errors:")
        lines.append("")
        for r, s, m in errs[:40]:
            lines.append(f"- {NAMES[r.provider]} {s}: {m}")
        if len(errs) > 40:
            lines.append(f"- and {len(errs) - 40} more (see --json)")
        lines.append("")
    lines.append(
        "Prices are per second of a running sandbox at each provider's public list price "
        + ", ".join(f"({NAMES[k]}: {meta['prices'][k]['source']})" for k in meta["providers"])
        + "; plan fees, free credits, storage and egress are left out."
        + (f" Daytona's pause ran as: {', '.join(sorted(meta['daytona_pause']))}." if meta.get("daytona_pause") else "")
        + (f" (Daytona answered pause with: {meta['daytona_pause_refused']})" if meta.get("daytona_pause_refused") else "")
        + " Reproduce: https://github.com/blink-new/blinkvm/tree/main/race"
    )
    return "\n".join(lines)


def sdk_versions(providers: list[str]) -> str:
    out = []
    for pkg in ["e2b"] + (["daytona"] if "daytona" in providers else []):
        try:
            out.append(f"{pkg} {importlib.metadata.version(pkg)}")
        except importlib.metadata.PackageNotFoundError:
            pass
    return ", ".join(out)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-n", "--runs", type=int, default=20, help="runs per provider (default 20)")
    ap.add_argument("--template", default="base", help="template every provider starts from (default base)")
    ap.add_argument(
        "--providers",
        default=None,
        help="comma list of blinkvm,e2b,daytona (default: each one whose key is set)",
    )
    ap.add_argument(
        "--daytona-snapshot", default=None, help="Daytona snapshot to start from (default: Daytona's default)"
    )
    ap.add_argument("--blinkvm-domain", default=os.environ.get("BLINKVM_E2B_DOMAIN", "blinkvm.dev"))
    ap.add_argument(
        "--price",
        action="append",
        default=[],
        metavar="PROVIDER.vcpu_s=X|PROVIDER.gib_s=X",
        help="override a list price, e.g. e2b.vcpu_s=0.000014",
    )
    ap.add_argument("--json", help="also write every sample and error to this file")
    ap.add_argument("--sequential", action="store_true", help="run providers one after another, not side by side")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()

    keys = {
        "blinkvm": os.environ.get("BLINKVM_API_KEY", ""),
        "e2b": os.environ.get("E2B_API_KEY", ""),
        "daytona": os.environ.get("DAYTONA_API_KEY", ""),
    }
    if os.environ.get("E2B_DOMAIN"):
        print(
            "E2B_DOMAIN is set in your shell; this script sets each provider's domain itself, so unset it to be sure "
            "the E2B column really talks to E2B.",
            file=sys.stderr,
        )
        return 2
    providers = (
        [p.strip() for p in a.providers.split(",") if p.strip()]
        if a.providers
        else [p for p in ("blinkvm", "e2b", "daytona") if keys[p]]
    )
    for p in providers:
        if p not in PRICES:
            print(f"unknown provider {p}", file=sys.stderr)
            return 2
        if not keys[p]:
            env = {"blinkvm": "BLINKVM_API_KEY", "e2b": "E2B_API_KEY", "daytona": "DAYTONA_API_KEY"}[p]
            print(f"{NAMES[p]} needs {env}", file=sys.stderr)
            return 2
    if not providers:
        print("Set BLINKVM_API_KEY and E2B_API_KEY (and DAYTONA_API_KEY to add Daytona).", file=sys.stderr)
        return 2
    prices = json.loads(json.dumps(PRICES))
    for o in a.price:
        try:
            k, v = o.split("=", 1)
            prov, unit = k.split(".", 1)
            if prov not in prices or unit not in ("vcpu_s", "gib_s"):
                raise ValueError
            prices[prov][unit] = float(v)
        except ValueError:
            ap.error(f"--price {o!r}: expected PROVIDER.vcpu_s=NUMBER or PROVIDER.gib_s=NUMBER")

    run_id = "race-" + secrets.token_hex(4)
    tag = {"blinkvm-race": run_id}
    scrub = Scrubber(list(keys.values()))
    lock = threading.Lock()
    runners = []
    for p in providers:
        if p == "blinkvm":
            impl = E2BLike("blinkvm", keys[p], a.blinkvm_domain, a.template, tag)
        elif p == "e2b":
            impl = E2BLike("e2b", keys[p], None, a.template, tag)
        else:
            impl = DaytonaP(keys[p], tag, a.daytona_snapshot)
        runners.append(Runner(p, impl, a.runs, scrub, a.verbose, lock))

    stopping = []

    def on_signal(signum, _frame):
        for r in runners:
            r.stop.set()
        # Ctrl-C once: finish the current run, then clean up. Again, or a terminal closing or `kill`: clean up now.
        if signum == signal.SIGINT and not stopping:
            stopping.append(signum)
            print("\nstopping after the current run, then cleaning up (Ctrl-C again to clean up now)...", file=sys.stderr)
            return
        raise KeyboardInterrupt

    for sig in (signal.SIGINT, signal.SIGTERM, getattr(signal, "SIGHUP", None)):
        if sig is not None:
            signal.signal(sig, on_signal)
    print(f"run {run_id}: {a.runs} runs each on {', '.join(NAMES[p] for p in providers)}", file=sys.stderr)
    leftover: dict[str, list[str]] = {}
    interrupted = False
    try:
        if a.sequential:
            for r in runners:
                r.run()
        else:
            with cf.ThreadPoolExecutor(len(runners)) as ex:
                for f in [ex.submit(r.run) for r in runners]:
                    f.result()
    except KeyboardInterrupt:
        interrupted = True
    finally:
        for r in runners:
            left = r.cleanup()
            if left:
                leftover[r.name] = left

    meta = {
        "date": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "n": a.runs,
        "template": a.template,
        "daytona_snapshot": a.daytona_snapshot,
        "client": f"{platform.system()} {platform.machine()}, Python {platform.python_version()}",
        "sdks": sdk_versions(providers),
        "prices": prices,
        "providers": providers,
        "daytona_pause": next((r.impl.pause_kind for r in runners if r.name == "daytona"), None),
        "daytona_pause_refused": next((r.impl.pause_refused for r in runners if r.name == "daytona"), ""),
    }
    results = [r.res for r in runners]
    print(report(results, meta))
    if a.json:
        with open(a.json, "w") as f:
            json.dump(
                {
                    "run": run_id,
                    **{k: (sorted(v) if isinstance(v, set) else v) for k, v in meta.items()},
                    "results": [
                        {
                            "provider": r.provider,
                            "runs": r.runs,
                            "runsOk": r.runs_ok,
                            "vcpus": r.vcpus,
                            "memoryGib": r.memory_gib,
                            "runningSeconds": r.running_s,
                            "msByStep": r.times,
                            "errorsByStep": r.errors,
                        }
                        for r in results
                    ],
                },
                f,
                indent=1,
            )
    if leftover:
        print(f"\nCould not kill these sandboxes; kill them by hand: {json.dumps(leftover)}", file=sys.stderr)
        return 1
    return 130 if interrupted else 0


if __name__ == "__main__":
    sys.exit(main())
