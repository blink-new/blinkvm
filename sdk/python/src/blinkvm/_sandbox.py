"""The ``Sandbox`` API on BlinkVM's native API: ``AsyncSandbox`` here, and the blocking ``Sandbox`` in ``_sync``.

    from blinkvm import AsyncSandbox
    sbx = await AsyncSandbox.create()                  # BLINK_SANDBOX_API_KEY from the environment
    r = await sbx.commands.run("node -v")
    await sbx.files.write("/tmp/a.txt", "hi")
    await sbx.kill()

Method names follow the ones agent developers know from other sandbox SDKs; the table in docs/sandbox/migrate-from-e2b.md maps every one.
"""

from __future__ import annotations

import asyncio
import base64
import inspect
import json
import os
import logging
import random
import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import (Any, AsyncIterator, Awaitable, Callable, Dict, IO, Iterable, List, Optional, Tuple, Union)
from urllib.parse import parse_qsl, quote, urlencode

import httpx

from ._client import (REATTACH_BUDGET_S, SandboxError, SecretMasker, _EdgeGrant, _KEY_IN_TEXT_RE, _can_replay_body,
                      _edge_origin, _scrub_key_forms,
                      _interrupted, _is_connect_phase_error, _is_cut, _is_edge_route_not_found,
                      _is_idempotent_request, _is_pre_forward_edge_503, _is_terminal_edge_auth_error, _new_call_id,
                      _parse_edge_grant, _process_lost, _reattach_failed, _reattach_wait, _refused_before_start,
                      saved_login)
from ._errors import (AuthenticationException, CommandExitException, FileNotFoundException, InvalidArgumentException,
                      SandboxNotFoundException, TemplateException, TimeoutException, api_entries, api_entry,
                      map_error)

DEFAULT_API_URL = "https://api.blinkvm.dev"
#: Seconds a command may run unless ``timeout`` says otherwise (0: no limit).
DEFAULT_COMMAND_TIMEOUT = 60
#: Seconds a new sandbox lives unless ``timeout`` says otherwise.
DEFAULT_SANDBOX_TIMEOUT = 300
#: The shortest lifetime BlinkVM takes: a shorter one is raised to it.
MIN_SANDBOX_TIMEOUT = 30
MAX_SANDBOX_TIMEOUT = 24 * 3600
#: For ``network={"deny_out": [ALL_TRAFFIC], "allow_out": [...]}``.
ALL_TRAFFIC = "0.0.0.0/0"
#: The port BlinkVM's code server listens on in a code-interpreter template.
CODE_PORT = 49999
#: Runs a template's start hook, if it has one; it returns once the template's ready check passes.
_START_HOOK_CMD = "[ -x /etc/e2b/start ] || exit 0; exec /etc/e2b/start"
#: How long the SDK's own run of a start hook may take (the hook gives up on its ready check after 120 s).
_START_HOOK_TIMEOUT = 130
#: The end of a failed hook's output kept on the sandbox, as the API keeps it.
_START_HOOK_OUTPUT_MAX = 4096
#: While a sandbox is pausing or resuming, its status is read again after 100 ms, then each wait doubles up to 1 s, for
#: at most 60 s in all (``AsyncSandbox._settle``).
_SETTLE_FIRST_WAIT = 0.1
_SETTLE_MAX_STEP = 1.0
_SETTLE_MAX_WAIT = 60.0

# The user a call that names none acts as: the sandbox's default user, as BlinkVM's E2B-compatible API and E2B's envd
# take it: the template's final user (/etc/e2b/user) matched to /etc/passwd, else E2B's `user`, made on first use when
# the image lacks it (the controller's own ENSURE_USER, as root). The SDK reads the two files through the files API:
# their bytes come back as they are (exec output is masked for secrets), a key with only the `read` scope can read
# them, and no shell runs. ``_probe_account_of`` follows the controller's PROBE rule for rule, as the TypeScript SDK's
# users.ts does; test/sdk-default-user.test.ts runs PROBE itself in sh over the same files and keeps
# ``_ENSURE_E2B_USER`` byte for byte with the controller's.
_E2B_DEFAULT_USER = "user"
_USER_FILE = "/etc/e2b/user"
_PASSWD_FILE = "/etc/passwd"
_ENSURE_E2B_USER = "set -e\nu=\"$1\"\nif id -u \"$u\" >/dev/null 2>&1; then exit 0; fi\nuid=\"-u 1000\"; awk -F: '$3 == 1000 { f = 1 } END { exit !f }' /etc/passwd 2>/dev/null && uid=\"\"\nif command -v useradd >/dev/null 2>&1; then useradd -m -s /bin/bash $uid \"$u\" 2>/dev/null || useradd -m -s /bin/bash \"$u\" 2>/dev/null || useradd -m \"$u\"\nelse adduser -D $uid \"$u\" 2>/dev/null || adduser -D \"$u\"; fi\nh=\"/home/$u\"; mkdir -p \"$h\"; chown \"$u:$(id -gn \"$u\")\" \"$h\"\nif command -v sudo >/dev/null 2>&1; then\n  for g in sudo wheel; do if grep -q \"^$g:\" /etc/group; then usermod -aG \"$g\" \"$u\" 2>/dev/null || addgroup \"$u\" \"$g\" 2>/dev/null || true; break; fi; done\n  mkdir -p /etc/sudoers.d; echo \"$u ALL=(ALL:ALL) NOPASSWD: ALL\" > \"/etc/sudoers.d/e2b-$u\"; chmod 440 \"/etc/sudoers.d/e2b-$u\"\nfi"
# The controller's FS_PRELUDE and MKDIRS (src/frontdoors/e2b/): file scripts run as root for the user that is their
# last argument; ``mkdirs`` makes a folder and its missing parents, each the user's, and ``own`` gives a path to the user.
_FS_PRELUDE = "eval \"u=\\${$#}\"\n[ \"$u\" = root ] || id -u \"$u\" >/dev/null 2>&1 || { echo \"unknown user $u\" >&2; exit 67; }\nown() { [ \"$u\" = root ] || chown \"$u:\" \"$1\" 2>/dev/null || chown \"$u\" \"$1\"; }\nmkdirs() {\n  [ -d \"$1\" ] && return 0\n  mkdirs \"$(dirname -- \"$1\")\" || return 1\n  mkdir -- \"$1\" 2>/dev/null || [ -d \"$1\" ] || return 1\n  own \"$1\"\n}\n"
_MKDIRS_AS_OWNER = "mkdirs \"$1\" || { echo \"cannot create directory '$1'\" >&2; exit 13; }"
_VALID_USER = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}\$?")


#: The PATH the SDK's own file scripts run with, whatever the sandbox's is (a venv-only PATH lacks `id` and `chown`).
_SCRIPT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def _folder_of(path: str) -> str:
    """The folder a path is in, as ``dirname`` gives it: "." for a name with no slash, "/" for one at the root."""
    trimmed = path.rstrip("/") or "/"
    i = trimmed.rfind("/")
    return "." if i < 0 else "/" if i == 0 else trimmed[:i]


def _script_failed(what: str, path: str, code: int) -> SandboxError:
    """A file script that did not do its work: the call fails, never a file left as someone else's."""
    return SandboxError(500, "default_user_files_failed",
                        f"could not {what} '{path}' for the default user (exit {code})",
                        fix="Name the user the call runs as, such as user=\"root\".", retryable=False)


# Waits (seconds) before each new ask of one fork: about 7.5 seconds in all. A fork refused because a network change of
# its parent holds the parent's network lock (409 network_change_in_progress, refused before anything is made) is asked
# again as a new fork (a new Idempotency-Key). One whose outcome is unknown (409 idempotency_in_progress, a timeout, 429,
# 5xx, a lost answer) is asked again with the same key, so the controller answers what that fork made and never makes a
# second. A key's answer is kept 24 h (far past these asks) and among the controller's newest 50,000: a key evicted by
# that cap meanwhile could make a second child.
FORK_RETRY_DELAYS = (0.25, 0.5, 1.0, 2.0, 4.0)


def _fork_retry(e: BaseException) -> str:
    """How a failed ask of one fork goes on: "new" (a new fork), "same" (the same key again) or "final"."""
    if not isinstance(e, SandboxError):
        return "same" if isinstance(e, (httpx.TransportError, asyncio.TimeoutError)) else "final"
    if e.status == 409:
        return ("new" if e.code == "network_change_in_progress"
                else "same" if e.code == "idempotency_in_progress" else "final")
    return "same" if e.status in (0, 408, 429) or e.status >= 500 else "final"


def _fork_count(count: Any, idempotency_key: Any = None) -> int:
    """``count`` for fork: a whole number from 1 (1 with an ``idempotency_key``), checked before anything is sent."""
    if isinstance(count, bool) or not isinstance(count, int) or count < 1:
        raise InvalidArgumentException(f"count must be a whole number from 1, got {count!r}", 400, "bad_request")
    if idempotency_key is not None and (not isinstance(idempotency_key, str) or not idempotency_key or count != 1):
        raise InvalidArgumentException("idempotency_key names one fork: send it with count=1", 400, "bad_request")
    return count


class _Deadline:
    """One request_timeout for every step of a call: each gets the time left, and none starts once it has passed."""

    def __init__(self, request_timeout: Optional[float]) -> None:
        self.total = request_timeout
        self.end = time.monotonic() + request_timeout if request_timeout else None

    def left(self) -> Optional[float]:
        if self.end is None:
            return None
        left = self.end - time.monotonic()
        if left <= 0:
            raise TimeoutException(f"the call ran past its request_timeout ({self.total} s)", 408, "request_timeout")
        return left


def _probe_account_of(marker: Optional[str], passwd: str) -> str:
    """The first two lines the controller's PROBE prints for these files: the template's final user and its home as
    /etc/passwd names them, or two empty lines. ``marker`` is /etc/e2b/user's text (None: there is none). PROBE's rules:
    the marker's first line as it is; a number loses its leading zeros (one digit stays); the first passwd line whose
    name (field 1) or uid (field 3) is that word gives the name and the home (field 6)."""
    u = "" if marker is None else marker.split("\n")[0]
    if not u:
        return "\n"
    if u.isdigit() and u.isascii():
        u = u.lstrip("0") or "0"
    for line in passwd.split("\n"):
        f = line.split(":")
        if f[0] == u or (len(f) > 2 and f[2] == u):
            return f[0] + "\n" + (f[5] if len(f) > 5 else "")
    return "\n"


def _probed_user(probed: str) -> str:
    """The default user the probe's output names, by the controller's rules (control.ts ``probedUser``): the template's
    final user, else E2B's ``user`` (no user named, no account for it, or a name or home the rules refuse)."""
    lines = probed.split("\n")
    user = lines[0]
    home = lines[1] if len(lines) > 1 else ""
    if not user or not _VALID_USER.fullmatch(user) or not home.startswith("/"):
        return _E2B_DEFAULT_USER
    return user


Callback = Callable[..., Any]


async def _call(cb: Optional[Callback], *a: Any) -> None:
    if cb is None:
        return
    if not inspect.iscoroutinefunction(cb) and threading.current_thread().name == "blinkvm-sync":
        # A callback of the blocking API may itself call the blocking API, which runs on this loop's thread: it runs in
        # a worker thread, so that call never waits on the thread it holds.
        r = await asyncio.get_running_loop().run_in_executor(None, lambda: cb(*a))
    else:
        r = cb(*a)
    if inspect.isawaitable(r):
        await r


# ----------------------------------------------------------------------------------------------------------------------
# Connection
# ----------------------------------------------------------------------------------------------------------------------


@dataclass
class _Conn:
    api_url: str
    api_key: str
    domain: str
    request_timeout: Optional[float]
    headers: Dict[str, str]
    explicit_domain: bool = False


def _resolve(api_key: Optional[str] = None, api_url: Optional[str] = None, domain: Optional[str] = None,
             request_timeout: Optional[float] = None, headers: Optional[Dict[str, str]] = None, **_: Any) -> _Conn:
    env_key = os.environ.get("BLINK_SANDBOX_API_KEY") or None
    alt_key = os.environ.get("BLINKVM_API_KEY") or None
    saved = {} if (api_key or env_key or alt_key) else saved_login()
    key = api_key or env_key or alt_key or saved.get("token") or ""
    if not key:
        raise AuthenticationException("No BlinkVM API key.", 401, "unauthorized",
                                      fix="Pass api_key, set BLINK_SANDBOX_API_KEY to a key from https://blinkvm.dev (it "
                                          "starts with odr_), or run `blinkvm login`.", retryable=False)
    # Each key goes only with the URL named beside it: BLINK_SANDBOX_API_KEY with BLINK_SANDBOX_URL, BLINKVM_API_KEY
    # with BLINKVM_API_URL, the CLI's saved login with its own URL; with none, the hosted API.
    paired = ((os.environ.get("BLINK_SANDBOX_URL") or os.environ.get("BLINKVM_API_URL")) if api_key
              else os.environ.get("BLINK_SANDBOX_URL") if env_key
              else os.environ.get("BLINKVM_API_URL") if alt_key else saved.get("url"))
    url = (api_url or paired or DEFAULT_API_URL).rstrip("/")
    url = re.sub(r"/v1$", "", url)
    host = httpx.URL(url).host
    env_dom = os.environ.get("BLINKVM_DOMAIN")
    explicit_dom = bool(domain or env_dom)
    dom = (domain or env_dom or re.sub(r"^api\.", "", host)).strip(".").lower()
    return _Conn(url, key, dom, request_timeout, dict(headers or {}), explicit_dom)


class _Http:
    """One HTTP client per connection and event loop, with retries of idempotent calls and transient failures."""

    _clients: Dict[Tuple[Any, ...], httpx.AsyncClient] = {}
    _edge_clients: Dict[Tuple[Any, ...], httpx.AsyncClient] = {}

    def __init__(self, conn: _Conn) -> None:
        self.conn = conn

    def client(self) -> httpx.AsyncClient:
        loop = id(asyncio.get_running_loop())
        # One client per connection's settings: a caller's headers or timeout never reach another caller's requests.
        k = (self.conn.api_url, self.conn.api_key, loop, self.conn.request_timeout)
        c = self._clients.get(k)
        if c is None or c.is_closed:
            c = httpx.AsyncClient(base_url=self.conn.api_url, http2=False,
                                  timeout=httpx.Timeout(None, connect=15.0),
                                  headers={"authorization": f"Bearer {self.conn.api_key}",
                                           "user-agent": "blinkvm-python"})
            self._clients[k] = c
        return c

    def edge_client(self, edge_url: str) -> httpx.AsyncClient:
        if type(self).client is not _ORIG_HTTP_CLIENT:
            return self.client()
        loop = id(asyncio.get_running_loop())
        origin = _edge_origin(edge_url)
        k = (origin, loop, self.conn.request_timeout)
        c = self._edge_clients.get(k)
        if c is None or c.is_closed:
            c = httpx.AsyncClient(base_url=origin, http2=False,
                                  timeout=httpx.Timeout(None, connect=15.0),
                                  headers={"user-agent": "blinkvm-python"})
            self._edge_clients[k] = c
        return c

    async def request(self, method: str, path: str, **kw: Any) -> httpx.Response:
        """One call with retries; ``timeout`` (seconds) bounds the whole call, its retries included."""
        timeout = kw.pop("timeout", None) or (None if kw.get("stream") else self.conn.request_timeout)
        if not timeout:
            return await self._request(method, path, **kw)
        try:
            return await asyncio.wait_for(self._request(method, path, **kw), timeout)
        except asyncio.TimeoutError:
            raise TimeoutException(f"the request timed out: no answer within {timeout} s (request_timeout)", 408,
                                   "request_timeout", retryable=True) from None

    async def _request(self, method: str, path: str, *, json_body: Any = None, content: Any = None,
                      params: Optional[Dict[str, Any]] = None, headers: Optional[Dict[str, str]] = None,
                       idempotent: bool = False, retries: int = 4, stream: bool = False, subject: str = "other",
                       raw: bool = False, redact: bool = True, base_url_override: Optional[str] = None,
                       token_override: Optional[str] = None) -> httpx.Response:
        # One list of pairs, the path's own query first: httpx replaces a path's query with any `params` it is given (an
        # empty one included), which once dropped Sandbox.list's label filter and listed every sandbox.
        pairs: List[Tuple[str, Any]] = []
        if "?" in path:
            path, qs = path.split("?", 1)
            pairs = parse_qsl(qs, keep_blank_values=True)
        for k, v in (params or {}).items():
            if v is not None:
                pairs.append((k, ("true" if v else "false") if isinstance(v, bool) else v))
        params = pairs or None  # type: ignore[assignment]
        tries = retries if (idempotent or (json_body is None and content is None)) else 0
        if content is not None and not isinstance(content, (bytes, str)):
            tries = 0
        last: Optional[BaseException] = None
        to: Any = httpx.USE_CLIENT_DEFAULT
        http_client = self.edge_client(base_url_override) if base_url_override else self.client()
        target = f"{base_url_override.rstrip('/')}{path}" if base_url_override else path
        req_headers = {**self.conn.headers, **(headers or {})}
        if token_override:
            req_headers["authorization"] = f"Bearer {token_override}"
        redact_keys = [self.conn.api_key] + ([token_override] if token_override and token_override != self.conn.api_key else [])
        has_idem_key = any(k.lower() == "idempotency-key" for k in req_headers)
        has_explicit_attempt = any(k.lower() == "idempotency-attempt" for k in req_headers)
        for attempt in range(tries + 1):
            if attempt:
                await asyncio.sleep(min(8.0, 0.25 * 2 ** attempt) * (0.5 + random.random()))
            send_headers = (
                {**req_headers, "Idempotency-Attempt": str(attempt + 1)}
                if has_idem_key and not has_explicit_attempt and attempt >= 1
                else req_headers
            )
            try:
                # The connection's own headers go on each request: pooled clients are shared between callers.
                req = http_client.build_request(method, target, params=params, json=json_body, content=content,
                                                headers=send_headers, timeout=to)
                res = await http_client.send(req, stream=stream)
            except httpx.TimeoutException as e:
                last = TimeoutException(f"the request timed out: {method} {path}", 408, "request_timeout")
                last.__cause__ = e
                continue
            except httpx.TransportError as e:
                last = e
                continue
            if res.status_code < 400:
                return res
            if raw and not redact:
                # A server in the sandbox answered (ports.fetch, the code server), or a gateway in front of it: the
                # response goes back as it is, its body changed only where it holds the key.
                data = await res.aread()
                if stream:
                    await res.aclose()
                out_res = res
                for rk in redact_keys:
                    out_res = _key_free_response(out_res, data, rk)
                    data = out_res.content
                return out_res
            if raw and res.status_code not in (429, 502, 503, 504):
                # A refusal handed back raw never carries the key, whatever a gateway echoed into it.
                data = await res.aread()
                if stream:
                    await res.aclose()
                out_res = res
                for rk in redact_keys:
                    out_res = _redacted_response(out_res, data, rk)
                    data = out_res.content
                return out_res
            body = (await res.aread()).decode("utf-8", "replace")
            if stream:
                await res.aclose()
            clean_body = body
            for rk in redact_keys:
                if rk:
                    clean_body = clean_body.replace(rk, "[REDACTED]")
            err = _api_error(res, clean_body, self.conn.api_key)
            if token_override:
                err.message = err.message.replace(token_override, "[REDACTED]")
                if err.fix:
                    err.fix = err.fix.replace(token_override, "[REDACTED]")
                err.args = (err.message,)
            if res.status_code in (429, 502, 503, 504) and attempt < tries and err.retryable:
                ra = res.headers.get("retry-after")
                if ra and ra.isdigit():
                    await asyncio.sleep(min(int(ra), 30))
                last = err
                continue
            if raw:
                data = clean_body.encode()
                out_res = res
                for rk in redact_keys:
                    out_res = _redacted_response(out_res, data, rk)
                    data = out_res.content
                return out_res
            raise map_error(err, subject)
        if isinstance(last, SandboxError):
            raise map_error(last, subject)
        raise last if last else SandboxError(502, "error", "request failed")

    async def json(self, method: str, path: str, **kw: Any) -> Any:
        res = await self.request(method, path, **kw)
        if res.status_code == 204 or not res.content:
            return None
        return res.json()


_ORIG_HTTP_CLIENT = _Http.client


def _redact_json(v: Any, key: str) -> Any:
    """An API refusal's decoded JSON without ``key``, and without any other BlinkVM key in either form."""
    if isinstance(v, str):
        return _scrub_key_forms(v.replace(key, "[REDACTED]") if key else v)
    if isinstance(v, list):
        return [_redact_json(x, key) for x in v]
    if isinstance(v, dict):
        return {_redact_json(k, key): _redact_json(x, key) for k, x in v.items()}
    return v


def _redacted_response(res: httpx.Response, data: bytes, key: str) -> httpx.Response:
    """A copy of an API refusal without the key: a JSON body is redacted after decoding (a key written with
    \\u escapes is caught too), any other body byte for byte; the request stays attached (raise_for_status works)."""
    headers = _plain_headers(res)
    try:
        out = json.dumps(_redact_json(json.loads(data), key)).encode()
        # Written back as UTF-8, whatever charset the original named.
        headers = {k: v for k, v in headers.items() if k.lower() != "content-type"}
        headers["content-type"] = "application/json; charset=utf-8"
    except (ValueError, UnicodeDecodeError):
        out = data
        for form in _key_forms(key):
            out = out.replace(form, b"[REDACTED]")
        out = _KEY_IN_TEXT_BYTES_RE.sub(b"[REDACTED]", out)
    return httpx.Response(res.status_code, headers=headers, content=out, request=res.request)


# Every BlinkVM key in either form, for a refusal's body that is not JSON (_KEY_IN_TEXT_RE in _client.py).
_KEY_IN_TEXT_BYTES_RE = re.compile(_KEY_IN_TEXT_RE.pattern.encode())


def _key_forms(key: str) -> List[bytes]:
    """The key as bytes, as written plainly and with JSON \\u escapes (lower and upper hex)."""
    return [key.encode(), "".join(f"\\u{ord(c):04x}" for c in key).encode(),
            "".join(f"\\u{ord(c):04X}" for c in key).encode()]


def _key_free_response(res: httpx.Response, data: bytes, key: str) -> httpx.Response:
    """A sandbox server's response as it is (same body bytes, headers and request), unless it holds the key, which is
    replaced byte for byte."""
    out = data
    for form in _key_forms(key):
        out = out.replace(form, b"[REDACTED]")
    # aread() gave the decoded body: the copy drops the original's content-encoding and length, so it is read once.
    return httpx.Response(res.status_code, headers=_plain_headers(res), content=out, request=res.request)


def _plain_headers(res: httpx.Response) -> Dict[str, str]:
    """A response's headers for a copy built from its decoded body (no encoding or length of the original)."""
    return {k: v for k, v in res.headers.items() if k.lower() not in ("content-encoding", "content-length", "transfer-encoding")}


def _api_error(res: httpx.Response, body: str, key: Optional[str] = None) -> SandboxError:
    if key:
        body = body.replace(key, "[REDACTED]")
        try:
            # Again after decoding: a key written with \\u escapes only appears once the JSON is read.
            body = json.dumps(_redact_json(json.loads(body), key))
        except ValueError:
            pass
    code, msg, fix, retryable = "error", body[:500] or res.reason_phrase, None, None
    try:
        j = json.loads(body)
        e = j.get("error", j) if isinstance(j, dict) else {}
        if isinstance(e, dict):
            code = e.get("code", code)
            msg = e.get("message", msg)
            fix = e.get("fix")
            retryable = e.get("retryable")
    except ValueError:
        pass
    hdr = res.headers.get("x-retryable")
    if retryable is None and hdr in ("true", "false"):
        retryable = hdr == "true"
    # Whatever the answer held (a gateway's echo, a body that is no JSON), the error carries no BlinkVM key in either form.
    code = _scrub_key_forms(code) if isinstance(code, str) else code
    msg = _scrub_key_forms(msg) if isinstance(msg, str) else msg
    fix = _scrub_key_forms(fix) if isinstance(fix, str) else fix
    return SandboxError(res.status_code, code, msg, fix=fix, retryable=retryable)


# ----------------------------------------------------------------------------------------------------------------------
# Types
# ----------------------------------------------------------------------------------------------------------------------


class SandboxState(str, Enum):
    RUNNING = "running"
    PAUSED = "paused"


@dataclass
class SandboxInfo:
    sandbox_id: str
    template_id: str
    name: Optional[str]
    metadata: Dict[str, str]
    started_at: datetime
    end_at: datetime
    state: SandboxState
    cpu_count: int
    memory_mb: int
    envd_version: str
    #: BlinkVM's own status (starting, running, paused, ...).
    status: str = "running"
    network: Optional[Dict[str, Any]] = None
    sandbox_domain: Optional[str] = None


@dataclass
class SandboxQuery:
    metadata: Optional[Dict[str, str]] = None
    state: Optional[List[Union[SandboxState, str]]] = None
    template: Optional[str] = None


@dataclass
class SandboxMetrics:
    timestamp: datetime
    cpu_used_pct: float
    cpu_count: int
    mem_used: int
    mem_total: int
    disk_used: int
    disk_total: int


@dataclass
class SnapshotInfo:
    snapshot_id: str
    names: List[str]
    sandbox_id: Optional[str] = None
    created_at: Optional[datetime] = None
    bytes: Optional[int] = None


@dataclass
class SandboxLifecycle:
    #: "kill" (default) deletes the sandbox at its timeout; "pause" keeps it paused.
    on_timeout: str = "kill"
    #: With on_timeout "pause": the next call or request to the paused sandbox (commands, files, a port's URL, from
    #: any program) resumes it, with the longer of 5 minutes and the create's timeout as its new lifetime.
    auto_resume: bool = False


@dataclass
class CommandResult:
    stdout: str
    stderr: str
    exit_code: int
    error: Optional[str] = None


@dataclass
class ProcessInfo:
    pid: int
    tag: Optional[str]
    cmd: str
    args: List[str]
    envs: Dict[str, str]
    cwd: Optional[str] = None


def _not_directory(path: str) -> InvalidArgumentException:
    """E2B's answer to a mkdir over a file (envd's InvalidArgument)."""
    return InvalidArgumentException(f"path already exists but it is not a directory: {path}", 400, "not_directory")


class FileType(str, Enum):
    FILE = "file"
    DIR = "dir"
    SYMLINK = "symlink"


@dataclass
class WriteInfo:
    name: str
    type: Optional[FileType]
    path: str


@dataclass
class EntryInfo:
    name: str
    type: Optional[FileType]
    path: str
    size: int = 0
    mode: int = 0
    permissions: str = ""
    owner: str = ""
    group: str = ""
    modified_time: Optional[datetime] = None
    symlink_target: Optional[str] = None


@dataclass
class WriteEntry:
    path: str
    data: Union[str, bytes, IO]


class FilesystemEventType(str, Enum):
    CHMOD = "chmod"
    CREATE = "create"
    REMOVE = "remove"
    RENAME = "rename"
    WRITE = "write"


@dataclass
class FilesystemEvent:
    #: The path relative to the watched folder.
    name: str
    type: FilesystemEventType


@dataclass
class PtySize:
    rows: int
    cols: int


_INTERNAL = "e2b."
_ESCAPED = f"{_INTERNAL}k."


def _label_key(k: str) -> str:
    return f"{_ESCAPED}{quote(k, safe='')}" if (":" in k or k.startswith(_INTERNAL)) else k


def _labels(metadata: Optional[Dict[str, str]]) -> Optional[Dict[str, str]]:
    return None if metadata is None else {_label_key(k): str(v) for k, v in metadata.items()}


def _metadata(labels: Optional[Dict[str, str]]) -> Dict[str, str]:
    from urllib.parse import unquote
    out: Dict[str, str] = {}
    for k, v in (labels or {}).items():
        if k.startswith(_ESCAPED):
            out[unquote(k[len(_ESCAPED):])] = v
        elif not k.startswith(_INTERNAL):
            out[k] = v
    return out


def _dt(s: Any) -> datetime:
    if not s:
        return datetime.now(timezone.utc)
    if isinstance(s, (int, float)):
        # Seconds, milliseconds, microseconds or nanoseconds since the epoch, by size.
        div = 1e9 if s > 1e17 else 1e6 if s > 1e14 else 1e3 if s > 1e11 else 1
        return datetime.fromtimestamp(s / div, timezone.utc)
    return datetime.fromisoformat(str(s).replace("Z", "+00:00"))


# Statuses a sandbox never comes back from. ``ended``: its lifetime is over and it is kept only for an operator's
# recovery of a refused checkpoint; a resume answers 409 sandbox_ended.
_GONE = ("deleted", "failed", "stopping", "ended")


def _gone_check(i: Dict[str, Any]) -> None:
    """A deleted, failed, stopping or ended sandbox is gone: SandboxNotFoundException with code ``sandbox_gone``."""
    if i.get("status") in _GONE:
        raise SandboxNotFoundException(f"sandbox {i.get('id')} is {i.get('status')}", 404, "sandbox_gone")


def _should_fallback_from_connect(err: SandboxError) -> bool:
    """True when ``AsyncSandbox.connect`` should fall back to ``GET /v1/sandboxes/{id}`` + ``_connect``:
    older controllers lacking ``POST /connect``, or ``403 scope_required`` so default child / read-only tokens can still
    attach to a running sandbox without ``timeout``."""
    raw = err.__cause__ if isinstance(err.__cause__, SandboxError) else err
    if raw.status == 403 and raw.code == "scope_required":
        return True
    if raw.status == 405 or (raw.status == 501 and raw.code != "not_configured"):
        return True
    if raw.status == 404 and raw.code == "not_found":
        return bool(re.match(r"^no route\b", raw.message or "", re.I))
    return False


def _info(i: Dict[str, Any], domain: str) -> SandboxInfo:
    image = i.get("image") or ""
    status = i.get("status", "running")
    return SandboxInfo(
        sandbox_id=i["id"], template_id=image[len("template:"):] if image.startswith("template:") else (image or "default"),
        name=None, metadata=_metadata(i.get("labels")), started_at=_dt(i.get("createdAt")),
        end_at=_dt(i.get("expiresAt")), state=SandboxState.PAUSED if status in ("paused", "pausing") else SandboxState.RUNNING,
        cpu_count=int(i.get("vcpus") or 0), memory_mb=int(i.get("memoryMB") or 0), envd_version="blinkvm",
        status=status, network=i.get("network"), sandbox_domain=domain)


_CIDR = re.compile(r"^\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?$")


def network_policy(allow_internet_access: Optional[bool], network: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """The network options as BlinkVM's policy."""
    if allow_internet_access is False:
        return {"mode": "none"}
    if not network:
        return None
    allow = list(network.get("allow_out") or network.get("allowOut") or [])
    deny = list(network.get("deny_out") or network.get("denyOut") or [])
    if not allow and not deny:
        return None
    hosts_denied = [d for d in deny if not _CIDR.match(d)]
    if hosts_denied:
        raise InvalidArgumentException(
            f"network deny_out takes IPv4 addresses or CIDR blocks, not host names ({', '.join(hosts_denied)})",
            400, "bad_request", fix="Deny everything with deny_out=[ALL_TRAFFIC] and list the reachable hosts in allow_out.")
    allow_cidrs = [a for a in allow if _CIDR.match(a)]
    allow_hosts = [a for a in allow if not _CIDR.match(a)]
    deny_all = ALL_TRAFFIC in deny
    deny_cidrs = [d for d in deny if d != ALL_TRAFFIC]
    ip: Dict[str, Any] = {}
    if allow_cidrs:
        ip["allowCidrs"] = allow_cidrs
    if deny_cidrs:
        ip["denyCidrs"] = deny_cidrs
    if deny_all:
        if not allow_hosts and not allow_cidrs:
            return {"mode": "none"}
        return {"mode": "allowlist", "allow": allow_hosts, **ip, **({"cidrStrict": True} if allow_cidrs else {})}
    if allow_hosts:
        return {"mode": "allowlist", "allow": allow_hosts, **ip}
    return {"mode": "open", **ip}


def preview_host_id(sandbox_id: str) -> str:
    """A sandbox id as one DNS-safe word (``[a-z0-9]``), the form preview-host aliases and the E2B-compatible endpoint
    name sandboxes by (see the TypeScript SDK's previewHostIdOf for the encoding)."""
    m = re.match(r"^sbx_([a-z2-7]+)$", sandbox_id)
    if m:
        return f"sbx{m.group(1)}"
    c = re.match(r"^h-([0-9a-f]{1,14})-([0-9a-f]{16})$", sandbox_id)
    if c:
        import math
        host = c.group(1)
        width = math.ceil(((len(host) + 16) * 4) / math.log2(36))
        n = int(host + c.group(2), 16)
        digits = "0123456789abcdefghijklmnopqrstuvwxyz"
        s = ""
        while n:
            n, r = divmod(n, 36)
            s = digits[r] + s
        return f"1{digits[len(host)]}{s.rjust(width, '0')}"
    esc = {"y": "yy", "-": "yz", ".": "yd", "_": "yb"}
    return "0" + "".join(esc.get(ch, f"yu{ch.lower()}" if "A" <= ch <= "Z" else ch) for ch in sandbox_id)


def _ttl(seconds: float) -> int:
    return int(min(max(seconds, MIN_SANDBOX_TIMEOUT), MAX_SANDBOX_TIMEOUT) + 0.999)


# ----------------------------------------------------------------------------------------------------------------------
# AsyncSandbox
# ----------------------------------------------------------------------------------------------------------------------


class AsyncSandbox:
    """A BlinkVM sandbox (asyncio). Create with ``await AsyncSandbox.create()``; attach with ``connect``."""

    def __init__(self, info: Dict[str, Any], conn: _Conn, auto_resume: bool = False) -> None:
        self._raw = info
        self._conn = conn
        self._http = _Http(conn)
        self._auto_resume = auto_resume
        #: The create's envs, handed to each run_code (the code server's kernels do not read them otherwise).
        self._envs: Dict[str, str] = {}
        #: Secret values and the key, masked as [REDACTED] in output and errors (the server masks them too).
        self._masker = SecretMasker()
        self._masker.add_credential(conn.api_key)
        self.sandbox_id: str = info["id"]
        #: What the template's start hook did before create returned: "ready", "failed", "timeout" or "skipped"
        #: (nothing of the template's ran); None for a sandbox not made by create from a template.
        self.start_hook: Optional[str] = info.get("startHook")
        #: With start_hook "failed" or "timeout": the end of the hook's output (at most 4 KiB, secrets masked).
        self.start_hook_output: Optional[str] = info.get("startHookOutput")
        #: True when the create was an Idempotency-Key replay, which never keeps the hook's output.
        self.start_hook_output_omitted: bool = bool(info.get("startHookOutputOmitted"))
        #: The sandbox's default user once read (``_user``; None: the native default), and the read under way.
        self._default_user: Optional[str] = None
        self._default_user_read = False
        self._default_user_task: Optional["asyncio.Task[Tuple[Optional[str], bool]]"] = None
        self._edge_grant: Optional[_EdgeGrant] = None
        self._edge_disabled: bool = False
        self._edge_not_found_streak: int = 0
        self._edge_lock: Optional[asyncio.Lock] = None
        self._edge_bg_task: Any = None
        self._apply_edge(info.get("edgeDataPlane"), reset_disabled=True)
        self.files = AsyncFilesystem(self)
        self.commands = AsyncCommands(self)
        self.pty = AsyncPty(self)
        self.ports = AsyncPorts(self)

    @property
    def sandbox_domain(self) -> str:
        edge = self._raw.get("edgeDataPlane") if isinstance(self._raw, dict) else None
        if not self._conn.explicit_domain and isinstance(edge, dict) and isinstance(edge.get("domain"), str) and edge["domain"]:
            return edge["domain"]
        if not self._conn.explicit_domain and self._edge_grant and self._edge_grant.domain:
            return self._edge_grant.domain
        return self._conn.domain

    def _apply_edge(self, edge: Any, *, reset_disabled: bool = False) -> None:
        if reset_disabled:
            self._edge_disabled = False
            self._edge_not_found_streak = 0
        grant = _parse_edge_grant(edge)
        if grant is not None:
            self._edge_grant = grant
            self._edge_not_found_streak = 0
            self._masker.add_credential(grant.token)
        elif reset_disabled and self._raw.get("status") != "running":
            self._edge_grant = None

    @staticmethod
    def _is_data_plane_path(path: str) -> bool:
        return (
            path == "/exec"
            or path == "/metrics/live"
            or path == "/files"
            or path.startswith("/files/")
            or path == "/processes"
            or path.startswith("/processes/")
            or path.startswith("/ports/")
        )

    def _has_active_edge(self) -> bool:
        return not self._edge_disabled and self._edge_grant is not None

    async def _renew_edge_grant(self, stale_token: Optional[str] = None) -> bool:
        if self._edge_lock is None:
            self._edge_lock = asyncio.Lock()
        async with self._edge_lock:
            if self._edge_disabled:
                return False
            if (
                stale_token is not None
                and self._edge_grant is not None
                and self._edge_grant.token != stale_token
                and time.time() < self._edge_grant.expires_at - 2.0
            ):
                return True
            try:
                minted = await self._http.json("POST", f"/v1/sandboxes/{self.sandbox_id}/token", json_body={},
                                               idempotent=True, subject="sandbox")
            except SandboxError as e:
                if e.status == 501 and e.code == "not_configured":
                    self._edge_grant = None
                    self._edge_disabled = True
                    return False
                if e.status == 401 or _is_terminal_edge_auth_error(e):
                    raise
                if self._edge_grant is None or time.time() >= self._edge_grant.expires_at - 1.0:
                    self._edge_grant = None
                    self._edge_disabled = True
                    return False
                return True
            except httpx.TransportError:
                if self._edge_grant is None or time.time() >= self._edge_grant.expires_at - 1.0:
                    self._edge_grant = None
                    self._edge_disabled = True
                    return False
                return True
            grant = _parse_edge_grant(minted)
            if grant is not None:
                self._edge_grant = grant
                if isinstance(self._raw, dict):
                    self._raw["edgeDataPlane"] = minted
                self._masker.add_credential(grant.token)
                return True
            self._edge_grant = None
            self._edge_disabled = True
            return False

    async def _active_edge(self) -> Optional[_EdgeGrant]:
        if self._edge_disabled or self._edge_grant is None:
            return None
        now = time.time()
        if now >= self._edge_grant.renew_after:
            if now >= self._edge_grant.expires_at - 5.0:
                await self._renew_edge_grant()
            elif self._edge_bg_task is None or self._edge_bg_task.done():
                async def _bg() -> None:
                    try:
                        await self._renew_edge_grant()
                    except BaseException:  # noqa: BLE001
                        pass

                self._edge_bg_task = asyncio.create_task(_bg())
        return None if self._edge_disabled else self._edge_grant

    def _disable_edge(self) -> None:
        self._edge_grant = None
        self._edge_disabled = True

    def _note_edge_not_found(self) -> None:
        self._edge_not_found_streak += 1
        if self._edge_not_found_streak >= 2:
            self._edge_grant = None
            self._edge_disabled = True

    async def _user(self, user: Optional[str]) -> Optional[str]:
        """The user a command, file write, mkdir or terminal runs as: ``user`` when the call names one, else the
        sandbox's default user, as BlinkVM's E2B-compatible API and E2B take it, read once per handle (concurrent calls
        share the read). None keeps the native default (root) where the default user cannot be had: a sandbox on a
        machine (the relay path, whose agent makes folders as root whoever names them), a key without the ``read``
        scope, or an image without E2B's ``user`` that cannot make it. Only a settled answer is kept; a failed or
        passing one is read again by the next call."""
        if user:
            return user
        if self._raw.get("backend") != "microvm":
            return None
        if self._default_user_read:
            return self._default_user
        loop = asyncio.get_running_loop()
        task = self._default_user_task
        if (task is None or task.get_loop() is not loop
                or (task.done() and (task.cancelled() or task.exception() is not None or not task.result()[1]))):
            task = loop.create_task(self._read_default_user())
            self._default_user_task = task
        value, keep = await asyncio.shield(task)
        if keep:
            self._default_user, self._default_user_read = value, True
        elif self._default_user_task is task:
            self._default_user_task = None
        return value

    async def _read_default_user(self) -> Tuple[Optional[str], bool]:
        """The default user and whether that answer holds for the sandbox's life: /etc/e2b/user and /etc/passwd read
        through the files API and resolved by the controller's PROBE rules; E2B's ``user``, when the image lacks it,
        made with the controller's ENSURE_USER, as root (the native default)."""
        no_scope = object()

        async def text(path: str) -> Any:
            try:
                # Mapped as the sandbox's: a 404 that names the sandbox is SandboxNotFoundException (`sandbox_gone`), as
                # the call that needed the user would have raised.
                res = await self._req("GET", "/files", params={"path": path}, idempotent=True, subject="sandbox")
            except SandboxError as e:
                msg = str(e.message or "")
                raw = e.__cause__ if isinstance(e.__cause__, SandboxError) else e
                # A file that is not there, told by the API's own code before any mapping: a 404 that is neither an
                # ended sandbox (`sandbox_ended`) nor one that names the sandbox (a deleted or unknown one). The words
                # are not matched otherwise: a secret's masking can change "No such file or directory".
                if e.status == 404 and raw.code != "sandbox_ended" and "sandbox" not in msg.lower():
                    return None
                # A key without the `read` scope keeps the native default.
                if e.status == 403 and e.code == "scope_required":
                    return no_scope
                if e.status in (400, 422):
                    # A marker that is there but cannot be read: refused, as the E2B-compatible API refuses it.
                    raise SandboxError(500, "default_user_unknown",
                                       f"the sandbox's default user could not be read from {path}: {msg}",
                                       fix="Name the user the call runs as, such as user=\"root\", or check the file "
                                           "in the image.") from None
                raise
            # The bytes as they are, a leading byte-order mark too, as PROBE reads them.
            return res.content.decode("utf-8", "replace")

        # One after the other: two at once open a second connection, which costs more than a second request on the
        # warm one.
        marker = await text(_USER_FILE)
        passwd = await text(_PASSWD_FILE)
        if marker is no_scope or passwd is no_scope:
            return None, True
        user = _probed_user(_probe_account_of(marker, passwd or ""))

        def has(pw: Any) -> bool:
            return isinstance(pw, str) and bool(_probe_account_of(user, pw).split("\n")[0])
        if user != _E2B_DEFAULT_USER or has(passwd):
            return user, True
        # E2B's user, which the image lacks: made as the E2B-compatible API makes it (exit 0 when it is there by now).
        try:
            # At "/" and with the standard PATH, so useradd or adduser is found whatever the sandbox's PATH and folder.
            await self.commands._run(["/bin/sh", "-c", _ENSURE_E2B_USER, "sh", user], cwd="/",
                                     envs={"PATH": _SCRIPT_PATH}, timeout=60)
            return user, True
        except CommandExitException as e:
            exit_code = e.exit_code
        except SandboxError as e:
            # A key without the `exec` scope keeps the native default for good.
            if e.status == 403 and e.code == "scope_required":
                return None, True
            # A host that refuses the call before running it: a template that runs shell strings only (for good), or a
            # request past the 64 KiB a host takes with the sandbox's variables (this call; the next one tries again).
            if refused_before_run(e):
                return None, e.status == 501
            raise
        # It failed, maybe because another handle made it at the same moment: looked at again.
        if has(await text(_PASSWD_FILE)):
            return user, True
        # An image with neither useradd nor adduser (exit 127) keeps the native default for good. Any other failure
        # refuses the call (retryable, as the E2B-compatible API refuses it), so no call runs as root while the next one
        # could make the user: the two would leave files one cannot change.
        if exit_code == 127:
            return None, True
        raise SandboxError(503, "default_user_unavailable", f"E2B's user could not be made (exit {exit_code})",
                           fix="Try again, or name the user the call runs as, such as user=\"root\".", retryable=True)

    async def _as_root(self, script: str, args: List[str], request_timeout: Optional[float] = None) -> Optional[int]:
        """Runs one of the controller's file scripts (``_FS_PRELUDE`` and ``script``) as root (the native default) for
        the user that is its last argument. Its exit code; None when the sandbox refuses to run it (a key without the
        ``exec`` scope, a template that runs shell strings only, a request too large)."""
        try:
            # In the sandbox's own folder (where the files API takes a relative path from), with the standard PATH, so
            # `id`, `chown` and `mkdir` are found whatever the sandbox's PATH is.
            # A relative path is taken from the sandbox's own folder, as the files API takes it; an absolute one runs at
            # "/", which is there even when that folder was removed.
            await self.commands._run(["/bin/sh", "-c", _FS_PRELUDE + script, "sh", *args],
                                     cwd="/" if args and args[0].startswith("/") else ".",
                                     envs={"PATH": _SCRIPT_PATH}, timeout=60, request_timeout=request_timeout)
            return 0
        except CommandExitException as e:
            return e.exit_code
        except SandboxError as e:
            if e.status == 403 or refused_before_run(e):
                return None
            raise

    # ------------------------------------------------------------------ statics

    @classmethod
    async def create(cls, template: Optional[str] = None, timeout: Optional[float] = None,
                     metadata: Optional[Dict[str, str]] = None, envs: Optional[Dict[str, str]] = None,
                     secrets: Optional[Dict[str, str]] = None, secret_rules: Optional[Dict[str, Dict[str, Any]]] = None,
                     api_key: Optional[str] = None, api_url: Optional[str] = None, domain: Optional[str] = None,
                     request_timeout: Optional[float] = None, allow_internet_access: Optional[bool] = None,
                     network: Optional[Dict[str, Any]] = None, lifecycle: Optional[Union[SandboxLifecycle, Dict[str, Any]]] = None,
                     cpu_count: Optional[int] = None, memory_mb: Optional[int] = None, size: Optional[str] = None,
                     snapshot: Optional[str] = None, idempotency_key: Optional[str] = None,
                     start_cmd: Optional[str] = None, volume_mounts: Optional[Dict[str, str]] = None,
                     secure: Optional[bool] = None, headers: Optional[Dict[str, str]] = None,
                     wait_for_start: bool = True, kill_on_start_hook_failure: bool = False,
                     image: Optional[str] = None,
                     **_: Any) -> "AsyncSandbox":
        """Creates a sandbox and waits until it runs. ``image`` (``"ubuntu:24.04"``, any registry reference) starts it
        from an OCI image instead of a template: the first create of an image's digest runs on a machine of its own, and
        later ones from the image's template on a host once it is built. It takes no template or snapshot."""
        # An image is checked before any call: never with a template or a snapshot (a template is named with ``template``).
        if image is not None and (not isinstance(image, str) or not image
                                  or (template and template not in ("default", "base")) or snapshot):
            raise InvalidArgumentException(
                'image takes a registry reference ("ubuntu:24.04"), and no template or snapshot with it',
                400, "bad_request")
        conn = _resolve(api_key, api_url, domain, request_timeout, headers)
        http = _Http(conn)
        lc = SandboxLifecycle(**lifecycle) if isinstance(lifecycle, dict) else lifecycle
        if not size and (cpu_count or memory_mb):
            size = await _size_for(http, cpu_count, memory_mb)
        policy = network_policy(allow_internet_access, network)
        body: Dict[str, Any] = {"ttlSeconds": _ttl(timeout if timeout is not None else DEFAULT_SANDBOX_TIMEOUT)}
        if size:
            body["size"] = size
        if envs:
            body["env"] = envs
        if secrets:
            body["secrets"] = secrets
        if secret_rules:
            body["secretRules"] = secret_rules
        if policy:
            body["network"] = policy
        if lc and lc.on_timeout == "pause":
            body["onTimeout"] = "pause"
        if lc and lc.auto_resume and lc.on_timeout == "pause":
            # The server resumes it on traffic (any program's, a port's URL too); without a pause at the timeout, the
            # SDK's own resume of a sandbox paused by hand stays the only one, as before.
            body["autoResume"] = True
        if start_cmd:
            body["startCmd"] = start_cmd
        if volume_mounts:
            body["volumes"] = [{"name": n, "mountPath": p} for p, n in volume_mounts.items()]
        tpl = template if template not in (None, "default", "base") else None
        if image is not None:
            body["image"] = image
        snap = snapshot or (tpl if tpl and tpl.startswith("snap-") else None)
        key = idempotency_key or str(uuid.uuid4())

        async def make(extra: Dict[str, Any], with_meta: bool) -> Dict[str, Any]:
            b = dict(body, **extra)
            if with_meta and metadata:
                b["labels"] = _labels(metadata)
                b["metadata"] = metadata
            return await http.json("POST", "/v1/sandboxes", json_body=b, headers={"Idempotency-Key": key},
                                   idempotent=True, subject="template", timeout=request_timeout)

        snapshotted = []

        async def from_snapshot(name: str) -> Dict[str, Any]:
            snapshotted.append(name)
            # A sandbox from a snapshot keeps the snapshot's metadata at create: the caller's is set right after.
            info = await make({"snapshot": name}, False)
            if metadata:
                hook = {k: info[k] for k in ("startHook", "startHookOutput", "startHookOutputOmitted") if k in info}
                try:
                    # The metadata update's answer replaces the create's: the create's startHook outcome is kept.
                    info = {**await http.json("PATCH", f"/v1/sandboxes/{info['id']}", idempotent=True,
                                              json_body={"labels": _labels(metadata), "metadata": metadata}), **hook}
                except BaseException:
                    await http.request("DELETE", f"/v1/sandboxes/{info['id']}", idempotent=True, raw=True)
                    raise
            return info

        if snap:
            info = await from_snapshot(snap)
        else:
            try:
                info = await make({"template": tpl} if tpl else {}, True)
            except SandboxError as e:
                if tpl and e.status == 404:
                    try:
                        info = await from_snapshot(tpl)
                    except SandboxError:
                        raise e
                else:
                    raise
        sbx = cls(info, conn, auto_resume=bool(lc and lc.auto_resume))
        sbx._envs = dict(envs or {})
        if secrets:
            sbx._masker.add_mapping(secrets)
        # A template's start command (Template.set_start_cmd) is running and ready before create returns: the hook
        # returns at once when the template has none or its service already runs.
        # A relay create runs the template's start hook itself and says how it went (startHook); a host create (or an
        # older controller) says nothing, and then the SDK runs the hook, which returns at once when the template has
        # none or its service already runs.
        state = info.get("startHook")
        output = info.get("startHookOutput")
        if tpl and not snapshotted and wait_for_start and not state:
            try:
                # As root (the native default), as before: the hook starts the service as the template's own user.
                await sbx.commands._run(["/bin/sh", "-c", _START_HOOK_CMD], timeout=_START_HOOK_TIMEOUT)
                state = "ready"
            except CommandExitException as e:
                state, output = "failed", e.stdout + e.stderr
            except TimeoutException as e:
                # Only the hook running past its limit is a timeout; a request that timed out is a transport failure.
                if e.code != "command_timeout":
                    await sbx._kill_quietly()
                    raise
                state = "timeout"
            except BaseException:
                # The hook's run itself could not be answered: the sandbox's state is unknown, so it is not handed back.
                await sbx._kill_quietly()
                raise
        # Masked before it goes anywhere: the joined streams again (a secret split across stdout and stderr), and the
        # relay's output with the SDK's own masker too.
        if output:
            # Masked whole, then cut to its last 4 KiB: a cut first could split a secret and leave part of it.
            # mask_error also hides the API key, whatever the hook printed.
            output = sbx._masker.mask_error(output)[-_START_HOOK_OUTPUT_MAX:]
        if state == "failed" and kill_on_start_hook_failure:
            await sbx._kill_quietly()
            raise TemplateException(f"the template's start hook failed: {(output or '')[-1000:]}", 500, "start_hook_failed")
        sbx.start_hook = state
        sbx.start_hook_output = output
        sbx.start_hook_output_omitted = bool(info.get("startHookOutputOmitted"))
        return sbx

    @classmethod
    async def connect(cls, sandbox_id: str, timeout: Optional[float] = None, **conn: Any) -> "AsyncSandbox":
        """Attaches to a sandbox by id in one request; a paused one is resumed."""
        c = _resolve(**conn)
        body: Dict[str, Any] = {"wait": True}
        if timeout:
            body["ttlSeconds"] = _ttl(timeout)
        try:
            info = await _Http(c).json(
                "POST",
                f"/v1/sandboxes/{sandbox_id}/connect",
                json_body=body,
                idempotent=True,
                subject="sandbox",
            )
        except SandboxError as e:
            if not _should_fallback_from_connect(e):
                raise
            # Rolling-deploy fallback for older controllers lacking POST /connect, and scope fallback for read-only /
            # default child tokens (`["read","exec","write"]`) attaching to an already-running sandbox without timeout.
            info = await _Http(c).json("GET", f"/v1/sandboxes/{sandbox_id}", idempotent=True, subject="sandbox")
            sbx = cls(info, c)
            await sbx._connect(timeout)
            return sbx
        sbx = cls(info, c)
        st = sbx._raw.get("status")
        if st in ("pausing", "resuming"):
            st = await sbx._settle(("pausing", "resuming"))
            if st in _GONE:
                raise SandboxNotFoundException(f"sandbox {sbx.sandbox_id} is {st}", 404, "sandbox_gone")
            if st == "paused":
                await sbx._connect(timeout)
            elif timeout:
                await sbx._json("POST", "/timeout", json_body={"ttlSeconds": _ttl(timeout), "extendOnly": True})
        else:
            _gone_check(sbx._raw)
        return sbx

    @classmethod
    async def resume(cls, sandbox_id: str, timeout: Optional[float] = None, **conn: Any) -> "AsyncSandbox":
        return await cls.connect(sandbox_id, timeout=timeout, **conn)

    @staticmethod
    def list(query: Optional[SandboxQuery] = None, limit: Optional[int] = None, next_token: Optional[str] = None,
             **conn: Any) -> "AsyncSandboxPaginator":
        """The team's sandboxes, a page at a time: ``await paginator.next_items()`` while ``paginator.has_next``."""
        return AsyncSandboxPaginator(_resolve(**conn), query, limit, next_token)

    @staticmethod
    async def kill(sandbox_id: str, **conn: Any) -> bool:  # type: ignore[override]
        """Deletes a sandbox; False when it did not exist."""
        res = await _Http(_resolve(**conn)).request("DELETE", f"/v1/sandboxes/{sandbox_id}", idempotent=True, raw=True)
        if res.status_code == 404:
            return False
        if res.status_code >= 400:
            raise map_error(_api_error(res, res.text), "sandbox")
        return True

    @staticmethod
    async def get_info(sandbox_id: str, request_timeout: Optional[float] = None, **conn: Any) -> SandboxInfo:  # type: ignore[override]
        c = _resolve(**conn)
        i = await _Http(c).json("GET", f"/v1/sandboxes/{sandbox_id}", idempotent=True, subject="sandbox",
                                timeout=request_timeout)
        _gone_check(i)
        edge = i.get("edgeDataPlane") if isinstance(i, dict) else None
        dom = edge["domain"] if (not c.explicit_domain and isinstance(edge, dict) and isinstance(edge.get("domain"), str) and edge["domain"]) else c.domain
        return _info(i, dom)

    @staticmethod
    async def set_timeout(sandbox_id: str, timeout: float, **conn: Any) -> None:  # type: ignore[override]
        await _Http(_resolve(**conn)).json("POST", f"/v1/sandboxes/{sandbox_id}/timeout",
                                           json_body={"ttlSeconds": _ttl(timeout)}, subject="sandbox")

    @staticmethod
    async def pause(sandbox_id: str, **conn: Any) -> bool:  # type: ignore[override]
        await _Http(_resolve(**conn)).json("POST", f"/v1/sandboxes/{sandbox_id}/pause", json_body={}, subject="sandbox")
        return True

    @staticmethod
    async def beta_pause(sandbox_id: str, **conn: Any) -> bool:  # type: ignore[override]
        """Deprecated: use ``Sandbox.pause(id)``."""
        return await AsyncSandbox.pause(sandbox_id, **conn)  # type: ignore[misc]

    @staticmethod
    async def create_snapshot(sandbox_id: str, name: Optional[str] = None, **conn: Any) -> SnapshotInfo:  # type: ignore[override]
        c = _resolve(**conn)
        info = await _Http(c).json("GET", f"/v1/sandboxes/{sandbox_id}", idempotent=True, subject="sandbox")
        return await AsyncSandbox(info, c)._create_snapshot(name)

    @staticmethod
    async def get_metrics(sandbox_id: str, **conn: Any) -> List[SandboxMetrics]:  # type: ignore[override]
        c = _resolve(**conn)
        return await AsyncSandbox({"id": sandbox_id}, c)._get_metrics()

    @classmethod
    async def fork(cls, sandbox_id: str, count: int = 1, timeout: Optional[float] = None,  # type: ignore[override]
                   metadata: Optional[Dict[str, str]] = None, idempotency_key: Optional[str] = None,
                   **conn: Any) -> List[Any]:
        _fork_count(count, idempotency_key)
        return await cls({"id": sandbox_id}, _resolve(**conn))._fork(count, timeout, metadata,
                                                                     conn.get("request_timeout"), idempotency_key)

    @staticmethod
    async def update_network(sandbox_id: str, allow_out: Optional[List[str]] = None,  # type: ignore[override]
                             deny_out: Optional[List[str]] = None, allow_internet_access: Optional[bool] = None,
                             **conn: Any) -> None:
        await AsyncSandbox({"id": sandbox_id}, _resolve(**conn))._update_network(allow_out, deny_out, allow_internet_access)

    @staticmethod
    def list_snapshots(sandbox_id: Optional[str] = None, **conn: Any) -> "AsyncSnapshotPaginator":  # type: ignore[override]
        return AsyncSnapshotPaginator(_resolve(**conn), sandbox_id)

    @staticmethod
    async def delete_snapshot(snapshot_id: str, **conn: Any) -> bool:
        res = await _Http(_resolve(**conn)).request("DELETE", f"/v1/snapshots/{quote(snapshot_id)}", idempotent=True, raw=True)
        if res.status_code == 404:
            return False
        if res.status_code >= 400:
            raise map_error(_api_error(res, res.text))
        return True

    # ------------------------------------------------------------------ instance (methods that are also static above
    # are reached on an instance through __getattribute__ below)

    async def _settle(self, transient: Tuple[str, ...], max_wait: float = _SETTLE_MAX_WAIT) -> Any:
        """Reads the sandbox's status again while it is one of ``transient`` (pausing, resuming), as the TypeScript SDK's
        waitForStatusSettle does: after 100 ms, then each wait twice the last, up to 1 s, for at most ``max_wait``
        seconds. Returns the last status. A fixed 1 s wait made a connect that met a short pause wait a whole second."""
        deadline = time.monotonic() + max_wait
        delay = _SETTLE_FIRST_WAIT
        st = self._raw.get("status")
        while st in transient:
            left = deadline - time.monotonic()
            if left <= 0:
                break
            await asyncio.sleep(min(delay, left))
            self._raw = await self._json("GET", "", idempotent=True)
            st = self._raw.get("status")
            delay = min(delay * 2, _SETTLE_MAX_STEP)
        return st

    async def _connect(self, timeout: Optional[float] = None) -> "AsyncSandbox":
        st = self._raw.get("status")
        if st == "pausing":
            st = await self._settle(("pausing",))
        if st == "paused":
            body: Dict[str, Any] = {"ttlSeconds": _ttl(timeout), "extendOnly": True} if timeout else {}
            self._raw = await self._json("POST", "/resume", json_body=body, idempotent=True,
                                         headers={"Idempotency-Key": str(uuid.uuid4())})
            self._apply_edge(self._raw.get("edgeDataPlane"), reset_disabled=True)
        elif st in _GONE:
            raise SandboxNotFoundException(f"sandbox {self.sandbox_id} is {st}", 404, "sandbox_gone")
        elif timeout:
            await self._json("POST", "/timeout", json_body={"ttlSeconds": _ttl(timeout), "extendOnly": True})
        return self

    async def _do_req(self, method: str, path: str, subject: str = "sandbox", **kw: Any) -> httpx.Response:
        full_path = f"/v1/sandboxes/{self.sandbox_id}{path}"
        if self._is_data_plane_path(path):
            edge = await self._active_edge()
            if edge is not None:
                can_replay = _can_replay_body(kw)
                idempotent = _is_idempotent_request(method, kw.get("idempotent")) and can_replay
                edge_kw = {**kw, "retries": 0}
                raw_res: Optional[httpx.Response] = None
                try:
                    raw_res = await self._http.request(
                        method,
                        full_path,
                        subject=subject,
                        base_url_override=edge.url,
                        token_override=edge.token,
                        **edge_kw,
                    )
                    self._edge_not_found_streak = 0
                except TimeoutException as e:
                    if isinstance(e.__cause__, httpx.ConnectTimeout):
                        self._disable_edge()
                        if can_replay:
                            return await self._http.request(method, full_path, subject=subject, **kw)
                        raise
                    if 500 <= e.status <= 599:
                        # HTTP 504 from edge ALB maps to TimeoutException; disable edge and fall back on idempotent calls.
                        self._disable_edge()
                        if can_replay and idempotent:
                            return await self._http.request(method, full_path, subject=subject, **kw)
                    raise
                except SandboxError as e:
                    if _is_terminal_edge_auth_error(e):
                        raise
                    if e.status == 401:
                        await self._renew_edge_grant(stale_token=edge.token)
                        if not idempotent:
                            raise
                        next_edge = await self._active_edge()
                        if next_edge is not None:
                            return await self._http.request(
                                method,
                                full_path,
                                subject=subject,
                                base_url_override=next_edge.url,
                                token_override=next_edge.token,
                                **kw,
                            )
                        return await self._http.request(method, full_path, subject=subject, **kw)
                    if _is_edge_route_not_found(e):
                        self._note_edge_not_found()
                        if not can_replay:
                            raise
                        return await self._http.request(method, full_path, subject=subject, **kw)
                    if 500 <= e.status <= 599:
                        self._disable_edge()
                        if can_replay and (idempotent or _is_pre_forward_edge_503(e)):
                            return await self._http.request(method, full_path, subject=subject, **kw)
                        raise
                    raise
                except httpx.TransportError as e:
                    if isinstance(e, httpx.TimeoutException) and not isinstance(e, httpx.ConnectTimeout):
                        raise
                    self._disable_edge()
                    if can_replay and (idempotent or _is_connect_phase_error(e)):
                        return await self._http.request(method, full_path, subject=subject, **kw)
                    raise
                # On raw calls (run_code, _code, ports.fetch), _Http.request returns 4xx/5xx responses without raising.
                # Only renew/fallback on exact BlinkVM auth-layer admission expiry (`token_expired`) or pre-forward
                # 503 (`policy_unavailable`/`service_paused`) so a user app's own 401/503 is never replayed.
                if kw.get("raw") and can_replay and raw_res.status_code in (401, 503):
                    err_code = ""
                    try:
                        parsed_err = raw_res.json()
                        if isinstance(parsed_err, dict):
                            inner = parsed_err.get("error")
                            if isinstance(inner, dict) and isinstance(inner.get("code"), str):
                                err_code = inner["code"]
                            elif isinstance(parsed_err.get("code"), str):
                                err_code = parsed_err["code"]
                    except Exception:
                        err_code = ""
                    if raw_res.status_code == 401 and err_code == "token_expired":
                        await self._renew_edge_grant(stale_token=edge.token)
                        next_edge = await self._active_edge()
                        if next_edge is not None:
                            return await self._http.request(
                                method,
                                full_path,
                                subject=subject,
                                base_url_override=next_edge.url,
                                token_override=next_edge.token,
                                **kw,
                            )
                        return await self._http.request(method, full_path, subject=subject, **kw)
                    if raw_res.status_code == 503 and err_code in ("policy_unavailable", "service_paused"):
                        self._disable_edge()
                        return await self._http.request(method, full_path, subject=subject, **kw)
                return raw_res
        return await self._http.request(method, full_path, subject=subject, **kw)

    async def _json(self, method: str, path: str, subject: str = "sandbox", **kw: Any) -> Any:
        try:
            res = await self._do_req(method, path, subject=subject, **kw)
            if res.status_code == 204 or not res.content:
                return None
            return res.json()
        except SandboxError as e:
            if self._auto_resume and "paused" in f"{e.code} {e}":
                await self._resume_for_call()
                res = await self._do_req(method, path, subject=subject, **kw)
                if res.status_code == 204 or not res.content:
                    return None
                return res.json()
            raise

    async def _req(self, method: str, path: str, subject: str = "sandbox", **kw: Any) -> httpx.Response:
        try:
            return await self._do_req(method, path, subject=subject, **kw)
        except SandboxError as e:
            if self._auto_resume and "paused" in f"{e.code} {e}":
                await self._resume_for_call()
                return await self._do_req(method, path, subject=subject, **kw)
            raise

    async def _resume_for_call(self) -> None:
        """Resumes this paused sandbox before a call goes again (auto_resume), until its host runs it. A resume already
        under way (the server's own automatic resume, or another caller's) or a pause still finishing is asked again
        after a short wait, never taken from the shown status (it can lag the host); a sandbox already running again
        needs none. At most 60 seconds. The resume goes straight to the API, never back through the paused-call
        handler."""
        deadline = time.monotonic() + 60.0
        delay = 0.1
        while True:
            try:
                # Each ask is bounded by what is left of the 60 seconds.
                resumed = await self._http.json("POST", f"/v1/sandboxes/{self.sandbox_id}/resume", json_body={},
                                                idempotent=True, headers={"Idempotency-Key": str(uuid.uuid4())},
                                                subject="sandbox", timeout=max(0.001, deadline - time.monotonic()))
            except SandboxError as e:
                under_way = e.code in ("resume_in_progress", "pausing")
                if not under_way and (e.code == "already_running" or "not paused" in str(e)):
                    return
                if not under_way or time.monotonic() + delay > deadline:
                    raise
                await asyncio.sleep(delay)
                delay = min(delay * 2, 1.0)
                continue
            if isinstance(resumed, dict):
                self._raw = resumed
                self._apply_edge(resumed.get("edgeDataPlane"), reset_disabled=True)
            return

    @property
    def preview_host_id(self) -> str:
        """The id as one DNS-safe word, for preview-host aliases (``<port>-<preview_host_id>-<token>.<domain>``)."""
        return preview_host_id(self.sandbox_id)

    def get_host(self, port: int) -> str:
        """Deprecated: use ``sbx.ports.host(port)``; this name goes in the next major release."""
        _deprecated("get_host", "ports.host")
        return self.ports.host(port)

    async def get_preview_url(self, port: int, ttl_seconds: int = 3600) -> str:
        """Deprecated: use ``sbx.ports.preview_url(port)``."""
        _deprecated("get_preview_url", "ports.preview_url")
        return await self.ports.preview_url(port, ttl_seconds)

    async def get_port_token(self, port: int, ttl_seconds: int = 3600) -> str:
        """Deprecated: use ``sbx.ports.token(port)``."""
        _deprecated("get_port_token", "ports.token")
        return await self.ports.token(port, ttl_seconds)

    async def fetch_port(self, port: int, path: str = "/", method: str = "GET",
                         content: Optional[Union[str, bytes]] = None, headers: Optional[Dict[str, str]] = None) -> httpx.Response:
        """Deprecated: use ``sbx.ports.fetch(port, path)``."""
        _deprecated("fetch_port", "ports.fetch")
        return await self.ports.fetch(port, path, method, content, headers)

    async def is_running(self, request_timeout: Optional[float] = None) -> bool:
        try:
            self._raw = await self._http.json("GET", f"/v1/sandboxes/{self.sandbox_id}", idempotent=True,
                                              subject="sandbox", timeout=request_timeout)
            self._apply_edge(self._raw.get("edgeDataPlane"), reset_disabled=True)
            return self._raw.get("status") == "running"
        except SandboxNotFoundException:
            return False

    async def _set_timeout(self, timeout: float) -> None:
        await self._json("POST", "/timeout", json_body={"ttlSeconds": _ttl(timeout)})

    async def _get_info(self, request_timeout: Optional[float] = None) -> SandboxInfo:
        self._raw = await self._json("GET", "", idempotent=True, timeout=request_timeout)
        self._apply_edge(self._raw.get("edgeDataPlane"), reset_disabled=True)
        _gone_check(self._raw)
        return _info(self._raw, self.sandbox_domain)

    async def _kill_quietly(self) -> None:
        """Deletes the sandbox on a failure path: a delete that fails never hides the failure being raised."""
        try:
            await self._kill()
        except Exception:  # noqa: BLE001
            pass

    async def _kill(self) -> bool:
        res = await self._http.request("DELETE", f"/v1/sandboxes/{self.sandbox_id}", idempotent=True, raw=True)
        self._edge_grant = None
        self._edge_disabled = False
        if res.status_code == 404:
            return False
        if res.status_code >= 400:
            raise map_error(_api_error(res, res.text), "sandbox")
        return True

    async def _pause(self) -> bool:
        if self._raw.get("status") == "paused":
            return False
        self._raw = await self._http.json("POST", f"/v1/sandboxes/{self.sandbox_id}/pause", json_body={}, subject="sandbox")
        self._edge_grant = None
        return True

    async def _create_snapshot(self, name: Optional[str] = None) -> SnapshotInfo:
        n = name or f"snap-{uuid.uuid4().hex[:20]}"
        s = await self._json("POST", "/snapshot", json_body={"name": n})
        return SnapshotInfo(snapshot_id=s["name"], names=[s["name"]], sandbox_id=s.get("sandboxId"),
                            created_at=_dt(s.get("createdAt")) if s.get("createdAt") else None, bytes=s.get("bytes"))

    async def _fork(self, count: int = 1, timeout: Optional[float] = None, metadata: Optional[Dict[str, str]] = None,
                    request_timeout: Optional[float] = None,
                    idempotency_key: Optional[str] = None) -> List[Union["AsyncSandbox", BaseException]]:
        """New sandboxes from this one's current files and memory, one after another (a fork holds its parent's network
        lock while it copies the parent, so forks sent together would refuse each other). Each entry is a sandbox, or the
        error that stopped it: the first fork that fails for good ends the run, and the ones after it get the same error,
        unsent. ``request_timeout`` (seconds) bounds the whole run, auto-resume of a paused parent included, and a cancel
        ends it: either raises at once, the error carrying ``forks`` (the sandboxes made) and ``pending_key`` (the
        Idempotency-Key of a fork that may have been made; ``fork(count=1, idempotency_key=pending_key)`` gets it, the
        controller answering what that key made). FORK_RETRY_DELAYS says how one fork is asked again."""
        n = _fork_count(count, idempotency_key)
        body: Dict[str, Any] = {}
        if timeout:
            body["ttlSeconds"] = _ttl(timeout)
        if metadata:
            body["labels"] = _labels(metadata)
        deadline = None if request_timeout is None else time.monotonic() + request_timeout
        pending: List[Optional[str]] = [None]

        def over() -> SandboxError:
            return SandboxError(408, "request_timeout", f"fork did not finish within {request_timeout} s "
                                "(request_timeout)", retryable=True)

        def left() -> Optional[float]:
            if deadline is None:
                return None
            rest = deadline - time.monotonic()
            if rest <= 0:
                raise over()
            return rest

        async def one(first: Optional[str]) -> Union["AsyncSandbox", BaseException]:
            key = first or str(uuid.uuid4())
            for wait in (*FORK_RETRY_DELAYS, None):
                # Checked right before each ask: nothing is sent past the run's deadline.
                rest = left()
                pending[0] = key
                ask = self._json("POST", "/fork", json_body=body, idempotent=True,
                                 headers={"Idempotency-Key": key}, **({"timeout": rest} if rest is not None else {}))
                try:
                    # The whole ask, a paused parent's auto-resume and the client's own waits included, within the run.
                    info = await (ask if rest is None else asyncio.wait_for(ask, rest))
                    pending[0] = None
                    return type(self)(info, self._conn, self._auto_resume)
                except asyncio.TimeoutError:
                    if deadline is not None and deadline - time.monotonic() <= 0:
                        raise over() from None
                    e: BaseException = SandboxError(408, "request_timeout", "the fork's ask timed out", retryable=True)
                except Exception as err:  # noqa: BLE001 - a cancel (BaseException) goes through
                    e = err
                how = _fork_retry(e)
                if how != "same":
                    pending[0] = None
                if wait is None or how == "final":
                    return e
                if how == "new":
                    key = str(uuid.uuid4())
                rest = left()
                await asyncio.sleep(wait if rest is None else min(wait, rest))
            raise AssertionError("unreachable")

        out: List[Union["AsyncSandbox", BaseException]] = []
        try:
            while len(out) < n:
                r = await one(idempotency_key if not out else None)
                if isinstance(r, BaseException):
                    out.extend([r] * (n - len(out)))
                    break
                out.append(r)
            return out
        except BaseException as e:
            e.forks = [x for x in out if not isinstance(x, BaseException)]  # type: ignore[attr-defined]
            e.pending_key = pending[0]  # type: ignore[attr-defined]
            raise

    async def _update_network(self, allow_out: Optional[List[str]] = None, deny_out: Optional[List[str]] = None,
                             allow_internet_access: Optional[bool] = None) -> None:
        policy = network_policy(allow_internet_access, {"allow_out": allow_out, "deny_out": deny_out}) or {"mode": "open"}
        self._raw = await self._json("PATCH", "", json_body={"network": policy}, idempotent=True)

    async def set_metadata(self, metadata: Dict[str, str]) -> None:
        keep = {k: v for k, v in (self._raw.get("labels") or {}).items() if k.startswith(_INTERNAL) and not k.startswith(_ESCAPED)}
        self._raw = await self._json("PATCH", "", json_body={"labels": {**keep, **(_labels(metadata) or {})},
                                                             "metadata": metadata}, idempotent=True)

    async def set_envs(self, envs: Dict[str, Optional[str]]) -> None:
        """Environment of the commands and terminals started from now on (None removes a variable)."""
        self._raw = await self._json("PATCH", "", json_body={"env": envs}, idempotent=True)
        for k, v in envs.items():
            if v is None:
                self._envs.pop(k, None)
            else:
                self._envs[k] = v

    async def _get_metrics(self) -> List[SandboxMetrics]:
        m = await self._json("GET", "/metrics/live", idempotent=True) or {}

        def num(*ks: str) -> float:
            for k in ks:
                if isinstance(m.get(k), (int, float)):
                    return m[k]
            return 0
        return [SandboxMetrics(datetime.now(timezone.utc), float(num("cpuUsedPct", "cpuPct", "cpu")),
                               int(num("cpuCount", "vcpus") or self._raw.get("vcpus") or 0),
                               int(num("memUsed", "memUsedBytes")), int(num("memTotal", "memTotalBytes")),
                               int(num("diskUsed", "diskUsedBytes")), int(num("diskTotal", "diskTotalBytes")))]

    async def set_secret_rule(self, name: str, value: str, hosts: List[str], header: Optional[str] = None,
                              prefix: Optional[str] = None, placeholder: Optional[str] = None) -> Dict[str, Any]:
        """A credential the egress proxy injects for ``hosts``; the sandbox only sees its placeholder."""
        body = {"value": value, "hosts": hosts, **({"header": header} if header else {}),
                **({"prefix": prefix} if prefix else {}), **({"placeholder": placeholder} if placeholder else {})}
        return await self._json("PUT", f"/secret-rules/{quote(name)}", json_body=body, idempotent=True)

    async def list_secret_rules(self) -> List[Dict[str, Any]]:
        return (await self._json("GET", "/secret-rules", idempotent=True)).get("rules", [])

    async def delete_secret_rule(self, name: str) -> None:
        await self._json("DELETE", f"/secret-rules/{quote(name)}", idempotent=True)

    # ------------------------------------------------- code interpreter

    async def run_code(self, code: str, language: Optional[str] = None, context: Optional["CodeContext"] = None,
                       envs: Optional[Dict[str, str]] = None, timeout: Optional[float] = None,
                       on_stdout: Optional[Callback] = None, on_stderr: Optional[Callback] = None,
                       on_result: Optional[Callback] = None, on_error: Optional[Callback] = None) -> "Execution":
        """Runs code in a persistent kernel on a code-interpreter template, with its output and rich results."""
        body: Dict[str, Any] = {"code": code}
        if context:
            body["context_id"] = context.id
        elif language:
            body["language"] = language
        if envs or self._envs:
            body["env_vars"] = {**self._envs, **(envs or {})}
        if timeout:
            body["timeout_ms"] = int(timeout * 1000)
        ex = Execution()
        res = await self._req("POST", f"/ports/{CODE_PORT}/execute", json_body=body, stream=True, retries=0, redact=False,
                              raw=True, timeout=(timeout + 10) if timeout else None)
        try:
            if res.status_code >= 400:
                raise _code_error(res.status_code, (await res.aread()).decode("utf-8", "replace"))
            async for line in res.aiter_lines():
                if not line.strip():
                    continue
                e = json.loads(line)
                t = e.get("type")
                if t in ("stdout", "stderr"):
                    getattr(ex.logs, t).append(e.get("text", ""))
                    await _call(on_stdout if t == "stdout" else on_stderr,
                                OutputMessage(e.get("text", ""), e.get("timestamp", int(time.time() * 1000)), t == "stderr"))
                elif t == "result":
                    r = Result(e)
                    ex.results.append(r)
                    await _call(on_result, r)
                elif t == "error":
                    tb = e.get("traceback", "")
                    ex.error = ExecutionError(e.get("name", "Error"), e.get("value", ""),
                                              "\n".join(tb) if isinstance(tb, list) else str(tb))
                    await _call(on_error, ex.error)
                elif t == "number_of_executions":
                    ex.execution_count = e.get("execution_count")
                elif t == "end_of_execution":
                    break
        finally:
            await res.aclose()
        return ex

    async def create_code_context(self, language: Optional[str] = None, cwd: Optional[str] = None) -> "CodeContext":
        body = {k: v for k, v in {"language": language, "cwd": cwd}.items() if v}
        j = await self._code("POST", "/contexts", body)
        return CodeContext(j["id"], j.get("language", "python"), j.get("cwd", ""))

    async def list_code_contexts(self) -> List["CodeContext"]:
        return [CodeContext(j["id"], j.get("language", "python"), j.get("cwd", "")) for j in await self._code("GET", "/contexts")]

    async def restart_code_context(self, context: Union["CodeContext", str]) -> None:
        await self._code("POST", f"/contexts/{context if isinstance(context, str) else context.id}/restart", {})

    async def remove_code_context(self, context: Union["CodeContext", str]) -> None:
        await self._code("DELETE", f"/contexts/{context if isinstance(context, str) else context.id}")

    async def _code(self, method: str, path: str, body: Any = None) -> Any:
        res = await self._req(method, f"/ports/{CODE_PORT}{path}", json_body=body, retries=0, raw=True, redact=False)
        if res.status_code >= 400:
            raise _code_error(res.status_code, res.text)
        return None if res.status_code == 204 or not res.content else res.json()

    def _list_snapshots(self) -> "AsyncSnapshotPaginator":
        return AsyncSnapshotPaginator(self._conn, self.sandbox_id)

    async def __aenter__(self) -> "AsyncSandbox":
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self._kill()


def _deprecated(old: str, new: str) -> None:
    import warnings
    warnings.warn(f"{old} is deprecated; use {new} (the old name goes in the next major release)", DeprecationWarning,
                  stacklevel=3)


class AsyncPorts:
    """A sandbox's ports. They are private: a browser opens ``preview_url(port)``; code sends ``token(port)`` as the
    ``odr_preview`` cookie."""

    def __init__(self, sbx: "AsyncSandbox") -> None:
        self._s = sbx

    def host(self, port: int) -> str:
        """The host name that serves a port: ``<port>-<id>.<domain>``."""
        return f"{port}-{self._s.sandbox_id.replace('_', '-', 1).lower()}.{self._s.sandbox_domain}"

    async def preview_url(self, port: int, ttl_seconds: int = 3600) -> str:
        """A signed URL a browser can open for a port."""
        return (await self._s._json("POST", "/preview-urls", json_body={"port": port, "ttlSeconds": ttl_seconds}))["url"]

    async def token(self, port: int, ttl_seconds: int = 3600) -> str:
        """The port's private token: send it as ``Cookie: odr_preview=<token>`` to ``host(port)``."""
        url = httpx.URL(await self.preview_url(port, ttl_seconds))
        tok = url.params.get("odr_preview")
        if tok:
            return tok
        m = re.search(r"/preview/([^/]+)/", url.path)
        return m.group(1) if m else ""

    async def fetch(self, port: int, path: str = "/", method: str = "GET", content: Optional[Union[str, bytes]] = None,
                    headers: Optional[Dict[str, str]] = None) -> httpx.Response:
        """A request to a server in the sandbox, with the API key (no token needed)."""
        return await self._s._req(method, f"/ports/{port}{path if path.startswith('/') else '/' + path}",
                                  content=content, headers=headers, retries=0, raw=True, redact=False)


class _Dual:
    """A method that takes a sandbox id on the class (``Sandbox.kill(id)``) and none on an instance (``sbx.kill()``)."""

    def __init__(self, on_class: Any, on_instance: Any) -> None:
        self.on_class = on_class
        self.on_instance = on_instance

    def __get__(self, obj: Any, owner: Any) -> Any:
        if obj is None:
            return self.on_class.__get__(None, owner)
        return self.on_instance.__get__(obj, owner)


def _dualize(cls: Any) -> Any:
    for name, inst in (("kill", "_kill"), ("get_info", "_get_info"), ("set_timeout", "_set_timeout"),
                       ("pause", "_pause"), ("beta_pause", "_pause"), ("create_snapshot", "_create_snapshot"),
                       ("list_snapshots", "_list_snapshots"), ("connect", "_connect"), ("resume", "_connect"),
                       ("get_metrics", "_get_metrics"), ("fork", "_fork"), ("update_network", "_update_network")):
        on_instance = cls.__dict__[inst]
        if inspect.iscoroutinefunction(on_instance):
            on_instance = api_entry(on_instance)
        setattr(cls, name, _Dual(cls.__dict__[name], on_instance))
    return cls


# Public calls raise API errors trimmed to the caller's line (the instance side of each _Dual is wrapped in _dualize).
_dualize(api_entries(AsyncSandbox))


async def _size_for(http: _Http, cpu: Optional[int], mem: Optional[int]) -> str:
    sizes = (await http.json("GET", "/v1/sizes", idempotent=True)).get("sizes", [])
    fit = sorted([s for s in sizes if not s.get("gpu") and (not cpu or s["vcpus"] >= cpu)
                  and (not mem or s["memoryGb"] * 1024 >= mem)], key=lambda s: (s["vcpus"], s["memoryGb"]))
    if not fit:
        raise InvalidArgumentException(f"no size has {cpu} vCPUs and {mem} MiB", 400, "bad_request")
    return fit[0]["name"]


def _code_error(status: int, text: str) -> SandboxError:
    if status in (502, 503):
        return SandboxError(status, "code_server_unavailable", "the sandbox's code server did not answer",
                            fix="Create the sandbox from a code-interpreter template (code-interpreter-v1).")
    return map_error(SandboxError(status, "code_server_error", text[:500] or f"code server answered {status}"))  # type: ignore[return-value]


@dataclass
class CodeContext:
    id: str
    language: str
    cwd: str


@dataclass
class OutputMessage:
    line: str
    timestamp: int
    error: bool


@dataclass
class ExecutionError:
    name: str
    value: str
    traceback: str


class Result:
    """One rich result of a cell: the cell's value (``is_main_result``) or something it displayed."""

    FORMATS = ("text", "html", "markdown", "svg", "png", "jpeg", "pdf", "latex", "json", "javascript")

    def __init__(self, raw: Dict[str, Any]) -> None:
        self.is_main_result: bool = bool(raw.get("is_main_result"))
        for k in self.FORMATS:
            setattr(self, k, raw.get(k))
        self.extra: Optional[Dict[str, Any]] = raw.get("extra")

    def formats(self) -> List[str]:
        return [k for k in self.FORMATS if getattr(self, k) is not None]

    def __repr__(self) -> str:
        return f"Result({', '.join(self.formats())})"


@dataclass
class Logs:
    stdout: List[str] = field(default_factory=list)
    stderr: List[str] = field(default_factory=list)


@dataclass
class Execution:
    results: List[Result] = field(default_factory=list)
    logs: Logs = field(default_factory=Logs)
    error: Optional[ExecutionError] = None
    execution_count: Optional[int] = None

    @property
    def text(self) -> Optional[str]:
        for r in self.results:
            if r.is_main_result:
                return getattr(r, "text", None)
        return None


# ----------------------------------------------------------------------------------------------------------------------
# Paginators
# ----------------------------------------------------------------------------------------------------------------------


class AsyncSandboxPaginator:
    def __init__(self, conn: _Conn, query: Optional[SandboxQuery], limit: Optional[int], next_token: Optional[str]) -> None:
        self._conn = conn
        self._query = query or SandboxQuery()
        self._limit = limit or 100
        self.next_token = next_token
        self.has_next = True

    async def next_items(self) -> List[SandboxInfo]:
        if not self.has_next:
            return []
        q: List[Tuple[str, str]] = [("label", f"{k}:{v}") for k, v in (_labels(self._query.metadata) or {}).items()]
        # States are matched here, on each row's SandboxState: one state stands for several API statuses (paused for
        # pausing too, running for starting), so none is sent as the API's exact `status`.
        states = [s.value if isinstance(s, SandboxState) else s for s in (self._query.state or [])]
        q.append(("limit", str(self._limit)))
        if self.next_token:
            q.append(("after", self.next_token))
        res = await _Http(self._conn).json("GET", f"/v1/sandboxes?{urlencode(q)}", idempotent=True)
        self.next_token = res.get("next") or None
        self.has_next = bool(self.next_token)
        out = []
        for s in res.get("sandboxes", []):
            if s.get("status") in ("deleted", "stopping", "ended"):
                continue
            i = _info(s, self._conn.domain)
            if states and i.state.value not in states:
                continue
            if self._query.template and i.template_id != self._query.template:
                continue
            out.append(i)
        return out

    def __aiter__(self) -> AsyncIterator[SandboxInfo]:
        return self._iter()

    async def _iter(self) -> AsyncIterator[SandboxInfo]:
        while self.has_next:
            for s in await self.next_items():
                yield s


class AsyncSnapshotPaginator:
    def __init__(self, conn: _Conn, sandbox_id: Optional[str] = None) -> None:
        self._conn = conn
        self._sandbox_id = sandbox_id
        self.has_next = True
        self.next_token: Optional[str] = None

    async def next_items(self) -> List[SnapshotInfo]:
        if not self.has_next:
            return []
        self.has_next = False
        res = await _Http(self._conn).json("GET", "/v1/snapshots", idempotent=True)
        return [SnapshotInfo(s["name"], [s["name"]], s.get("sandboxId"),
                             _dt(s.get("createdAt")) if s.get("createdAt") else None, s.get("bytes"))
                for s in res.get("snapshots", []) if not self._sandbox_id or s.get("sandboxId") == self._sandbox_id]

    def __aiter__(self) -> AsyncIterator[SnapshotInfo]:
        return self._iter()

    async def _iter(self) -> AsyncIterator[SnapshotInfo]:
        while self.has_next:
            for s in await self.next_items():
                yield s


# ----------------------------------------------------------------------------------------------------------------------
# Filesystem
# ----------------------------------------------------------------------------------------------------------------------


def _entry(e: Dict[str, Any]) -> EntryInfo:
    m = str(e.get("mode") or "")
    mode = 0
    perms = ""
    if re.match(r"^0?[0-7]{3,4}$", m):
        mode = int(m, 8)
    elif re.match(r"^[-dlcbps][-rwxsStT]{9}$", m):
        perms = m
        for i, ch in enumerate(m[1:]):
            if ch not in "-ST":
                mode |= 1 << (8 - i)
    t = {"dir": FileType.DIR, "symlink": FileType.SYMLINK}.get(e.get("type", ""), FileType.FILE)
    if not perms:
        perms = ("d" if t == FileType.DIR else "l" if t == FileType.SYMLINK else "-") + "".join(
            c if mode & (1 << (8 - i)) else "-" for i, c in enumerate("rwxrwxrwx"))
    return EntryInfo(name=e.get("name", ""), type=t, path=e.get("path", ""), size=int(e.get("size") or 0), mode=mode,
                     permissions=perms, owner=e.get("owner", ""), group=e.get("group", ""),
                     modified_time=_dt(e["modifiedAt"]) if e.get("modifiedAt") else None,
                     symlink_target=e.get("symlinkTarget") or e.get("target"))


class AsyncFilesystem:
    def __init__(self, sbx: AsyncSandbox) -> None:
        self._s = sbx
        # Once a host's mkdir answers `created`, mkdir asks it alone (no stat first).
        self._mkdir_reports_created = False

    async def read(self, path: str, format: str = "text", user: Optional[str] = None,  # noqa: A002 - the API's name
                   request_timeout: Optional[float] = None) -> Any:
        """Reads a file: ``format`` "text" (default), "bytes", or "stream" (an async iterator of chunks)."""
        if format == "stream":
            res = await self._s._req("GET", "/files", params={"path": path}, idempotent=True, stream=True, subject="file")

            async def chunks() -> AsyncIterator[bytes]:
                try:
                    async for c in res.aiter_bytes():
                        yield c
                finally:
                    await res.aclose()
            return chunks()
        res = await self._s._req("GET", "/files", params={"path": path}, idempotent=True, subject="file",
                                 timeout=request_timeout)
        return res.content if format == "bytes" else res.content.decode("utf-8", "replace")

    async def write(self, path_or_files: Union[str, List[WriteEntry]], data: Any = None, user: Optional[str] = None,
                    request_timeout: Optional[float] = None) -> Any:
        """Writes a file (making its folders), or many: ``write([WriteEntry(path, data), ...])``. ``data`` may be
        str, bytes, a file object or an (async) iterator of bytes, which streams."""
        if isinstance(path_or_files, list):
            return await self.write_files(path_or_files, user=user)
        # The file is the call's user's, as on E2B: the sandbox's default user when it names none. Reading that user,
        # and every step after it, count against the call's one request_timeout.
        limits = _Deadline(request_timeout)
        as_user = await asyncio.wait_for(self._s._user(user), limits.left()) if limits.end else await self._s._user(user)
        return await self._put(path_or_files, data, as_user, not user, limits)

    async def _put(self, path: str, data: Any, user: Optional[str], implicit: bool, limits: "_Deadline") -> WriteInfo:
        """Writes one file as ``user`` (None: the native default), with no default-user read of its own. For the default
        user (``implicit``), as E2B and the E2B-compatible API write it: as the user where it may; else (a folder that
        is root's) as root, its missing folders made the user's (the controller's MKDIRS) and the file given to the
        user (``own``). A stream, which cannot be sent twice, goes that second way at once. A key that cannot run those
        scripts writes as root, as before; a script that runs and fails fails the call."""
        content: Any = data
        if isinstance(data, str):
            content = data.encode()
        elif hasattr(data, "read"):
            f = data

            async def from_file() -> AsyncIterator[bytes]:
                while True:
                    chunk = f.read(1 << 20)
                    if not chunk:
                        break
                    yield chunk.encode() if isinstance(chunk, str) else chunk
            content = from_file()
        elif not isinstance(data, (bytes, bytearray)) and hasattr(data, "__iter__") and not hasattr(data, "__aiter__"):
            it = data

            async def from_iter() -> AsyncIterator[bytes]:
                for chunk in it:
                    yield chunk
            content = from_iter()

        async def put(as_user: Optional[str]) -> Any:
            return await self._s._json("PUT", "/files", params={"path": path, "user": as_user}, content=content,
                                       headers={"content-type": "application/octet-stream"}, subject="file",
                                       idempotent=isinstance(content, (bytes, bytearray)), timeout=limits.left())

        owned = bool(implicit and user and user != "root")
        if owned and not isinstance(content, (bytes, bytearray)):
            r = await self._root_then_own(path, user, put, limits, None)
        else:
            try:
                r = await put(user)
            except SandboxError as e:
                if not (owned and e.code == "permission_denied"):
                    raise
                r = await self._root_then_own(path, user, put, limits, e)
        p = (r or {}).get("path", path)
        return WriteInfo(name=p.rstrip("/").split("/")[-1], type=FileType.FILE, path=p)

    async def _root_then_own(self, path: str, user: Any, put: Any, limits: "_Deadline",
                             denied: Optional[BaseException]) -> Any:
        """The E2B-compatible API's write for a file the default user may not write: its missing folders made the
        user's (MKDIRS), the bytes written as root, the file given to the user (``own``). Where the scripts cannot run
        (None), the bytes are written as root, as before; a folder that cannot be made fails as ``denied``."""
        made = await self._s._as_root(_MKDIRS_AS_OWNER, [_folder_of(path), user], limits.left())
        if made is None:
            return await put(None)
        if made == 13:
            if denied is not None:
                raise denied
            raise SandboxError(403, "permission_denied", f"cannot create the folder of '{path}'", retryable=False)
        if made != 0:
            raise _script_failed("make the folder of", path, made)
        r = await put(None)
        written = (r or {}).get("path", path)
        own = await self._s._as_root('own "$1"', [written, user], limits.left())
        if own not in (0, None):
            raise _script_failed("give", written, own)
        return r

    async def write_files(self, files: List[WriteEntry], user: Optional[str] = None) -> List[WriteInfo]:
        """Writes several files as one user: the default user is read once, before the first write."""
        if not files:
            return []
        as_user = await self._s._user(user)
        limits = _Deadline(None)
        out: List[WriteInfo] = []
        for i in range(0, len(files), 8):
            out += await asyncio.gather(*[self._put(f.path, f.data, as_user, not user, limits) for f in files[i:i + 8]])
        return out

    async def list(self, path: str, depth: int = 1, user: Optional[str] = None,
                   request_timeout: Optional[float] = None) -> List[EntryInfo]:
        params: Dict[str, Any] = {"path": path}
        if depth > 1:
            params["depth"] = depth
        return [_entry(e) for e in (await self._s._json("GET", "/files/list", params=params, idempotent=True,
                                                         subject="file", timeout=request_timeout)).get("entries", [])]

    async def exists(self, path: str, user: Optional[str] = None, request_timeout: Optional[float] = None) -> bool:
        try:
            await self.get_info(path, request_timeout=request_timeout)
            return True
        except FileNotFoundException:
            return False

    async def get_info(self, path: str, user: Optional[str] = None, request_timeout: Optional[float] = None) -> EntryInfo:
        return _entry(await self._s._json("GET", "/files/stat", params={"path": path}, idempotent=True, subject="file",
                                          timeout=request_timeout))

    async def make_dir(self, path: str, user: Optional[str] = None) -> bool:
        """Deprecated: use ``files.mkdir(path)``."""
        _deprecated("files.make_dir", "files.mkdir")
        return await self.mkdir(path, user)

    async def mkdir(self, path: str, user: Optional[str] = None) -> bool:
        """Makes a folder and its parents, the call's user's (the sandbox's default user when it names none); False when
        it already existed. A file in the way raises ``InvalidArgumentException`` (code ``not_directory``), as E2B does."""
        # A host that reports `created` decides alone, in one call, as TypeScript's mkdir does.
        if not self._mkdir_reports_created:
            try:
                info = await self.get_info(path)
                if info.type == FileType.DIR:
                    return False
                if info.type == FileType.FILE:
                    raise _not_directory(path)
            except SandboxNotFoundException:
                # A deleted sandbox (also a FileNotFoundException) fails the call here, not as a missing folder.
                raise
            except FileNotFoundException:
                pass
        body: Dict[str, Any] = {"path": path, "parents": True}
        as_user = await self._s._user(user)
        if as_user:
            body["user"] = as_user
        try:
            r = await self._s._json("POST", "/files/mkdir", json_body=body, idempotent=True, subject="file")
            if isinstance(r, dict) and isinstance(r.get("created"), bool):
                self._mkdir_reports_created = True
                return r["created"]
        except SandboxError as e:
            # A host from before not_directory answers a file in the way as already_exists: a parents mkdir meets
            # EEXIST only there, since an existing folder is no error.
            if e.status == 409 and e.code == "already_exists":
                raise _not_directory(path) from None
            # For the default user where it may not make one (under a root folder): made as root, each new folder the
            # user's (the controller's MKDIRS), as E2B makes it; as root, as before, by a key that cannot run that.
            if not (not user and as_user and as_user != "root" and e.code == "permission_denied"):
                raise
            code = await self._s._as_root(_MKDIRS_AS_OWNER, [path, as_user])
            if code == 13:
                # Root could not make it either: a file in the way (root sees it where the user could not).
                try:
                    in_way = (await self.get_info(path)).type != FileType.DIR
                except SandboxError:
                    in_way = False
                if in_way:
                    raise _not_directory(path) from None
                raise
            if code is not None and code != 0:
                raise _script_failed("make", path, code) from None
            if code is None:
                try:
                    r = await self._s._json("POST", "/files/mkdir", json_body={"path": path, "parents": True},
                                            idempotent=True, subject="file")
                except SandboxError as e2:
                    if e2.status == 409 and e2.code == "already_exists":
                        raise _not_directory(path) from None
                    raise
                if isinstance(r, dict) and isinstance(r.get("created"), bool):
                    return r["created"]
        return True

    async def rename(self, old_path: str, new_path: str, user: Optional[str] = None) -> EntryInfo:
        await self._s._json("POST", "/files/move", json_body={"from": old_path, "to": new_path}, subject="file")
        return await self.get_info(new_path)

    async def remove(self, path: str, user: Optional[str] = None, request_timeout: Optional[float] = None) -> None:
        await self._s._json("DELETE", "/files", params={"path": path, "recursive": True}, idempotent=True, subject="file",
                            timeout=request_timeout)

    async def watch_dir(self, path: str, on_event: Optional[Callback] = None, recursive: bool = False,
                        on_exit: Optional[Callback] = None, timeout: Optional[float] = None) -> "AsyncWatchHandle":
        """Deprecated: use ``files.watch(path, ...)``."""
        _deprecated("files.watch_dir", "files.watch")
        return await self.watch(path, on_event, recursive, on_exit, timeout)

    async def watch(self, path: str, on_event: Optional[Callback] = None, recursive: bool = False,
                        on_exit: Optional[Callback] = None, timeout: Optional[float] = None) -> "AsyncWatchHandle":
        """Watches a folder until ``handle.stop()``. Events go to ``on_event``, or wait in
        ``handle.get_new_events()``. Returns once the watch is in place."""
        res = await self._s._req("GET", "/files/watch", params={"path": path, "recursive": recursive or None},
                                 stream=True, subject="file", retries=0, timeout=None)
        h = AsyncWatchHandle(res, path, on_event, on_exit, timeout)
        await h._ready()
        return h


class AsyncWatchHandle:
    def __init__(self, res: httpx.Response, path: str, on_event: Optional[Callback], on_exit: Optional[Callback],
                 timeout: Optional[float]) -> None:
        self._res = res
        self._root = path.rstrip("/")
        self._on_event = on_event
        self._on_exit = on_exit
        self._timeout = timeout
        self._events: List[FilesystemEvent] = []
        self._lines = res.aiter_lines()
        self._task: Optional[asyncio.Task] = None
        self._stopped = False

    async def _ready(self) -> None:
        first: Optional[str] = None
        try:
            first = await asyncio.wait_for(self._lines.__anext__(), 1.0)
        except (asyncio.TimeoutError, StopAsyncIteration):
            first = None
        if first:
            await self._deliver(first)
        self._task = asyncio.ensure_future(self._run())

    async def _deliver(self, line: str) -> None:
        if not line.strip():
            return
        e = json.loads(line)
        t = e.get("type")
        if t in ("ping", "ready", "heartbeat"):
            return
        full = e.get("path") or e.get("name") or ""
        name = full[len(self._root) + 1:] if full.startswith(self._root + "/") else full
        try:
            ev = FilesystemEvent(name, FilesystemEventType(t))
        except ValueError:
            return
        if self._on_event:
            await _call(self._on_event, ev)
        else:
            self._events.append(ev)

    async def _run(self) -> None:
        err: Optional[BaseException] = None
        try:
            if self._timeout:
                await asyncio.wait_for(self._loop(), self._timeout)
            else:
                await self._loop()
        except asyncio.TimeoutError:
            pass
        except asyncio.CancelledError:
            pass
        except BaseException as e:  # noqa: BLE001 - handed to on_exit
            if not self._stopped:
                err = e
        finally:
            await self._res.aclose()
        await _call(self._on_exit, err) if self._on_exit else None

    async def _loop(self) -> None:
        async for line in self._lines:
            await self._deliver(line)

    def get_new_events(self) -> List[FilesystemEvent]:
        out, self._events = self._events, []
        return out

    async def stop(self) -> None:
        self._stopped = True
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except BaseException:  # noqa: BLE001
                pass


# ----------------------------------------------------------------------------------------------------------------------
# Commands
# ----------------------------------------------------------------------------------------------------------------------


def _finish(stdout: str, stderr: str, code: int, sig: Optional[str], timeout: Optional[float], took: float) -> CommandResult:
    if timeout and code != 0 and (sig or code < 0 or code == 137) and took >= timeout - 0.25:
        raise TimeoutException(f"command timed out after {timeout} s", 408, "command_timeout")
    r = CommandResult(stdout, stderr, code, f"killed by {sig}" if sig else None)
    if code != 0:
        raise CommandExitException(stdout, stderr, code, r.error)
    return r


def _event_data(e: Dict[str, Any]) -> bytes:
    if "base64" in e:
        return base64.b64decode(e["base64"])
    return str(e.get("data", "")).encode()


# E2B runs ``commands.run`` in a login bash, ``/bin/bash -l -c <cmd>``: bash syntax (``[[ ]]``, arrays, ``<(...)``,
# ``/dev/tcp``) and what the login profile sets up (an installer's PATH line, nvm, bun) are what a command written for it
# expects. These run a command the same way when the image has bash, and in ``/bin/sh`` in an image without it. The
# PATH the command was given (the template's, or ``envs["PATH"]``) stays, after the directories the profile adds: a
# Debian-style ``/etc/profile`` resets PATH. The PATH merge uses POSIX parameter expansion in-shell (no ``$(...)``
# subshell fork) so it avoids an extra fork per command while leaving ``IFS``, globbing, and user variables untouched;
# only ``BLINKVM_RUN_PATH`` and transient ``_blinkvm_*`` locals (unset before ``cmd``) belong to the wrapper. The native
# ``exec`` and ``spawn`` keep ``/bin/sh -c``.
_LOGIN_BASH_START = "export BLINKVM_RUN_PATH=\"$PATH\"; if [ -x /bin/bash ]; then exec /bin/bash -l -c \"$0\"; fi; exec /bin/sh -c \"$0\""
_LOGIN_BASH_KEEP_PATH = "if [ -n \"${BLINKVM_RUN_PATH-}\" ] && [ \"$PATH\" != \"$BLINKVM_RUN_PATH\" ]; then _blinkvm_r=\"$PATH:\"; _blinkvm_p=; while [ -n \"$_blinkvm_r\" ]; do _blinkvm_d=\"${_blinkvm_r%%:*}\"; _blinkvm_r=\"${_blinkvm_r#*:}\"; case \":$BLINKVM_RUN_PATH:\" in *\":$_blinkvm_d:\"*) ;; *) _blinkvm_p=\"$_blinkvm_p${_blinkvm_p:+:}$_blinkvm_d\" ;; esac; done; PATH=\"$_blinkvm_p${_blinkvm_p:+:}$BLINKVM_RUN_PATH\"; unset _blinkvm_r _blinkvm_p _blinkvm_d; fi; unset BLINKVM_RUN_PATH; "
_LEGACY_LOGIN_BASH_KEEP_PATH = "if [ -n \"${BLINKVM_RUN_PATH-}\" ]; then PATH=$(set -f; IFS=:; p=; for d in $PATH; do case \":$BLINKVM_RUN_PATH:\" in *\":$d:\"*) ;; *) p=\"$p${p:+:}$d\" ;; esac; done; printf %s \"$p${p:+:}$BLINKVM_RUN_PATH\"); fi; unset BLINKVM_RUN_PATH; "


def login_bash(cmd: str) -> List[str]:
    """The argv that runs ``cmd`` as E2B's ``commands.run`` does: in a login bash, or ``/bin/sh`` without bash."""
    return ["/bin/sh", "-c", _LOGIN_BASH_START, _LOGIN_BASH_KEEP_PATH + cmd]


# Past this many bytes (the wrapped command and its variables, as JSON), ``commands.run`` sends the command string as
# is, to ``/bin/sh -c`` as before: the wrapper's half KiB never takes a command past the 64 KiB a host takes.
_LOGIN_BASH_MAX_BYTES = 60 * 1024


def run_command(cmd: str, envs: Optional[Dict[str, str]] = None) -> Union[str, List[str]]:
    """What ``commands.run`` sends for ``cmd``: the login-bash argv, or the string itself when that would be too large.
    The size counts the escapes a host's JSON writes (``<``, ``>``, ``&``, U+2028 and U+2029 as six bytes)."""
    argv = login_bash(cmd)
    # Compact separators, as TypeScript's JSON.stringify writes: both SDKs switch at the same byte count.
    text = json.dumps([argv, envs or {}], ensure_ascii=False, separators=(",", ":"))
    escapes = 5 * sum(text.count(c) for c in "<>&") + 3 * sum(text.count(c) for c in "\u2028\u2029")
    return argv if len(text.encode()) + escapes <= _LOGIN_BASH_MAX_BYTES else cmd


def refused_before_run(e: BaseException) -> bool:
    """Whether a host refused the login-bash argv before running anything (its own HTTP answer to the call): a template
    that runs shell strings only (no data-plane agent) answers 501, a request past 64 KiB answers 400. The command
    string then goes as is, as before."""
    if not isinstance(e, SandboxError):
        return False
    if e.status == 400:
        return "arguments larger than 64 KiB" in str(e)
    if e.status == 501:
        return "runs a shell string only" in str(e)
    return False


def command_of(argv: List[str]) -> List[str]:
    """A process's argv as ``commands.list()`` shows it: a command ``run`` started, as ``/bin/bash -l -c <cmd>``."""
    if len(argv) == 4 and argv[0] == "/bin/sh" and argv[1] == "-c" and argv[2] == _LOGIN_BASH_START:
        for prefix in (_LOGIN_BASH_KEEP_PATH, _LEGACY_LOGIN_BASH_KEEP_PATH):
            if argv[3].startswith(prefix):
                return ["/bin/bash", "-l", "-c", argv[3][len(prefix):]]
    return argv


class AsyncCommands:
    def __init__(self, sbx: AsyncSandbox) -> None:
        self._s = sbx

    async def run(self, cmd: Union[str, List[str]], background: bool = False, envs: Optional[Dict[str, str]] = None,
                  user: Optional[str] = None, cwd: Optional[str] = None, on_stdout: Optional[Callback] = None,
                  on_stderr: Optional[Callback] = None, stdin: bool = False, timeout: Optional[float] = None,
                  request_timeout: Optional[float] = None, tag: Optional[str] = None, as_given: bool = False) -> Any:
        """Runs a command in bash and waits for it (raises CommandExitException on a code other than 0). With
        ``background=True`` it returns an AsyncCommandHandle at once. ``timeout`` in seconds (default 60; 0: none). A list
        of arguments runs as is, with no shell. ``as_given=True`` sends a string command exactly as given, for a caller
        that wraps its commands itself: no login-bash wrapper (the sandbox runs it in ``/bin/sh -c``). A command that
        names no ``user`` runs as the sandbox's default user, as on E2B: its template's final user, else ``user``."""
        return await self._run(cmd, background=background, envs=envs, user=await self._s._user(user), cwd=cwd,
                               on_stdout=on_stdout, on_stderr=on_stderr, stdin=stdin, timeout=timeout,
                               request_timeout=request_timeout, tag=tag, as_given=as_given)

    async def _run(self, cmd: Union[str, List[str]], background: bool = False, envs: Optional[Dict[str, str]] = None,
                   user: Optional[str] = None, cwd: Optional[str] = None, on_stdout: Optional[Callback] = None,
                   on_stderr: Optional[Callback] = None, stdin: bool = False, timeout: Optional[float] = None,
                   request_timeout: Optional[float] = None, tag: Optional[str] = None, as_given: bool = False) -> Any:
        """``run`` as ``user`` exactly: None sends no user (the native default, root), as the start hook's run does."""
        t = DEFAULT_COMMAND_TIMEOUT if timeout is None else timeout
        body: Dict[str, Any] = {"cmd": list(cmd) if isinstance(cmd, list) else cmd if as_given else run_command(cmd, envs)}
        if cwd:
            body["cwd"] = cwd
        # As given, the request matches TypeScript's: an explicit empty mapping is sent, and milliseconds are rounded.
        if envs or (as_given and envs is not None):
            body["env"] = envs
        if user:
            body["user"] = user
        if t:
            body["timeoutMs"] = int(round(t * 1000)) if as_given else int(t * 1000)
        if background:
            if tag:
                body["tag"] = tag
            # As on E2B, a background command's stdin is /dev/null (a read ends at once) unless stdin=True keeps it
            # open for send_stdin. A host from before keepStdin keeps it open either way.
            body["keepStdin"] = bool(stdin)
            try:
                r = await self._s._json("POST", "/exec", json_body={**body, "background": True})
            except SandboxError as e:
                if isinstance(cmd, list) or isinstance(body["cmd"], str) or not refused_before_run(e):
                    raise
                body["cmd"] = cmd
                r = await self._s._json("POST", "/exec", json_body={**body, "background": True})
            return AsyncCommandHandle(self._s, int(r["pid"]), on_stdout, on_stderr, t)
        t0 = time.monotonic()
        out, err = _Decoders(self._s._masker), _Decoders(self._s._masker)
        code, sig = None, None
        call_id = _new_call_id()
        pid = 0
        seq = 0
        ask = False
        first_sent = 0.0
        delivered = False
        sending = False
        deadline = 0.0
        attempt = 0
        cut: Optional[BaseException] = None

        while True:
            had_edge = self._s._has_active_edge()
            try:
                if pid:
                    res = await self._s._req("GET", f"/processes/{pid}/output", params={"from": seq or None},
                                             stream=True, retries=0, timeout=request_timeout)
                elif ask:
                    try:
                        found = await self._s._json("GET", "/processes", params={"callId": call_id},
                                                    idempotent=True, retries=0, timeout=request_timeout)
                    except SandboxError as fe:
                        if fe.status < 500:
                            raise _interrupted(cut) from None
                        raise
                    matches = [p for p in (found.get("processes") or []) if p.get("callId") == call_id]
                    if matches:
                        pid = int(matches[0]["pid"])
                    elif found.get("callOnce") is not True:
                        raise _interrupted(cut) from None
                    ask = False
                    continue
                else:
                    send_body = dict(body)
                    send_body["callId"] = call_id
                    if not first_sent:
                        first_sent = time.monotonic()
                        send_body["callFirst"] = True
                    else:
                        send_body["callAgeMs"] = max(1, int((time.monotonic() - first_sent) * 1000))
                    sending = True
                    try:
                        res = await self._s._req("POST", "/exec", params={"stream": 1}, json_body=send_body,
                                                 stream=True, retries=0, timeout=request_timeout)
                    except SandboxError as e:
                        if isinstance(cmd, list) or isinstance(body["cmd"], str) or not refused_before_run(e):
                            raise
                        body["cmd"] = cmd
                        send_body["cmd"] = cmd
                        res = await self._s._req("POST", "/exec", params={"stream": 1}, json_body=send_body,
                                                 stream=True, retries=0, timeout=request_timeout)
                    sending = False
                    delivered = True
                try:
                    async for line in res.aiter_lines():
                        if not line.strip():
                            deadline, attempt = 0.0, 0
                            continue
                        ev = json.loads(line)
                        ty = ev.get("type")
                        if ty == "start":
                            if not pid and ev.get("pid"):
                                pid = int(ev["pid"])
                        elif ty == "stdout":
                            deadline, attempt = 0.0, 0
                            seq = int(ev.get("seq", seq))
                            s = out.feed(_event_data(ev))
                            if s:
                                await _call(on_stdout, s)
                        elif ty == "stderr":
                            deadline, attempt = 0.0, 0
                            seq = int(ev.get("seq", seq))
                            s = err.feed(_event_data(ev))
                            if s:
                                await _call(on_stderr, s)
                        elif ty == "exit":
                            code, sig = int(ev.get("exitCode", -1)), ev.get("signal")
                            tail_o, tail_e = out.finish(), err.finish()
                            if tail_o:
                                await _call(on_stdout, tail_o)
                            if tail_e:
                                await _call(on_stderr, tail_e)
                            return _finish(out.text(), err.text(), code, sig, t, time.monotonic() - t0)
                        elif ty == "error":
                            raise SandboxError(502, ev.get("code", "stream_ended"),
                                               ev.get("message", "the stream was cut"), retryable=True)
                finally:
                    await res.aclose()
                raise SandboxError(502, "stream_ended", "the command's stream ended without an exit code", retryable=True)
            except (SandboxError, httpx.TransportError) as e:
                if sending:
                    sending = False
                    if _refused_before_start(e) and not delivered:
                        first_sent = 0.0
                    else:
                        delivered = True
                if pid and isinstance(e, SandboxError) and e.status == 404 and e.code != "process_lost":
                    raise _process_lost(pid, e) from None
                if not pid and isinstance(e, SandboxError) and e.code in ("call_expired", "call_exists"):
                    raise _interrupted(e) from None
                edge_expired = (
                    had_edge
                    and isinstance(e, SandboxError)
                    and e.code == "token_expired"
                )
                if edge_expired:
                    if e.status != 401:
                        await self._s._renew_edge_grant()
                elif not _is_cut(e):
                    raise
                cut = e
                now = time.monotonic()
                if not deadline:
                    deadline = now + REATTACH_BUDGET_S
                if now >= deadline:
                    raise _reattach_failed(e, pid, seq, REATTACH_BUDGET_S) from None
                if not pid and not _refused_before_start(e):
                    ask = True
                wait_s = _reattach_wait(attempt)
                attempt += 1
                await asyncio.sleep(max(0.0, min(wait_s, deadline - now)))

    async def list(self, request_timeout: Optional[float] = None) -> List[ProcessInfo]:
        ps = (await self._s._json("GET", "/processes", idempotent=True, timeout=request_timeout)).get("processes", [])
        out = []
        for p in ps:
            if p.get("running", True):
                argv = command_of(p.get("cmd") or [""])
                out.append(ProcessInfo(p["pid"], p.get("tag"), argv[0] if argv else "", argv[1:], {}))
        return out

    async def kill(self, pid: int, request_timeout: Optional[float] = None) -> bool:
        try:
            await self._s._json("DELETE", f"/processes/{pid}", params={"signal": "SIGKILL"}, timeout=request_timeout)
            return True
        except SandboxError as e:
            if e.status == 404:
                return False
            raise

    async def send_stdin(self, pid: int, data: Union[str, bytes], request_timeout: Optional[float] = None) -> None:
        await self._s._json("POST", f"/processes/{pid}/stdin", content=data.encode() if isinstance(data, str) else data,
                            headers={"content-type": "application/octet-stream"}, idempotent=True,
                            timeout=request_timeout)

    async def close_stdin(self, pid: int, request_timeout: Optional[float] = None) -> None:
        await self._s._json("POST", f"/processes/{pid}/stdin", params={"close": True}, content=b"",
                            headers={"content-type": "application/octet-stream"}, idempotent=True,
                            timeout=request_timeout)

    def stream_input(self, pid: int) -> "AsyncCommandInput":
        """A handle that sends input to a command's stdin, in order."""
        return AsyncCommandInput(self, pid)

    async def connect(self, pid: int, on_stdout: Optional[Callback] = None, on_stderr: Optional[Callback] = None,
                      timeout: Optional[float] = None) -> "AsyncCommandHandle":
        await self._s._json("GET", f"/processes/{pid}", idempotent=True)
        return AsyncCommandHandle(self._s, pid, on_stdout, on_stderr, timeout or 0)


class AsyncCommandInput:
    def __init__(self, cmds: AsyncCommands, pid: int) -> None:
        self._c = cmds
        self.pid = pid

    async def send(self, data: Union[str, bytes]) -> None:
        await self._c.send_stdin(self.pid, data)

    async def close(self) -> None:
        await self._c.close_stdin(self.pid)


class _Decoders:
    """Decodes one output stream, masking secret values even when one is split across chunks."""

    def __init__(self, masker: Optional[SecretMasker] = None) -> None:
        import codecs
        self._d = codecs.getincrementaldecoder("utf-8")("replace")
        self._m = masker.stream() if masker is not None and not masker.empty else None
        self._parts: List[str] = []
        self._done = False

    def feed(self, b: bytes) -> str:
        s = self._d.decode(b)
        if self._m is not None:
            s = self._m.feed(s)
        self._parts.append(s)
        return s

    def finish(self) -> str:
        """The stream's last masked text (held back in case a secret continued), once."""
        before = len(self._parts)
        self.text()
        return "".join(self._parts[before:])

    def text(self) -> str:
        if not self._done:
            self._done = True
            tail = self._d.decode(b"", final=True)
            if self._m is not None:
                tail = self._m.feed(tail) + self._m.flush()
            if tail:
                self._parts.append(tail)
        return "".join(self._parts)


class AsyncCommandHandle:
    """A command running in the background."""

    def __init__(self, sbx: AsyncSandbox, pid: int, on_stdout: Optional[Callback], on_stderr: Optional[Callback],
                 timeout: float) -> None:
        self._s = sbx
        self.pid = pid
        self._on_stdout = on_stdout
        self._on_stderr = on_stderr
        self._timeout = timeout
        self._out, self._err = _Decoders(sbx._masker), _Decoders(sbx._masker)
        self.exit_code: Optional[int] = None
        self.error: Optional[str] = None
        self._queue: "asyncio.Queue[Tuple[Optional[str], Optional[str]]]" = asyncio.Queue()
        self._t0 = time.monotonic()
        self._task = asyncio.ensure_future(self._follow())
        self._task.add_done_callback(self._ended)

    @property
    def stdout(self) -> str:
        return "".join(self._out._parts)

    @property
    def stderr(self) -> str:
        return "".join(self._err._parts)

    def _ended(self, t: "asyncio.Task[CommandResult]") -> None:
        # The iterator ends on every outcome (exit, failure, a disconnect even before the follower started); a failure
        # no one waits for is not reported as unretrieved.
        if not t.cancelled():
            t.exception()
        self._queue.put_nowait((None, None))

    async def _follow(self) -> CommandResult:
        seq = 0
        sig = None
        for attempt in range(30):
            had_edge = self._s._has_active_edge()
            try:
                res = await self._s._req("GET", f"/processes/{self.pid}/output", params={"from": seq or None},
                                         stream=True, retries=0, timeout=None)
            except SandboxError as e:
                if e.status == 401 and e.code == "token_expired" and had_edge and attempt < 29:
                    await asyncio.sleep(min(2.0, 0.2 * (attempt + 1)))
                    continue
                if e.status in (502, 503, 504) and attempt < 29:
                    await asyncio.sleep(min(2.0, 0.2 * (attempt + 1)))
                    continue
                raise
            try:
                async for line in res.aiter_lines():
                    if not line.strip():
                        continue
                    e = json.loads(line)
                    ty = e.get("type")
                    if ty in ("stdout", "stderr"):
                        seq = int(e.get("seq", seq))
                        s = (self._out if ty == "stdout" else self._err).feed(_event_data(e))
                        if s:
                            await self._queue.put((s, None) if ty == "stdout" else (None, s))
                            await _call(self._on_stdout if ty == "stdout" else self._on_stderr, s)
                    elif ty == "exit":
                        for dec, cb, slot in ((self._out, self._on_stdout, 0), (self._err, self._on_stderr, 1)):
                            tail = dec.finish()
                            if tail:
                                await self._queue.put((tail, None) if slot == 0 else (None, tail))
                                await _call(cb, tail)
                        self.exit_code = int(e.get("exitCode", -1))
                        sig = e.get("signal")
                        if sig:
                            self.error = f"killed by {sig}"
                        return _finish(self._out.text(), self._err.text(), self.exit_code, sig, self._timeout,
                                       time.monotonic() - self._t0)
                    elif ty == "error":
                        err_code = e.get("code", "stream_ended")
                        err_msg = e.get("message", "the stream was cut")
                        if err_code in ("token_revoked", "session_revoked", "team_suspended", "cap_reached", "egress_cap", "forbidden"):
                            status = 403 if err_code in ("team_suspended", "forbidden") else (402 if err_code in ("cap_reached", "egress_cap") else 401)
                            raise SandboxError(status, err_code, err_msg, retryable=False)
                        if err_code == "token_expired":
                            if had_edge:
                                await self._s._renew_edge_grant()
                            break
                        break
            except httpx.TransportError:
                await asyncio.sleep(0.2)
                continue
            finally:
                await res.aclose()
        raise SandboxError(502, "stream_ended", "the command's output ended without an exit code")

    async def wait(self, on_stdout: Optional[Callback] = None, on_stderr: Optional[Callback] = None) -> CommandResult:
        """Waits for exit; raises CommandExitException on a code other than 0."""
        if on_stdout:
            self._on_stdout = on_stdout
        if on_stderr:
            self._on_stderr = on_stderr
        return await asyncio.shield(self._task)

    async def disconnect(self) -> None:
        """Stops listening; the command keeps running (``commands.connect(pid)`` attaches again)."""
        self._task.cancel()

    async def kill(self) -> bool:
        return await self._s.commands.kill(self.pid)

    async def send_stdin(self, data: Union[str, bytes]) -> None:
        await self._s.commands.send_stdin(self.pid, data)

    async def close_stdin(self) -> None:
        await self._s.commands.close_stdin(self.pid)

    def __aiter__(self) -> AsyncIterator[Tuple[Optional[str], Optional[str], None]]:
        return self._iter()

    async def _iter(self) -> AsyncIterator[Tuple[Optional[str], Optional[str], None]]:
        while True:
            out, err = await self._queue.get()
            if out is None and err is None:
                if self._task.done() and not self._task.cancelled():
                    e = self._task.exception()
                    if e is not None and not isinstance(e, CommandExitException):
                        raise e
                return
            yield out, err, None


# ----------------------------------------------------------------------------------------------------------------------
# PTY
# ----------------------------------------------------------------------------------------------------------------------

_pty_pid = [1_000_000]
#: The websockets logger for terminals: warnings only, so a DEBUG root logger never prints the handshake's headers.
_QUIET_WS_LOG = logging.getLogger("blinkvm.pty")
_QUIET_WS_LOG.setLevel(logging.WARNING)
_QUIET_WS_LOG.propagate = False


class AsyncPty:
    def __init__(self, sbx: AsyncSandbox) -> None:
        self._s = sbx
        self._open: Dict[int, "AsyncPtyHandle"] = {}

    async def create(self, size: PtySize = PtySize(24, 80), on_data: Optional[Callback] = None,
                     user: Optional[str] = None, cwd: Optional[str] = None, envs: Optional[Dict[str, str]] = None,
                     timeout: Optional[float] = None, cmd: Optional[str] = None) -> "AsyncPtyHandle":
        """Opens a terminal. Output goes to ``on_data`` (bytes), or iterate the handle."""
        try:
            import websockets  # noqa: F401
        except ImportError as e:  # pragma: no cover
            raise RuntimeError("terminals need the websockets package: pip install websockets") from e
        from websockets.asyncio.client import connect as _ws_connect

        class ws_connect(_ws_connect):  # noqa: N801 - websockets' own name
            """A handshake that never follows a redirect to another origin, which would carry the key there."""

            def process_redirect(self, exc: Exception) -> Any:  # type: ignore[override]
                new = super().process_redirect(exc)
                if isinstance(new, Exception):
                    return new
                old_u, new_u = httpx.URL(str(self.uri)), httpx.URL(str(new))
                if (old_u.scheme, old_u.host, old_u.port) != (new_u.scheme, new_u.host, new_u.port):
                    return exc
                return new
        q: Dict[str, Any] = {"cols": size.cols, "rows": size.rows}
        if cwd:
            q["cwd"] = cwd
        # The terminal's shell runs as the call's user: the sandbox's default user when it names none, as on E2B.
        as_user = await self._s._user(user)
        if as_user:
            q["user"] = as_user
        if envs:
            q["env"] = json.dumps(envs)
        if cmd:
            q["cmd"] = cmd
        edge = await self._s._active_edge()
        base_http = edge.url if edge is not None else self._s._conn.api_url
        auth_token = edge.token if edge is not None else self._s._conn.api_key
        base = base_http.replace("https://", "wss://", 1).replace("http://", "ws://", 1)
        # The key goes in a header (never the URL), and the handshake's debug log, which prints headers, is muted.
        ws = await ws_connect(f"{base}/v1/sandboxes/{self._s.sandbox_id}/pty?{urlencode(q)}", max_size=4 << 20,
                              additional_headers={"Authorization": f"Bearer {auth_token}"},
                              logger=_QUIET_WS_LOG)
        _pty_pid[0] += 1
        h = AsyncPtyHandle(_pty_pid[0], ws, on_data, lambda pid: self._open.pop(pid, None), timeout)
        self._open[h.pid] = h
        return h

    async def connect(self, pid: int, on_data: Optional[Callback] = None, timeout: Optional[float] = None) -> "AsyncPtyHandle":
        h = self._get(pid)
        if on_data:
            h._handlers.append(on_data)
        return h

    async def send_stdin(self, pid: int, data: Union[str, bytes], request_timeout: Optional[float] = None) -> None:
        """Deprecated: use ``pty.write(pid, data)``."""
        _deprecated("pty.send_stdin", "pty.write")
        await self._get(pid).write(data)

    async def write(self, pid: int, data: Union[str, bytes], request_timeout: Optional[float] = None) -> None:
        """Types into an open terminal."""
        await self._get(pid).write(data)

    async def resize(self, pid: int, size: PtySize, request_timeout: Optional[float] = None) -> None:
        await self._get(pid).resize(size)

    async def kill(self, pid: int, request_timeout: Optional[float] = None) -> bool:
        h = self._open.get(pid)
        if not h:
            return False
        return await h.kill()

    def _get(self, pid: int) -> "AsyncPtyHandle":
        h = self._open.get(pid)
        if not h:
            raise SandboxError(404, "not_found", f"no terminal {pid} is open on this sandbox handle")
        return h


class AsyncPtyHandle:
    def __init__(self, pid: int, ws: Any, on_data: Optional[Callback], forget: Callable[[int], Any],
                 timeout: Optional[float]) -> None:
        self.pid = pid
        self._ws = ws
        self._handlers: List[Callback] = [on_data] if on_data else []
        self._forget = forget
        self._queue: "asyncio.Queue[Optional[bytes]]" = asyncio.Queue()
        self.exit_code: Optional[int] = None
        self._done: "asyncio.Future[CommandResult]" = asyncio.get_running_loop().create_future()
        self._task = asyncio.ensure_future(self._read())
        if timeout:
            asyncio.get_running_loop().call_later(timeout, lambda: asyncio.ensure_future(self.kill()))

    async def _read(self) -> None:
        try:
            async for m in self._ws:
                if isinstance(m, (bytes, bytearray)):
                    b = bytes(m)
                    if self._handlers:
                        for h in self._handlers:
                            await _call(h, b)
                    else:
                        await self._queue.put(b)
                else:
                    try:
                        j = json.loads(m)
                    except ValueError:
                        continue
                    if j.get("type") == "exit":
                        self.exit_code = int(j.get("exitCode", 0))
        except Exception:  # noqa: BLE001 - the terminal ends with its connection
            pass
        finally:
            await self._queue.put(None)
            self._forget(self.pid)
            if not self._done.done():
                self._done.set_result(CommandResult("", "", self.exit_code if self.exit_code is not None else -1))

    async def send_stdin(self, data: Union[str, bytes]) -> None:
        """Deprecated: use ``handle.write(data)``."""
        await self.write(data)

    async def write(self, data: Union[str, bytes]) -> None:
        await self._ws.send(data.encode() if isinstance(data, str) else bytes(data))

    async def resize(self, size: PtySize) -> None:
        await self._ws.send(json.dumps({"type": "resize", "cols": size.cols, "rows": size.rows}))

    async def wait(self) -> CommandResult:
        return await asyncio.shield(self._done)

    async def disconnect(self) -> None:
        self._handlers.clear()

    async def kill(self) -> bool:
        try:
            await self._ws.send(json.dumps({"type": "close"}))
        except Exception:  # noqa: BLE001
            pass
        await self._ws.close()
        self._forget(self.pid)
        return True

    def __aiter__(self) -> AsyncIterator[bytes]:
        return self._iter()

    async def _iter(self) -> AsyncIterator[bytes]:
        while True:
            b = await self._queue.get()
            if b is None:
                return
            yield b


# ----------------------------------------------------------------------------------------------------------------------
# Team secrets
# ----------------------------------------------------------------------------------------------------------------------


@dataclass
class SecretInfo:
    secret_id: str
    name: str
    hosts: List[str]
    metadata: Dict[str, str]
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None


def _secret(s: Dict[str, Any]) -> SecretInfo:
    return SecretInfo(s["name"], s["name"], s.get("hosts") or [], {},
                      _dt(s["createdAt"]) if s.get("createdAt") else None,
                      _dt(s["updatedAt"]) if s.get("updatedAt") else None)


class AsyncSecret:
    """The team's write-only secrets. One with ``hosts`` reaches only those hosts, through the egress proxy."""

    @staticmethod
    async def create(name: str, value: str, hosts: Optional[List[str]] = None, **conn: Any) -> SecretInfo:
        body: Dict[str, Any] = {"value": value, **({"hosts": hosts} if hosts else {})}
        return _secret(await _Http(_resolve(**conn)).json("PUT", f"/v1/secrets/{quote(name)}", json_body=body, idempotent=True))

    @staticmethod
    async def update(name: str, value: str, hosts: Optional[List[str]] = None, **conn: Any) -> SecretInfo:
        return await AsyncSecret.create(name, value, hosts, **conn)

    @staticmethod
    async def list(**conn: Any) -> List[SecretInfo]:
        r = await _Http(_resolve(**conn)).json("GET", "/v1/secrets", idempotent=True)
        return [_secret(s) for s in (r if isinstance(r, list) else r.get("secrets", []))]

    @staticmethod
    async def exists(name: str, **conn: Any) -> bool:
        return any(s.name == name for s in await AsyncSecret.list(**conn))

    @staticmethod
    async def get_info(name: str, **conn: Any) -> SecretInfo:
        for s in await AsyncSecret.list(**conn):
            if s.name == name:
                return s
        raise SandboxError(404, "not_found", f"no secret named {name}")

    @staticmethod
    async def delete(name: str, **conn: Any) -> bool:
        res = await _Http(_resolve(**conn)).request("DELETE", f"/v1/secrets/{quote(name)}", idempotent=True, raw=True)
        if res.status_code == 404:
            return False
        if res.status_code >= 400:
            raise map_error(_api_error(res, res.text))
        return True


for _cls in (AsyncPorts, AsyncSandboxPaginator, AsyncSnapshotPaginator, AsyncFilesystem, AsyncWatchHandle, AsyncCommands,
             AsyncCommandInput, AsyncCommandHandle, AsyncPty, AsyncPtyHandle, AsyncSecret):
    api_entries(_cls)
