from __future__ import annotations

import asyncio
import base64
import codecs
import hashlib
import io
import json
import math
import os
import sys
import random
import re
import subprocess
import tarfile
import ssl
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from dataclasses import dataclass, field
from typing import Any, AsyncIterator, Callable, Dict, Iterable, Iterator, List, Literal, Optional, Sequence, Set, Tuple, TypedDict, Union
from urllib.parse import quote, quote as _url_quote

import httpx

Cmd = Union[str, List[str]]
RETRY_STATUS = {429, 502, 503, 504}
TokenScope = Literal["create", "read", "exec", "write", "lifecycle", "fork", "secrets"]
TOKEN_SCOPES: Tuple[TokenScope, ...] = ("create", "read", "exec", "write", "lifecycle", "fork", "secrets")
TokenSandboxes = Union[Literal["*", "created"], List[str]]
_TOKEN_ERROR_CODES = {"scope_required", "token_expired", "token_revoked"}


WORKDIR = "/work"
"""Where push copies a folder, and where run runs a pushed command, unless told otherwise."""

REDACTED = "[REDACTED]"
_BEARER_TOKEN_RE = re.compile(r"\b(Bearer\s+)([^\s\"'<>]+)", re.IGNORECASE)
_ACCESS_TOKEN_RE = re.compile(r"([?&]access_token=)([^&\s\"'<>]+)")
# Every BlinkVM key wherever text holds one: a sandbox key (odr_sk_...), an API key (odr_...), a SCIM token (scim_...)
# and a sandbox key's E2B form (e2b_ and the key in hex, either letter case). KEY_IN_TEXT in src/secret-keys.ts.
_KEY_IN_TEXT_RE = re.compile(r"(?:odr|scim)_[A-Za-z0-9_-]{32,}|[eE]2[bB]_[0-9A-Fa-f]{40,}")


def _scrub_auth_tokens(text: str) -> str:
    text = _BEARER_TOKEN_RE.sub(r"\1" + REDACTED, text)
    return _ACCESS_TOKEN_RE.sub(r"\1" + REDACTED, text)


def _scrub_key_forms(text: str) -> str:
    """``text`` with every BlinkVM key in either form (_KEY_IN_TEXT_RE) replaced by ``[REDACTED]``."""
    return _KEY_IN_TEXT_RE.sub(REDACTED, text)


def _is_proper_prefix_of_any(buf: str, offset: int, values: List[str]) -> bool:
    rem_len = len(buf) - offset
    tail: Optional[str] = None
    for s in values:
        if rem_len < len(s):
            if tail is None:
                tail = buf[offset:]
            if s.startswith(tail):
                return True
    return False


def _longest_match_at(buf: str, offset: int, values: List[str]) -> int:
    rem_len = len(buf) - offset
    for s in values:
        if rem_len >= len(s) and buf.startswith(s, offset):
            return len(s)
    return 0


def _scan_mask_text(buf: str, values: List[str], first_chars: Set[str], final: bool) -> Tuple[str, str]:
    n = len(buf)
    out: List[str] = []
    i = 0
    while i < n:
        ch = buf[i]
        if ch not in first_chars:
            j = i + 1
            while j < n and buf[j] not in first_chars:
                j += 1
            out.append(buf[i:j])
            i = j
            continue
        if not final and _is_proper_prefix_of_any(buf, i, values):
            return "".join(out), buf[i:]
        matched = _longest_match_at(buf, i, values)
        if matched == 0:
            out.append(ch)
            i += 1
            continue
        span_end = i + matched
        k = i + 1
        while k < span_end:
            if buf[k] in first_chars:
                if not final and _is_proper_prefix_of_any(buf, k, values):
                    return "".join(out), buf[i:]
                m2 = _longest_match_at(buf, k, values)
                if k + m2 > span_end:
                    span_end = k + m2
            k += 1
        out.append(REDACTED)
        i = span_end
    return "".join(out), ""


class StreamMasker:
    """Stateful streaming masker that redacts known secrets even when split across chunk boundaries."""

    def __init__(self, snapshot: Callable[[], Tuple[List[str], Set[str]]]) -> None:
        self._pending = ""
        self._snapshot = snapshot

    def feed(self, chunk: str) -> str:
        if not chunk:
            return ""
        values, first_chars = self._snapshot()
        if not values:
            prev = self._pending
            self._pending = ""
            return prev + chunk
        out, rem = _scan_mask_text(self._pending + chunk, values, first_chars, False)
        self._pending = rem
        return out

    def flush(self) -> str:
        if not self._pending:
            return ""
        pending = self._pending
        self._pending = ""
        values, first_chars = self._snapshot()
        if not values:
            return pending
        return _scan_mask_text(pending, values, first_chars, True)[0]

    def _has_pending(self) -> bool:
        return bool(self._pending)

    def _flush_gap(self) -> str:
        if not self._pending:
            return ""
        self._pending = ""
        return REDACTED


class SecretMasker:
    """Masks known secret values with ``[REDACTED]`` in outputs, streams, logs and error messages."""

    def __init__(self, values: Optional[Iterable[str]] = None) -> None:
        self._lock = threading.RLock()
        self._values: List[str] = []
        self._val_set: Set[str] = set()
        self._first_chars: Set[str] = set()
        self._creds: List[str] = []
        self._cred_set: Set[str] = set()
        if values:
            self.add(*values)

    def __repr__(self) -> str:
        return "SecretMasker([REDACTED])"

    def __str__(self) -> str:
        return REDACTED

    def add(self, *values: Optional[str]) -> None:
        with self._lock:
            changed = False

            def insert(s: str) -> None:
                nonlocal changed
                if not s or s in self._val_set:
                    return
                self._val_set.add(s)
                changed = True

            for v in values:
                if not isinstance(v, str) or not v:
                    continue
                insert(v)
                variants = [v]
                if "\n" in v:
                    lf = v.replace("\r\n", "\n")
                    crlf = lf.replace("\n", "\r\n")
                    if lf != v:
                        insert(lf)
                        variants.append(lf)
                    if crlf != v:
                        insert(crlf)
                        variants.append(crlf)
                # Each value as it reads once any BlinkVM key inside it is taken out: another masker (the client's), or
                # the error's own construction, may scrub that key first, and the rest must still be masked whole.
                for cand in list(variants):
                    scrubbed = _scrub_key_forms(cand)
                    if scrubbed != cand and scrubbed != REDACTED:
                        insert(scrubbed)
                        variants.append(scrubbed)
                for cand in variants:
                    if len(cand) >= 4:
                        esc_utf8 = json.dumps(cand, ensure_ascii=False)[1:-1]
                        if esc_utf8 and esc_utf8 != cand:
                            insert(esc_utf8)
                        esc_ascii = json.dumps(cand, ensure_ascii=True)[1:-1]
                        if esc_ascii and esc_ascii != cand:
                            insert(esc_ascii)
            if not changed:
                return
            self._values = sorted(self._val_set, key=lambda s: (-len(s), s))
            self._first_chars = {s[0] for s in self._values}

    def add_mapping(self, secrets: Optional[Dict[str, str]]) -> None:
        if not isinstance(secrets, dict) or not secrets:
            return
        self.add(*secrets.values())

    def add_credential(self, token: Optional[str]) -> None:
        """Registers an auth token (at least 8 characters) to mask in error messages."""
        if not isinstance(token, str) or len(token) < 8:
            return
        with self._lock:
            if token in self._cred_set:
                return
            self._cred_set.add(token)
            self._creds = sorted(self._cred_set, key=lambda s: (-len(s), s))

    def _remove_credential(self, token: Optional[str]) -> None:
        if not isinstance(token, str) or not token:
            return
        with self._lock:
            if token not in self._cred_set:
                return
            self._cred_set.discard(token)
            self._creds = sorted(self._cred_set, key=lambda s: (-len(s), s))

    @property
    def empty(self) -> bool:
        with self._lock:
            return not self._values

    def clone(self) -> "SecretMasker":
        with self._lock:
            copy = SecretMasker()
            copy._val_set = set(self._val_set)
            copy._values = list(self._values)
            copy._first_chars = set(self._first_chars)
            copy._cred_set = set(self._cred_set)
            copy._creds = list(self._creds)
            return copy

    def mask(self, text: str) -> str:
        if not text:
            return text
        with self._lock:
            values, first_chars = self._values, self._first_chars
        if not values:
            return text
        return _scan_mask_text(text, values, first_chars, True)[0]

    def mask_error(self, text: str) -> str:
        """Masks sandbox secrets, auth tokens and bearer/access_token credentials, then any BlinkVM key left in either
        form: known values first, so a registered secret that holds a key is still masked whole."""
        if not text:
            return text
        return _scrub_key_forms(self._mask_known(_scrub_auth_tokens(text)))

    def _mask_known(self, out: str) -> str:
        with self._lock:
            values, first_chars = self._values, self._first_chars
            creds = self._creds
        if values and not creds:
            return _scan_mask_text(out, values, first_chars, True)[0]
        if values or creds:
            combined = sorted(set(values) | set(creds), key=lambda s: (-len(s), s))
            comb_first = {s[0] for s in combined if s}
            return _scan_mask_text(out, combined, comb_first, True)[0]
        return out

    def mask_sandbox_error(self, err: "SandboxError") -> "SandboxError":
        msg = self.mask_error(err.message)
        fix = self.mask_error(err.fix) if err.fix else None
        if msg == err.message and fix == err.fix and err.__cause__ is None:
            return err
        out = SandboxError(err.status, err.code, msg, fix=fix, retryable=err.retryable, pid=err.pid, seq=err.seq,
                           scope=err.scope, retry_after=err.retry_after)
        out.__cause__ = None
        out.__suppress_context__ = True
        return out

    def stream(self) -> StreamMasker:
        def _snap() -> Tuple[List[str], Set[str]]:
            with self._lock:
                return self._values, self._first_chars

        return StreamMasker(_snap)


def _mask_exception(err: BaseException, mask: Callable[[str], str]) -> BaseException:
    if isinstance(err, SandboxError):
        msg = mask(err.message)
        fix = mask(err.fix) if err.fix else None
        if msg == err.message and fix == err.fix and err.__cause__ is None:
            return err
        out = SandboxError(err.status, err.code, msg, fix=fix, retryable=err.retryable, pid=err.pid, seq=err.seq,
                           scope=err.scope, retry_after=err.retry_after)
        out.__cause__ = None
        out.__suppress_context__ = True
        return out
    if isinstance(err, json.JSONDecodeError):
        msg = mask(err.msg)
        doc = mask(err.doc)
        if msg == err.msg and doc == err.doc and err.__cause__ is None:
            return err
        jerr = json.JSONDecodeError(msg, doc, min(err.pos, len(doc)))
        jerr.__cause__ = None
        jerr.__suppress_context__ = True
        return jerr
    if isinstance(err, httpx.TransportError):
        raw_msg = str(err)
        masked_msg = mask(raw_msg)
        try:
            terr: BaseException = type(err)(masked_msg)
        except Exception:
            terr = httpx.TransportError(masked_msg)
        terr.__cause__ = None
        terr.__suppress_context__ = True
        return terr
    if isinstance(err, Exception):
        raw_msg = str(err)
        masked_msg = mask(raw_msg)
        if masked_msg != raw_msg:
            try:
                eout: BaseException = type(err)(masked_msg)
                eout.__cause__ = None
                eout.__suppress_context__ = True
                return eout
            except Exception:
                eout = RuntimeError(masked_msg)
                eout.__cause__ = None
                eout.__suppress_context__ = True
                return eout
        if err.__cause__ is not None:
            masked_cause = _mask_exception(err.__cause__, mask)
            if masked_cause is not err.__cause__:
                err.__cause__ = masked_cause
    return err


class SandboxError(Exception):
    """An API error: ``status`` is the HTTP status, ``code`` the API's error code, ``fix`` the call or setting that
    fixes it (when the API names one), ``retryable`` whether the same call may succeed later."""

    def __init__(self, status: int, code: str, message: str, fix: Optional[str] = None,
                 retryable: Optional[bool] = None, pid: Optional[int] = None, seq: Optional[int] = None,
                 scope: Optional[str] = None, retry_after: Optional[float] = None) -> None:
        # Whatever made the error (an answer's fields, a name a caller passed), it carries no BlinkVM key in either form.
        code = _scrub_key_forms(code) if isinstance(code, str) else code
        message = _scrub_key_forms(message) if isinstance(message, str) else message
        fix = _scrub_key_forms(fix) if isinstance(fix, str) else fix
        scope = _scrub_key_forms(scope) if isinstance(scope, str) else scope
        super().__init__(f"{status} {code}: {message}" + (f" Fix: {fix}" if fix else ""))
        self.status = status
        self.code = code
        self.message = message
        self.fix = fix
        self.retryable = retryable if retryable is not None else (status == 429 or status >= 500)
        #: Suggested delay in seconds from the response's ``Retry-After`` header, when provided.
        self.retry_after = retry_after
        #: On ``reattach_failed``: the command's pid and the output offset received, to resume by hand.
        self.pid = pid
        self.seq = seq
        #: On ``scope_required``: the missing scope name, when reported.
        self.scope = scope


@dataclass
class RunTimings:
    start_ms: int
    sync_ms: int
    run_ms: int
    total_ms: int


@dataclass
class RunUsage:
    seconds: float
    cost_usd: float


@dataclass
class RunResult:
    """What ``client.run`` returns. ``outcome`` is what happened to the sandbox: deleted, paused or kept."""

    exit_code: int
    stdout: str
    stderr: str
    sandbox_id: str
    size: str
    outcome: Literal["deleted", "paused", "kept"]
    timings: RunTimings
    usage: RunUsage
    summary: str = ""

    @property
    def ok(self) -> bool:
        return self.exit_code == 0


@dataclass
class ExecResult:
    exit_code: int
    stdout: str
    stderr: str
    pid: int = 0
    duration_ms: Optional[int] = None
    signal: Optional[str] = None
    truncated: bool = False

    @property
    def ok(self) -> bool:
        return self.exit_code == 0


@dataclass
class ExecEvent:
    type: Literal["start", "stdout", "stderr", "exit"]
    data: str = ""
    #: Byte offset just past this event's data (stdout and stderr together); resume with from=seq.
    seq: int = 0
    pid: int = 0
    exit_code: Optional[int] = None
    #: On a start: where the kept output begins, and the bytes lost before it (a second start after a re-attach says
    #: how much output left the sandbox's buffer while the stream was cut).
    offset: int = 0
    dropped: int = 0


@dataclass
class FileEntry:
    name: str
    path: str
    type: Literal["file", "dir", "symlink", "other"]
    size: int
    mode: str
    modified_at: str


def _parse_token_fields(d: Any) -> Dict[str, Any]:
    if not isinstance(d, dict):
        raise ValueError("malformed token response: expected JSON object")
    kid = d.get("kid")
    if not isinstance(kid, str) or not kid.strip():
        raise ValueError("malformed token response: missing kid")
    scopes_raw = d.get("scopes")
    if scopes_raw is None:
        scopes: List[TokenScope] = []
    elif isinstance(scopes_raw, list) and all(isinstance(s, str) for s in scopes_raw):
        scopes = list(scopes_raw)  # type: ignore[arg-type]
    else:
        raise ValueError("malformed token response: scopes must be a list of strings")
    sandboxes_raw = d.get("sandboxes")
    if sandboxes_raw is None:
        sandboxes: TokenSandboxes = "*"
    elif sandboxes_raw in ("*", "created"):
        sandboxes = sandboxes_raw
    elif isinstance(sandboxes_raw, list) and all(isinstance(s, str) for s in sandboxes_raw):
        sandboxes = list(sandboxes_raw)
    else:
        raise ValueError("malformed token response: invalid sandboxes")
    parent = d.get("parent")
    if parent is not None and not isinstance(parent, str):
        raise ValueError("malformed token response: invalid parent")
    exp = d.get("exp") if d.get("exp") is not None else d.get("expiresAt")
    expires_at = d.get("expiresAt") if d.get("expiresAt") is not None else d.get("exp")
    created_at = d.get("createdAt")
    return {
        "kid": kid,
        "scopes": scopes,
        "sandboxes": sandboxes,
        "parent": parent,
        "exp": exp,
        "expires_at": expires_at,
        "created_at": created_at if created_at is not None else "",
        "last_used_at": d.get("lastUsedAt"),
        "name": d.get("name"),
        "team": d.get("team"),
        "revoked_at": d.get("revokedAt"),
        "raw": d,
    }


@dataclass
class TokenInfo:
    """Metadata for a team or scoped child token (never includes the secret token value)."""

    kid: str
    scopes: List[TokenScope] = field(default_factory=list)
    sandboxes: TokenSandboxes = "*"
    parent: Optional[str] = None
    exp: Optional[Union[int, str]] = None
    expires_at: Optional[Union[int, str]] = None
    created_at: Union[int, str] = ""
    last_used_at: Optional[Union[int, str]] = None
    name: Optional[str] = None
    team: Optional[str] = None
    revoked_at: Optional[Union[int, str]] = None
    raw: Dict[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_json(cls, d: Dict[str, Any]) -> "TokenInfo":
        return cls(**_parse_token_fields(d))


@dataclass
class CreatedToken(TokenInfo):
    """A newly minted or rotated child token; ``token`` is shown once and omitted from ``repr``."""

    token: str = field(default="", repr=False)
    rotated_from: Optional[str] = None
    previous_revoked: Optional[bool] = None

    @classmethod
    def from_json(cls, d: Dict[str, Any]) -> "CreatedToken":
        fields = _parse_token_fields(d)
        token = d.get("token")
        if not isinstance(token, str) or not token.strip():
            raise ValueError("malformed token response: missing token")
        return cls(
            **fields,
            token=token,
            rotated_from=d.get("rotatedFrom"),
            previous_revoked=d.get("previousRevoked"),
        )


@dataclass
class SecretRule:
    """Non-secret metadata for an egress-proxy secret rule; never includes the secret value."""

    name: str
    placeholder: str
    hosts: List[str]
    header: str
    prefix: str = ""
    kind: Literal["header", "ai-provider"] = "header"
    provider: Optional[str] = None
    created_at: str = ""
    updated_at: str = ""

    @classmethod
    def from_json(cls, d: Dict[str, Any]) -> "SecretRule":
        return cls(
            name=d["name"],
            placeholder=d["placeholder"],
            hosts=list(d.get("hosts") or []),
            header=d.get("header", "Authorization"),
            prefix=d.get("prefix", ""),
            kind=d.get("kind", "header"),
            provider=d.get("provider"),
            created_at=d.get("createdAt", ""),
            updated_at=d.get("updatedAt", ""),
        )


@dataclass
class AiAccessState:
    sandbox_id: str
    enabled: bool
    updated_at: str = ""

    @classmethod
    def from_json(cls, d: Dict[str, Any]) -> "AiAccessState":
        return cls(
            sandbox_id=d["sandboxId"],
            enabled=bool(d["enabled"]),
            updated_at=d.get("updatedAt", ""),
        )


class _SecretRuleInputRequired(TypedDict):
    value: str
    hosts: List[str]


class SecretRuleInput(_SecretRuleInputRequired, total=False):
    """Input dict matching PUT /v1/sandboxes/{id}/secret-rules/{name}."""

    placeholder: str
    header: str
    prefix: str
    kind: Literal["header", "ai-provider"]
    provider: str


class _CreateSecretRuleInputRequired(_SecretRuleInputRequired):
    name: str


class CreateSecretRuleInput(_CreateSecretRuleInputRequired, total=False):
    """Create-time secret rule dict accepted in ``create(secret_rules=[...])``."""

    placeholder: str
    header: str
    prefix: str
    kind: Literal["header", "ai-provider"]
    provider: str


_SECRET_RULE_NAME_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_-]{0,127}\Z", re.ASCII)


def _validate_secret_rule_name(name: str) -> str:
    if not isinstance(name, str) or not _SECRET_RULE_NAME_RE.match(name):
        raise SandboxError(
            400,
            "bad_request",
            "invalid secret rule name: must start with a letter or underscore and use letters, digits, underscores or hyphens (1-128 chars)",
        )
    return name


def _extract_secret_rule_values(opts: Dict[str, Any]) -> List[str]:
    out: List[str] = []
    for key in ("secret_rules", "secretRules"):
        raw = opts.get(key)
        if isinstance(raw, list):
            items = raw
        elif isinstance(raw, dict):
            items = list(raw.values())
        else:
            continue
        for item in items:
            if isinstance(item, dict) and isinstance(item.get("value"), str):
                out.append(item["value"])
    return out


def _redact_secrets(text: str, values: List[str]) -> str:
    if not text:
        return text
    needles = set()
    for v in values:
        if not v or len(v) < 4:
            continue
        for candidate in (
            v,
            json.dumps(v)[1:-1],
            _url_quote(v, safe=""),
            _url_quote(v, safe="").replace("%20", "+"),
            base64.b64encode(v.encode("utf-8")).decode("ascii"),
            base64.urlsafe_b64encode(v.encode("utf-8")).decode("ascii").rstrip("="),
        ):
            if len(candidate) >= 4:
                needles.add(candidate)
    if not needles:
        return text
    out = text
    for needle in sorted(needles, key=len, reverse=True):
        if needle in out:
            out = out.replace(needle, "[REDACTED]")
    return out


def _redact_error(err: Exception, values: List[str]) -> Exception:
    if not values:
        return err
    has_short = any(1 <= len(v) < 4 for v in values)
    if isinstance(err, SandboxError):
        msg = f"request failed (HTTP {err.status})" if has_short else _redact_secrets(err.message, values)
        fix = None if (has_short or err.fix is None) else _redact_secrets(err.fix, values)
        return SandboxError(
            err.status, err.code, msg, fix=fix, retryable=err.retryable, pid=err.pid, seq=err.seq, scope=err.scope,
            retry_after=err.retry_after
        )
    if has_short:
        return RuntimeError("request failed")
    return RuntimeError(_redact_secrets(str(err), values))


@dataclass
class AiProviderUsage:
    provider: str = ""
    requests: int = 0
    blocked_requests: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0

    @classmethod
    def from_json(cls, d: Dict[str, Any], default_provider: str = "") -> "AiProviderUsage":
        return cls(
            provider=str(d.get("provider") or default_provider),
            requests=int(d.get("requests", 0) or 0),
            blocked_requests=int(d.get("blockedRequests", 0) or 0),
            input_tokens=int(d.get("inputTokens", 0) or 0),
            output_tokens=int(d.get("outputTokens", 0) or 0),
            total_tokens=int(d.get("totalTokens", 0) or 0),
        )


@dataclass
class AiModelUsage:
    provider: str = ""
    model: str = ""
    requests: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0

    @classmethod
    def from_json(cls, d: Dict[str, Any], default_model: str = "") -> "AiModelUsage":
        return cls(
            provider=str(d.get("provider") or ""),
            model=str(d.get("model") or default_model),
            requests=int(d.get("requests", 0) or 0),
            input_tokens=int(d.get("inputTokens", 0) or 0),
            output_tokens=int(d.get("outputTokens", 0) or 0),
            total_tokens=int(d.get("totalTokens", 0) or 0),
        )


@dataclass
class AiUsageReport:
    sandbox_id: str
    ai_enabled: bool
    requests: int = 0
    blocked_requests: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0
    by_provider: Dict[str, AiProviderUsage] = field(default_factory=dict)
    by_model: Dict[str, AiModelUsage] = field(default_factory=dict)
    updated_at: Optional[str] = None

    @classmethod
    def from_json(cls, d: Dict[str, Any]) -> "AiUsageReport":
        raw_providers = d.get("byProvider") or {}
        raw_models = d.get("byModel") or {}
        return cls(
            sandbox_id=d["sandboxId"],
            ai_enabled=bool(d["aiEnabled"]) if "aiEnabled" in d else False,
            requests=int(d.get("requests", 0) or 0),
            blocked_requests=int(d.get("blockedRequests", 0) or 0),
            input_tokens=int(d.get("inputTokens", 0) or 0),
            output_tokens=int(d.get("outputTokens", 0) or 0),
            total_tokens=int(d.get("totalTokens", 0) or 0),
            by_provider={k: AiProviderUsage.from_json(v, default_provider=k) for k, v in raw_providers.items()},
            by_model={k: AiModelUsage.from_json(v, default_model=k) for k, v in raw_models.items()},
            updated_at=d.get("updatedAt"),
        )


def _secret_rule_body(
    value: str,
    hosts: List[str],
    placeholder: Optional[str] = None,
    header: Optional[str] = None,
    prefix: Optional[str] = None,
    kind: Optional[Literal["header", "ai-provider"]] = None,
    provider: Optional[str] = None,
) -> Dict[str, Any]:
    body: Dict[str, Any] = {"value": value, "hosts": list(hosts)}
    if placeholder is not None:
        body["placeholder"] = placeholder
    if header is not None:
        body["header"] = header
    if prefix is not None:
        body["prefix"] = prefix
    if kind is not None:
        body["kind"] = kind
    if provider is not None:
        body["provider"] = provider
    return body


@dataclass
class _EdgeGrant:
    url: str
    region: str
    token: str
    expires_at: float
    renew_after: float
    domain: Optional[str] = None


def _parse_edge_grant(raw: Any) -> Optional[_EdgeGrant]:
    if not isinstance(raw, dict):
        return None
    url = raw.get("url")
    token = raw.get("token")
    if not isinstance(url, str) or not url or not isinstance(token, str) or not token:
        return None
    now = time.time()
    try:
        exp = _epoch(raw["expiresAt"]) if isinstance(raw.get("expiresAt"), str) else now + 60.0
    except ValueError:
        exp = now + 60.0
    try:
        renew = _epoch(raw["renewAfter"]) if isinstance(raw.get("renewAfter"), str) else exp - 15.0
    except ValueError:
        renew = exp - 15.0
    dom = raw.get("domain")
    return _EdgeGrant(
        url=url.rstrip("/"),
        region=str(raw.get("region") or ""),
        token=token,
        expires_at=exp,
        renew_after=renew,
        domain=dom if isinstance(dom, str) and dom else None,
    )


def _edge_origin(url: str) -> str:
    u = httpx.URL(url)
    port = f":{u.port}" if u.port is not None else ""
    return f"{u.scheme}://{u.host}{port}"


def _is_terminal_edge_auth_error(err: SandboxError) -> bool:
    return (
        err.status in (402, 403)
        or err.code in ("token_revoked", "session_revoked", "forbidden")
    )


def _is_connect_phase_error(err: BaseException) -> bool:
    """Whether a transport error occurred strictly before any request bytes reached the peer."""
    return isinstance(err, (httpx.ConnectError, httpx.ConnectTimeout))


def _is_idempotent_request(method: str, idempotent: Optional[bool] = None) -> bool:
    if idempotent is not None:
        return bool(idempotent)
    return method.upper() in ("GET", "HEAD", "PUT", "DELETE")


def _is_edge_route_not_found(err: SandboxError) -> bool:
    if err.status != 404:
        return False
    if err.code == "sandbox_not_found":
        return True
    msg = (err.message or str(err)).lower()
    return "sandbox not found in this region" in msg or "sandbox not found" in msg


def _is_pre_forward_edge_503(err: SandboxError) -> bool:
    """Edge 503 refused strictly before forwarding to a host (excludes post-forward policy_interrupted/service_interrupted)."""
    return err.status == 503 and err.code in ("policy_unavailable", "service_paused")


def _can_replay_body(kw: Dict[str, Any]) -> bool:
    content = kw.get("content")
    return content is None or isinstance(content, (bytes, str))


@dataclass
class SandboxInfo:
    id: str
    status: str
    size: str
    image: str
    labels: Dict[str, str] = field(default_factory=dict)
    metadata: Dict[str, str] = field(default_factory=dict)
    expires_at: str = ""
    data_plane: Optional[Dict[str, str]] = None
    edge_data_plane: Optional[Dict[str, Any]] = None
    timings: Dict[str, float] = field(default_factory=dict)
    usage: Dict[str, float] = field(default_factory=dict)
    error: Optional[str] = None
    state_reason: Optional[str] = None
    secret_rule_names: List[str] = field(default_factory=list)
    ai_enabled: Optional[bool] = None
    forked_from: Optional[str] = None
    checkpoint_seconds: Optional[int] = None
    auto_recover: Optional[bool] = None
    last_checkpoint_at: Optional[str] = None
    checkpoint_revision: Optional[int] = None
    stored: Optional[bool] = None
    state: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_json(cls, d: Dict[str, Any]) -> "SandboxInfo":
        return cls(
            id=d["id"],
            status=d["status"],
            size=d.get("size", ""),
            image=d.get("image", ""),
            labels=d.get("labels") or {},
            metadata=d.get("metadata") or {},
            expires_at=d.get("expiresAt", ""),
            data_plane=d.get("dataPlane"),
            edge_data_plane=d.get("edgeDataPlane") if isinstance(d.get("edgeDataPlane"), dict) else None,
            timings=d.get("timings") or {},
            usage=d.get("usage") or {},
            error=d.get("error"),
            state_reason=d.get("stateReason"),
            secret_rule_names=list(d.get("secretRuleNames") or []),
            ai_enabled=d.get("aiEnabled"),
            forked_from=d.get("forkedFrom"),
            checkpoint_seconds=d.get("checkpointSeconds"),
            auto_recover=d.get("autoRecover"),
            last_checkpoint_at=d.get("lastCheckpointAt"),
            checkpoint_revision=d.get("checkpointRevision"),
            stored=d.get("stored"),
            state=d.get("state"),
            raw=d,
        )


def _event(d: Dict[str, Any]) -> ExecEvent:
    # The controller ends a stream it lost (a deploy, a host restart) with an error event naming the fix.
    if d.get("type") == "error":
        raise SandboxError(502, d.get("code") or "stream_ended", d.get("message") or "the stream was cut",
                           fix=d.get("fix"), retryable=True)
    data = d.get("data", "")
    if "base64" in d:
        data = base64.b64decode(d["base64"]).decode("utf-8", "replace")
    return ExecEvent(type=d["type"], data=data, seq=d.get("seq", 0), pid=d.get("pid", 0), exit_code=d.get("exitCode"),
                     offset=d.get("offset", 0) or 0, dropped=d.get("dropped", 0) or 0)


def _exec_body(cmd: Cmd, cwd, env, user, timeout_ms, stdin, **extra) -> Dict[str, Any]:
    body: Dict[str, Any] = {"cmd": cmd}
    if cwd:
        body["cwd"] = cwd
    if env:
        body["env"] = env
    if user:
        body["user"] = user
    if timeout_ms:
        body["timeoutMs"] = timeout_ms
    if isinstance(stdin, str):
        body["stdin"] = stdin
    elif isinstance(stdin, (bytes, bytearray)):
        body["stdinBase64"] = base64.b64encode(stdin).decode()
    body.update({k: v for k, v in extra.items() if v is not None})
    return body


def _error_fields(res: httpx.Response) -> Dict[str, Any]:
    """An error body's fields. The controller answers ``{"error": {"code": ...}}``; a host answers
    ``{"error": "host_stopping: ..."}``, whose code is the text before the colon."""
    try:
        e = res.json().get("error")
    except (ValueError, AttributeError):
        return {}
    if isinstance(e, str):
        m = re.match(r"([a-z][a-z0-9_]*): ", e)
        return {"code": m.group(1), "message": e} if m else {"message": e}
    return e if isinstance(e, dict) else {}


def _parse_retryable_header(headers: Optional[httpx.Headers]) -> Optional[bool]:
    if headers is None:
        return None
    raw = headers.get("x-retryable")
    if raw is None:
        return None
    val = raw.strip().lower()
    if val == "true":
        return True
    if val == "false":
        return False
    return None


def _parse_retry_after_header(headers: Optional[httpx.Headers]) -> Optional[float]:
    if headers is None:
        return None
    raw = headers.get("retry-after")
    if not raw:
        return None
    text = raw.strip()
    try:
        secs = float(text)
        if math.isfinite(secs) and secs >= 0:
            return secs
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return max(0.0, float(math.ceil((dt - datetime.now(timezone.utc)).total_seconds())))
    except (TypeError, ValueError, OverflowError):
        return None


def _retry_delay(res: httpx.Response, attempt: int) -> float:
    ra = _parse_retry_after_header(res.headers)
    if ra is not None and ra > 0:
        return min(ra, 30.0)
    return _backoff(attempt)


def _should_check_retry(res: httpx.Response) -> bool:
    return res.status_code in RETRY_STATUS or res.status_code == 409


def _not_retryable(res: httpx.Response) -> bool:
    fields = _error_fields(res)
    if res.status_code == 409 and fields.get("code") != "idempotency_in_progress":
        return True
    return (
        fields.get("retryable") is False
        or _parse_retryable_header(res.headers) is False
        or fields.get("code") == "no_warm_capacity"
    )


def _missing_scope(err: Dict[str, Any], message: str) -> Optional[str]:
    direct = err.get("scope") or err.get("requiredScope") or err.get("required")
    if isinstance(direct, str) and direct:
        return direct
    m = re.search(r'\bscope[:\s]+"?([a-z]+)"?|\bmissing[:\s]+"?([a-z]+)"?', message, re.IGNORECASE)
    if m:
        found = (m.group(1) or m.group(2) or "").lower()
        if found in TOKEN_SCOPES:
            return found
    return None


def _default_token_fix(code: str, scope: Optional[str] = None) -> Optional[str]:
    if code == "scope_required":
        if scope:
            return (f'Mint a token that includes the "{scope}" scope with '
                    f"`{CLI_CONFIG_DIR} token create --sandbox <id> --scope {scope}`, or use a parent team token.")
        return (f"Mint a token that includes the required scope with "
                f"`{CLI_CONFIG_DIR} token create --sandbox <id> --scope <scope>`, or use a parent team token.")
    if code == "token_expired":
        return f"Mint a new scoped token with `{CLI_CONFIG_DIR} token create --sandbox <id>`, or pass a non-expired token."
    if code == "token_revoked":
        return f"This token was revoked; mint a new one from a valid team token, or run `{CLI_CONFIG_DIR} login`."
    return None


def _make_api_error(
    status: int,
    err: Dict[str, Any],
    fallback_code: str,
    fallback_message: str,
    mask: Optional[Callable[[str], str]] = None,
    headers: Optional[httpx.Headers] = None,
) -> SandboxError:
    code = str(err.get("code") or fallback_code)
    raw_message = str(err.get("message") or fallback_message)
    scope = _missing_scope(err, raw_message) if code == "scope_required" else None
    raw_fix = err.get("fix") or _default_token_fix(code, scope)
    body_retryable = err.get("retryable")
    hdr_retryable = _parse_retryable_header(headers)
    if code in _TOKEN_ERROR_CODES:
        retryable: Optional[bool] = False
    elif body_retryable is False or hdr_retryable is False:
        retryable = False
    else:
        retryable = body_retryable if body_retryable is not None else hdr_retryable
    retry_after = _parse_retry_after_header(headers)
    message = mask(raw_message) if mask else raw_message
    fix = mask(str(raw_fix)) if (mask and raw_fix) else (str(raw_fix) if raw_fix else None)
    if code.startswith("trial_") or code.startswith("trials_"):
        from ._errors import TrialError  # here, not at the top: _errors imports this module

        return TrialError(message, status, code, fix=fix, retryable=retryable, retry_after=retry_after)
    return SandboxError(status, code, message, fix=fix, retryable=retryable, scope=scope, retry_after=retry_after)


def _raise_for(res: httpx.Response, mask: Optional[Callable[[str], str]] = None) -> None:
    if res.status_code < 400:
        return
    raise _make_api_error(res.status_code, _error_fields(res), "error", res.text, mask=mask, headers=res.headers)


#: How long an idempotent call waits out a planned stop of its host's daemon (503 ``host_stopping``, from the host or
#: from the controller when the host's link closed for the stop). The daemon moves its sandboxes to local and is back
#: within about 130 s.
HOST_STOP_WAIT_S = 180.0
HOST_STOP_FIX = ("Call again in a minute: a planned restart of the sandbox's host keeps the sandbox and serves it again "
                 "within about two minutes. If it still answers host_stopping after five minutes, ask the operator "
                 "whether the host came back.")


def _now() -> float:
    return time.monotonic()


def _sleep(seconds: float) -> None:
    time.sleep(seconds)


async def _asleep(seconds: float) -> None:
    await asyncio.sleep(seconds)


def _is_stopping(res: httpx.Response) -> bool:
    return res.status_code == 503 and _error_fields(res).get("code") == "host_stopping"


# Re-attaching after a controller restart (issue 589). A stream the controller carries sends a blank NDJSON line every
# 5 s (header x-stream-heartbeat) and the controller ends a stream silent for 15 s with ``session_reset``; older SDKs
# skip blank lines. These two numbers are the client's half.

#: Seconds a stream through the controller may be silent before the SDK treats it as cut.
STREAM_SILENCE_S = 20.0
#: Seconds the SDK keeps re-attaching after a cut (to a command, process output or a stdin write) before giving up.
REATTACH_BUDGET_S = 60.0
HEARTBEAT_HEADER = "x-stream-heartbeat"
#: Most output exec gathers per stream, as the sandbox's own one-shot answer does; the rest is dropped (truncated).
MAX_COLLECTED = 16 << 20
_CUT_CODES = {"session_reset", "agent_disconnected", "busy", "stream_cut", "host_link_closed", "relay_failed",
              "stream_silent", "stream_ended"}
_FINAL_CODES = {
    "exec_interrupted",
    "reattach_failed",
    "process_lost",
    "token_revoked",
    "session_revoked",
    "team_suspended",
    "cap_reached",
    "egress_cap",
    "forbidden",
}
#: Codes after which an idempotent call (a read) is repeated until REATTACH_BUDGET_S, not just ``retries`` times.
_RESET_CODES = {"session_reset", "agent_disconnected"}
TERMINAL_LOST = "The terminal's connection was cut (the controller restarted or the network dropped) and its shell ended."


def _reattach_wait(attempt: int) -> float:
    """0.25, 0.5, 1, 2, then 4 s, each +-20%."""
    return min(4.0, 0.25 * 2**attempt) * (0.8 + random.random() * 0.4)


def _is_cut(err: BaseException) -> bool:
    """Whether an error cut a call or stream without an answer about the command."""
    if isinstance(err, SandboxError):
        return err.code in _CUT_CODES or (err.status in (502, 504) and err.code not in _FINAL_CODES)
    return isinstance(err, httpx.TransportError)


def _refused_before_start(err: BaseException) -> bool:
    """An answer the controller gave before the call reached the sandbox: the command did not start."""
    return isinstance(err, SandboxError) and err.status == 503 and err.code in ("agent_disconnected", "busy")


def _new_call_id() -> str:
    return os.urandom(16).hex()


def _interrupted(cause: Optional[BaseException]) -> SandboxError:
    why = f": {cause}" if cause else ""
    return SandboxError(
        502, "exec_interrupted",
        "the connection broke before the command's start was confirmed, and this sandbox cannot say whether it "
        f"started, so it was not sent again; it may or may not have run{why}",
        fix="Check sandbox.processes.list() before running it again; sandboxes on the current agent version answer "
            "this themselves.",
        retryable=True)


def _reattach_failed(cause: BaseException, pid: int, seq: int, budget: float) -> SandboxError:
    if not pid:
        return _interrupted(cause)
    return SandboxError(
        502, "reattach_failed",
        f"the command's stream was cut and re-attaching to process {pid} did not succeed within {budget:g} s: {cause}",
        fix=f"Read the rest with GET /v1/sandboxes/<id>/processes/{pid}/output?from={seq} once the sandbox answers.",
        retryable=True, pid=pid, seq=seq)


def _timeout(cfg: "_Config", read: Optional[float], budget_left: Optional[float]) -> Any:
    """A request's timeout: the client's, with ``read`` as the read limit (a stream's silence limit), and, inside a
    re-attach, nothing longer than what is left of its budget."""
    if read is None and budget_left is None:
        return httpx.USE_CLIENT_DEFAULT
    total, connect, rd = cfg.timeout, 10.0, read if read is not None else cfg.timeout
    if budget_left is not None:
        left = max(0.01, budget_left)
        total, connect, rd = min(total, left), min(connect, left), min(rd, left)
    return httpx.Timeout(total, connect=connect, read=rd)


def _process_lost(pid: int, err: SandboxError) -> SandboxError:
    return SandboxError(404, "process_lost", f"process {pid} is gone from the sandbox: {err.message}", retryable=False)


def _quiet_ok(res: httpx.Response, cfg: "_Config") -> None:
    """A stream without the controller's heartbeat (an older controller, or no controller) may be quiet for as long as
    the client's timeout allows, as before: lift the silence limit its request was sent with."""
    if res.headers.get(HEARTBEAT_HEADER):
        return
    t = res.request.extensions.get("timeout") if res.request is not None else None
    if isinstance(t, dict):
        t["read"] = cfg.timeout


class _Follow:
    """The state of one command's events across re-attaches: the pid, the offset received, the deadline, one
    incremental UTF-8 decoder and one streaming secret masker per stream, so characters and secrets split between
    chunks are decoded and masked whole."""

    def __init__(self, pid: int, seq: int, budget: float, masker: Optional[SecretMasker] = None,
                 err_mask: Optional[Callable[[str], str]] = None) -> None:
        self.pid = pid
        self.seq = seq
        self.started = False
        self.ask = False
        self.deadline = 0.0
        self.attempt = 0
        self.cut: Optional[BaseException] = None
        self.budget = budget
        self.decoders = {t: codecs.getincrementaldecoder("utf-8")(errors="replace") for t in ("stdout", "stderr")}
        self.masker = masker or SecretMasker()
        self.maskers = {t: self.masker.stream() for t in ("stdout", "stderr")}
        self.err_mask = err_mask
        #: When the exec was first sent, on the monotonic clock (0: not yet). A send the controller refused before it
        #: reached the sandbox (503 agent_disconnected or busy) delivered nothing, so while every send so far was
        #: refused, the next one is a first send again: its age would only make a restarted agent refuse a call it
        #: never saw.
        self.first_sent = 0.0
        self.sending = False
        self.delivered = False

    def _mask_text(self, text: str) -> str:
        out = self.masker.mask_error(text)
        return self.err_mask(out) if self.err_mask else out

    def _mask_err(self, err: BaseException) -> BaseException:
        return _mask_exception(err, self._mask_text)

    def flush(self) -> List["ExecEvent"]:
        out: List[ExecEvent] = []
        for name, dec in self.decoders.items():
            rest = dec.decode(b"", final=True)
            flushed = rest if self.masker.empty else self.maskers[name].feed(rest) + self.maskers[name].flush()
            if flushed:
                out.append(ExecEvent(type=name, data=flushed, seq=self.seq))  # type: ignore[arg-type]
        return out

    def line(self, raw: str) -> List["ExecEvent"]:
        """The events to yield for one NDJSON line. A line cut in the middle is a cut stream, not a failed call."""
        try:
            d = json.loads(raw)
        except ValueError as e:
            detail = e.msg if isinstance(e, json.JSONDecodeError) else str(e)
            msg = self._mask_text(f"the stream broke inside a line: {detail}")
            raise SandboxError(502, "stream_cut", msg, retryable=True) from None
        if d.get("type") == "error":
            try:
                _event(d)  # raises the controller's error
            except SandboxError as err:
                raise self._mask_err(err) from None
        t = d.get("type")
        if t != "start":
            # Only output or the exit is progress: a stream cut right after each start must not keep the budget open.
            self.deadline, self.attempt = 0.0, 0
        if t == "start":
            e = _event(d)
            self.pid = self.pid or e.pid
            offset = e.offset or self.seq
            if not self.started:
                self.started = True
                self.seq = max(self.seq, offset)
                return [e]
            if offset > self.seq:
                out: List[ExecEvent] = []
                # On a dropped output gap, bytes after any buffered secret prefix were lost: fail closed by
                # emitting [REDACTED] for any held-back prefix and resetting incremental UTF-8 decoders.
                for name in ("stdout", "stderr"):
                    tail = self.decoders[name].decode(b"", final=True)
                    self.decoders[name].reset()
                    if self.masker.empty:
                        if tail:
                            out.append(ExecEvent(type=name, data=tail, seq=self.seq))  # type: ignore[arg-type]
                        continue
                    if self.maskers[name]._has_pending():
                        flushed = self.maskers[name]._flush_gap()
                    elif tail:
                        flushed = self.maskers[name].feed(tail) + self.maskers[name]._flush_gap()
                    else:
                        flushed = ""
                    if flushed:
                        out.append(ExecEvent(type=name, data=flushed, seq=self.seq))  # type: ignore[arg-type]
                # Output left the sandbox's buffer while the stream was cut: say how much, never hide a gap.
                gap = ExecEvent(type="start", pid=self.pid, offset=offset, dropped=offset - self.seq)
                self.seq = offset
                return out + [gap]
            return []
        if t in ("stdout", "stderr"):
            raw_bytes = base64.b64decode(d["base64"]) if "base64" in d else str(d.get("data", "")).encode()
            self.seq = d.get("seq", self.seq)
            decoded = self.decoders[t].decode(raw_bytes)
            masked = decoded if self.masker.empty else self.maskers[t].feed(decoded)
            if masked or self.masker.empty:
                return [ExecEvent(type=t, data=masked, seq=self.seq)]
            return []
        if t == "exit":
            return self.flush() + [_event(d)]
        return [_event(d)]

    def beat(self) -> None:
        """A blank line, the controller's heartbeat: the stream is healthy, so its next cut gets a whole budget."""
        self.deadline, self.attempt = 0.0, 0

    def sent(self) -> None:
        """The exec's send was answered: it reached the sandbox."""
        self.sending, self.delivered = False, True

    def failed(self, err: BaseException, reconnect: bool, call_id: Optional[str]) -> float:
        """After a cut: the seconds to wait before the next try, or raises when the cut is final."""
        err = self._mask_err(err)
        if self.sending:
            self.sending = False
            if _refused_before_start(err) and not self.delivered:
                self.first_sent = 0.0
            else:
                self.delivered = True
        if self.pid and isinstance(err, SandboxError) and err.status == 404 and err.code != "process_lost":
            raise self._mask_err(_process_lost(self.pid, err)) from None
        # The sandbox could not say whether a resent call already ran (410 call_expired), or it ran under another
        # stream (409 call_exists): never sent again; it may or may not have run.
        if not self.pid and isinstance(err, SandboxError) and err.code in ("call_expired", "call_exists"):
            raise self._mask_err(_interrupted(err)) from None
        if not reconnect or not _is_cut(err):
            raise err from None
        self.cut = err
        now = _now()
        if not self.deadline:
            self.deadline = now + self.budget
        if now >= self.deadline:
            raise self._mask_err(_reattach_failed(err, self.pid, self.seq, self.budget)) from None
        if not self.pid and not _refused_before_start(err):
            if not call_id:
                raise self._mask_err(_interrupted(err)) from None
            # The exec may have reached the sandbox: ask for its call id before sending it again.
            self.ask = True
        wait = _reattach_wait(self.attempt)
        self.attempt += 1
        return max(0.0, min(wait, self.deadline - now))

    def send_body(self, body: Optional[Dict[str, Any]], call_id: Optional[str]) -> Optional[Dict[str, Any]]:
        """The exec body for one send: with a call id, the first send says so (callFirst), and a repeat carries how long
        ago the first was, on this machine's monotonic clock (callAgeMs), so a sandbox that forgot the call refuses a
        late repeat (410 call_expired) instead of running it again."""
        if not call_id or body is None:
            return body
        self.sending = True
        if not self.first_sent:
            self.first_sent = time.monotonic()
            return {**body, "callFirst": True}
        return {**body, "callAgeMs": max(1, int((time.monotonic() - self.first_sent) * 1000))}


def _stop_error(fields: Dict[str, Any], waited: Optional[float] = None,
                mask: Optional[Callable[[str], str]] = None) -> SandboxError:
    """The error a call ends with when its host is stopping: at once for a call that may already have run, else after
    the wait."""
    if waited is None:
        message = "the sandbox's host is stopping for a planned restart; this call is not retried, because it is not safe to repeat or retries are off"
    else:
        message = f"the sandbox's host is stopping for a planned restart and was not back after {round(waited)} s"
    fix = fields.get("fix") or HOST_STOP_FIX
    if mask:
        message = mask(message)
        fix = mask(str(fix)) if fix else None
    return SandboxError(503, "host_stopping", message, fix=fix, retryable=True)


class _Stop:
    """A planned stop of a sandbox's host met by one call: the deadline, HOST_STOP_WAIT_S after the first
    ``host_stopping``, and the waits before each next try."""

    def __init__(self, mask: Optional[Callable[[str], str]] = None) -> None:
        self.until = 0.0
        self.tries = 0
        self.fields: Dict[str, Any] = {}
        self._mask = mask

    def wait(self, res: Optional[httpx.Response] = None) -> float:
        """Seconds before the next try: the answer's Retry-After (at most 30 s), else 1, 2, 4, 8, then 10 s, never past
        the deadline. Raises the stop's error once the deadline has passed."""
        now = _now()
        if res is not None:
            self.fields = _error_fields(res)
        if not self.until:
            self.until = now + HOST_STOP_WAIT_S
        if now >= self.until:
            raise _stop_error(self.fields, HOST_STOP_WAIT_S, mask=self._mask) from None
        try:
            ra = float(res.headers.get("retry-after", 0)) if res is not None else 0.0
        except ValueError:
            ra = 0.0
        s = min(ra, 30.0) if ra > 0 else min(10.0, 2.0 ** self.tries)
        self.tries += 1
        return max(0.0, min(s, self.until - now))


def _secs(ms: float) -> str:
    return f"{ms / 1000:.1f}s"


def format_cost(usd: float) -> str:
    """Dollars: 4 decimals from $0.01 up; below that two significant digits, trailing zeros trimmed (0.0000042)."""
    if usd >= 0.01:
        return f"{usd:.4f}"
    if not usd > 0:
        return "0"
    d = max(5, math.ceil(-math.log10(usd)) + 1)
    return f"{usd:.{d}f}".rstrip("0").rstrip(".")


def run_summary(r: RunResult) -> str:
    """The one line ``run`` prints: ``exit 0 · 12.4s (start 1.4s, sync 0.3s, run 10.6s) · small · $0.00003 · sbx_abc deleted``."""
    t = r.timings
    parts = [f"start {_secs(t.start_ms)}"] + ([f"sync {_secs(t.sync_ms)}"] if t.sync_ms else []) + [f"run {_secs(t.run_ms)}"]
    cost = format_cost(r.usage.cost_usd)
    return f"exit {r.exit_code} · {_secs(t.total_ms)} ({', '.join(parts)}) · {r.size} · ${cost} · {r.sandbox_id} {r.outcome}"


def _run_key(push: Optional[str]) -> str:
    """The warm-run label: the first 12 hex digits of sha256(absolute push folder, or the working directory)."""
    return hashlib.sha256(os.path.abspath(push if push is not None else os.getcwd()).encode()).hexdigest()[:12]


def _collect(root: str) -> List[str]:
    """Paths under root to send: git's list inside a work tree, else everything but .git and node_modules."""
    try:
        out = subprocess.run(["git", "-C", root, "ls-files", "-co", "--exclude-standard", "-z"],
                             capture_output=True, check=True).stdout
        return sorted({p for p in out.decode().split("\0") if p})
    except (OSError, subprocess.CalledProcessError):
        pass
    paths = []
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in (".git", "node_modules")]
        for f in files:
            paths.append(os.path.relpath(os.path.join(d, f), root).replace(os.sep, "/"))
        for x in dirs:
            if os.path.islink(os.path.join(d, x)):
                paths.append(os.path.relpath(os.path.join(d, x), root).replace(os.sep, "/"))
    return sorted(paths)


def _pack(directory: str) -> tuple:
    """A tar.gz of the folder (see ``Sandbox.push``) and its entry count."""
    root = os.path.abspath(directory)
    buf = io.BytesIO()
    n = 0

    def anon(ti: tarfile.TarInfo) -> tarfile.TarInfo:
        ti.uid = ti.gid = 0
        ti.uname = ti.gname = ""
        return ti

    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.PAX_FORMAT) as tar:
        for rel in _collect(root):
            full = os.path.join(root, rel)
            if not os.path.lexists(full) or (os.path.isdir(full) and not os.path.islink(full)):
                continue  # deleted from the work tree, or a submodule
            tar.add(full, arcname=rel, recursive=False, filter=anon)
            n += 1
    return buf.getvalue(), n


def _unpack(tar_gz: bytes, directory: str) -> int:
    """Extracts a tar.gz under the folder, refusing entries that would land outside it. Returns the entry count."""
    root = os.path.abspath(directory)
    os.makedirs(root, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(tar_gz), mode="r:gz") as tar:
        safe = []
        for m in tar.getmembers():
            name = m.name.replace("\\", "/")
            if name.startswith("/") or os.path.isabs(name) or ".." in name.split("/"):
                raise ValueError(f"refusing to extract {m.name!r}: it would land outside {root}")
            if m.issym() or m.islnk():
                target = os.path.normpath(os.path.join(root, os.path.dirname(name), m.linkname))
                if os.path.isabs(m.linkname) or not (target == root or target.startswith(root + os.sep)):
                    continue  # a link pointing outside the folder
            elif not (m.isfile() or m.isdir()):
                continue
            safe.append(m)
        kw: Dict[str, Any] = {"filter": "data"} if hasattr(tarfile, "data_filter") else {}
        tar.extractall(root, members=safe, **kw)
        return sum(1 for m in safe if not m.isdir())


def _result(d: Dict[str, Any]) -> ExecResult:
    return ExecResult(
        exit_code=d["exitCode"],
        stdout=d.get("stdout", ""),
        stderr=d.get("stderr", ""),
        pid=d.get("pid", 0),
        duration_ms=d.get("durationMs"),
        signal=d.get("signal"),
        truncated=bool(d.get("truncated")),
    )


# The CLI's command name and its folder under the user config directory; `node scripts/release/sdk.mjs stamp` writes it.
CLI_CONFIG_DIR = "blinkvm"
# The hosted API, used when a hosted key (BLINK_SANDBOX_API_KEY or api_key) comes with no URL.
HOSTED_API_URL = "https://api.blinkvm.dev"
# Folders the CLI saved its login in under earlier names (sdk-v0.1.0 shipped as blink-sandbox), read as a fallback.
_OLD_CLI_CONFIG_DIRS = ("blink-sandbox",)


def saved_login() -> Dict[str, str]:
    """The login the CLI saved (``url``, ``token``) in Go's os.UserConfigDir, or an empty dict."""
    if sys.platform == "win32":
        base = os.environ.get("APPDATA", "")
    elif sys.platform == "darwin":
        base = os.path.expanduser("~/Library/Application Support")
    else:
        base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    for name in (CLI_CONFIG_DIR, *_OLD_CLI_CONFIG_DIRS):
        try:
            with open(os.path.join(base, name, "config.json"), encoding="utf-8") as f:
                c = json.load(f)
            break
        except OSError:
            continue
        except ValueError:
            return {}
    else:
        return {}
    return {k: c[k] for k in ("url", "token") if isinstance(c.get(k), str)}


class _Config:
    def __init__(self, base_url: Optional[str], api_key: Optional[str], direct: str, retries: int, timeout: float,
                 reconnect: bool = True, stream_silence: float = STREAM_SILENCE_S,
                 reattach_budget: float = REATTACH_BUDGET_S):
        # Same order as the CLI: arguments, then BLINK_SANDBOX_URL / BLINK_SANDBOX_API_KEY (or the older
        # SANDBOX_API_URL / SANDBOX_API_KEY), then the CLI's saved login.
        saved = {} if base_url and api_key else saved_login()
        # A key passed in code or in BLINK_SANDBOX_API_KEY with no URL anywhere is a hosted key: use the hosted API, as
        # Sandbox does. The older SANDBOX_API_KEY belongs to a self-hosted deployment and still needs its URL.
        hosted = HOSTED_API_URL if (api_key or os.environ.get("BLINK_SANDBOX_API_KEY")) else None
        base_url = (
            base_url or os.environ.get("BLINK_SANDBOX_URL") or os.environ.get("SANDBOX_API_URL") or saved.get("url")
            or hosted
        )
        api_key = (
            api_key or os.environ.get("BLINK_SANDBOX_API_KEY") or os.environ.get("SANDBOX_API_KEY") or saved.get("token")
        )
        # No key at all is a new user of the hosted service: say how to get a key, not how to point at a controller.
        if not api_key:
            raise ValueError(
                "No BlinkVM API key. Fix: create a key at https://app.blinkvm.dev/app/keys and set BLINK_SANDBOX_API_KEY"
                " (or pass api_key), or run `npx -y @blinkdotnew/blinkvm login` (one Approve click in the browser)."
                " A self-hosted controller also needs BLINK_SANDBOX_URL."
            )
        if not base_url:
            raise ValueError(
                "No controller URL for this key. Fix: set BLINK_SANDBOX_URL to your self-hosted controller (or pass"
                " base_url); a hosted key goes in BLINK_SANDBOX_API_KEY."
            )
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.direct = direct
        self.retries = retries
        self.timeout = timeout
        self.reconnect = reconnect
        self.stream_silence = stream_silence
        self.reattach_budget = reattach_budget


def _backoff(attempt: int) -> float:
    return min(8.0, 0.25 * 2**attempt) * (0.5 + random.random())


# --------------------------------------------------------------------------------------------------- host path
# A template sandbox with no other options is created on a microVM host directly. The client asks the controller once
# for a session (POST /v1/sessions: host addresses, their CA and a 5-minute host token), renews it in the background,
# and falls back to the relay when no host answers. ``sandbox.path`` says which way a sandbox went.

_HOST_KEYS = {
    "template",
    "image",
    "wait",
    "timeout_seconds",
    "timeoutSeconds",
    "ttl_seconds",
    "ttlSeconds",
    "arch",
    "checkpoint_seconds",
    "checkpointSeconds",
    "auto_recover",
    "autoRecover",
}
HOST_PROBE_S = 0.3
# Issue 483: a host the controller also carries to (``link`` in the grant) gets this long to accept the TCP connection.
# Inside the network that takes about a millisecond; outside, a private address never answers, and the create goes to
# the controller instead of waiting out HOST_PROBE_S. A host without the link keeps the whole budget for its connect.
LINK_CONNECT_S = 0.05


#: The template hosts build from the default image: a plain create() goes to a host that lists it.
DEFAULT_TEMPLATE = "default"
# A host keeps a sandbox created without a lifetime until it is deleted; the SDK sends the relay's default instead.
DEFAULT_TTL_SECONDS = 3600


def _host_template(opts: Dict[str, Any]) -> Optional[str]:
    """The template a host can create from, when the options ask for nothing else. A plain create() is the default
    image, which hosts serve as the ``default`` template."""
    if any(
        v is not None and not (k in ("fail_fast", "failFast") and v is False) and k not in _HOST_KEYS
        for k, v in opts.items()
    ):
        return None
    if opts.get("template"):
        return opts["template"]
    image = str(opts.get("image") or "")
    if image:
        return image[9:] if image.startswith("template:") else None
    return DEFAULT_TEMPLATE


def _relay_opts(opts: Dict[str, Any]) -> Dict[str, Any]:
    """The controller places it: on a host through its link when the deployment carries the team's calls there,
    else on the relay, whose ``arch`` picks a size of that architecture."""
    return dict(opts)


#: Where a sandbox's calls go: straight to its host (inside the network), to its host through the controller over the
#: link the host keeps open ("host-via-controller", from anywhere), or through the relay to an EC2 machine.
SandboxPath = Literal["host", "host-via-controller", "relay"]


def _path_of(host_url: Optional[str], info: SandboxInfo) -> SandboxPath:
    if host_url:
        return "host"
    return "host-via-controller" if info.raw.get("backend") == "microvm" else "relay"


def _host_body(template: str, opts: Dict[str, Any]) -> Dict[str, Any]:
    """A host create's body: the template, and the lifetime the host enforces (default an hour, as at the relay)."""
    ttl = opts.get("ttl_seconds") or opts.get("ttlSeconds") or DEFAULT_TTL_SECONDS
    body: Dict[str, Any] = {"template": template, "ttlSeconds": int(ttl)}
    cs = opts.get("checkpoint_seconds") if opts.get("checkpoint_seconds") is not None else opts.get("checkpointSeconds")
    if cs is not None:
        if isinstance(cs, bool) or not isinstance(cs, int):
            raise ValueError("checkpoint_seconds must be an integer")
        body["checkpointSeconds"] = cs
    ar = opts.get("auto_recover") if opts.get("auto_recover") is not None else opts.get("autoRecover")
    if ar is not None:
        if not isinstance(ar, bool):
            raise ValueError("auto_recover must be a bool")
        body["autoRecover"] = ar
    return body


def _find_host_url(s: Optional["_HostSession"], host_id: Any) -> Optional[str]:
    if not s or not isinstance(host_id, str) or not host_id:
        return None
    for h in s.hosts:
        if h.get("id") == host_id and isinstance(h.get("url"), str):
            return h["url"]
    return None


def _host_for(s: "_HostSession", template: str, arch: Optional[str] = None) -> str:
    # A host that lists its templates serves only those; the default template must be listed, so a plain create()
    # never lands on an older host whose sizes are runner images.
    for h in s.hosts:
        listed = h.get("templates")
        if ((template in listed) if listed is not None else template != DEFAULT_TEMPLATE) and (not arch or h.get("arch") == arch):
            return h["url"]
    raise SandboxError(404, "no_host_template", f"no reachable host creates from template {template}")


def _epoch(iso: str) -> float:
    return datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp()


def _fork_size(child: Dict[str, Any], fallback: str) -> str:
    image = child.get("image")
    template = image.removeprefix("template:") if isinstance(image, str) and image.startswith("template:") else ""
    for value in (child.get("size"), child.get("template"), template, fallback):
        if isinstance(value, str) and value.strip():
            return value
    return ""


def _host_info(r: Dict[str, Any], template: str, t0: float, forked_from: Optional[str] = None) -> SandboxInfo:
    timings = dict(r.get("timings") or {})
    timings.update({"readyMs": r.get("readyMs", 0), "serverMs": r.get("serverMs", 0), "clientMs": (time.time() - t0) * 1000})
    return SandboxInfo(
        id=r["id"],
        status="running",
        size=_fork_size(r, template) if forked_from is not None else "",
        image=f"template:{template}",
        timings=timings,
        expires_at=r.get("expiresAt", ""),
        forked_from=forked_from or r.get("forkedFrom"),
        checkpoint_seconds=r.get("checkpointSeconds"),
        auto_recover=r.get("autoRecover"),
        last_checkpoint_at=r.get("lastCheckpointAt"),
        checkpoint_revision=r.get("checkpointRevision"),
        state=r.get("state"),
        raw=r,
    )


def _host_off_after(e: BaseException) -> float:
    # 501 (a relay-only deployment) and 404 (a controller without the route) hold for this client's life; a client
    # made after the deployment turns hosts on asks again. Other errors wait a minute.
    return float("inf") if getattr(e, "status", 0) in (404, 501) else time.time() + 60


def _host_raise(res: httpx.Response, mask: Optional[Callable[[str], str]] = None) -> None:
    err = _error_fields(res)
    # A host names its refusal before a colon (host_full: ...); an older host's 503 is a full host.
    fallback = {401: "unauthorized", 403: "forbidden", 404: "not_found", 409: "conflict", 503: "host_full"}.get(
        res.status_code, "host_error")
    raise _make_api_error(res.status_code, err, fallback, res.text, mask=mask, headers=res.headers)


def _refuse_plain_http(req: httpx.Request) -> None:
    """The pinned host client sends nothing but https: the session token never travels in clear text."""
    if req.url.scheme != "https":
        raise httpx.UnsupportedProtocol(f"a host call needs https, not {req.url.scheme}://", request=req)


async def _refuse_plain_http_async(req: httpx.Request) -> None:
    _refuse_plain_http(req)


def _pin_context(ca: str, transport: Any) -> Optional[ssl.SSLContext]:
    """A TLS context that trusts only the grant's CA, or None where it cannot be pinned: a custom transport does its
    own TLS (httpx ignores ``verify`` then), and a CA that does not load pins nothing."""
    if transport is not None:
        return None
    try:
        return ssl.create_default_context(cadata=ca)
    except (ssl.SSLError, ValueError):
        return None


def _direct_hosts(listed: List[Dict[str, Any]], ca: Optional[str], pinned: bool) -> List[Dict[str, Any]]:
    """The hosts that may get the session token: only https hosts, and only through a client that pins the grant's CA.
    A grant without a CA, or a client that cannot pin, gets none, and the relay serves every call (an http host would
    get the token in clear text)."""
    if not ca or not pinned:
        return []
    return [h for h in listed if str(h["url"]).startswith("https://")]


def _all_carried(listed: List[Dict[str, Any]]) -> bool:
    """Whether the controller carries every listed host's calls (issue 483): a host that does not connect within
    LINK_CONNECT_S then means a carried create, and a background probe with the whole budget follows it."""
    return bool(listed) and all(h.get("link") for h in listed)


def _probe_timeout(h: Dict[str, Any], short: bool) -> httpx.Timeout:
    """A probe's timeout: the whole HOST_PROBE_S, with only LINK_CONNECT_S for the connect to a linked host."""
    return httpx.Timeout(HOST_PROBE_S, connect=LINK_CONNECT_S if short and h.get("link") else HOST_PROBE_S)


def _live(s: Optional["_HostSession"]) -> Optional["_HostSession"]:
    return s if s and s.expires_at - 15 > time.time() else None


def _not_on_host(path: str, what: str, via_controller: bool = False) -> None:
    if path == "host":
        raise SandboxError(501, "not_on_host", f"{what} is not served for sandboxes created on a host yet; "
                           'create with direct_data_plane="never" to use it')
    if via_controller and path == "host-via-controller":
        raise SandboxError(501, "not_via_controller", f"{what} of host sandboxes does not pass through the controller "
                           "yet; call the host directly from inside the network")


@dataclass
class _HostSession:
    session: str
    token: str
    expires_at: float
    url: str
    # Every reachable host, in the grant's order, with the templates it creates from (absent: any).
    hosts: List[Dict[str, Any]] = field(default_factory=list)


# ---------------------------------------------------------------------------------------------------------- sync


class SandboxClient:
    """Synchronous client. ``direct_data_plane``: "auto" (default) uses a sandbox's VPC address when it answers."""

    def __init__(
        self,
        base_url: Optional[str] = None,
        api_key: Optional[str] = None,
        *,
        direct_data_plane: Literal["auto", "always", "never"] = "auto",
        retries: int = 4,
        timeout: float = 900.0,
        transport: Optional[httpx.BaseTransport] = None,
        reconnect: bool = True,
        stream_silence: float = STREAM_SILENCE_S,
        reattach_budget: float = REATTACH_BUDGET_S,
    ) -> None:
        # reconnect: re-attach commands and process output by pid and offset after a cut connection (a controller
        # deploy), with nothing lost or repeated; stream_silence and reattach_budget are in seconds.
        self._cfg = _Config(base_url, api_key, direct_data_plane, retries, timeout, reconnect, stream_silence,
                            reattach_budget)
        self._http = httpx.Client(timeout=httpx.Timeout(timeout, connect=10.0), transport=transport)
        self._transport = transport
        # @internal The transport host calls would use: a custom one does its own TLS, so the CA cannot be pinned and
        # no host gets the token. Tests set None to reach real TLS hosts while the controller stays mocked.
        self._host_transport = transport
        self._host: Optional[_HostSession] = None
        self._host_http: Optional[httpx.Client] = None
        self._edge_clients: Dict[str, httpx.Client] = {}
        self._edge_clients_lock = threading.Lock()
        self._host_ca: Optional[str] = None
        self._host_off_until = 0.0
        self._host_lock = threading.Lock()
        self._renew: Optional[threading.Timer] = None
        # Set while grants say the controller carries every host's calls: a linked host then gets 50 ms to connect.
        self._carried = False
        self._carried_grant: Optional[Dict[str, Any]] = None
        self._probing = False
        self._error_masker = SecretMasker()
        self._error_masker.add_credential(self._cfg.api_key)
        self._secrets_lock = threading.RLock()
        self._sandbox_secrets: Dict[str, SecretMasker] = {}
        self._sandbox_tokens: Dict[str, str] = {}
        self._active_host_token: Optional[str] = None
        self.tokens = _Tokens(self)

    def _mask_err_text(self, text: str) -> str:
        out = self._error_masker.mask_error(text)
        with self._secrets_lock:
            maskers = list(self._sandbox_secrets.values())
        for m in maskers:
            out = m.mask(out)
        return out

    def _mask_exc(self, err: BaseException, extra_masker: Optional[SecretMasker] = None) -> BaseException:
        def _mask_fn(text: str) -> str:
            out = extra_masker.mask_error(text) if extra_masker is not None else text
            return self._mask_err_text(out)

        return _mask_exception(err, _mask_fn)

    def _register_sandbox_token(self, sandbox_id: str, token: Optional[str]) -> None:
        if not isinstance(token, str) or len(token) < 8:
            return
        with self._secrets_lock:
            prev = self._sandbox_tokens.get(sandbox_id)
            if prev == token:
                return
            self._sandbox_tokens[sandbox_id] = token
            self._error_masker.add_credential(token)
            if prev:
                self._prune_credential_locked(prev)

    def _prune_credential_locked(self, token: str) -> None:
        if not token or token == self._cfg.api_key or token == self._active_host_token:
            return
        if token in self._sandbox_tokens.values():
            return
        self._error_masker._remove_credential(token)

    def _register_edge_token(self, sandbox_id: str, token: Optional[str]) -> None:
        self._register_sandbox_token(f"{sandbox_id}:edge", token)

    def _edge_http(self, edge_url: str) -> httpx.Client:
        if self._transport is not None:
            return self._http
        origin = _edge_origin(edge_url)
        with self._edge_clients_lock:
            c = self._edge_clients.get(origin)
            if c is None or c.is_closed:
                c = httpx.Client(http2=False, timeout=httpx.Timeout(self._cfg.timeout, connect=10.0))
                self._edge_clients[origin] = c
            return c

    def _forget_sandbox(self, sandbox_id: str) -> None:
        with self._secrets_lock:
            self._sandbox_secrets.pop(sandbox_id, None)
            for k in (sandbox_id, f"{sandbox_id}:edge"):
                tok = self._sandbox_tokens.pop(k, None)
                if tok:
                    self._prune_credential_locked(tok)

    def _mask_info(self, info: SandboxInfo, masker: Optional[SecretMasker] = None) -> SandboxInfo:
        if isinstance(info.data_plane, dict) and isinstance(info.data_plane.get("token"), str):
            tok = info.data_plane["token"]
            self._register_sandbox_token(info.id, tok)
            if masker is not None:
                masker.add_credential(tok)
        if isinstance(info.edge_data_plane, dict) and isinstance(info.edge_data_plane.get("token"), str):
            etok = info.edge_data_plane["token"]
            self._register_edge_token(info.id, etok)
            if masker is not None:
                masker.add_credential(etok)

        def clean(val: Optional[str]) -> Optional[str]:
            if val is None:
                return None
            out = masker.mask(val) if masker and not masker.empty else val
            return self._mask_err_text(out)

        info.error = clean(info.error)
        info.state_reason = clean(info.state_reason)
        if isinstance(info.raw, dict):
            if isinstance(info.raw.get("error"), str):
                info.raw["error"] = info.error
            if isinstance(info.raw.get("stateReason"), str):
                info.raw["stateReason"] = info.state_reason
        return info

    def _register_sandbox_secrets(self, sandbox_id: str, masker: SecretMasker) -> None:
        if not masker.empty:
            with self._secrets_lock:
                self._sandbox_secrets[sandbox_id] = masker

    def close(self) -> None:
        if self._renew:
            self._renew.cancel()
        if self._host_http:
            self._host_http.close()
        with self._edge_clients_lock:
            for c in self._edge_clients.values():
                c.close()
            self._edge_clients.clear()
        self._http.close()

    def end_session(self) -> None:
        """Ends this client's host session now: hosts refuse its tokens and its host sandboxes become unreachable."""
        with self._host_lock:
            s, self._host = self._host, None
            if self._renew:
                self._renew.cancel()
        if s:
            try:
                self._json("DELETE", f"/v1/sessions/{s.session}", idempotent=True)
            finally:
                with self._secrets_lock:
                    if self._active_host_token == s.token:
                        self._active_host_token = None
                        self._prune_credential_locked(s.token)

    def _host_session(self) -> Optional[_HostSession]:
        """The host session: fetched on first use, renewed in the background, None when no host serves this client."""
        if self._cfg.direct == "never":
            return None
        with self._host_lock:
            now = time.time()
            if self._host and self._host.expires_at - 15 > now:
                return self._host
            if now < self._host_off_until:
                return None
            return self._open_host_session()

    def _pinned_host_http(self, ca: str) -> Optional[httpx.Client]:
        """A host client that trusts only ``ca``, or None where it cannot be pinned (then no host gets the token)."""
        ctx = _pin_context(ca, self._host_transport)
        if not ctx:
            return None
        return httpx.Client(verify=ctx, timeout=httpx.Timeout(self._cfg.timeout, connect=10.0),
                            event_hooks={"request": [_refuse_plain_http]})

    def _open_host_session(self, background: bool = False) -> Optional[_HostSession]:
        kept, self._carried_grant = self._carried_grant, None
        try:
            # A renewal names the same session: a host serves a sandbox only to the session that created it.
            if kept and _epoch(kept["renewAfter"]) > time.time():
                g = kept
            else:
                g = self._json("POST", "/v1/sessions", json_body={"session": self._host.session} if self._host else {})
        except (SandboxError, httpx.HTTPError) as e:
            if self._cfg.direct == "always" or (isinstance(e, SandboxError) and e.code in ("token_expired", "token_revoked")):
                raise
            self._host_off_until = _host_off_after(e)
            return None
        ca = g.get("ca") or None
        if self._host_http is None or ca != self._host_ca:
            # A changed CA gets a new client, so a long-lived client never keeps trusting an earlier CA.
            old, self._host_http, self._host_ca = self._host_http, (self._pinned_host_http(ca) if ca else None), ca
            if old is not None:
                old.close()  # its pool trusts the old CA; nothing should reuse it
        listed = _direct_hosts([h for c in g["cells"] for h in c["hosts"]], ca, self._host_http is not None)
        known = {h["url"] for h in self._host.hosts} if self._host else set()
        hosts = [h for h in listed if h["url"] in known]
        if self._cfg.direct == "auto":
            self._carried = _all_carried(listed)
        short = self._cfg.direct == "auto" and not background
        hosts = hosts or self._probe(listed, g["token"], short)
        if not hosts:
            if self._carried and not background:
                # No host connected in time on a grant the controller carries: this create goes to the controller, and
                # _probe_later probes again after it with the whole budget, on this same grant.
                self._carried_grant = g
                return None
            self._host_off_until = time.time() + 60
            return None
        with self._secrets_lock:
            prev_tok = self._active_host_token
            self._active_host_token = g.get("token")
            self._error_masker.add_credential(self._active_host_token)
            if prev_tok and prev_tok != self._active_host_token:
                self._prune_credential_locked(prev_tok)
        self._host = _HostSession(g["session"], g["token"], _epoch(g["expiresAt"]), hosts[0]["url"], hosts)
        if self._renew:
            self._renew.cancel()
        self._renew = threading.Timer(max(1.0, _epoch(g["renewAfter"]) - time.time()), self._renew_now)
        self._renew.daemon = True
        self._renew.start()
        return self._host

    def _resolve_host_url(self, host_id: Any) -> Optional[str]:
        found = _find_host_url(self._host, host_id)
        if found:
            return found
        with self._host_lock:
            found = _find_host_url(self._host, host_id)
            if found:
                return found
            if self._host is not None:
                self._host = _HostSession(self._host.session, self._host.token, 0.0, self._host.url, [])
            self._host_off_until = 0.0
        return _find_host_url(self._host_session(), host_id)

    def _renew_now(self) -> None:
        with self._host_lock:
            try:
                self._open_host_session()
            except Exception:
                pass

    def _probe_later(self) -> None:
        """After a create the controller carried: probes the hosts again on a background thread with the whole budget,
        so a host that was slow to connect takes this client's next create. The carried sandbox keeps its path."""
        if self._probing or _live(self._host) or time.time() < self._host_off_until:
            return
        self._probing = True

        def run() -> None:
            try:
                with self._host_lock:
                    self._open_host_session(background=True)
            except Exception:
                pass
            finally:
                self._probing = False

        threading.Thread(target=run, daemon=True).start()

    def _probe(self, hosts: List[Dict[str, Any]], token: str, short: bool = False) -> List[Dict[str, Any]]:
        """Probes every host at once for 300 ms (a linked host's connect for 50 ms when ``short``); keeps those that
        accept the token, in the grant's order."""
        http = self._host_http
        if not hosts or http is None:
            return []

        def ok(h: Dict[str, Any]) -> bool:
            try:
                return http.get(f"{h['url']}/v1/sandboxes", headers={"authorization": f"Bearer {token}"},
                                timeout=_probe_timeout(h, short)).status_code == 200
            except httpx.HTTPError:
                return False

        with ThreadPoolExecutor(max_workers=min(8, len(hosts))) as pool:
            return [h for h, good in zip(hosts, pool.map(ok, hosts)) if good]

    def _host_call(self, method: str, base: str, path: str, json_body: Any = None, renewed: bool = False,
                   headers: Optional[Dict[str, str]] = None, idempotent: Optional[bool] = None) -> Any:
        """One call to a host's API with the session's token; a 401 renews the token once and retries. A DELETE waits
        out a planned stop of the host's daemon (503 host_stopping) for up to HOST_STOP_WAIT_S."""
        s = self._host_session()
        if not s or not self._host_http:
            raise SandboxError(503, "host_unavailable", "the host session could not be renewed")
        stop = _Stop(mask=self._mask_err_text)
        req_headers = {**(headers or {}), "authorization": f"Bearer {s.token}"}
        can_retry = method in ("GET", "HEAD", "DELETE") if idempotent is None else idempotent
        while True:
            try:
                res = self._host_http.request(method, base + path, headers=req_headers, json=json_body)
            except httpx.TransportError as e:
                # A daemon between its stop and its restart refuses connections: still the same stop.
                if not stop.until:
                    raise SandboxError(502, "host_unreachable", self._mask_err_text(str(e))) from None
                _sleep(stop.wait())
                continue
            if res.status_code == 401 and not renewed and _error_fields(res).get("code") != "token_revoked":
                s.expires_at = 0
                return self._host_call(method, base, path, json_body, True, headers=headers, idempotent=idempotent)
            if _is_stopping(res):
                if not can_retry or not self._cfg.retries:
                    raise _stop_error(_error_fields(res), mask=self._mask_err_text) from None
                _sleep(stop.wait(res))
                continue
            if res.status_code >= 400:
                _host_raise(res, self._mask_err_text)
            if res.status_code == 204:
                return None
            try:
                return res.json()
            except ValueError as e:
                raise self._mask_exc(e) from None

    def _host_request(self, method: str, url: str, **kw: Any) -> httpx.Response:
        """A data-plane call to a host, in the relay's shapes, with the session's token; a 401 renews it once."""
        for renewed in (False, True):
            s = self._host_session()
            if not s or not self._host_http:
                raise SandboxError(503, "host_unavailable", "the host session could not be renewed")
            try:
                return self._request(method, url, token=s.token, http=self._host_http, **kw)
            except SandboxError as e:
                if e.status != 401 or renewed or e.code == "token_revoked":
                    raise
                s.expires_at = 0
        raise SandboxError(401, "unauthorized", "the host refused a renewed token")

    def __enter__(self) -> "SandboxClient":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def _request(
        self,
        method: str,
        url: str,
        *,
        token: Optional[str] = None,
        json_body: Any = None,
        content: Optional[bytes] = None,
        params: Optional[Dict[str, Any]] = None,
        idempotent: bool = False,
        stream: bool = False,
        headers: Optional[Dict[str, str]] = None,
        http: Optional[httpx.Client] = None,
        read_timeout: Optional[float] = None,
        retries: Optional[int] = None,
        budget_left: Optional[float] = None,
    ) -> httpx.Response:
        http = http or self._http
        full = url if url.startswith("http") else self._cfg.base_url + url
        h = {"authorization": f"Bearer {token or self._cfg.api_key}", **(headers or {})}
        if retries is None:
            retries = self._cfg.retries if (idempotent or method in ("GET", "HEAD")) else 0
        params = {k: v for k, v in (params or {}).items() if v is not None}
        last: Optional[BaseException] = None
        # A planned stop of the sandbox's host (503 host_stopping) is waited out apart from the retries, for up to
        # HOST_STOP_WAIT_S, and only for a call that may be sent again.
        stop = _Stop(mask=self._mask_err_text)
        # A controller restart (session_reset, agent_disconnected) is waited out the same way for a call that may be
        # sent again, for up to the re-attach budget.
        reset_until, reset_tries = 0.0, 0
        timeout = _timeout(self._cfg, read_timeout, budget_left)
        has_idem_key = any(k.lower() == "idempotency-key" for k in h)
        has_explicit_attempt = any(k.lower() == "idempotency-attempt" for k in h)
        wire_attempt = 0
        attempt = 0
        while attempt <= retries:
            wire_attempt += 1
            req_headers = (
                {**h, "Idempotency-Attempt": str(wire_attempt)}
                if has_idem_key and not has_explicit_attempt and wire_attempt >= 2
                else h
            )
            try:
                req = http.build_request(method, full, headers=req_headers, json=json_body, content=content, params=params,
                                         timeout=timeout)
                res = http.send(req, stream=stream)
            except httpx.TransportError as e:
                last = e
                if stop.until:
                    # A daemon between its stop and its restart refuses connections: still the same stop.
                    _sleep(stop.wait())
                    continue
                attempt += 1
                if attempt <= retries:
                    time.sleep(_backoff(attempt))
                continue
            if _should_check_retry(res):
                res.read()
                if _is_stopping(res):
                    res.close()
                    if not retries:
                        raise _stop_error(_error_fields(res), mask=self._mask_err_text) from None
                    _sleep(stop.wait(res))
                    continue
                if retries and res.status_code in (502, 503) and _error_fields(res).get("code") in _RESET_CODES:
                    reset_until = reset_until or _now() + self._cfg.reattach_budget
                    if _now() < reset_until:
                        res.close()
                        last = SandboxError(res.status_code, _error_fields(res).get("code") or "error", "reset")
                        _sleep(min(_reattach_wait(reset_tries), reset_until - _now()))
                        reset_tries += 1
                        continue
                if attempt < retries:
                    # The controller says resending cannot help (an upload that timed out, a refused size, fail_fast miss): never resent.
                    if _not_retryable(res):
                        _raise_for(res, self._mask_err_text)
                    wait_s = _retry_delay(res, attempt + 1)
                    res.close()
                    last = SandboxError(res.status_code, "retry", "transient")
                    attempt += 1
                    time.sleep(wait_s)
                    continue
            if res.status_code >= 400:
                if stream:
                    res.read()
                _raise_for(res, self._mask_err_text)
            return res
        if last is not None:
            raise self._mask_exc(last) from None
        raise RuntimeError("request failed")

    def _json(self, method: str, url: str, **kw: Any) -> Any:
        res = self._request(method, url, **kw)
        if res.status_code == 204:
            return None
        try:
            return res.json()
        except ValueError as e:
            raise self._mask_exc(e) from None

    def create(self, *, fail_fast: bool = False, idempotency_key: Optional[str] = None, **opts: Any) -> "Sandbox":
        """Creates a sandbox and waits until it runs. Options as in the API (snake_case accepted).

        Attaches a fresh ``Idempotency-Key`` UUID v4 (unless ``idempotency_key`` is given) and reuses it across retries.
        Pass ``fail_fast=True`` to fail with HTTP 503 ``no_warm_capacity`` when no warm machine is immediately ready.

        A template sandbox with no other options is created on a host directly when one answers
        (``sandbox.path == "host"``); everything else goes through the relay."""
        req_opts = dict(opts)
        camel_key = req_opts.pop("idempotencyKey", None)
        idem_key = idempotency_key if idempotency_key is not None else (camel_key if camel_key is not None else str(uuid.uuid4()))
        camel_fail_fast = req_opts.pop("failFast", None)
        if fail_fast is not False:
            req_opts["fail_fast"] = fail_fast
        elif camel_fail_fast is not None:
            req_opts["fail_fast"] = camel_fail_fast
        is_fail_fast = req_opts.get("fail_fast") is True
        idem_headers = {"Idempotency-Key": idem_key}
        secrets = req_opts.get("secrets")
        masker: Optional[SecretMasker] = None
        if isinstance(secrets, dict) and secrets:
            masker = SecretMasker()
            masker.add_mapping(secrets)
        template = _host_template(req_opts)
        if template and self._cfg.direct != "never":
            # A background probe holds the lock: a create meanwhile goes on with what is live, without waiting for it.
            s = _live(self._host) if self._probing else self._host_session()
            if s:
                try:
                    t0 = time.time()
                    url = _host_for(s, template, req_opts.get("arch"))
                    r = self._host_call("POST", url, "/v1/sandboxes", _host_body(template, req_opts), headers=idem_headers)
                    return Sandbox(self, _host_info(r, template, t0), host_url=url, masker=masker)
                except SandboxError as e:
                    if self._cfg.direct == "always" or e.status in (400, 401, 403):
                        raise self._mask_exc(e, masker) from None
            elif self._cfg.direct == "always":
                raise SandboxError(503, "host_unavailable", "no host answered for a direct create")
        secret_values = _extract_secret_rule_values(req_opts)
        try:
            raw_info = self._json(
                "POST",
                "/v1/sandboxes",
                json_body=_camel(_relay_opts(req_opts)),
                headers=idem_headers,
                idempotent=True,
                retries=0 if is_fail_fast else None,
            )
            info = self._mask_info(SandboxInfo.from_json(raw_info), masker)
        except BaseException as exc:
            masked = self._mask_exc(exc, masker)
            if secret_values and isinstance(masked, Exception):
                raise _redact_error(masked, secret_values) from None
            raise masked from None
        if masker and not masker.empty:
            self._register_sandbox_secrets(info.id, masker)
        if self._carried:
            self._probe_later()
        return Sandbox(self, info, masker=masker)

    def connect(
        self,
        sandbox_id: str,
        *,
        ttl_seconds: Optional[int] = None,
        wait: bool = True,
        timeout_seconds: Optional[int] = None,
    ) -> "Sandbox":
        """Attaches to a running or paused sandbox in one request, extending (never shortening) its lifetime."""
        with self._secrets_lock:
            masker = self._sandbox_secrets.get(sandbox_id)
        body: Dict[str, Any] = {"wait": wait}
        if ttl_seconds is not None:
            body["ttlSeconds"] = ttl_seconds
        if timeout_seconds is not None:
            body["timeoutSeconds"] = timeout_seconds
        info = self._mask_info(
            SandboxInfo.from_json(self._json("POST", f"/v1/sandboxes/{sandbox_id}/connect", json_body=body, idempotent=True)),
            masker,
        )
        return Sandbox(self, info, masker=masker)

    def get(self, sandbox_id: str, wait_seconds: Optional[int] = None) -> "Sandbox":
        with self._secrets_lock:
            masker = self._sandbox_secrets.get(sandbox_id)
        info = self._mask_info(SandboxInfo.from_json(self._json("GET", f"/v1/sandboxes/{sandbox_id}", params={"wait": wait_seconds})), masker)
        return Sandbox(self, info, masker=masker)

    def run(
        self,
        cmd: Cmd,
        *,
        push: Optional[str] = None,
        to: str = WORKDIR,
        size: Optional[str] = None,
        image: Optional[str] = None,
        template: Optional[str] = None,
        snapshot: Optional[str] = None,
        env: Optional[Dict[str, str]] = None,
        secrets: Optional[Dict[str, str]] = None,
        labels: Optional[Dict[str, str]] = None,
        timeout: Optional[float] = None,
        warm: bool = False,
        keep_on_fail: Optional[int] = None,
        on_stdout: Optional[Callable[[str], None]] = None,
        on_stderr: Optional[Callable[[str], None]] = None,
    ) -> RunResult:
        """Runs one command in a fresh sandbox: creates it, copies ``push`` in, streams the command, then deletes the
        sandbox (pauses it with ``warm``; keeps it for ``keep_on_fail`` seconds when the command fails). ``timeout``
        is in seconds. A non-zero exit is returned, not raised."""
        t0 = time.monotonic()
        run_masker: Optional[SecretMasker] = None
        if secrets:
            run_masker = SecretMasker()
            run_masker.add_mapping(secrets)
        ttl = math.ceil(timeout) + 600 if timeout else None
        key = _run_key(push) if warm else None
        try:
            sb = self._resume_warm(key, ttl) if key else None
            if sb is not None and secrets:
                sb._add_secrets(secrets)
            if sb is None:
                sb = self.create(size=size, image=image, template=template, snapshot=snapshot, env=env, secrets=secrets,
                                 ttl_seconds=ttl,
                                 labels=({**(labels or {}), **({"run": key} if key else {})} or None))
        except BaseException as e:
            raise self._mask_exc(e, run_masker) from None
        start_ms = _ms_since(t0)
        sync_ms = run_ms = 0
        res: Optional[ExecResult] = None
        failure: Optional[BaseException] = None
        try:
            if push is not None:
                t = time.monotonic()
                sb.push(push, to=to)
                sync_ms = _ms_since(t)
            t = time.monotonic()
            res = sb.exec(cmd, cwd=to if push is not None else None, timeout_ms=int(timeout * 1000) if timeout else None,
                          on_stdout=on_stdout or (lambda _: None), on_stderr=on_stderr)
            run_ms = _ms_since(t)
        except BaseException as e:  # noqa: BLE001 - cleanup below, then re-raise
            failure = self._mask_exc(self._mask_exc(e, sb._masker), run_masker)
        outcome = "deleted"
        try:
            if keep_on_fail and (failure is not None or (res and res.exit_code != 0)):
                sb.set_timeout(keep_on_fail)
                outcome = "kept"
            elif warm:
                sb.pause()
                outcome = "paused"
            else:
                sb.delete()
        except Exception as cleanup_err:
            if failure is None:
                raise self._mask_exc(self._mask_exc(cleanup_err, sb._masker), run_masker) from None
        if failure is not None or res is None:
            raise (failure or SandboxError(502, "stream_ended", "the command ended without a result")) from None
        rr = _run_result(res, sb.info, outcome, start_ms, sync_ms, run_ms, _ms_since(t0))
        rr.summary = sb._masker.mask(rr.summary)
        return rr

    def _resume_warm(self, key: str, ttl: Optional[int]) -> Optional["Sandbox"]:
        paused = sorted(self.list(labels={"run": key}, status="paused"), key=lambda s: s.get("createdAt", ""), reverse=True)
        if not paused:
            return None
        try:
            with self._secrets_lock:
                masker = self._sandbox_secrets.get(paused[0]["id"])
            sb = Sandbox(self, SandboxInfo.from_json(paused[0]), masker=masker)
            sb.resume(ttl_seconds=ttl)
            return sb if sb.info.status == "running" else None
        except (SandboxError, httpx.HTTPError):
            return None

    def list_snapshots(self) -> List[Dict[str, Any]]:
        """Named snapshots: save one with ``sb.snapshot(name)``, start from it with ``create(snapshot=name)``."""
        return self._json("GET", "/v1/snapshots")["snapshots"]

    def get_snapshot(self, name: str) -> Dict[str, Any]:
        return self._json("GET", f"/v1/snapshots/{name}")

    def delete_snapshot(self, name: str) -> None:
        self._json("DELETE", f"/v1/snapshots/{name}", idempotent=True)

    def list(self, labels: Optional[Dict[str, str]] = None, status: Optional[str] = None) -> List[Dict[str, Any]]:
        params: Any = [("label", f"{k}:{v}") for k, v in (labels or {}).items()]
        if status:
            params.append(("status", status))
        try:
            res = self._http.get(
                self._cfg.base_url + "/v1/sandboxes", params=params, headers={"authorization": f"Bearer {self._cfg.api_key}"}
            )
        except httpx.TransportError as e:
            raise self._mask_exc(e) from None
        _raise_for(res, self._mask_err_text)
        try:
            return res.json()["sandboxes"]
        except ValueError as e:
            raise self._mask_exc(e) from None

    def sizes(self) -> Dict[str, Any]:
        return self._json("GET", "/v1/sizes")

    def usage(self, month: Optional[str] = None) -> Dict[str, Any]:
        return self._json("GET", "/v1/usage", params={"month": month})

    def build_template(self, name: str, dockerfile: str, timeout: float = 1800) -> Dict[str, Any]:
        """Builds a template from a Dockerfile and waits until it is ready."""
        t = self._json("POST", "/v1/templates", json_body={"name": name, "dockerfile": dockerfile})
        deadline = time.time() + timeout
        while t["status"] == "building" and time.time() < deadline:
            time.sleep(3)
            t = self._json("GET", f"/v1/templates/{name}")
        if t["status"] != "ready":
            raise SandboxError(500, "build_failed", self._mask_err_text(str(t.get("error") or t["status"])))
        return t

    def upload_model_file(self, name: str, path: str, data: bytes) -> None:
        """Uploads one file of a model (up to 5 GB) straight to the bucket; mount with create(models=[name])."""
        url = self._json("POST", f"/v1/models/{name}/files", params={"path": path}, json_body={})["url"]
        try:
            res = self._http.put(url, content=data)
        except httpx.TransportError as e:
            raise self._mask_exc(e) from None
        if res.status_code >= 300:
            raise SandboxError(res.status_code, "upload_failed", self._mask_err_text(res.text))

    def list_models(self) -> List[Dict[str, Any]]:
        return self._json("GET", "/v1/models")["models"]

    def delete_model(self, name: str) -> None:
        self._json("DELETE", f"/v1/models/{name}", idempotent=True)

    def create_volume(self, name: str, size_gb: int = 10, availability_zone: Optional[str] = None) -> Dict[str, Any]:
        body: Dict[str, Any] = {"name": name, "sizeGb": size_gb}
        if availability_zone:
            body["availabilityZone"] = availability_zone
        return self._json("POST", "/v1/volumes", json_body=body)

    def delete_volume(self, name: str) -> None:
        self._json("DELETE", f"/v1/volumes/{name}", idempotent=True)


def _validate_token_kid(kid: str) -> str:
    if not isinstance(kid, str) or not kid.strip() or kid.strip() in (".", ".."):
        raise ValueError(f"invalid token kid: {kid!r}")
    return kid


def _token_create_body(
    sandboxes: Optional[TokenSandboxes],
    scopes: Optional[Sequence[TokenScope]],
    expires_in: Optional[Union[str, int]],
    name: Optional[str] = None,
) -> Dict[str, Any]:
    body: Dict[str, Any] = {}
    if sandboxes is not None:
        body["sandboxes"] = sandboxes if isinstance(sandboxes, str) else list(sandboxes)
    if scopes is not None:
        body["scopes"] = list(scopes)
    if expires_in is not None:
        body["expiresIn"] = expires_in
    if name is not None:
        body["name"] = name
    return body


def _token_rotate_body(
    scopes: Optional[Sequence[TokenScope]],
    expires_in: Optional[Union[str, int]],
    name: Optional[str] = None,
    revoke_previous: Optional[bool] = None,
) -> Dict[str, Any]:
    body: Dict[str, Any] = {}
    if scopes is not None:
        body["scopes"] = list(scopes)
    if expires_in is not None:
        body["expiresIn"] = expires_in
    if name is not None:
        body["name"] = name
    if revoke_previous is not None:
        body["revokePrevious"] = revoke_previous
    return body


def _token_list(data: Any) -> List[TokenInfo]:
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        raw_tokens = data.get("tokens")
        if raw_tokens is None:
            items = []
        elif isinstance(raw_tokens, list):
            items = raw_tokens
        else:
            raise ValueError("malformed token list response: tokens must be a list")
    else:
        raise ValueError("malformed token list response: expected list or JSON object")
    return [TokenInfo.from_json(item) for item in items]


class _Tokens:
    """Scoped, expiring child tokens (issue 597)."""

    def __init__(self, client: SandboxClient) -> None:
        self._c = client

    def create(
        self,
        sandboxes: Optional[TokenSandboxes] = None,
        scopes: Optional[Sequence[TokenScope]] = None,
        expires_in: Optional[Union[str, int]] = None,
        name: Optional[str] = None,
    ) -> CreatedToken:
        """Mints a scoped child token from a team token. ``token`` is shown once."""
        body = _token_create_body(sandboxes, scopes, expires_in, name)
        return CreatedToken.from_json(self._c._json("POST", "/v1/tokens", json_body=body))

    def rotate(
        self,
        kid: str,
        scopes: Optional[Sequence[TokenScope]] = None,
        expires_in: Optional[Union[str, int]] = None,
        name: Optional[str] = None,
        revoke_previous: Optional[bool] = None,
    ) -> CreatedToken:
        """Rotates a child token, preserving its sandboxes and ``created`` ownership group."""
        _validate_token_kid(kid)
        body = _token_rotate_body(scopes, expires_in, name, revoke_previous)
        return CreatedToken.from_json(
            self._c._json("POST", f"/v1/tokens/{quote(kid, safe='')}/rotate", json_body=body)
        )

    def self(self) -> TokenInfo:
        """Returns metadata for the client's current token (scopes, sandboxes, expiry; never the secret)."""
        return TokenInfo.from_json(self._c._json("GET", "/v1/tokens/self", idempotent=True))

    def list(self) -> List[TokenInfo]:
        """Lists active child tokens minted by this team token."""
        return _token_list(self._c._json("GET", "/v1/tokens", idempotent=True))

    def revoke(self, kid: str) -> None:
        """Revokes a child token by its key ID."""
        _validate_token_kid(kid)
        self._c._json("DELETE", f"/v1/tokens/{quote(kid, safe='')}", idempotent=True)


class _AsyncTokens:
    """Asyncio twin of ``SandboxClient.tokens`` (issue 597)."""

    def __init__(self, client: "AsyncSandboxClient") -> None:
        self._c = client

    async def create(
        self,
        sandboxes: Optional[TokenSandboxes] = None,
        scopes: Optional[Sequence[TokenScope]] = None,
        expires_in: Optional[Union[str, int]] = None,
        name: Optional[str] = None,
    ) -> CreatedToken:
        body = _token_create_body(sandboxes, scopes, expires_in, name)
        return CreatedToken.from_json(await self._c._json("POST", "/v1/tokens", json_body=body))

    async def rotate(
        self,
        kid: str,
        scopes: Optional[Sequence[TokenScope]] = None,
        expires_in: Optional[Union[str, int]] = None,
        name: Optional[str] = None,
        revoke_previous: Optional[bool] = None,
    ) -> CreatedToken:
        _validate_token_kid(kid)
        body = _token_rotate_body(scopes, expires_in, name, revoke_previous)
        return CreatedToken.from_json(
            await self._c._json("POST", f"/v1/tokens/{quote(kid, safe='')}/rotate", json_body=body)
        )

    async def self(self) -> TokenInfo:
        return TokenInfo.from_json(await self._c._json("GET", "/v1/tokens/self", idempotent=True))

    async def list(self) -> List[TokenInfo]:
        return _token_list(await self._c._json("GET", "/v1/tokens", idempotent=True))

    async def revoke(self, kid: str) -> None:
        _validate_token_kid(kid)
        await self._c._json("DELETE", f"/v1/tokens/{quote(kid, safe='')}", idempotent=True)


def _ms_since(t: float) -> int:
    return int((time.monotonic() - t) * 1000)


def _run_result(res: ExecResult, info: SandboxInfo, outcome: str, start_ms: int, sync_ms: int, run_ms: int,
                total_ms: int) -> RunResult:
    r = RunResult(
        exit_code=res.exit_code, stdout=res.stdout, stderr=res.stderr, sandbox_id=info.id, size=info.size,
        outcome=outcome,  # type: ignore[arg-type]
        timings=RunTimings(start_ms, sync_ms, run_ms, total_ms),
        usage=RunUsage(float(info.usage.get("seconds", 0)), float(info.usage.get("costUsd", 0))),
    )
    r.summary = run_summary(r)
    return r


def _camel(opts: Dict[str, Any]) -> Dict[str, Any]:
    out = {}
    for k, v in opts.items():
        if v is None:
            continue
        parts = k.split("_")
        out[parts[0] + "".join(p.title() for p in parts[1:])] = v
    return out


class _Collect:
    """Gathers a command's events into an ExecResult, as the sandbox's one-shot answer does."""

    def __init__(self, on_stdout: Optional[Callable[[str], None]], on_stderr: Optional[Callable[[str], None]]) -> None:
        self.out: List[str] = []
        self.err: List[str] = []
        self.n = {"stdout": 0, "stderr": 0}
        self.pid = 0
        self.truncated = False
        self.cb = {"stdout": on_stdout, "stderr": on_stderr}
        self.t0 = time.time()

    def add(self, e: ExecEvent) -> Optional[ExecResult]:
        if e.type == "start":
            self.pid = self.pid or e.pid
            self.truncated = self.truncated or e.dropped > 0
        elif e.type in ("stdout", "stderr"):
            cb = self.cb[e.type]
            if cb:
                cb(e.data)
            if self.n[e.type] + len(e.data) > MAX_COLLECTED:
                self.truncated = True
            else:
                self.n[e.type] += len(e.data)
                (self.out if e.type == "stdout" else self.err).append(e.data)
        elif e.type == "exit":
            return ExecResult(exit_code=e.exit_code or 0, stdout="".join(self.out), stderr="".join(self.err),
                              pid=self.pid, duration_ms=int((time.time() - self.t0) * 1000), truncated=self.truncated)
        return None


class _DataPlane:
    """Chooses direct or relayed access for one sandbox."""

    def __init__(self, cfg: _Config, info: SandboxInfo):
        self.cfg = cfg
        self.info = info
        self.direct_ok: Optional[bool] = None

    def relay(self) -> str:
        return f"{self.cfg.base_url}/v1/sandboxes/{self.info.id}"

    def probe(self) -> bool:
        dp = self.info.data_plane
        if not dp:
            return False
        try:
            origin = dp["url"].split("/v1/")[0]
            return httpx.get(origin + "/health", timeout=0.8).status_code == 200
        except httpx.HTTPError:
            return False

    def choose(self) -> tuple:
        dp = self.info.data_plane
        if not dp or self.cfg.direct == "never":
            return self.relay(), None
        if self.cfg.direct == "always":
            return dp["url"], dp["token"]
        if self.direct_ok is None:
            self.direct_ok = self.probe()
        return (dp["url"], dp["token"]) if self.direct_ok else (self.relay(), None)


class Sandbox:
    def __init__(self, client: SandboxClient, info: SandboxInfo, host_url: Optional[str] = None,
                 masker: Optional[SecretMasker] = None) -> None:
        self._c = client
        self._masker = masker or SecretMasker()
        self.info = client._mask_info(info, self._masker)
        self._host_url = host_url
        #: "host" when created on a host directly (calls skip the controller), "host-via-controller" when it runs on a
        #: host the controller carries calls to, else "relay".
        self.path: SandboxPath = _path_of(host_url, self.info)
        self._dp = _DataPlane(client._cfg, self.info)
        self._edge_grant: Optional[_EdgeGrant] = None
        self._edge_disabled: bool = False
        self._edge_not_found_streak: int = 0
        self._edge_lock = threading.Lock()
        self._edge_bg_inflight: bool = False
        self._apply_edge_info(self.info.edge_data_plane, reset_disabled=True)
        self.files = _Files(self)
        self.processes = _Processes(self)

    def _apply_edge_info(self, edge: Optional[Dict[str, Any]], *, reset_disabled: bool = False) -> None:
        with self._edge_lock:
            if reset_disabled:
                self._edge_disabled = False
                self._edge_not_found_streak = 0
            grant = _parse_edge_grant(edge)
            if grant is not None:
                self._edge_grant = grant
                self._edge_not_found_streak = 0
                self._c._register_edge_token(self.id, grant.token)
                self._masker.add_credential(grant.token)
            elif reset_disabled and self.info.status != "running":
                self._edge_grant = None

    def _renew_edge_grant(self, stale_token: Optional[str] = None) -> bool:
        with self._edge_lock:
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
                minted = self._c._json("POST", f"/v1/sandboxes/{self.id}/token", json_body={}, idempotent=True)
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
                self.info.edge_data_plane = minted
                self._c._register_edge_token(self.id, grant.token)
                self._masker.add_credential(grant.token)
                return True
            self._edge_grant = None
            self._edge_disabled = True
            return False

    def _spawn_bg_edge_renew(self) -> None:
        with self._edge_lock:
            if self._edge_bg_inflight or self._edge_disabled:
                return
            self._edge_bg_inflight = True

        def _run() -> None:
            try:
                self._renew_edge_grant()
            except BaseException:  # noqa: BLE001
                pass
            finally:
                with self._edge_lock:
                    self._edge_bg_inflight = False

        threading.Thread(target=_run, daemon=True).start()

    def _active_edge(self) -> Optional[_EdgeGrant]:
        if self.path == "host" or self._c._cfg.direct == "never":
            return None
        with self._edge_lock:
            if self._edge_disabled or self._edge_grant is None:
                return None
            grant = self._edge_grant
            now = time.time()
            need_renew = now >= grant.renew_after
            must_wait = now >= grant.expires_at - 5.0
        if need_renew:
            if must_wait:
                self._renew_edge_grant()
            else:
                self._spawn_bg_edge_renew()
        with self._edge_lock:
            return None if self._edge_disabled else self._edge_grant

    def _has_active_edge(self) -> bool:
        if self.path == "host" or self._c._cfg.direct == "never":
            return False
        with self._edge_lock:
            return not self._edge_disabled and self._edge_grant is not None

    def _disable_edge(self) -> None:
        with self._edge_lock:
            self._edge_grant = None
            self._edge_disabled = True

    def _note_edge_not_found(self) -> None:
        with self._edge_lock:
            self._edge_not_found_streak += 1
            if self._edge_not_found_streak >= 2:
                self._edge_grant = None
                self._edge_disabled = True

    def _reset_edge_not_found(self) -> None:
        with self._edge_lock:
            self._edge_not_found_streak = 0

    def _add_secrets(self, secrets: Optional[Dict[str, str]]) -> None:
        if not secrets:
            return
        self._masker.add_mapping(secrets)
        self._c._register_sandbox_secrets(self.id, self._masker)

    @property
    def id(self) -> str:
        return self.info.id

    def __enter__(self) -> "Sandbox":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.delete()

    def _refresh_direct_host(self) -> Optional[str]:
        if self._host_url:
            return self._host_url
        info = self._set(self._c._json("GET", f"/v1/sandboxes/{self.id}", idempotent=True))
        raw_path = info.raw.get("path")
        backend = info.raw.get("backend")
        if raw_path == "host-via-controller":
            self.path = "host-via-controller"
            return None
        if backend is not None and backend != "microvm":
            self.path = "relay"
            return None
        host_id = info.raw.get("host")
        if info.status == "running" and host_id:
            resolved = self._c._resolve_host_url(host_id)
            if resolved:
                self._host_url = resolved
                return resolved
        raise SandboxError(
            503,
            "host_unavailable",
            f"sandbox {self.id} is {info.status}; wait for recovery to finish before calling the host directly"
            if info.status != "running"
            else f"recovered sandbox host {host_id} is not available in the direct host session"
            if host_id
            else "sandbox host URL is not available in the direct host session",
        )

    def _require_host_url(self) -> str:
        host_url = self._refresh_direct_host()
        if not host_url:
            raise SandboxError(503, "host_unavailable", f"sandbox {self.id} moved to {self.path} routing; retry the call")
        return host_url

    def _call(self, method: str, path: str, **kw: Any) -> httpx.Response:
        try:
            if self.path == "host":
                host_url = self._refresh_direct_host()
                if host_url is not None:
                    kw.pop("read_timeout", None)
                    kw.pop("budget_left", None)
                    return self._c._host_request(method, f"{host_url}/v1/sandboxes/{self.id}{path}", **kw)
            edge = self._active_edge()
            if edge is not None:
                edge_base = f"{edge.url}/v1/sandboxes/{self.id}"
                edge_http = self._c._edge_http(edge.url)
                can_replay = _can_replay_body(kw)
                idempotent = _is_idempotent_request(method, kw.get("idempotent")) and can_replay
                edge_kw = {**kw, "retries": 0}
                try:
                    res = self._c._request(method, edge_base + path, token=edge.token, http=edge_http, **edge_kw)
                    self._reset_edge_not_found()
                    return res
                except SandboxError as e:
                    if _is_terminal_edge_auth_error(e):
                        raise
                    if e.status == 401:
                        self._renew_edge_grant(stale_token=edge.token)
                        # Never blindly re-send a non-idempotent request (such as POST /exec without callId) or a
                        # non-replayable stream after 401.
                        if not idempotent:
                            raise
                        next_edge = self._active_edge()
                        if next_edge is not None:
                            return self._c._request(
                                method,
                                f"{next_edge.url}/v1/sandboxes/{self.id}{path}",
                                token=next_edge.token,
                                http=self._c._edge_http(next_edge.url),
                                **kw,
                            )
                        return self._c._request(method, self._dp.relay() + path, **kw)
                    if _is_edge_route_not_found(e):
                        self._note_edge_not_found()
                        if not can_replay:
                            raise
                        return self._c._request(method, self._dp.relay() + path, **kw)
                    if 500 <= e.status <= 599:
                        self._disable_edge()
                        if can_replay and (idempotent or _is_pre_forward_edge_503(e)):
                            return self._c._request(method, self._dp.relay() + path, **kw)
                        raise
                    raise
                except httpx.TransportError as e:
                    if isinstance(e, httpx.TimeoutException) and not isinstance(e, httpx.ConnectTimeout):
                        raise
                    self._disable_edge()
                    if can_replay and (idempotent or _is_connect_phase_error(e)):
                        return self._c._request(method, self._dp.relay() + path, **kw)
                    raise
            base, token = self._dp.choose()
            if token:
                self._masker.add_credential(token)
            return self._c._request(method, base + path, token=token, **kw)
        except BaseException as e:
            raise self._c._mask_exc(e, self._masker) from None

    def _call_json(self, method: str, path: str, **kw: Any) -> Any:
        res = self._call(method, path, **kw)
        if res.status_code == 204:
            return None
        try:
            return res.json()
        except ValueError as e:
            raise self._c._mask_exc(e, self._masker) from None

    def _via_controller(self) -> bool:
        """Whether data-plane calls go through the controller (relay or host link), where a deploy can cut them."""
        if self.path == "host":
            return False
        if self._active_edge() is not None:
            return False
        return self._dp.choose()[0] == self._dp.relay()

    def _events(self, *, body: Optional[Dict[str, Any]] = None, call_id: Optional[str] = None, pid: int = 0,
                start_from: int = 0, follow: bool = True, reconnect: Optional[bool] = None) -> Iterator[ExecEvent]:
        """A command's events: the exec (``body``) or a process already started (``pid``, from ``start_from``). With
        reconnect, a cut (an error, an early end, or silence on a stream through the controller) re-attaches with
        /processes/{pid}/output?from=<last seq> for up to the re-attach budget. A cut before the pid is known asks the
        sandbox for the call id first, and sends the exec again only to a sandbox that starts it once per call id."""
        cfg = self._c._cfg
        reconnect = cfg.reconnect if reconnect is None else reconnect
        silence = cfg.stream_silence if self._via_controller() else None
        f = _Follow(pid, start_from, cfg.reattach_budget, masker=self._masker, err_mask=self._c._mask_err_text)
        while True:
            had_edge = self._has_active_edge()
            try:
                # Each try is one request: this loop owns the waits and the budget, so no try waits inside the
                # request layer, and a try under way is bounded by what is left of the budget.
                one: Dict[str, Any] = {"retries": 0, "budget_left": (f.deadline - _now()) if f.deadline else None}
                if f.pid:
                    res = self._call("GET", f"/processes/{f.pid}/output", stream=True, read_timeout=silence,
                                     params={"from": f.seq or None, "follow": None if follow else 0}, **one)
                elif f.ask:
                    found = self._find_call(call_id or "", one)
                    if found.get("pid"):
                        f.pid = found["pid"]
                    elif not found.get("call_once"):
                        raise f._mask_err(_interrupted(f.cut)) from None
                    f.ask = False
                    continue
                else:
                    res = self._call("POST", "/exec", json_body=f.send_body(body, call_id), params={"stream": 1},
                                     stream=True, read_timeout=silence, **one)
                    f.sent()
                try:
                    _quiet_ok(res, cfg)
                    for line in res.iter_lines():
                        if not line.strip():
                            f.beat()
                            continue
                        for e in f.line(line):
                            yield e
                            if e.type == "exit":
                                return
                finally:
                    res.close()
                if not follow and f.pid:
                    yield from f.flush()
                    return
                raise SandboxError(502, "stream_ended", "the command's stream ended without an exit code", retryable=True)
            except (SandboxError, httpx.TransportError) as err:
                if (
                    had_edge
                    and reconnect
                    and isinstance(err, SandboxError)
                    and err.code == "token_expired"
                    and (f.pid or call_id)
                ):
                    if err.status != 401:
                        self._renew_edge_grant()
                    _sleep(f.failed(SandboxError(502, "stream_cut", err.message, retryable=True), reconnect, call_id))
                    continue
                _sleep(f.failed(err, reconnect, call_id))

    def _find_call(self, call_id: str, one: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """The process a call id started and whether this sandbox starts a command at most once per call id; a
        sandbox that cannot say (an older agent, a path that does not carry process calls) gives call_once False."""
        try:
            r = self._call_json("GET", "/processes", params={"callId": call_id}, idempotent=True, **(one or {}))
        except SandboxError as e:
            if e.status < 500:
                return {"call_once": False}
            raise
        found = [p for p in r.get("processes") or [] if p.get("callId") == call_id]
        return {"call_once": r.get("callOnce") is True, **({"pid": found[0]["pid"]} if found else {})}

    def _on_host(self, method: str, path: str, body: Any = None, headers: Optional[Dict[str, str]] = None,
                 idempotent: Optional[bool] = None) -> Any:
        return self._c._host_call(method, self._require_host_url(), f"/v1/sandboxes/{self.id}{path}", body,
                                  headers=headers, idempotent=idempotent)

    def _set(self, d: Dict[str, Any], *, reset_edge: bool = True) -> SandboxInfo:
        prev_edge = self.info.edge_data_plane
        self.info = self._c._mask_info(SandboxInfo.from_json(d), self._masker)
        if self.info.edge_data_plane is None and not reset_edge and prev_edge is not None:
            self.info.edge_data_plane = prev_edge
        self._dp = _DataPlane(self._c._cfg, self.info)
        if self.info.status in ("paused", "pausing", "deleted", "ended", "failed", "stopping"):
            with self._edge_lock:
                self._edge_grant = None
        else:
            self._apply_edge_info(self.info.edge_data_plane, reset_disabled=reset_edge)
        return self.info

    def refresh(self) -> SandboxInfo:
        return self._set(self._c._json("GET", f"/v1/sandboxes/{self.id}"))

    def exec(
        self,
        cmd: Cmd,
        *,
        cwd: Optional[str] = None,
        env: Optional[Dict[str, str]] = None,
        user: Optional[str] = None,
        timeout_ms: Optional[int] = None,
        stdin: Union[str, bytes, None] = None,
        on_stdout: Optional[Callable[[str], None]] = None,
        on_stderr: Optional[Callable[[str], None]] = None,
        reconnect: Optional[bool] = None,
    ) -> ExecResult:
        """Runs a command (a string runs in bash, a list as is) and returns its output and exit code. Through the
        controller the command streams and re-attaches after a cut (``reconnect``, default the client's), so a
        controller deploy does not fail it."""
        rc = self._c._cfg.reconnect if reconnect is None else reconnect
        # Through the controller or regional edge with reconnect enabled, stream with a callId so a cut (edge ASG roll,
        # controller deploy, or grant expiry on an older host) re-attaches without killing or double-running the command.
        via_edge = self._has_active_edge()
        via_ctrl = self._via_controller()
        streams = bool(on_stdout) or bool(on_stderr) or (via_ctrl and (self.path == "host-via-controller" or rc)) or (via_edge and rc)
        if not streams:
            r = _result(self._call_json("POST", "/exec", json_body=_exec_body(cmd, cwd, env, user, timeout_ms, stdin)))
            if not self._masker.empty:
                r.stdout = self._masker.mask(r.stdout)
                r.stderr = self._masker.mask(r.stderr)
            return r
        c = _Collect(on_stdout, on_stderr)
        for e in self.exec_stream(cmd, cwd=cwd, env=env, user=user, timeout_ms=timeout_ms, stdin=stdin, reconnect=rc):
            r = c.add(e)
            if r:
                return r
        raise SandboxError(502, "stream_ended", "the stream ended without an exit code")

    def exec_stream(self, cmd: Cmd, **kw: Any) -> Iterator[ExecEvent]:
        """Runs a command and yields its events (start, stdout, stderr, exit) as they happen. A cut stream re-attaches
        by pid and offset (nothing lost or repeated); output dropped meanwhile shows as a second start with dropped."""
        rc = self._c._cfg.reconnect if kw.get("reconnect") is None else kw["reconnect"]
        call_id = _new_call_id() if rc else None
        body = _exec_body(cmd, kw.get("cwd"), kw.get("env"), kw.get("user"), kw.get("timeout_ms"), kw.get("stdin"),
                          callId=call_id)
        yield from self._events(body=body, call_id=call_id, reconnect=rc)

    def spawn(self, cmd: Cmd, *, cwd: Optional[str] = None, env: Optional[Dict[str, str]] = None, tag: Optional[str] = None,
              keep_stdin: Optional[bool] = None) -> "Process":
        """Starts a background process. ``keep_stdin=False`` gives it /dev/null for stdin (a read ends at once, E2B's
        default); by default stdin stays open for ``write_stdin``."""
        r = self._call_json("POST", "/exec", json_body=_exec_body(cmd, cwd, env, None, None, None, background=True, tag=tag,
                                                                 keepStdin=keep_stdin))
        return Process(self, r["pid"])

    def pause(self) -> SandboxInfo:
        if self.path == "host":
            self._on_host("POST", "/pause")
            self.info.status = "paused"
            return self.info
        return self._set(self._c._json("POST", f"/v1/sandboxes/{self.id}/pause", json_body={}))

    def resume(self, ttl_seconds: Optional[int] = None, idempotency_key: Optional[str] = None) -> SandboxInfo:
        idem_key = idempotency_key if idempotency_key is not None else str(uuid.uuid4())
        idem_headers = {"Idempotency-Key": idem_key}
        if self.path == "host":
            self._on_host("POST", "/resume", headers=idem_headers)
            self.info.status = "running"
            return self.info
        return self._set(self._c._json("POST", f"/v1/sandboxes/{self.id}/resume",
                                       json_body=_camel({"ttl_seconds": ttl_seconds}),
                                       headers=idem_headers, idempotent=True))

    def recover(
        self,
        *,
        ttl_seconds: Optional[int] = None,
        wait: Optional[bool] = None,
        timeout_seconds: Optional[int] = None,
        target_host: Optional[str] = None,
    ) -> SandboxInfo:
        """Recovers an interrupted (or host-lost) sandbox onto a healthy host from its newest checkpoint."""
        body = _camel({
            "ttl_seconds": ttl_seconds,
            "wait": wait,
            "timeout_seconds": timeout_seconds,
            "target_host": target_host,
        })
        info = self._set(self._c._json("POST", f"/v1/sandboxes/{self.id}/recover", json_body=body, idempotent=True))
        if self.path == "host":
            self._host_url = None
            raw_path = info.raw.get("path")
            backend = info.raw.get("backend")
            if raw_path == "host-via-controller":
                self.path = "host-via-controller"
            elif backend is not None and backend != "microvm":
                self.path = "relay"
            else:
                self.path = "host"
                if info.status == "running" and info.raw.get("host"):
                    self._host_url = self._c._resolve_host_url(info.raw.get("host"))
        return info

    def fork(self, labels: Optional[Dict[str, str]] = None, ttl_seconds: Optional[int] = None,
             copy_secrets: bool = False, env: Optional[Dict[str, str]] = None,
             idle_seconds: Optional[int] = None, idempotency_key: Optional[str] = None) -> "Sandbox":
        """A new sandbox from this one's current filesystem and memory, without secrets unless ``copy_secrets`` is true."""
        if self.path == "host":
            t0 = time.time()
            body = _camel({
                "ttl_seconds": ttl_seconds if ttl_seconds is not None else DEFAULT_TTL_SECONDS,
                "idle_seconds": idle_seconds,
                "env": env,
                "copy_secrets": copy_secrets or None,
            })
            r = self._on_host("POST", "/fork", body, idempotent=False)
            template = r.get("template") or self.info.image.removeprefix("template:")
            info = _host_info(r, template, t0, forked_from=r.get("forkedFrom") or self.id)
            return Sandbox(self._c, info, host_url=self._host_url)
        idem_key = idempotency_key if idempotency_key is not None else str(uuid.uuid4())
        body = _camel({
            "labels": labels,
            "ttl_seconds": ttl_seconds,
            "idle_seconds": idle_seconds,
            "env": env,
            "copy_secrets": copy_secrets or None,
        })
        d = self._c._json("POST", f"/v1/sandboxes/{self.id}/fork", json_body=body,
                          headers={"Idempotency-Key": idem_key}, idempotent=True)
        child_masker = self._masker.clone() if (copy_secrets and not self._masker.empty) else None
        info = self._c._mask_info(SandboxInfo.from_json(d), child_masker)
        info.size = _fork_size(info.raw, self.info.size)
        if child_masker:
            self._c._register_sandbox_secrets(info.id, child_masker)
        return Sandbox(self._c, info, masker=child_masker)

    def set_timeout(self, ttl_seconds: int) -> SandboxInfo:
        if self.path == "host":
            r = self._on_host("POST", "/timeout", {"ttlSeconds": ttl_seconds})
            self.info.expires_at = r.get("expiresAt", "")
            return self.info
        return self._set(self._c._json("POST", f"/v1/sandboxes/{self.id}/timeout", json_body={"ttlSeconds": ttl_seconds}), reset_edge=False)

    def update(self, **patch: Any) -> SandboxInfo:
        """Changes labels, metadata, ttl_seconds, network or env (the environment of later commands; a None value
        removes a variable, host sandboxes) of the sandbox."""
        return self._set(self._c._json("PATCH", f"/v1/sandboxes/{self.id}", json_body=_camel(patch), idempotent=True), reset_edge=False)

    def set_secret_rule(
        self,
        name: str,
        *,
        value: str,
        hosts: List[str],
        placeholder: Optional[str] = None,
        header: Optional[str] = None,
        prefix: Optional[str] = None,
        kind: Optional[Literal["header", "ai-provider"]] = None,
        provider: Optional[str] = None,
    ) -> SecretRule:
        """Creates or updates a write-only egress-proxy secret rule and pushes it live to the host."""
        _validate_secret_rule_name(name)
        body = _secret_rule_body(value, hosts, placeholder=placeholder, header=header, prefix=prefix, kind=kind, provider=provider)
        try:
            d = self._c._json("PUT", f"/v1/sandboxes/{self.id}/secret-rules/{_url_quote(name, safe='')}", json_body=body, idempotent=True)
        except BaseException as exc:
            masked = self._c._mask_exc(exc, self._masker)
            if isinstance(masked, Exception):
                raise _redact_error(masked, [value] if isinstance(value, str) else []) from None
            raise masked from None
        return SecretRule.from_json(d)

    def list_secret_rules(self) -> List[SecretRule]:
        """Lists metadata for all egress-proxy secret rules on this sandbox (never returns secret values)."""
        d = self._c._json("GET", f"/v1/sandboxes/{self.id}/secret-rules", idempotent=True)
        return [SecretRule.from_json(r) for r in (d.get("rules") or [])]

    def delete_secret_rule(self, name: str) -> None:
        """Deletes an egress-proxy secret rule and pushes the removal live to the host."""
        _validate_secret_rule_name(name)
        self._c._json("DELETE", f"/v1/sandboxes/{self.id}/secret-rules/{_url_quote(name, safe='')}", idempotent=True)

    def set_ai_access(self, enabled: bool) -> AiAccessState:
        """Enables or disables AI-provider requests through the host egress proxy live."""
        d = self._c._json("PATCH", f"/v1/sandboxes/{self.id}/ai-access", json_body={"enabled": bool(enabled)}, idempotent=True)
        return AiAccessState.from_json(d)

    def ai_usage(self) -> AiUsageReport:
        """Returns per-sandbox AI-provider token usage recorded by the host egress proxy."""
        d = self._c._json("GET", f"/v1/sandboxes/{self.id}/ai-usage", idempotent=True)
        return AiUsageReport.from_json(d)

    def preview(self, port: int, ttl_seconds: int = 3600) -> str:
        """A signed URL a browser can open for a server on ``port``, valid for ``ttl_seconds``."""
        return self._c._json("POST", f"/v1/sandboxes/{self.id}/preview-urls", json_body={"port": port, "ttlSeconds": ttl_seconds})["url"]

    preview_url = preview

    def push(self, directory: str = ".", to: str = WORKDIR) -> Dict[str, Any]:
        """Copies a local folder into the sandbox. Inside a git work tree it sends the files git would
        (``git ls-files -co --exclude-standard``); otherwise everything but ``.git`` and ``node_modules``.
        Executable bits are kept."""
        data, n = _pack(directory)
        r = self.files.upload_archive(to, data) or {}
        return {"path": r.get("path", to), "files": n, "bytes": len(data)}

    def pull(self, path: str, directory: str = ".") -> Dict[str, Any]:
        """Copies a folder out of the sandbox into a local folder, refusing entries that would land outside it."""
        data = self.files.download_archive(path)
        return {"dir": os.path.abspath(directory), "files": _unpack(data, directory), "bytes": len(data)}

    def snapshot(self, name: str) -> Dict[str, Any]:
        """Saves the sandbox's files as a named snapshot while it keeps running; ``create(snapshot=name)`` starts from
        it. Saving an existing name replaces it."""
        _not_on_host(self.path, "snapshot")
        # Through the controller only for a host sandbox its answer says it carries (path), never by backend alone.
        if self.path == "host-via-controller" and self.info.raw.get("path") != "host-via-controller":
            _not_on_host(self.path, "snapshot", True)
        return self._c._json("POST", f"/v1/sandboxes/{self.id}/snapshot", json_body={"name": name})

    def port_fetch(self, port: int, path: str = "/", method: str = "GET") -> httpx.Response:
        try:
            if self.path == "host":
                host_url = self._refresh_direct_host()
                if host_url is not None:
                    s = self._c._host_session()
                    if not s or not self._c._host_http:
                        raise SandboxError(503, "host_unavailable", "the host session could not be renewed")
                    return self._c._host_http.request(
                        method,
                        f"{host_url}/v1/sandboxes/{self.id}/ports/{port}/{path.lstrip('/')}",
                        headers={"authorization": f"Bearer {s.token}"},
                    )
            edge = self._active_edge()
            if edge is not None:
                idempotent = _is_idempotent_request(method)
                try:
                    res = self._c._edge_http(edge.url).request(
                        method,
                        f"{edge.url}/v1/sandboxes/{self.id}/ports/{port}/{path.lstrip('/')}",
                        headers={"authorization": f"Bearer {edge.token}"},
                    )
                    err_code = _error_fields(res).get("code") if res.status_code in (401, 503) else None
                    if res.status_code == 401 and err_code == "token_expired":
                        self._renew_edge_grant(stale_token=edge.token)
                        if not idempotent:
                            return res
                        next_edge = self._active_edge()
                        if next_edge is not None:
                            return self._c._edge_http(next_edge.url).request(
                                method,
                                f"{next_edge.url}/v1/sandboxes/{self.id}/ports/{port}/{path.lstrip('/')}",
                                headers={"authorization": f"Bearer {next_edge.token}"},
                            )
                        return self._c._http.request(
                            method,
                            f"{self._dp.relay()}/ports/{port}/{path.lstrip('/')}",
                            headers={"authorization": f"Bearer {self._c._cfg.api_key}"},
                        )
                    if res.status_code == 503 and err_code in ("policy_unavailable", "service_paused"):
                        self._disable_edge()
                        return self._c._http.request(
                            method,
                            f"{self._dp.relay()}/ports/{port}/{path.lstrip('/')}",
                            headers={"authorization": f"Bearer {self._c._cfg.api_key}"},
                        )
                    return res
                except httpx.TransportError as e:
                    if isinstance(e, httpx.TimeoutException) and not isinstance(e, httpx.ConnectTimeout):
                        raise
                    self._disable_edge()
                    if not (idempotent or _is_connect_phase_error(e)):
                        raise
                    return self._c._http.request(
                        method,
                        f"{self._dp.relay()}/ports/{port}/{path.lstrip('/')}",
                        headers={"authorization": f"Bearer {self._c._cfg.api_key}"},
                    )
            base, token = self._dp.choose()
            if token:
                self._masker.add_credential(token)
            return self._c._http.request(method, f"{base}/ports/{port}/{path.lstrip('/')}", headers={"authorization": f"Bearer {token or self._c._cfg.api_key}"})
        except BaseException as e:
            raise self._c._mask_exc(e, self._masker) from None

    def metrics(self) -> Dict[str, Any]:
        return self._call_json("GET", "/metrics/live" if (self._active_edge() is not None or self._dp.choose()[1] is None) else "/metrics")

    def logs(self) -> List[Dict[str, Any]]:
        events = self._c._json("GET", f"/v1/sandboxes/{self.id}/logs")["events"]
        return [
            {**e, "message": self._c._mask_err_text(self._masker.mask(e["message"]))}
            if isinstance(e.get("message"), str) else e
            for e in events
        ]

    def delete(self) -> None:
        try:
            if self.path == "host":
                self._on_host("DELETE", "")
                self.info.status = "deleted"
            else:
                d = self._c._json("DELETE", f"/v1/sandboxes/{self.id}", idempotent=True)
                if d is not None:
                    self._set(d)
                else:
                    self.info.status = "deleted"
            with self._edge_lock:
                self._edge_grant = None
                self._edge_disabled = False
            self._c._forget_sandbox(self.id)
        except BaseException as e:
            raise self._c._mask_exc(e, self._masker) from None


class _Files:
    def __init__(self, s: Sandbox) -> None:
        self._s = s

    def read(self, path: str) -> bytes:
        return self._s._call("GET", "/files", params={"path": path}, idempotent=True).content

    def read_text(self, path: str) -> str:
        return self.read(path).decode()

    def write(self, path: str, data: Union[str, bytes], mode: Optional[str] = None) -> Dict[str, Any]:
        content = data.encode() if isinstance(data, str) else data
        return self._s._call_json(
            "PUT", "/files", params={"path": path, "mode": mode}, content=content, idempotent=True,
            headers={"content-type": "application/octet-stream"},
        )

    def list(self, path: str, recursive: bool = False) -> List[FileEntry]:
        d = self._s._call_json("GET", "/files/list", params={"path": path, "recursive": 1 if recursive else None})
        return [FileEntry(e["name"], e["path"], e["type"], e["size"], e["mode"], e["modifiedAt"]) for e in d["entries"]]

    def stat(self, path: str) -> FileEntry:
        e = self._s._call_json("GET", "/files/stat", params={"path": path})
        return FileEntry(e["name"], e["path"], e["type"], e["size"], e["mode"], e["modifiedAt"])

    def exists(self, path: str) -> bool:
        try:
            self.stat(path)
            return True
        except SandboxError as e:
            if e.status == 404:
                return False
            raise

    def mkdir(self, path: str) -> None:
        self._s._call("POST", "/files/mkdir", json_body={"path": path}, idempotent=True)

    def move(self, src: str, dst: str) -> None:
        self._s._call("POST", "/files/move", json_body={"from": src, "to": dst})

    def remove(self, path: str, recursive: bool = False) -> None:
        self._s._call("DELETE", "/files", params={"path": path, "recursive": 1 if recursive else None}, idempotent=True)

    def watch(self, path: str, recursive: bool = True) -> Iterator[Dict[str, str]]:
        res = self._s._call("GET", "/files/watch", params={"path": path, "recursive": 1 if recursive else None}, stream=True)
        try:
            for line in res.iter_lines():
                if line.strip():
                    try:
                        e = json.loads(line)
                    except ValueError as err:
                        raise self._s._c._mask_exc(err, self._s._masker) from None
                    if e["type"] not in ("ping", "ready"):
                        yield e
        finally:
            res.close()

    def upload_archive(self, directory: str, tar_gz: bytes) -> Dict[str, Any]:
        return self._s._call_json("PUT", "/files/archive", params={"path": directory}, content=tar_gz, headers={"content-type": "application/gzip"})

    def download_archive(self, directory: str) -> bytes:
        return self._s._call("GET", "/files/archive", params={"path": directory}).content


class _Processes:
    def __init__(self, s: Sandbox) -> None:
        self._s = s

    def list(self) -> List[Dict[str, Any]]:
        return self._s._call_json("GET", "/processes")["processes"]

    def kill(self, pid: int, signal: str = "SIGKILL") -> None:
        self._s._call("DELETE", f"/processes/{pid}", params={"signal": signal})


class Process:
    def __init__(self, sandbox: Sandbox, pid: int) -> None:
        self._s = sandbox
        self.pid = pid
        self._writes = threading.Lock()
        #: Set once a stdin write gave up: every later write fails with it, so the input never has a hole.
        self._stdin_failed: Optional[BaseException] = None

    def output(self, follow: bool = True, from_offset: int = 0, reconnect: Optional[bool] = None) -> Iterator[ExecEvent]:
        """Yields output events from ``from_offset`` (the last event's seq); a cut stream re-attaches from the last
        offset received unless ``reconnect`` is False."""
        yield from self._s._events(pid=self.pid, start_from=from_offset, follow=follow, reconnect=reconnect)

    def wait(self) -> ExecResult:
        out, err = [], []
        for e in self.output():
            if e.type == "stdout":
                out.append(e.data)
            elif e.type == "stderr":
                err.append(e.data)
            elif e.type == "exit":
                return ExecResult(exit_code=e.exit_code or 0, stdout="".join(out), stderr="".join(err), pid=self.pid)
        raise SandboxError(502, "stream_ended", "output ended without an exit code")

    def write_stdin(self, data: Union[str, bytes], close: bool = False) -> None:
        """Writes to stdin, one write at a time and in order. A write cut by a lost connection is sent again until it
        is answered (within the re-attach budget): input arrives at least once, in order."""
        cfg = self._s._c._cfg
        content = data.encode() if isinstance(data, str) else data
        with self._writes:
            if self._stdin_failed is not None:
                raise self._stdin_failed
            deadline, attempt = 0.0, 0
            while True:
                try:
                    self._s._call("POST", f"/processes/{self.pid}/stdin", params={"close": 1 if close else None},
                                  content=content)
                    return
                except (SandboxError, httpx.TransportError) as err:
                    safe_err = self._s._c._mask_exc(err, self._s._masker)
                    if not cfg.reconnect or not _is_cut(safe_err) or (deadline and _now() >= deadline):
                        self._stdin_failed = safe_err
                        raise safe_err from None
                    deadline = deadline or _now() + cfg.reattach_budget
                    _sleep(min(_reattach_wait(attempt), deadline - _now()))
                    attempt += 1

    def kill(self, signal: str = "SIGKILL") -> None:
        self._s.processes.kill(self.pid, signal)


# --------------------------------------------------------------------------------------------------------- async


class AsyncSandboxClient:
    """Asyncio client with the same surface as SandboxClient (methods are coroutines)."""

    def __init__(
        self,
        base_url: Optional[str] = None,
        api_key: Optional[str] = None,
        *,
        direct_data_plane: Literal["auto", "always", "never"] = "auto",
        retries: int = 4,
        timeout: float = 900.0,
        transport: Optional[httpx.AsyncBaseTransport] = None,
        reconnect: bool = True,
        stream_silence: float = STREAM_SILENCE_S,
        reattach_budget: float = REATTACH_BUDGET_S,
    ) -> None:
        # reconnect: re-attach commands and process output by pid and offset after a cut connection (a controller
        # deploy), with nothing lost or repeated; stream_silence and reattach_budget are in seconds.
        self._cfg = _Config(base_url, api_key, direct_data_plane, retries, timeout, reconnect, stream_silence,
                            reattach_budget)
        self._http = httpx.AsyncClient(timeout=httpx.Timeout(timeout, connect=10.0), transport=transport)
        self._transport = transport
        # @internal The transport host calls would use: a custom one does its own TLS, so the CA cannot be pinned and
        # no host gets the token. Tests set None to reach real TLS hosts while the controller stays mocked.
        self._host_transport = transport
        self._host: Optional[_HostSession] = None
        self._host_http: Optional[httpx.AsyncClient] = None
        self._edge_clients: Dict[str, httpx.AsyncClient] = {}
        self._host_ca: Optional[str] = None
        self._host_off_until = 0.0
        self._host_lock: Any = None
        self._renew: Any = None
        # Set while grants say the controller carries every host's calls: a linked host then gets 50 ms to connect.
        self._carried = False
        self._carried_grant: Optional[Dict[str, Any]] = None
        self._probe_task: Any = None
        self._error_masker = SecretMasker()
        self._error_masker.add_credential(self._cfg.api_key)
        self._secrets_lock = threading.RLock()
        self._sandbox_secrets: Dict[str, SecretMasker] = {}
        self._sandbox_tokens: Dict[str, str] = {}
        self._active_host_token: Optional[str] = None
        self.tokens = _AsyncTokens(self)

    def _mask_err_text(self, text: str) -> str:
        out = self._error_masker.mask_error(text)
        with self._secrets_lock:
            maskers = list(self._sandbox_secrets.values())
        for m in maskers:
            out = m.mask(out)
        return out

    def _mask_exc(self, err: BaseException, extra_masker: Optional[SecretMasker] = None) -> BaseException:
        def _mask_fn(text: str) -> str:
            out = extra_masker.mask_error(text) if extra_masker is not None else text
            return self._mask_err_text(out)

        return _mask_exception(err, _mask_fn)

    def _register_sandbox_token(self, sandbox_id: str, token: Optional[str]) -> None:
        if not isinstance(token, str) or len(token) < 8:
            return
        with self._secrets_lock:
            prev = self._sandbox_tokens.get(sandbox_id)
            if prev == token:
                return
            self._sandbox_tokens[sandbox_id] = token
            self._error_masker.add_credential(token)
            if prev:
                self._prune_credential_locked(prev)

    def _prune_credential_locked(self, token: str) -> None:
        if not token or token == self._cfg.api_key or token == self._active_host_token:
            return
        if token in self._sandbox_tokens.values():
            return
        self._error_masker._remove_credential(token)

    def _register_edge_token(self, sandbox_id: str, token: Optional[str]) -> None:
        self._register_sandbox_token(f"{sandbox_id}:edge", token)

    def _edge_http(self, edge_url: str) -> httpx.AsyncClient:
        if self._transport is not None:
            return self._http
        origin = _edge_origin(edge_url)
        c = self._edge_clients.get(origin)
        if c is None or c.is_closed:
            c = httpx.AsyncClient(http2=False, timeout=httpx.Timeout(self._cfg.timeout, connect=10.0))
            self._edge_clients[origin] = c
        return c

    def _forget_sandbox(self, sandbox_id: str) -> None:
        with self._secrets_lock:
            self._sandbox_secrets.pop(sandbox_id, None)
            for k in (sandbox_id, f"{sandbox_id}:edge"):
                tok = self._sandbox_tokens.pop(k, None)
                if tok:
                    self._prune_credential_locked(tok)

    def _mask_info(self, info: SandboxInfo, masker: Optional[SecretMasker] = None) -> SandboxInfo:
        if isinstance(info.data_plane, dict) and isinstance(info.data_plane.get("token"), str):
            tok = info.data_plane["token"]
            self._register_sandbox_token(info.id, tok)
            if masker is not None:
                masker.add_credential(tok)
        if isinstance(info.edge_data_plane, dict) and isinstance(info.edge_data_plane.get("token"), str):
            etok = info.edge_data_plane["token"]
            self._register_edge_token(info.id, etok)
            if masker is not None:
                masker.add_credential(etok)

        def clean(val: Optional[str]) -> Optional[str]:
            if val is None:
                return None
            out = masker.mask(val) if masker and not masker.empty else val
            return self._mask_err_text(out)

        info.error = clean(info.error)
        info.state_reason = clean(info.state_reason)
        if isinstance(info.raw, dict):
            if isinstance(info.raw.get("error"), str):
                info.raw["error"] = info.error
            if isinstance(info.raw.get("stateReason"), str):
                info.raw["stateReason"] = info.state_reason
        return info

    def _register_sandbox_secrets(self, sandbox_id: str, masker: SecretMasker) -> None:
        if not masker.empty:
            with self._secrets_lock:
                self._sandbox_secrets[sandbox_id] = masker

    async def aclose(self) -> None:
        if self._renew:
            self._renew.cancel()
        if self._probe_task:
            self._probe_task.cancel()
        if self._host_http:
            await self._host_http.aclose()
        for c in list(self._edge_clients.values()):
            await c.aclose()
        self._edge_clients.clear()
        await self._http.aclose()

    async def end_session(self) -> None:
        """Ends this client's host session now: hosts refuse its tokens and its host sandboxes become unreachable."""
        s, self._host = self._host, None
        if self._renew:
            self._renew.cancel()
        if s:
            try:
                await self._json("DELETE", f"/v1/sessions/{s.session}", idempotent=True)
            finally:
                with self._secrets_lock:
                    if self._active_host_token == s.token:
                        self._active_host_token = None
                        self._prune_credential_locked(s.token)

    async def _host_session(self) -> Optional[_HostSession]:
        import asyncio

        if self._cfg.direct == "never":
            return None
        if self._host_lock is None:
            self._host_lock = asyncio.Lock()
        async with self._host_lock:
            now = time.time()
            if self._host and self._host.expires_at - 15 > now:
                return self._host
            if now < self._host_off_until:
                return None
            return await self._open_host_session()

    def _pinned_host_http(self, ca: str) -> Optional[httpx.AsyncClient]:
        """A host client that trusts only ``ca``, or None where it cannot be pinned (then no host gets the token)."""
        ctx = _pin_context(ca, self._host_transport)
        if not ctx:
            return None
        return httpx.AsyncClient(verify=ctx, timeout=httpx.Timeout(self._cfg.timeout, connect=10.0),
                                 event_hooks={"request": [_refuse_plain_http_async]})

    async def _open_host_session(self, background: bool = False) -> Optional[_HostSession]:
        import asyncio

        kept, self._carried_grant = self._carried_grant, None
        try:
            if kept and _epoch(kept["renewAfter"]) > time.time():
                g = kept
            else:
                g = await self._json("POST", "/v1/sessions", json_body={"session": self._host.session} if self._host else {})
        except (SandboxError, httpx.HTTPError) as e:
            if self._cfg.direct == "always" or (isinstance(e, SandboxError) and e.code in ("token_expired", "token_revoked")):
                raise
            self._host_off_until = _host_off_after(e)
            return None
        ca = g.get("ca") or None
        if self._host_http is None or ca != self._host_ca:
            # A changed CA gets a new client, so a long-lived client never keeps trusting an earlier CA.
            old, self._host_http, self._host_ca = self._host_http, (self._pinned_host_http(ca) if ca else None), ca
            if old is not None:
                await old.aclose()  # its pool trusts the old CA; nothing should reuse it
        http = self._host_http
        listed = _direct_hosts([h for c in g["cells"] for h in c["hosts"]], ca, http is not None)

        short = self._cfg.direct == "auto" and not background

        async def ok(h: Dict[str, Any]) -> bool:
            try:
                r = await http.get(f"{h['url']}/v1/sandboxes", headers={"authorization": f"Bearer {g['token']}"},
                                   timeout=_probe_timeout(h, short))
                return r.status_code == 200
            except httpx.HTTPError:
                return False

        known = {h["url"] for h in self._host.hosts} if self._host else set()
        hosts = [h for h in listed if h["url"] in known]
        if self._cfg.direct == "auto":
            self._carried = _all_carried(listed)
        if not hosts:
            oks = await asyncio.gather(*(ok(h) for h in listed))
            hosts = [h for h, good in zip(listed, oks) if good]
        if not hosts:
            if self._carried and not background:
                # No host connected in time on a grant the controller carries: this create goes to the controller, and
                # _probe_later probes again after it with the whole budget, on this same grant.
                self._carried_grant = g
                return None
            self._host_off_until = time.time() + 60
            return None
        with self._secrets_lock:
            prev_tok = self._active_host_token
            self._active_host_token = g.get("token")
            self._error_masker.add_credential(self._active_host_token)
            if prev_tok and prev_tok != self._active_host_token:
                self._prune_credential_locked(prev_tok)
        self._host = _HostSession(g["session"], g["token"], _epoch(g["expiresAt"]), hosts[0]["url"], hosts)
        if self._renew:
            self._renew.cancel()

        async def renew() -> None:
            async with self._host_lock:
                try:
                    await self._open_host_session()
                except Exception:
                    pass

        loop = asyncio.get_running_loop()
        self._renew = loop.call_later(max(1.0, _epoch(g["renewAfter"]) - time.time()), lambda: loop.create_task(renew()))
        return self._host

    async def _resolve_host_url(self, host_id: Any) -> Optional[str]:
        found = _find_host_url(self._host, host_id)
        if found:
            return found
        if self._host is not None:
            self._host = _HostSession(self._host.session, self._host.token, 0.0, self._host.url, [])
        self._host_off_until = 0.0
        return _find_host_url(await self._host_session(), host_id)

    def _probe_later(self) -> None:
        """After a create the controller carried: probes the hosts again in a background task with the whole budget,
        so a host that was slow to connect takes this client's next create. The carried sandbox keeps its path."""
        import asyncio

        if (self._probe_task and not self._probe_task.done()) or _live(self._host) or time.time() < self._host_off_until:
            return
        if self._host_lock is None:
            self._host_lock = asyncio.Lock()

        async def run() -> None:
            try:
                async with self._host_lock:
                    await self._open_host_session(background=True)
            except Exception:
                pass

        self._probe_task = asyncio.get_running_loop().create_task(run())

    async def _host_call(self, method: str, base: str, path: str, json_body: Any = None, renewed: bool = False,
                         headers: Optional[Dict[str, str]] = None, idempotent: Optional[bool] = None) -> Any:
        s = await self._host_session()
        if not s or not self._host_http:
            raise SandboxError(503, "host_unavailable", "the host session could not be renewed")
        stop = _Stop(mask=self._mask_err_text)
        req_headers = {**(headers or {}), "authorization": f"Bearer {s.token}"}
        can_retry = method in ("GET", "HEAD", "DELETE") if idempotent is None else idempotent
        while True:
            try:
                res = await self._host_http.request(method, base + path, headers=req_headers, json=json_body)
            except httpx.TransportError as e:
                if not stop.until:
                    raise SandboxError(502, "host_unreachable", self._mask_err_text(str(e))) from None
                await _asleep(stop.wait())
                continue
            if res.status_code == 401 and not renewed and _error_fields(res).get("code") != "token_revoked":
                s.expires_at = 0
                return await self._host_call(method, base, path, json_body, True, headers=headers, idempotent=idempotent)
            if _is_stopping(res):
                if not can_retry or not self._cfg.retries:
                    raise _stop_error(_error_fields(res), mask=self._mask_err_text) from None
                await _asleep(stop.wait(res))
                continue
            if res.status_code >= 400:
                _host_raise(res, self._mask_err_text)
            if res.status_code == 204:
                return None
            try:
                return res.json()
            except ValueError as e:
                raise self._mask_exc(e) from None

    async def _host_request(self, method: str, url: str, **kw: Any) -> httpx.Response:
        """A data-plane call to a host, in the relay's shapes, with the session's token; a 401 renews it once."""
        for renewed in (False, True):
            s = await self._host_session()
            if not s or not self._host_http:
                raise SandboxError(503, "host_unavailable", "the host session could not be renewed")
            try:
                return await self._request(method, url, token=s.token, http=self._host_http, **kw)
            except SandboxError as e:
                if e.status != 401 or renewed or e.code == "token_revoked":
                    raise
                s.expires_at = 0
        raise SandboxError(401, "unauthorized", "the host refused a renewed token")

    async def __aenter__(self) -> "AsyncSandboxClient":
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.aclose()

    async def _request(self, method: str, url: str, *, token: Optional[str] = None, json_body: Any = None,
                       content: Optional[bytes] = None, params: Optional[Dict[str, Any]] = None,
                       idempotent: bool = False, stream: bool = False, headers: Optional[Dict[str, str]] = None,
                       http: Optional[httpx.AsyncClient] = None, read_timeout: Optional[float] = None,
                       retries: Optional[int] = None, budget_left: Optional[float] = None) -> httpx.Response:
        http = http or self._http
        full = url if url.startswith("http") else self._cfg.base_url + url
        h = {"authorization": f"Bearer {token or self._cfg.api_key}", **(headers or {})}
        if retries is None:
            retries = self._cfg.retries if (idempotent or method in ("GET", "HEAD")) else 0
        params = {k: v for k, v in (params or {}).items() if v is not None}
        last: Optional[BaseException] = None
        stop = _Stop(mask=self._mask_err_text)
        reset_until, reset_tries = 0.0, 0
        timeout = _timeout(self._cfg, read_timeout, budget_left)
        has_idem_key = any(k.lower() == "idempotency-key" for k in h)
        has_explicit_attempt = any(k.lower() == "idempotency-attempt" for k in h)
        wire_attempt = 0
        attempt = 0
        while attempt <= retries:
            wire_attempt += 1
            req_headers = (
                {**h, "Idempotency-Attempt": str(wire_attempt)}
                if has_idem_key and not has_explicit_attempt and wire_attempt >= 2
                else h
            )
            try:
                req = http.build_request(method, full, headers=req_headers, json=json_body, content=content, params=params,
                                         timeout=timeout)
                res = await http.send(req, stream=stream)
            except httpx.TransportError as e:
                last = e
                if stop.until:
                    await _asleep(stop.wait())
                    continue
                attempt += 1
                if attempt <= retries:
                    await asyncio.sleep(_backoff(attempt))
                continue
            if _should_check_retry(res):
                await res.aread()
                if _is_stopping(res):
                    await res.aclose()
                    if not retries:
                        raise _stop_error(_error_fields(res), mask=self._mask_err_text) from None
                    await _asleep(stop.wait(res))
                    continue
                if retries and res.status_code in (502, 503) and _error_fields(res).get("code") in _RESET_CODES:
                    reset_until = reset_until or _now() + self._cfg.reattach_budget
                    if _now() < reset_until:
                        await res.aclose()
                        last = SandboxError(res.status_code, _error_fields(res).get("code") or "error", "reset")
                        await _asleep(min(_reattach_wait(reset_tries), reset_until - _now()))
                        reset_tries += 1
                        continue
                if attempt < retries:
                    if _not_retryable(res):
                        _raise_for(res, self._mask_err_text)
                    wait_s = _retry_delay(res, attempt + 1)
                    await res.aclose()
                    last = SandboxError(res.status_code, "retry", "transient")
                    attempt += 1
                    await asyncio.sleep(wait_s)
                    continue
            if res.status_code >= 400:
                await res.aread()
                _raise_for(res, self._mask_err_text)
            return res
        if last is not None:
            raise self._mask_exc(last) from None
        raise RuntimeError("request failed")

    async def _json(self, method: str, url: str, **kw: Any) -> Any:
        res = await self._request(method, url, **kw)
        if res.status_code == 204:
            return None
        try:
            return res.json()
        except ValueError as e:
            raise self._mask_exc(e) from None

    async def create(self, *, fail_fast: bool = False, idempotency_key: Optional[str] = None, **opts: Any) -> "AsyncSandbox":
        req_opts = dict(opts)
        camel_key = req_opts.pop("idempotencyKey", None)
        idem_key = idempotency_key if idempotency_key is not None else (camel_key if camel_key is not None else str(uuid.uuid4()))
        camel_fail_fast = req_opts.pop("failFast", None)
        if fail_fast is not False:
            req_opts["fail_fast"] = fail_fast
        elif camel_fail_fast is not None:
            req_opts["fail_fast"] = camel_fail_fast
        is_fail_fast = req_opts.get("fail_fast") is True
        idem_headers = {"Idempotency-Key": idem_key}
        secrets = req_opts.get("secrets")
        masker: Optional[SecretMasker] = None
        if isinstance(secrets, dict) and secrets:
            masker = SecretMasker()
            masker.add_mapping(secrets)
        template = _host_template(req_opts)
        if template and self._cfg.direct != "never":
            probing = self._probe_task is not None and not self._probe_task.done()
            s = _live(self._host) if probing else await self._host_session()
            if s:
                try:
                    t0 = time.time()
                    url = _host_for(s, template, req_opts.get("arch"))
                    r = await self._host_call("POST", url, "/v1/sandboxes", _host_body(template, req_opts), headers=idem_headers)
                    return AsyncSandbox(self, _host_info(r, template, t0), host_url=url, masker=masker)
                except SandboxError as e:
                    if self._cfg.direct == "always" or e.status in (400, 401, 403):
                        raise self._mask_exc(e, masker) from None
            elif self._cfg.direct == "always":
                raise SandboxError(503, "host_unavailable", "no host answered for a direct create")
        secret_values = _extract_secret_rule_values(req_opts)
        try:
            raw_info = await self._json(
                "POST",
                "/v1/sandboxes",
                json_body=_camel(_relay_opts(req_opts)),
                headers=idem_headers,
                idempotent=True,
                retries=0 if is_fail_fast else None,
            )
            info = self._mask_info(SandboxInfo.from_json(raw_info), masker)
        except BaseException as exc:
            masked = self._mask_exc(exc, masker)
            if secret_values and isinstance(masked, Exception):
                raise _redact_error(masked, secret_values) from None
            raise masked from None
        if masker and not masker.empty:
            self._register_sandbox_secrets(info.id, masker)
        if self._carried:
            self._probe_later()
        return AsyncSandbox(self, info, masker=masker)

    async def connect(
        self,
        sandbox_id: str,
        *,
        ttl_seconds: Optional[int] = None,
        wait: bool = True,
        timeout_seconds: Optional[int] = None,
    ) -> "AsyncSandbox":
        """Attaches to a running or paused sandbox in one request, extending (never shortening) its lifetime."""
        with self._secrets_lock:
            masker = self._sandbox_secrets.get(sandbox_id)
        body: Dict[str, Any] = {"wait": wait}
        if ttl_seconds is not None:
            body["ttlSeconds"] = ttl_seconds
        if timeout_seconds is not None:
            body["timeoutSeconds"] = timeout_seconds
        info = self._mask_info(
            SandboxInfo.from_json(await self._json("POST", f"/v1/sandboxes/{sandbox_id}/connect", json_body=body, idempotent=True)),
            masker,
        )
        return AsyncSandbox(self, info, masker=masker)

    async def get(self, sandbox_id: str) -> "AsyncSandbox":
        with self._secrets_lock:
            masker = self._sandbox_secrets.get(sandbox_id)
        info = self._mask_info(SandboxInfo.from_json(await self._json("GET", f"/v1/sandboxes/{sandbox_id}")), masker)
        return AsyncSandbox(self, info, masker=masker)

    async def list(self, labels: Optional[Dict[str, str]] = None, status: Optional[str] = None) -> List[Dict[str, Any]]:
        params: Any = [("label", f"{k}:{v}") for k, v in (labels or {}).items()]
        if status:
            params.append(("status", status))
        try:
            res = await self._http.get(
                self._cfg.base_url + "/v1/sandboxes", params=params, headers={"authorization": f"Bearer {self._cfg.api_key}"}
            )
        except httpx.TransportError as e:
            raise self._mask_exc(e) from None
        _raise_for(res, self._mask_err_text)
        try:
            return res.json()["sandboxes"]
        except ValueError as e:
            raise self._mask_exc(e) from None

    async def run(
        self,
        cmd: Cmd,
        *,
        push: Optional[str] = None,
        to: str = WORKDIR,
        size: Optional[str] = None,
        image: Optional[str] = None,
        template: Optional[str] = None,
        snapshot: Optional[str] = None,
        env: Optional[Dict[str, str]] = None,
        secrets: Optional[Dict[str, str]] = None,
        labels: Optional[Dict[str, str]] = None,
        timeout: Optional[float] = None,
        warm: bool = False,
        keep_on_fail: Optional[int] = None,
        on_stdout: Optional[Callable[[str], None]] = None,
        on_stderr: Optional[Callable[[str], None]] = None,
    ) -> RunResult:
        """The asyncio twin of ``SandboxClient.run``."""
        t0 = time.monotonic()
        run_masker: Optional[SecretMasker] = None
        if secrets:
            run_masker = SecretMasker()
            run_masker.add_mapping(secrets)
        ttl = math.ceil(timeout) + 600 if timeout else None
        key = _run_key(push) if warm else None
        try:
            sb = await self._resume_warm(key, ttl) if key else None
            if sb is not None and secrets:
                sb._add_secrets(secrets)
            if sb is None:
                sb = await self.create(size=size, image=image, template=template, snapshot=snapshot, env=env,
                                       secrets=secrets, ttl_seconds=ttl,
                                       labels=({**(labels or {}), **({"run": key} if key else {})} or None))
        except BaseException as e:
            raise self._mask_exc(e, run_masker) from None
        start_ms = _ms_since(t0)
        sync_ms = run_ms = 0
        res: Optional[ExecResult] = None
        failure: Optional[BaseException] = None
        try:
            if push is not None:
                t = time.monotonic()
                await sb.push(push, to=to)
                sync_ms = _ms_since(t)
            t = time.monotonic()
            res = await sb.exec(cmd, cwd=to if push is not None else None,
                                timeout_ms=int(timeout * 1000) if timeout else None,
                                on_stdout=on_stdout or (lambda _: None), on_stderr=on_stderr)
            run_ms = _ms_since(t)
        except BaseException as e:  # noqa: BLE001 - cleanup below, then re-raise
            failure = self._mask_exc(self._mask_exc(e, sb._masker), run_masker)
        outcome = "deleted"
        try:
            if keep_on_fail and (failure is not None or (res and res.exit_code != 0)):
                await sb.set_timeout(keep_on_fail)
                outcome = "kept"
            elif warm:
                await sb.pause()
                outcome = "paused"
            else:
                await sb.delete()
        except Exception as cleanup_err:
            if failure is None:
                raise self._mask_exc(self._mask_exc(cleanup_err, sb._masker), run_masker) from None
        if failure is not None or res is None:
            raise (failure or SandboxError(502, "stream_ended", "the command ended without a result")) from None
        rr = _run_result(res, sb.info, outcome, start_ms, sync_ms, run_ms, _ms_since(t0))
        rr.summary = sb._masker.mask(rr.summary)
        return rr

    async def _resume_warm(self, key: str, ttl: Optional[int]) -> Optional["AsyncSandbox"]:
        paused = sorted(await self.list(labels={"run": key}, status="paused"), key=lambda s: s.get("createdAt", ""),
                        reverse=True)
        if not paused:
            return None
        try:
            with self._secrets_lock:
                masker = self._sandbox_secrets.get(paused[0]["id"])
            sb = AsyncSandbox(self, SandboxInfo.from_json(paused[0]), masker=masker)
            await sb.resume(ttl_seconds=ttl)
            return sb if sb.info.status == "running" else None
        except (SandboxError, httpx.HTTPError):
            return None

    async def list_snapshots(self) -> List[Dict[str, Any]]:
        return (await self._json("GET", "/v1/snapshots"))["snapshots"]

    async def get_snapshot(self, name: str) -> Dict[str, Any]:
        return await self._json("GET", f"/v1/snapshots/{name}")

    async def delete_snapshot(self, name: str) -> None:
        await self._json("DELETE", f"/v1/snapshots/{name}", idempotent=True)


class AsyncSandbox:
    def __init__(self, client: AsyncSandboxClient, info: SandboxInfo, host_url: Optional[str] = None,
                 masker: Optional[SecretMasker] = None) -> None:
        self._c = client
        self._masker = masker or SecretMasker()
        self.info = client._mask_info(info, self._masker)
        self._host_url = host_url
        self.path: SandboxPath = _path_of(host_url, self.info)
        self._dp = _DataPlane(client._cfg, self.info)
        self._edge_grant: Optional[_EdgeGrant] = None
        self._edge_disabled: bool = False
        self._edge_not_found_streak: int = 0
        self._edge_lock: Any = None
        self._edge_bg_task: Any = None
        self._apply_edge_info(self.info.edge_data_plane, reset_disabled=True)

    def _apply_edge_info(self, edge: Optional[Dict[str, Any]], *, reset_disabled: bool = False) -> None:
        if reset_disabled:
            self._edge_disabled = False
            self._edge_not_found_streak = 0
        grant = _parse_edge_grant(edge)
        if grant is not None:
            self._edge_grant = grant
            self._edge_not_found_streak = 0
            self._c._register_edge_token(self.id, grant.token)
            self._masker.add_credential(grant.token)
        elif reset_disabled and self.info.status != "running":
            self._edge_grant = None

    async def _renew_edge_grant(self, stale_token: Optional[str] = None) -> bool:
        import asyncio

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
                minted = await self._c._json("POST", f"/v1/sandboxes/{self.id}/token", json_body={}, idempotent=True)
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
                self.info.edge_data_plane = minted
                self._c._register_edge_token(self.id, grant.token)
                self._masker.add_credential(grant.token)
                return True
            self._edge_grant = None
            self._edge_disabled = True
            return False

    async def _active_edge(self) -> Optional[_EdgeGrant]:
        import asyncio

        if self.path == "host" or self._c._cfg.direct == "never":
            return None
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

    def _has_active_edge(self) -> bool:
        return (
            self.path != "host"
            and self._c._cfg.direct != "never"
            and not self._edge_disabled
            and self._edge_grant is not None
        )

    def _disable_edge(self) -> None:
        self._edge_grant = None
        self._edge_disabled = True

    def _note_edge_not_found(self) -> None:
        self._edge_not_found_streak += 1
        if self._edge_not_found_streak >= 2:
            self._edge_grant = None
            self._edge_disabled = True

    def _add_secrets(self, secrets: Optional[Dict[str, str]]) -> None:
        if not secrets:
            return
        self._masker.add_mapping(secrets)
        self._c._register_sandbox_secrets(self.id, self._masker)

    @property
    def id(self) -> str:
        return self.info.id

    async def __aenter__(self) -> "AsyncSandbox":
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.delete()

    async def _refresh_direct_host(self) -> Optional[str]:
        if self._host_url:
            return self._host_url
        info = self._set(await self._c._json("GET", f"/v1/sandboxes/{self.id}", idempotent=True))
        raw_path = info.raw.get("path")
        backend = info.raw.get("backend")
        if raw_path == "host-via-controller":
            self.path = "host-via-controller"
            return None
        if backend is not None and backend != "microvm":
            self.path = "relay"
            return None
        host_id = info.raw.get("host")
        if info.status == "running" and host_id:
            resolved = await self._c._resolve_host_url(host_id)
            if resolved:
                self._host_url = resolved
                return resolved
        raise SandboxError(
            503,
            "host_unavailable",
            f"sandbox {self.id} is {info.status}; wait for recovery to finish before calling the host directly"
            if info.status != "running"
            else f"recovered sandbox host {host_id} is not available in the direct host session"
            if host_id
            else "sandbox host URL is not available in the direct host session",
        )

    async def _require_host_url(self) -> str:
        host_url = await self._refresh_direct_host()
        if not host_url:
            raise SandboxError(503, "host_unavailable", f"sandbox {self.id} moved to {self.path} routing; retry the call")
        return host_url

    async def _call(self, method: str, path: str, **kw: Any) -> httpx.Response:
        try:
            if self.path == "host":
                host_url = await self._refresh_direct_host()
                if host_url is not None:
                    kw.pop("read_timeout", None)
                    kw.pop("budget_left", None)
                    return await self._c._host_request(method, f"{host_url}/v1/sandboxes/{self.id}{path}", **kw)
            edge = await self._active_edge()
            if edge is not None:
                edge_base = f"{edge.url}/v1/sandboxes/{self.id}"
                edge_http = self._c._edge_http(edge.url)
                can_replay = _can_replay_body(kw)
                idempotent = _is_idempotent_request(method, kw.get("idempotent")) and can_replay
                edge_kw = {**kw, "retries": 0}
                try:
                    res = await self._c._request(method, edge_base + path, token=edge.token, http=edge_http, **edge_kw)
                    self._edge_not_found_streak = 0
                    return res
                except SandboxError as e:
                    if _is_terminal_edge_auth_error(e):
                        raise
                    if e.status == 401:
                        await self._renew_edge_grant(stale_token=edge.token)
                        if not idempotent:
                            raise
                        next_edge = await self._active_edge()
                        if next_edge is not None:
                            return await self._c._request(
                                method,
                                f"{next_edge.url}/v1/sandboxes/{self.id}{path}",
                                token=next_edge.token,
                                http=self._c._edge_http(next_edge.url),
                                **kw,
                            )
                        return await self._c._request(method, self._dp.relay() + path, **kw)
                    if _is_edge_route_not_found(e):
                        self._note_edge_not_found()
                        if not can_replay:
                            raise
                        return await self._c._request(method, self._dp.relay() + path, **kw)
                    if 500 <= e.status <= 599:
                        self._disable_edge()
                        if can_replay and (idempotent or _is_pre_forward_edge_503(e)):
                            return await self._c._request(method, self._dp.relay() + path, **kw)
                        raise
                    raise
                except httpx.TransportError as e:
                    if isinstance(e, httpx.TimeoutException) and not isinstance(e, httpx.ConnectTimeout):
                        raise
                    self._disable_edge()
                    if can_replay and (idempotent or _is_connect_phase_error(e)):
                        return await self._c._request(method, self._dp.relay() + path, **kw)
                    raise
            base, token = self._dp.choose()
            if token:
                self._masker.add_credential(token)
            return await self._c._request(method, base + path, token=token, **kw)
        except BaseException as e:
            raise self._c._mask_exc(e, self._masker) from None

    async def _call_json(self, method: str, path: str, **kw: Any) -> Any:
        res = await self._call(method, path, **kw)
        if res.status_code == 204:
            return None
        try:
            return res.json()
        except ValueError as e:
            raise self._c._mask_exc(e, self._masker) from None

    def _via_controller(self) -> bool:
        if self.path == "host" or self._has_active_edge():
            return False
        return self._dp.choose()[0] == self._dp.relay()

    async def _events(self, *, body: Optional[Dict[str, Any]] = None, call_id: Optional[str] = None, pid: int = 0,
                      start_from: int = 0, follow: bool = True,
                      reconnect: Optional[bool] = None) -> AsyncIterator[ExecEvent]:
        """As Sandbox._events."""
        cfg = self._c._cfg
        reconnect = cfg.reconnect if reconnect is None else reconnect
        silence = cfg.stream_silence if self._via_controller() else None
        f = _Follow(pid, start_from, cfg.reattach_budget, masker=self._masker, err_mask=self._c._mask_err_text)
        while True:
            had_edge = self._has_active_edge()
            try:
                # Each try is one request: this loop owns the waits and the budget, so no try waits inside the
                # request layer, and a try under way is bounded by what is left of the budget.
                one: Dict[str, Any] = {"retries": 0, "budget_left": (f.deadline - _now()) if f.deadline else None}
                if f.pid:
                    res = await self._call("GET", f"/processes/{f.pid}/output", stream=True, read_timeout=silence,
                                     params={"from": f.seq or None, "follow": None if follow else 0}, **one)
                elif f.ask:
                    found = await self._find_call(call_id or "", one)
                    if found.get("pid"):
                        f.pid = found["pid"]
                    elif not found.get("call_once"):
                        raise f._mask_err(_interrupted(f.cut)) from None
                    f.ask = False
                    continue
                else:
                    res = await self._call("POST", "/exec", json_body=f.send_body(body, call_id), params={"stream": 1},
                                           stream=True, read_timeout=silence, **one)
                    f.sent()
                try:
                    _quiet_ok(res, cfg)
                    async for line in res.aiter_lines():
                        if not line.strip():
                            f.beat()
                            continue
                        for e in f.line(line):
                            yield e
                            if e.type == "exit":
                                return
                finally:
                    await res.aclose()
                if not follow and f.pid:
                    for e in f.flush():
                        yield e
                    return
                raise SandboxError(502, "stream_ended", "the command's stream ended without an exit code", retryable=True)
            except (SandboxError, httpx.TransportError) as err:
                if (
                    had_edge
                    and reconnect
                    and isinstance(err, SandboxError)
                    and err.code == "token_expired"
                    and (f.pid or call_id)
                ):
                    if err.status != 401:
                        await self._renew_edge_grant()
                    await _asleep(f.failed(SandboxError(502, "stream_cut", err.message, retryable=True), reconnect, call_id))
                    continue
                await _asleep(f.failed(err, reconnect, call_id))

    async def _find_call(self, call_id: str, one: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        try:
            r = await self._call_json("GET", "/processes", params={"callId": call_id}, idempotent=True, **(one or {}))
        except SandboxError as e:
            if e.status < 500:
                return {"call_once": False}
            raise
        found = [p for p in r.get("processes") or [] if p.get("callId") == call_id]
        return {"call_once": r.get("callOnce") is True, **({"pid": found[0]["pid"]} if found else {})}

    async def exec(self, cmd: Cmd, *, cwd: Optional[str] = None, env: Optional[Dict[str, str]] = None,
                   user: Optional[str] = None, timeout_ms: Optional[int] = None, stdin: Union[str, bytes, None] = None,
                   on_stdout: Optional[Callable[[str], None]] = None,
                   on_stderr: Optional[Callable[[str], None]] = None,
                   reconnect: Optional[bool] = None) -> ExecResult:
        """Runs a command; with ``on_stdout``/``on_stderr`` the output streams to the callbacks as it arrives. Through
        the controller it streams and re-attaches after a cut, as Sandbox.exec."""
        rc = self._c._cfg.reconnect if reconnect is None else reconnect
        via_edge = self._has_active_edge()
        via_ctrl = self._via_controller()
        streams = bool(on_stdout) or bool(on_stderr) or (via_ctrl and (self.path == "host-via-controller" or rc)) or (via_edge and rc)
        if not streams:
            r = _result(await self._call_json("POST", "/exec", json_body=_exec_body(cmd, cwd, env, user, timeout_ms, stdin)))
            if not self._masker.empty:
                r.stdout = self._masker.mask(r.stdout)
                r.stderr = self._masker.mask(r.stderr)
            return r
        c = _Collect(on_stdout, on_stderr)
        async for e in self.exec_stream(cmd, cwd=cwd, env=env, user=user, timeout_ms=timeout_ms, stdin=stdin,
                                        reconnect=rc):
            r = c.add(e)
            if r:
                return r
        raise SandboxError(502, "stream_ended", "the stream ended without an exit code")

    async def exec_stream(self, cmd: Cmd, **kw: Any) -> AsyncIterator[ExecEvent]:
        """As Sandbox.exec_stream."""
        rc = self._c._cfg.reconnect if kw.get("reconnect") is None else kw["reconnect"]
        call_id = _new_call_id() if rc else None
        body = _exec_body(cmd, kw.get("cwd"), kw.get("env"), kw.get("user"), kw.get("timeout_ms"), kw.get("stdin"),
                          callId=call_id)
        async for e in self._events(body=body, call_id=call_id, reconnect=rc):
            yield e

    async def spawn(self, cmd: Cmd, *, cwd: Optional[str] = None, tag: Optional[str] = None,
                    keep_stdin: Optional[bool] = None) -> "AsyncProcess":
        r = await self._call_json("POST", "/exec", json_body=_exec_body(cmd, cwd, None, None, None, None, background=True,
                                                                       tag=tag, keepStdin=keep_stdin))
        return AsyncProcess(self, r["pid"])

    async def read_file(self, path: str) -> bytes:
        return (await self._call("GET", "/files", params={"path": path}, idempotent=True)).content

    async def write_file(self, path: str, data: Union[str, bytes], mode: Optional[str] = None) -> Dict[str, Any]:
        content = data.encode() if isinstance(data, str) else data
        return await self._call_json("PUT", "/files", params={"path": path, "mode": mode}, content=content, idempotent=True)

    async def list_files(self, path: str, recursive: bool = False) -> List[Dict[str, Any]]:
        return (await self._call_json("GET", "/files/list", params={"path": path, "recursive": 1 if recursive else None}))["entries"]

    async def push(self, directory: str = ".", to: str = WORKDIR) -> Dict[str, Any]:
        """Copies a local folder into the sandbox (git-aware, as ``Sandbox.push``)."""
        data, n = _pack(directory)
        r = await self._call_json("PUT", "/files/archive", params={"path": to}, content=data,
                                  headers={"content-type": "application/gzip"}) or {}
        return {"path": r.get("path", to), "files": n, "bytes": len(data)}

    async def pull(self, path: str, directory: str = ".") -> Dict[str, Any]:
        """Copies a folder out of the sandbox into a local folder, refusing entries that would land outside it."""
        data = (await self._call("GET", "/files/archive", params={"path": path})).content
        return {"dir": os.path.abspath(directory), "files": _unpack(data, directory), "bytes": len(data)}

    async def preview(self, port: int, ttl_seconds: int = 3600) -> str:
        return (await self._c._json("POST", f"/v1/sandboxes/{self.id}/preview-urls",
                                    json_body={"port": port, "ttlSeconds": ttl_seconds}))["url"]

    preview_url = preview

    async def snapshot(self, name: str) -> Dict[str, Any]:
        _not_on_host(self.path, "snapshot")
        # Through the controller only for a host sandbox its answer says it carries (path), never by backend alone.
        if self.path == "host-via-controller" and self.info.raw.get("path") != "host-via-controller":
            _not_on_host(self.path, "snapshot", True)
        return await self._c._json("POST", f"/v1/sandboxes/{self.id}/snapshot", json_body={"name": name})

    async def _on_host(self, method: str, path: str, body: Any = None, headers: Optional[Dict[str, str]] = None,
                       idempotent: Optional[bool] = None) -> Any:
        return await self._c._host_call(method, await self._require_host_url(), f"/v1/sandboxes/{self.id}{path}", body,
                                        headers=headers, idempotent=idempotent)

    async def set_timeout(self, ttl_seconds: int) -> SandboxInfo:
        if self.path == "host":
            r = await self._on_host("POST", "/timeout", {"ttlSeconds": ttl_seconds})
            self.info.expires_at = r.get("expiresAt", "")
            return self.info
        return self._set(await self._c._json("POST", f"/v1/sandboxes/{self.id}/timeout", json_body={"ttlSeconds": ttl_seconds}), reset_edge=False)

    async def logs(self) -> List[Dict[str, Any]]:
        events = (await self._c._json("GET", f"/v1/sandboxes/{self.id}/logs"))["events"]
        return [
            {**e, "message": self._c._mask_err_text(self._masker.mask(e["message"]))}
            if isinstance(e.get("message"), str) else e
            for e in events
        ]

    def _set(self, d: Dict[str, Any], *, reset_edge: bool = True) -> SandboxInfo:
        prev_edge = self.info.edge_data_plane
        self.info = self._c._mask_info(SandboxInfo.from_json(d), self._masker)
        if self.info.edge_data_plane is None and not reset_edge and prev_edge is not None:
            self.info.edge_data_plane = prev_edge
        self._dp = _DataPlane(self._c._cfg, self.info)
        if self.info.status in ("paused", "pausing", "deleted", "ended", "failed", "stopping"):
            self._edge_grant = None
        else:
            self._apply_edge_info(self.info.edge_data_plane, reset_disabled=reset_edge)
        return self.info

    async def pause(self) -> SandboxInfo:
        if self.path == "host":
            await self._on_host("POST", "/pause")
            self.info.status = "paused"
            self._edge_grant = None
            return self.info
        return self._set(await self._c._json("POST", f"/v1/sandboxes/{self.id}/pause", json_body={}))

    async def resume(self, ttl_seconds: Optional[int] = None, idempotency_key: Optional[str] = None) -> SandboxInfo:
        idem_key = idempotency_key if idempotency_key is not None else str(uuid.uuid4())
        idem_headers = {"Idempotency-Key": idem_key}
        if self.path == "host":
            await self._on_host("POST", "/resume", headers=idem_headers)
            self.info.status = "running"
            return self.info
        return self._set(await self._c._json("POST", f"/v1/sandboxes/{self.id}/resume",
                                             json_body=_camel({"ttl_seconds": ttl_seconds}),
                                             headers=idem_headers, idempotent=True))

    async def recover(
        self,
        *,
        ttl_seconds: Optional[int] = None,
        wait: Optional[bool] = None,
        timeout_seconds: Optional[int] = None,
        target_host: Optional[str] = None,
    ) -> SandboxInfo:
        """Recovers an interrupted (or host-lost) sandbox onto a healthy host from its newest checkpoint."""
        body = _camel({
            "ttl_seconds": ttl_seconds,
            "wait": wait,
            "timeout_seconds": timeout_seconds,
            "target_host": target_host,
        })
        info = self._set(
            await self._c._json("POST", f"/v1/sandboxes/{self.id}/recover", json_body=body, idempotent=True)
        )
        if self.path == "host":
            self._host_url = None
            raw_path = info.raw.get("path")
            backend = info.raw.get("backend")
            if raw_path == "host-via-controller":
                self.path = "host-via-controller"
            elif backend is not None and backend != "microvm":
                self.path = "relay"
            else:
                self.path = "host"
                if info.status == "running" and info.raw.get("host"):
                    self._host_url = await self._c._resolve_host_url(info.raw.get("host"))
        return info

    async def fork(
        self,
        copy_secrets: bool = False,
        *,
        labels: Optional[Dict[str, str]] = None,
        ttl_seconds: Optional[int] = None,
        idle_seconds: Optional[int] = None,
        env: Optional[Dict[str, str]] = None,
        idempotency_key: Optional[str] = None,
    ) -> "AsyncSandbox":
        """A new sandbox from this one's current filesystem and memory, without secrets unless ``copy_secrets`` is true."""
        if self.path == "host":
            t0 = time.time()
            body = _camel({
                "ttl_seconds": ttl_seconds if ttl_seconds is not None else DEFAULT_TTL_SECONDS,
                "idle_seconds": idle_seconds,
                "env": env,
                "copy_secrets": copy_secrets or None,
            })
            r = await self._on_host("POST", "/fork", body, idempotent=False)
            template = r.get("template") or self.info.image.removeprefix("template:")
            info = _host_info(r, template, t0, forked_from=r.get("forkedFrom") or self.id)
            return AsyncSandbox(self._c, info, host_url=self._host_url)
        idem_key = idempotency_key if idempotency_key is not None else str(uuid.uuid4())
        body = _camel({
            "labels": labels,
            "ttl_seconds": ttl_seconds,
            "idle_seconds": idle_seconds,
            "env": env,
            "copy_secrets": copy_secrets or None,
        })
        child_masker = self._masker.clone() if (copy_secrets and not self._masker.empty) else None
        info = self._c._mask_info(SandboxInfo.from_json(await self._c._json(
            "POST", f"/v1/sandboxes/{self.id}/fork", json_body=body,
            headers={"Idempotency-Key": idem_key}, idempotent=True,
        )), child_masker)
        info.size = _fork_size(info.raw, self.info.size)
        if child_masker:
            self._c._register_sandbox_secrets(info.id, child_masker)
        return AsyncSandbox(self._c, info, masker=child_masker)

    async def set_secret_rule(
        self,
        name: str,
        *,
        value: str,
        hosts: List[str],
        placeholder: Optional[str] = None,
        header: Optional[str] = None,
        prefix: Optional[str] = None,
        kind: Optional[Literal["header", "ai-provider"]] = None,
        provider: Optional[str] = None,
    ) -> SecretRule:
        """Creates or updates a write-only egress-proxy secret rule and pushes it live to the host."""
        _validate_secret_rule_name(name)
        body = _secret_rule_body(value, hosts, placeholder=placeholder, header=header, prefix=prefix, kind=kind, provider=provider)
        try:
            d = await self._c._json("PUT", f"/v1/sandboxes/{self.id}/secret-rules/{_url_quote(name, safe='')}", json_body=body, idempotent=True)
        except BaseException as exc:
            masked = self._c._mask_exc(exc, self._masker)
            if isinstance(masked, Exception):
                raise _redact_error(masked, [value] if isinstance(value, str) else []) from None
            raise masked from None
        return SecretRule.from_json(d)

    async def list_secret_rules(self) -> List[SecretRule]:
        """Lists metadata for all egress-proxy secret rules on this sandbox (never returns secret values)."""
        d = await self._c._json("GET", f"/v1/sandboxes/{self.id}/secret-rules", idempotent=True)
        return [SecretRule.from_json(r) for r in (d.get("rules") or [])]

    async def delete_secret_rule(self, name: str) -> None:
        """Deletes an egress-proxy secret rule and pushes the removal live to the host."""
        _validate_secret_rule_name(name)
        await self._c._json("DELETE", f"/v1/sandboxes/{self.id}/secret-rules/{_url_quote(name, safe='')}", idempotent=True)

    async def set_ai_access(self, enabled: bool) -> AiAccessState:
        """Enables or disables AI-provider requests through the host egress proxy live."""
        d = await self._c._json("PATCH", f"/v1/sandboxes/{self.id}/ai-access", json_body={"enabled": bool(enabled)}, idempotent=True)
        return AiAccessState.from_json(d)

    async def ai_usage(self) -> AiUsageReport:
        """Returns per-sandbox AI-provider token usage recorded by the host egress proxy."""
        d = await self._c._json("GET", f"/v1/sandboxes/{self.id}/ai-usage", idempotent=True)
        return AiUsageReport.from_json(d)

    async def delete(self) -> None:
        try:
            if self.path == "host":
                await self._on_host("DELETE", "")
                self.info.status = "deleted"
            else:
                d = await self._c._json("DELETE", f"/v1/sandboxes/{self.id}", idempotent=True)
                if d is not None:
                    self._set(d)
                else:
                    self.info.status = "deleted"
            self._edge_grant = None
            self._edge_disabled = False
            self._c._forget_sandbox(self.id)
        except BaseException as e:
            raise self._c._mask_exc(e, self._masker) from None


class AsyncProcess:
    def __init__(self, sandbox: AsyncSandbox, pid: int) -> None:
        self._s = sandbox
        self.pid = pid

    async def output(self, follow: bool = True, from_offset: int = 0,
                     reconnect: Optional[bool] = None) -> AsyncIterator[ExecEvent]:
        """As Process.output: re-attaches from the last offset received after a cut."""
        async for e in self._s._events(pid=self.pid, start_from=from_offset, follow=follow, reconnect=reconnect):
            yield e

    async def wait(self) -> ExecResult:
        c = _Collect(None, None)
        c.pid = self.pid
        async for e in self.output():
            r = c.add(e)
            if r:
                return r
        raise SandboxError(502, "stream_ended", "output ended without an exit code")

    async def kill(self, signal: str = "SIGKILL") -> None:
        await self._s._call("DELETE", f"/processes/{self.pid}", params={"signal": signal})
