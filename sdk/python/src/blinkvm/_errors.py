"""Exceptions of the ``Sandbox`` API. Every one is a ``SandboxError`` (status, code, fix, retryable) too."""

import contextvars
import functools
import inspect
import re
from typing import Any, Callable, Optional

from ._client import SandboxError


class SandboxException(SandboxError):
    """The base of the ``Sandbox`` API's exceptions."""

    def __init__(self, message: str, status: int = 0, code: str = "error", fix: Optional[str] = None,
                 retryable: Optional[bool] = None, retry_after: Optional[float] = None) -> None:
        super().__init__(status, code, message, fix=fix, retryable=retryable, retry_after=retry_after)


class TimeoutException(SandboxException):
    """A request or a command ran out of time."""


class SandboxNotRunningException(TimeoutException):
    """The sandbox is paused, so a call that needs it running was refused (HTTP 409). Resume it with ``connect()`` or
    ``resume()``, or create it with automatic resume; as on E2B, a call alone never resumes it."""


class InvalidArgumentException(SandboxException):
    """An argument was refused (HTTP 400/422)."""


class NotEnoughSpaceException(SandboxException):
    """The sandbox's disk is full (HTTP 507)."""


class NotFoundException(SandboxException):
    """Something named does not exist (HTTP 404)."""


class FileNotFoundException(NotFoundException):
    """A file or folder in the sandbox does not exist."""


class SandboxNotFoundException(NotFoundException):
    """The sandbox does not exist, or no longer does."""


class FileCallSandboxNotFoundException(SandboxNotFoundException, FileNotFoundException):
    """A file call on a deleted sandbox (since SDK 1.0.5): a SandboxNotFoundException that ``except
    FileNotFoundException`` still catches, as SDK 1.0.4 and before raised FileNotFoundException there."""


class AuthenticationException(SandboxException):
    """The API key is missing, wrong, expired or lacks a scope (HTTP 401/403)."""


class RateLimitException(SandboxException):
    """Too many requests, or the team's limits (HTTP 429)."""


class ConcurrencyLimitException(RateLimitException):
    """The team runs as many sandboxes at once as its limit allows (HTTP 429, code ``quota_sandboxes``). Only
    running, starting and resuming sandboxes count; paused ones never do. ``fix`` names where concurrency packs raise
    the limit; pausing or deleting a running sandbox frees a slot at once."""


class PaymentRequiredException(SandboxException):
    """The team cannot start sandboxes until it adds a card or credit (HTTP 402, such as ``payment_method_required``).
    The message starts with ``fix``, which names the billing page, so the last line of a traceback says what to do."""

    def __init__(self, message: str, status: int = 402, code: str = "payment_required", fix: Optional[str] = None,
                 retryable: Optional[bool] = None, retry_after: Optional[float] = None) -> None:
        super().__init__(message, status, code, fix=fix, retryable=retryable, retry_after=retry_after)
        if fix:
            self.args = (f"{fix} ({status} {code}: {message})",)


class TemplateException(SandboxException):
    """A template could not be found or used."""


class BuildException(SandboxException):
    """A template build failed."""


class FileUploadException(BuildException):
    """Uploading a template's files failed."""


#: The command that prints a trial's claim link (the CLI that ``pip install blinkvm`` puts on the PATH).
TRIAL_CLAIM_COMMAND = "blinkvm claim"


def is_trial_code(code: object) -> bool:
    """True for a free trial's refusal codes: ``trial_*`` (one trial) and ``trials_*`` (new trials, such as
    ``trials_paused``)."""
    c = str(code or "")
    return c.startswith("trial_") or c.startswith("trials_")


class TrialError(SandboxException):
    """A free trial's key was refused: its sandbox-minutes are used up (402 ``trial_compute_exhausted``), it ended
    (410 ``trial_expired``), it was claimed (409 ``trial_claimed``), it asked for something trials do not run (403
    ``trial_feature_unavailable``), trials are full (503 ``trial_capacity``), or no new trial can start
    (``trials_paused``, ``trials_daily_limit``). ``fix`` says what to do; ``claim_command`` (``blinkvm claim``) prints
    the link that keeps the team and lifts the limits."""

    claim_command = TRIAL_CLAIM_COMMAND


#: The same class under the name the other exceptions here follow.
TrialException = TrialError


class CommandExitException(SandboxException):
    """A command exited with a code other than 0; it carries the command's whole output."""

    def __init__(self, stdout: str, stderr: str, exit_code: int, error: Optional[str] = None) -> None:
        super().__init__(error or f"command exited with code {exit_code}", 0, "command_failed", retryable=False)
        self.stdout = stdout
        self.stderr = stderr
        self.exit_code = exit_code
        self.error = error


_SANDBOX_GONE = re.compile(r"^(?:sandbox(?: \S+)? not found\b|no such sandbox\b)", re.I)


def _sandbox_gone(code: Optional[str], msg: str) -> bool:
    """A 404 that names the sandbox itself as gone, not a file or a process in it."""
    return code in ("sandbox_gone", "sandbox_ended") or bool(_SANDBOX_GONE.match(msg))


def map_error(err: BaseException, subject: str = "other") -> BaseException:
    """The same error as the class that names it, or ``err`` itself."""
    if isinstance(err, SandboxException) or not isinstance(err, SandboxError):
        return err
    s = err.status
    kw: Any = dict(fix=getattr(err, "fix", None), retryable=getattr(err, "retryable", None),
                   retry_after=getattr(err, "retry_after", None))
    msg = str(err.args[0]) if err.args else str(err)
    if getattr(err, "message", None):
        msg = err.message  # type: ignore[attr-defined]
    cls: Any
    if is_trial_code(getattr(err, "code", "")):
        # A trial key's refusal, whatever its status (402 trial_compute_exhausted among them).
        cls = TrialError
    elif s == 402:
        cls = PaymentRequiredException
    elif s == 404:
        cls = {"file": FileNotFoundException, "sandbox": SandboxNotFoundException,
               "template": TemplateException}.get(subject, NotFoundException)
        # A file call on a deleted sandbox names the sandbox, as a command call does.
        if subject == "file" and _sandbox_gone(err.code, msg):
            cls = FileCallSandboxNotFoundException
    elif s in (401, 403):
        cls = AuthenticationException
    elif s == 429:
        cls = ConcurrencyLimitException if getattr(err, "code", None) == "quota_sandboxes" else RateLimitException
    elif s in (408, 504) or err.code in ("timeout", "request_timeout"):
        cls = TimeoutException
    elif s == 409 and re.search(r"\bsandbox(?: \S+)? is paused\b", msg, re.I):
        cls = SandboxNotRunningException
    elif s in (400, 422):
        cls = InvalidArgumentException
    elif s == 507:
        cls = NotEnoughSpaceException
    else:
        return err
    code = err.code
    # The sandbox itself is gone (deleted, or never existed): its own code, apart from a lost process's 404.
    if cls is FileCallSandboxNotFoundException or (cls is SandboxNotFoundException
                                           and not re.search(r"process|pid|session|terminal", msg, re.I)):
        code = "sandbox_gone"
    out = cls(msg, s, code, **kw)
    out.__cause__ = err
    return out



#: How many public SDK calls deep the running code is: the outermost one alone trims an error for the caller.
_API_DEPTH: "contextvars.ContextVar[int]" = contextvars.ContextVar("blinkvm_api_depth", default=0)


def public_error(err: SandboxError) -> SandboxError:
    """``err`` as the caller sees it: without the SDK's internal frames (the raise adds back the caller's line) and
    without the unmapped copy of the same API error as its cause, so a traceback is the caller's line and one error."""
    err.__traceback__ = None
    if isinstance(err.__cause__, SandboxError):
        err.__cause__ = None
    err.__suppress_context__ = True
    return err


def api_entry(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Wraps a public coroutine method: an API error leaving the outermost public call is raised from here, trimmed by
    ``public_error``. Calls the SDK makes inside it keep their errors whole (it reads their causes)."""

    @functools.wraps(fn)
    async def call(*args: Any, **kw: Any) -> Any:
        token = _API_DEPTH.set(_API_DEPTH.get() + 1)
        try:
            return await fn(*args, **kw)
        except SandboxError as e:
            if _API_DEPTH.get() == 1:
                raise public_error(e)  # noqa: B904 - the cause is dropped on purpose
            raise
        finally:
            _API_DEPTH.reset(token)

    return call


def api_entries(cls: Any) -> Any:
    """Applies ``api_entry`` to every public coroutine method of ``cls`` (static and class methods too)."""
    for name, v in list(vars(cls).items()):
        if name.startswith("_"):
            continue
        if isinstance(v, (staticmethod, classmethod)) and inspect.iscoroutinefunction(v.__func__):
            setattr(cls, name, type(v)(api_entry(v.__func__)))
        elif inspect.iscoroutinefunction(v):
            setattr(cls, name, api_entry(v))
    return cls
