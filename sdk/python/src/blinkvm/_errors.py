"""Exceptions of the ``Sandbox`` API. Every one is a ``SandboxError`` (status, code, fix, retryable) too."""

import re
from typing import Any, Optional

from ._client import SandboxError


class SandboxException(SandboxError):
    """The base of the ``Sandbox`` API's exceptions."""

    def __init__(self, message: str, status: int = 0, code: str = "error", fix: Optional[str] = None,
                 retryable: Optional[bool] = None, retry_after: Optional[float] = None) -> None:
        super().__init__(status, code, message, fix=fix, retryable=retryable, retry_after=retry_after)


class TimeoutException(SandboxException):
    """A request or a command ran out of time."""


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


class AuthenticationException(SandboxException):
    """The API key is missing, wrong, expired or lacks a scope (HTTP 401/403)."""


class RateLimitException(SandboxException):
    """Too many requests, or the team's limits (HTTP 429)."""


class ConcurrencyLimitException(RateLimitException):
    """The team runs as many sandboxes at once as its limit allows (HTTP 429, code ``quota_sandboxes``). Only
    running, starting and resuming sandboxes count; paused ones never do. ``fix`` names where concurrency packs raise
    the limit; pausing or deleting a running sandbox frees a slot at once."""


class TemplateException(SandboxException):
    """A template could not be found or used."""


class BuildException(SandboxException):
    """A template build failed."""


class FileUploadException(BuildException):
    """Uploading a template's files failed."""


class CommandExitException(SandboxException):
    """A command exited with a code other than 0; it carries the command's whole output."""

    def __init__(self, stdout: str, stderr: str, exit_code: int, error: Optional[str] = None) -> None:
        super().__init__(error or f"command exited with code {exit_code}", 0, "command_failed", retryable=False)
        self.stdout = stdout
        self.stderr = stderr
        self.exit_code = exit_code
        self.error = error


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
    if s == 404:
        cls = {"file": FileNotFoundException, "sandbox": SandboxNotFoundException,
               "template": TemplateException}.get(subject, NotFoundException)
    elif s in (401, 403):
        cls = AuthenticationException
    elif s == 429:
        cls = ConcurrencyLimitException if getattr(err, "code", None) == "quota_sandboxes" else RateLimitException
    elif s in (408, 504) or err.code in ("timeout", "request_timeout"):
        cls = TimeoutException
    elif s in (400, 422):
        cls = InvalidArgumentException
    elif s == 507:
        cls = NotEnoughSpaceException
    else:
        return err
    code = err.code
    # The sandbox itself is gone (deleted, or never existed): its own code, apart from a lost process's 404.
    if cls is SandboxNotFoundException and not re.search(r"process|pid|session|terminal", msg, re.I):
        code = "sandbox_gone"
    out = cls(msg, s, code, **kw)
    out.__cause__ = err
    return out

