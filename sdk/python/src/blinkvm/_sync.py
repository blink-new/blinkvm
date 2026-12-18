"""The blocking ``Sandbox`` API: the same objects as ``AsyncSandbox``, each call run on one private event loop thread.

    from blinkvm import Sandbox
    with Sandbox.create() as sbx:
        print(sbx.commands.run("node -v").stdout)
"""

from __future__ import annotations

import asyncio
import inspect
import threading
from typing import Any, Iterator, Optional

from . import _sandbox as A
from ._client import SandboxError
from ._errors import public_error

_loop: Optional[asyncio.AbstractEventLoop] = None
_lock = threading.Lock()


def _get_loop() -> asyncio.AbstractEventLoop:
    global _loop
    with _lock:
        if _loop is None or _loop.is_closed():
            loop = asyncio.new_event_loop()
            t = threading.Thread(target=loop.run_forever, name="blinkvm-sync", daemon=True)
            t.start()
            _loop = loop
        return _loop


def _run(coro: Any) -> Any:
    if threading.current_thread().name == "blinkvm-sync":
        coro.close()
        raise RuntimeError("a blocking blinkvm call from inside the SDK's event loop; use AsyncSandbox in async code")
    try:
        return asyncio.run_coroutine_threadsafe(coro, _get_loop()).result()
    except SandboxError as e:
        # Raised here, in the caller's thread, without the event loop's and concurrent.futures' frames: the traceback is
        # the caller's line and the one-line error, whose message carries the fix.
        raise public_error(e)  # noqa: B904 - the cause is dropped on purpose


#: Async classes and the blocking wrapper each is shown as.
_WRAP: dict = {}


def _wrap(v: Any) -> Any:
    if isinstance(v, list):
        return [_wrap(x) for x in v]
    w = _WRAP.get(type(v))
    if w is not None:
        return w(v)
    if inspect.isasyncgen(v) or hasattr(v, "__anext__"):
        return _iter_sync(v)
    return v


def _iter_sync(agen: Any) -> Iterator[Any]:
    it = agen.__aiter__() if hasattr(agen, "__aiter__") else agen
    while True:
        try:
            yield _wrap(_run(it.__anext__()))
        except StopAsyncIteration:
            return


class _Proxy:
    """Blocking view of an async object: coroutine methods block; results are wrapped too."""

    __slots__ = ("_a",)

    def __init__(self, a: Any) -> None:
        object.__setattr__(self, "_a", a)

    def __getattr__(self, name: str) -> Any:
        v = getattr(self._a, name)
        if inspect.iscoroutinefunction(v) or (callable(v) and inspect.iscoroutinefunction(getattr(v, "__func__", None))):
            def call(*args: Any, **kw: Any) -> Any:
                return _wrap(_run(v(*args, **kw)))
            call.__name__ = name
            call.__doc__ = v.__doc__
            return call
        if callable(v) and not isinstance(v, type):
            def plain(*args: Any, **kw: Any) -> Any:
                return _wrap(v(*args, **kw))
            plain.__name__ = name
            plain.__doc__ = v.__doc__
            return plain
        return _wrap(v)

    def __setattr__(self, name: str, value: Any) -> None:
        setattr(self._a, name, value)

    def __iter__(self) -> Iterator[Any]:
        return _iter_sync(self._a)

    def __repr__(self) -> str:
        return f"<{type(self).__name__} {self._a!r}>"


class Filesystem(_Proxy):
    """Files: read, write, list, watch."""


class Commands(_Proxy):
    """Commands: run, run in the background, stream, stdin, kill."""


class Pty(_Proxy):
    """Interactive terminals."""


class Ports(_Proxy):
    """Ports: ``host``, ``preview_url``, ``token``, ``fetch``."""


class CommandHandle(_Proxy):
    """A command running in the background: ``wait()``, ``kill()``, iterate for its output."""


class PtyHandle(_Proxy):
    """An open terminal: iterate for its output, ``send_stdin``, ``resize``, ``kill``."""


class WatchHandle(_Proxy):
    """A folder watch: ``get_new_events()``, ``stop()``."""


class SandboxPaginator(_Proxy):
    """``has_next``, ``next_items()``, or iterate."""

    def __iter__(self) -> Iterator[Any]:
        while self._a.has_next:
            yield from _run(self._a.next_items())


class SnapshotPaginator(SandboxPaginator):
    pass


class Sandbox(_Proxy):
    """A BlinkVM sandbox. ``Sandbox.create()``, then ``sbx.commands``, ``sbx.files`` and ``sbx.pty``."""

    @property
    def sandbox_id(self) -> str:
        return self._a.sandbox_id

    @property
    def sandbox_domain(self) -> str:
        return self._a.sandbox_domain

    @property
    def start_hook(self) -> Optional[str]:
        return self._a.start_hook

    @property
    def start_hook_output(self) -> Optional[str]:
        return self._a.start_hook_output

    @property
    def start_hook_output_omitted(self) -> bool:
        return self._a.start_hook_output_omitted

    @property
    def files(self) -> Filesystem:
        return Filesystem(self._a.files)

    @property
    def commands(self) -> Commands:
        return Commands(self._a.commands)

    @property
    def pty(self) -> Pty:
        return Pty(self._a.pty)

    @property
    def ports(self) -> Ports:
        return Ports(self._a.ports)

    @classmethod
    def create(cls, template: Optional[str] = None, **kw: Any) -> "Sandbox":
        """Creates a sandbox and waits until it runs. Same options as AsyncSandbox.create."""
        return cls(_run(A.AsyncSandbox.create(template, **kw)))

    @staticmethod
    def list(**kw: Any) -> SandboxPaginator:  # type: ignore[override]
        return SandboxPaginator(A.AsyncSandbox.list(**kw))

    @staticmethod
    def delete_snapshot(snapshot_id: str, **kw: Any) -> bool:
        return _run(A.AsyncSandbox.delete_snapshot(snapshot_id, **kw))

    def __enter__(self) -> "Sandbox":
        return self

    def __exit__(self, *exc: Any) -> None:
        _run(self._a.kill())


def _sync_forks(cls: Any, r: Any) -> Any:
    """Runs `r`; an error that carries a cut-short fork run's ``forks`` carries them as blocking sandboxes."""
    try:
        return _run(r) if inspect.isawaitable(r) else r
    except BaseException as e:
        made = getattr(e, "forks", None)
        if isinstance(made, list):
            e.forks = [cls(x) if isinstance(x, A.AsyncSandbox) else x for x in made]  # type: ignore[attr-defined]
        raise


class _SyncDual:
    """Static on the class (with an id), bound on an instance; both blocking."""

    def __init__(self, name: str) -> None:
        self.name = name

    def __get__(self, obj: Any, owner: Any) -> Any:
        if obj is None:
            fn = getattr(A.AsyncSandbox, self.name)

            def static(*args: Any, **kw: Any) -> Any:
                r = fn(*args, **kw)
                r = _sync_forks(owner, r)
                if isinstance(r, A.AsyncSandbox):
                    return owner(r)
                if isinstance(r, list):
                    return [owner(x) if isinstance(x, A.AsyncSandbox) else x for x in r]
                return _wrap(r)
            static.__name__ = self.name
            static.__doc__ = fn.__doc__
            return static
        bound = getattr(obj._a, self.name)

        def inst(*args: Any, **kw: Any) -> Any:
            r = bound(*args, **kw)
            r = _sync_forks(type(obj), r)
            if isinstance(r, A.AsyncSandbox):
                return type(obj)(r)
            if isinstance(r, list):
                return [type(obj)(x) if isinstance(x, A.AsyncSandbox) else x for x in r]
            return _wrap(r)
        inst.__name__ = self.name
        return inst


for _n in ("kill", "get_info", "set_timeout", "pause", "beta_pause", "create_snapshot", "list_snapshots", "connect",
           "resume", "get_metrics", "fork", "update_network"):
    setattr(Sandbox, _n, _SyncDual(_n))


class Secret:
    """The team's write-only secrets (blocking)."""

    @staticmethod
    def create(name: str, value: str, **kw: Any) -> A.SecretInfo:
        return _run(A.AsyncSecret.create(name, value, **kw))

    @staticmethod
    def update(name: str, value: str, **kw: Any) -> A.SecretInfo:
        return _run(A.AsyncSecret.update(name, value, **kw))

    @staticmethod
    def list(**kw: Any) -> list:  # type: ignore[type-arg]
        return _run(A.AsyncSecret.list(**kw))

    @staticmethod
    def exists(name: str, **kw: Any) -> bool:
        return _run(A.AsyncSecret.exists(name, **kw))

    @staticmethod
    def get_info(name: str, **kw: Any) -> A.SecretInfo:
        return _run(A.AsyncSecret.get_info(name, **kw))

    @staticmethod
    def delete(name: str, **kw: Any) -> bool:
        return _run(A.AsyncSecret.delete(name, **kw))


_WRAP.update({
    A.AsyncSandbox: Sandbox,
    A.AsyncFilesystem: Filesystem,
    A.AsyncCommands: Commands,
    A.AsyncPty: Pty,
    A.AsyncPorts: Ports,
    A.AsyncCommandInput: CommandHandle,
    A.AsyncCommandHandle: CommandHandle,
    A.AsyncPtyHandle: PtyHandle,
    A.AsyncWatchHandle: WatchHandle,
    A.AsyncSandboxPaginator: SandboxPaginator,
    A.AsyncSnapshotPaginator: SnapshotPaginator,
})
