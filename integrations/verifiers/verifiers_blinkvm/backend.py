"""A verifiers runtime backend that runs each rollout's sandbox in a BlinkVM Linux microVM.

[env.agent.runtime]
type = "custom"
import_path = "verifiers_blinkvm.BlinkVMBackend"
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import ipaddress
import logging
import posixpath
import re
import shlex
import signal
import time
import uuid
from collections.abc import AsyncIterator
from typing import Any, ClassVar, Literal

from blinkvm import (
    AsyncSandbox,
    AsyncTemplate,
    AuthenticationException,
    CommandExitException,
    InvalidArgumentException,
    NotFoundException,
    RateLimitException,
    Sandbox,
    SandboxException,
    Template,
)
from pydantic import Field, field_validator
from verifiers.v1.configs.runtime import CustomRuntimeConfig, NetworkPolicyConfig
from verifiers.v1.errors import SandboxError
from verifiers.v1.runtimes import CustomRuntimeInfo, Runtime, RuntimeBackend, RuntimeProcess
from verifiers.v1.runtimes.base import ProgramResult

logger = logging.getLogger(__name__)

TEMPLATE_PREFIX = "vf-"
CREATE_WAIT = 15 * 60
"""Seconds a rollout waits for room to create its sandbox when the team is at its concurrency limit."""
INLINE_ARGV_BYTES = 48 * 1024
"""Commands larger than this run from a script file: the exec request has a size limit."""
ALL_TRAFFIC = "0.0.0.0/0"

# `exec` keeps the process's pid the one the handle signals; a missing program exits 127 from the shell rather
# than failing the API call.
_EXEC = 'exec "$@"'
# `run` waits for the program, so one a signal ends reports 128 + the signal's number.
_RUN = '"$@" < /dev/null; exit $?'

_template_locks: dict[str, asyncio.Lock] = {}


class BlinkVMConfig(CustomRuntimeConfig, NetworkPolicyConfig):
    """Settings for `verifiers_blinkvm.BlinkVMBackend`; the API key comes from `BLINK_SANDBOX_API_KEY`."""

    type: Literal["custom"] = "custom"
    import_path: str = "verifiers_blinkvm.BlinkVMBackend"
    image: str | None = None
    """Image to run, such as `python:3.11-slim`, built into a BlinkVM template on first use and reused after.
    None runs BlinkVM's default image (Debian 12, Python 3, Node.js 22)."""
    template: str | None = None
    """A BlinkVM template to start from instead of `image`, such as one built with `blinkvm.Template`."""
    workdir: str | None = None
    """Working directory; None uses the task's workdir, or /app."""
    cpu: float | None = None
    """vCPUs; None uses the default sandbox size."""
    memory: float | None = None
    """Memory in GB; None uses the default sandbox size."""
    size: str | None = None
    """A BlinkVM size name (such as `blink-4vcpu`), in place of `cpu` and `memory`."""
    lifetime: float = Field(default=3600, gt=0, le=86400)
    """Seconds the sandbox lives at most; teardown deletes it sooner."""
    metadata: dict[str, str] = Field(default_factory=dict)
    """Metadata on the sandbox, for listing and cleanup."""

    @field_validator("block")
    @classmethod
    def _block_takes_addresses(cls, block: list[str]) -> list[str]:
        names = [rule for rule in block if rule != "*" and not _is_cidr(rule)]
        if names:
            raise ValueError(
                f"BlinkVM blocks IP addresses and CIDR blocks, not host names ({', '.join(names)}); "
                "list the hosts the sandbox may reach in `allow` instead"
            )
        return block


class BlinkVMRuntimeInfo(CustomRuntimeInfo):
    template: str | None = None
    """The template the sandbox started from; None for BlinkVM's default image."""


def _is_cidr(rule: str) -> bool:
    try:
        ipaddress.ip_network(rule, strict=False)
    except ValueError:
        return False
    return True


def _host(rule: str) -> str:
    """The host part of an egress rule (`https://pypi.org:443/simple` -> `pypi.org`)."""
    rule = re.sub(r"^[a-z][a-z0-9+.-]*://", "", rule.strip())
    rule = rule.split("/", 1)[0]
    if not rule.startswith("[") and rule.count(":") == 1:
        rule = rule.split(":", 1)[0]
    return rule


def template_name(image: str) -> str:
    """The BlinkVM template an image builds into: a hash of the image reference."""
    return TEMPLATE_PREFIX + hashlib.sha256(image.encode()).hexdigest()[:16]


async def template_for_image(image: str) -> str:
    """Build the template for `image` once (or find it built) and return its name."""
    name = template_name(image)
    lock = _template_locks.setdefault(name, asyncio.Lock())
    async with lock:
        try:
            info = await AsyncTemplate.get_info(name)
        except SandboxException as error:
            if getattr(error, "status", None) != 404:
                raise
            info = None
        if info is not None and info.get("status") == "ready":
            return name
        if info is not None and info.get("status") == "building":
            await _wait_for_template(name)
            return name
        logger.info("Building BlinkVM template %s from %s; later runs reuse it", name, image)
        await AsyncTemplate.build(Template().from_image(image), name=name, timeout=30 * 60)
    return name


async def _wait_for_template(name: str, timeout: float = 30 * 60) -> None:
    deadline = time.monotonic() + timeout
    while True:
        info = await AsyncTemplate.get_info(name)
        if info.get("status") == "ready":
            return
        if info.get("status") == "failed":
            raise SandboxError(f"BlinkVM template {name} failed to build: {info.get('error')}")
        if time.monotonic() > deadline:
            raise SandboxError(f"BlinkVM template {name} was still building after {int(timeout)} seconds")
        await asyncio.sleep(3)


def _exit_code(error: CommandExitException) -> int:
    """The exit code a shell reports: 128 + the signal's number for a command a signal ended."""
    code = error.exit_code if error.exit_code is not None else 1
    if code < 0 and error.error and error.error.startswith("killed by "):
        with contextlib.suppress(KeyError):
            return 128 + signal.Signals[error.error.removeprefix("killed by ").strip()].value
    return code


class BlinkVMProcess(RuntimeProcess):
    """A command running in the sandbox, with its stdout and stderr streamed back as they arrive."""

    def __init__(self, sandbox: AsyncSandbox) -> None:
        self._sandbox = sandbox
        self._out: asyncio.Queue[bytes | None] = asyncio.Queue()
        self._err: asyncio.Queue[bytes | None] = asyncio.Queue()
        self.stdout = self._drain(self._out)
        self.stderr = self._drain(self._err)
        self.pid: int | None = None
        self.returncode: int | None = None
        self._waiter: asyncio.Task[int] | None = None

    @staticmethod
    async def _drain(queue: asyncio.Queue[bytes | None]) -> AsyncIterator[bytes]:
        while (chunk := await queue.get()) is not None:
            yield chunk

    async def start(self, argv: list[str], *, envs: dict[str, str], user: str, cwd: str) -> None:
        handle = await self._sandbox.commands.run(
            argv,
            background=True,
            envs=envs,
            user=user,
            cwd=cwd,
            timeout=0,
            on_stdout=lambda text: self._out.put_nowait(text.encode()),
            on_stderr=lambda text: self._err.put_nowait(text.encode()),
        )
        self.pid = handle.pid
        self._waiter = asyncio.ensure_future(self._follow(handle))

    async def _follow(self, handle: Any) -> int:
        try:
            result = await handle.wait()
            code = result.exit_code
        except CommandExitException as error:
            code = _exit_code(error)
        except Exception as error:  # noqa: BLE001 - the stream broke: the exit code is unknown
            logger.warning("Lost the output of BlinkVM process %s: %s", self.pid, error)
            code = -1
        finally:
            self._out.put_nowait(None)
            self._err.put_nowait(None)
        self.returncode = code
        return code

    async def write(self, data: bytes) -> None:
        assert self.pid is not None
        await self._sandbox.commands.send_stdin(self.pid, data)

    async def wait(self) -> int:
        assert self._waiter is not None
        return await asyncio.shield(self._waiter)

    async def poll(self) -> int | None:
        return self.returncode

    async def terminate(self) -> None:
        if self.pid is not None and self.returncode is None:
            with contextlib.suppress(SandboxException):
                await self._sandbox.commands.run(["kill", "-TERM", str(self.pid)], user="root", timeout=30)

    async def kill(self) -> None:
        if self.pid is not None and self.returncode is None:
            with contextlib.suppress(SandboxException):
                await self._sandbox.commands.kill(self.pid)


class BlinkVMBackend(RuntimeBackend):
    """Runs a rollout's commands and files in a BlinkVM microVM: one sandbox per runtime, deleted at teardown."""

    config_class = BlinkVMConfig
    is_local: ClassVar[bool] = False
    SUPPORTS_TASK_IMAGES: ClassVar[bool] = True
    SUPPORTS_USER_SWITCHING: ClassVar[bool] = True
    SUPPORTS_STOP_CONFIRMATION: ClassVar[bool] = True
    SUPPORTS_MEMORY_LIMIT: ClassVar[bool] = True

    def __init__(self, config: BlinkVMConfig, name: str | None = None) -> None:
        super().__init__(name)
        self.config = config.model_copy(update={"workdir": config.workdir or "/app"})
        self.info = BlinkVMRuntimeInfo(**self.config.model_dump())
        self.sandbox: AsyncSandbox | None = None
        self._applied_network: dict[str, list[str]] | None = None

    @property
    def workdir(self) -> str:
        assert self.config.workdir is not None
        return self.config.workdir

    # ------------------------------------------------------------------ lifecycle

    async def start(self) -> None:
        config = self.config
        template = config.template
        if template is None and config.image is not None:
            template = await template_for_image(config.image)
        self.info.template = template
        options: dict[str, Any] = {}
        if config.size:
            options["size"] = config.size
        elif config.cpu or config.memory:
            options["cpu_count"] = max(1, round(config.cpu)) if config.cpu else None
            options["memory_mb"] = int(config.memory * 1024) if config.memory else None
        metadata = {**config.metadata, "created_by": "verifiers", "vf_runtime": self.name}
        deadline = time.monotonic() + CREATE_WAIT
        delay = 5.0
        while True:
            try:
                # Created with egress open: the task's network policy applies after setup (prepare_execution).
                create = asyncio.ensure_future(
                    AsyncSandbox.create(
                        template, timeout=config.lifetime, envs=self.env or None, metadata=metadata, **options
                    )
                )
                try:
                    self.sandbox = await asyncio.shield(create)
                except asyncio.CancelledError:
                    # A cancel mid-create still learns the sandbox's id, so teardown deletes it.
                    with contextlib.suppress(Exception):
                        self.info.id = (await create).sandbox_id
                    raise
                break
            except RateLimitException as error:
                if time.monotonic() + delay > deadline:
                    raise SandboxError(f"BlinkVM refused a new sandbox: {error}") from error
                logger.info("Waiting %.0fs for room to create a BlinkVM sandbox: %s", delay, error)
                await asyncio.sleep(delay)
                delay = min(delay * 2, 60.0)
            except SandboxException as error:
                raise SandboxError(f"BlinkVM sandbox create failed: {error}") from error
        self.info.id = self.sandbox.sandbox_id
        result = await self._run(["mkdir", "-p", "--", self.workdir], user="root", cwd="/", env={})
        if result.exit_code:
            raise SandboxError(f"could not create {self.workdir}: {result.stderr.strip()}")

    async def teardown(self) -> None:
        try:
            for process in self._background:
                with contextlib.suppress(Exception):
                    async with asyncio.timeout(5):
                        await process.kill()
            self._background.clear()
        finally:
            sandbox_id = self.info.id
            if sandbox_id is not None:
                try:
                    await AsyncSandbox.kill(sandbox_id)
                except Exception as error:  # noqa: BLE001 - teardown is best-effort; cleanup tries again at exit
                    logger.warning("Failed to delete BlinkVM sandbox %s: %s", sandbox_id, error)

    def cleanup(self) -> None:
        # The atexit backstop, when the event loop is gone: the blocking client deletes the sandbox.
        if self.info.id is not None:
            with contextlib.suppress(Exception):
                Sandbox.kill(self.info.id)

    async def verify_stopped(self) -> None:
        if not self.stopped or self.info.borrowed:
            raise SandboxError("cannot confirm termination of a live or borrowed sandbox")
        if self.info.id is None:
            return
        try:
            async with asyncio.timeout(60):
                delay = 0.2
                while True:
                    try:
                        info = await AsyncSandbox.get_info(self.info.id)
                    except NotFoundException:
                        return
                    if info.status in ("deleted", "stopping", "ended", "killed"):
                        return
                    await asyncio.sleep(delay)
                    delay = min(delay * 2, 3)
        except Exception as error:
            raise SandboxError("could not confirm the BlinkVM sandbox was deleted") from error

    # ------------------------------------------------------------------ commands

    def _sbx(self) -> AsyncSandbox:
        if self.sandbox is None:
            raise SandboxError("the BlinkVM runtime is not started")
        return self.sandbox

    async def _argv(self, wrapper: str, argv: list[str]) -> list[str]:
        """`argv` under the wrapping shell; a command larger than an exec request runs from a script file."""
        if sum(len(arg.encode()) + 8 for arg in argv) <= INLINE_ARGV_BYTES:
            return ["/bin/sh", "-c", wrapper, "sh", *argv]
        script = f"/tmp/.vf-cmd-{uuid.uuid4().hex}.sh"
        body = f'rm -f -- "$0"\nset -- {shlex.join(argv)}\n{wrapper}\n'
        await self._sbx().files.write(script, body.encode())
        return ["/bin/sh", script]

    async def _run(self, argv: list[str], *, user: str, cwd: str, env: dict[str, str]) -> ProgramResult:
        try:
            result = await self._sbx().commands.run(argv, envs=env, user=user, cwd=cwd, timeout=0)
            return ProgramResult(result.exit_code, result.stdout, result.stderr)
        except CommandExitException as error:
            return ProgramResult(_exit_code(error), error.stdout, error.stderr)
        except InvalidArgumentException as error:
            raise SandboxError(f"BlinkVM exec failed: {error}") from error
        except AuthenticationException as error:
            if error.status == 403:
                raise SandboxError(f"{user} cannot run commands in {cwd}: {error}") from error
            raise
        except SandboxException as error:
            raise SandboxError(f"BlinkVM exec failed: {error}") from error

    async def run(self, runtime: Runtime, argv: list[str], env: dict[str, str]) -> ProgramResult:
        return await self._run(
            await self._argv(_RUN, argv),
            user=runtime.user or "root",
            cwd=self.workdir,
            env=runtime.process_env(env),
        )

    async def exec(self, runtime: Runtime, argv: list[str], env: dict[str, str]) -> RuntimeProcess:
        process = BlinkVMProcess(self._sbx())
        try:
            await process.start(
                await self._argv(_EXEC, argv),
                envs=runtime.process_env(env),
                user=runtime.user or "root",
                cwd=self.workdir,
            )
        except SandboxException as error:
            raise SandboxError(f"BlinkVM process failed to start: {error}") from error
        return process

    async def run_background(self, runtime: Runtime, argv: list[str], env: dict[str, str], log: str) -> None:
        # A detached job: the process keeps running after the handle stops following its output.
        script = f'exec "$@" > {shlex.quote(log)} 2>&1 < /dev/null'
        try:
            handle = await self._sbx().commands.run(
                ["/bin/sh", "-c", script, "sh", *argv],
                background=True,
                envs=runtime.process_env(env),
                user=runtime.user or "root",
                cwd=self.workdir,
                timeout=0,
            )
        except SandboxException as error:
            raise SandboxError(f"BlinkVM background launch failed: {error}") from error
        await handle.disconnect()

    # ------------------------------------------------------------------ files

    def _path(self, path: str) -> str:
        return path if posixpath.isabs(path) else posixpath.join(self.workdir, path)

    async def read(self, runtime: Runtime, path: str, max_bytes: int | None = None) -> bytes:
        target = self._path(path)
        if runtime.user is not None:
            # The file API reads as root: a user's read goes through a command as that user.
            return await super().read(runtime, target, max_bytes)
        sbx = self._sbx()
        try:
            info = await sbx.files.get_info(target)
            if max_bytes is not None and (info.size or 0) > max_bytes:
                result = await self._run(
                    ["/bin/sh", "-c", 'head -c "$0" -- "$1" | base64', str(max_bytes), target],
                    user="root",
                    cwd="/",
                    env={},
                )
                if result.exit_code:
                    raise SandboxError(f"read {path!r}: {result.stderr.strip()[-500:]}")
                return base64.b64decode(result.stdout)
            return bytes(await sbx.files.read(target, format="bytes", request_timeout=1800))
        except SandboxError:
            raise
        except SandboxException as error:
            raise SandboxError(f"read {path!r}: {error}") from error

    async def write(self, runtime: Runtime, path: str, data: bytes) -> None:
        target = self._path(path)
        sbx = self._sbx()
        if runtime.user is None:
            try:
                await sbx.files.write(target, data, user="root", request_timeout=1800)
            except SandboxException as error:
                raise SandboxError(f"write {path!r}: {error}") from error
            return
        # The file API writes as root: stage the bytes, then copy them in as the user so its permissions apply.
        staged = f"/tmp/.vf-write-{uuid.uuid4().hex}"
        try:
            await sbx.files.write(staged, data, user="root")
            await self._run(["chmod", "644", staged], user="root", cwd="/", env={})
            copy = 'mkdir -p "$(dirname "$1")" && cat -- "$2" > "$1"'
            result = await self.run(runtime, ["sh", "-c", copy, "sh", target, staged], {})
        except SandboxException as error:
            raise SandboxError(f"write {path!r}: {error}") from error
        finally:
            with contextlib.suppress(Exception):
                await self._run(["rm", "-f", staged], user="root", cwd="/", env={})
        if result.exit_code:
            raise SandboxError(f"write {path!r}: {result.stderr.strip()[-500:]}")

    # ------------------------------------------------------------------ network

    def _policy(self, routes: list[str] | None, config: NetworkPolicyConfig) -> dict[str, list[str]]:
        """The BlinkVM egress policy for the agent phase: `routes` are the framework's endpoints."""
        if routes is None or not config.network_restricted:
            return {"allow_out": [], "deny_out": []}
        if config.allow == ["*"]:
            return {"allow_out": [], "deny_out": [rule for rule in config.block if rule != "*"]}
        hosts = [h for h in (_host(route) for route in routes) if h]
        allow = list(dict.fromkeys([*hosts, *(_host(rule) for rule in config.allow)]))
        return {"allow_out": allow, "deny_out": [ALL_TRAFFIC]}

    async def prepare_execution(self, routes: list[str] | None, network: NetworkPolicyConfig | None = None) -> None:
        if not self.network_restricted:
            return
        policy = self._policy(routes, network or self.config)
        if policy == self._applied_network:
            return
        try:
            await self._sbx().update_network(**policy)
        except SandboxException as error:
            raise SandboxError(f"BlinkVM egress policy failed: {error}") from error
        self._applied_network = policy
        logger.debug("Applied egress policy to BlinkVM sandbox %s: %s", self.info.id, policy)
