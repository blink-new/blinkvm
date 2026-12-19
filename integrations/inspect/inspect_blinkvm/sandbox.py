"""The `blinkvm` sandbox environment for Inspect: each sample runs in its own BlinkVM Linux microVM."""

from __future__ import annotations

import asyncio
import errno
import posixpath
import re
import shlex
import signal
import sys
import time
import uuid
from contextvars import ContextVar
from logging import getLogger
from typing import Any, Literal, overload

from blinkvm import (
    AsyncSandbox,
    AuthenticationException,
    CommandExitException,
    FileNotFoundException,
    FileType,
    InvalidArgumentException,
    NotFoundException,
    RateLimitException,
    SandboxException,
    SandboxNotFoundException,
    SandboxQuery,
    TimeoutException,
)
from inspect_ai.util import (
    ExecResult,
    OutputLimitExceededError,
    SandboxConnection,
    SandboxEnvironment,
    SandboxEnvironmentConfigType,
    SandboxEnvironmentLimits,
    SandboxTimeoutError,
    SandboxUnavailableError,
    SandboxUserUnsupportedError,
    sandboxenv,
    trace_message,
)
from inspect_ai.util._sandbox.environment import HostMapping, PortMapping

from . import _config, _templates

logger = getLogger(__name__)

DEFAULT_LIFETIME = 3600
"""Seconds a sample's sandbox lives unless `x-blinkvm.timeout` says otherwise; it is deleted at sample end."""
FILE_REQUEST_TIMEOUT = 1800
"""Seconds a file read or write may take."""
CREATE_WAIT = 15 * 60
"""Seconds a sample waits for room to create its sandbox when the team is at its concurrency limit."""
CREATED_BY = {"created_by": "inspect-ai"}
"""Metadata on every sandbox this provider creates, so `inspect sandbox cleanup blinkvm` finds them."""

_running: ContextVar[list[str]] = ContextVar("blinkvm_running_sandboxes")
_run_id: ContextVar[str] = ContextVar("blinkvm_run_id")

# Runs the command through the sandbox's PATH with the API's env applied: a missing program is an ordinary
# failed result (127) from the shell, not an API error. The shell waits for the command rather than `exec` it, so
# a command a signal ends reports 128 + the signal's number, as Docker does. `$0` is a stdin file when there is input.
_RUN = '"$@"; exit $?'
_RUN_WITH_INPUT = '"$@" < "$0"; code=$?; rm -f -- "$0"; exit $code'
INLINE_ARGV_BYTES = 48 * 1024
"""Commands larger than this run from a script file: the exec request has a size limit."""
_NOT_EXECUTABLE = re.compile(r"^(/bin/)?sh: (\d+: )?(exec: )?.*: Permission denied$")
"""What the wrapping shell says when the program is not executable (exit 126)."""
# Permission checks, run as the file's user: exit 2 (missing), 21 (a directory) or 13 (not allowed).
_CAN_READ = '[ -d "$0" ] && exit 21; [ -e "$0" ] || exit 2; [ -r "$0" ] || exit 13; wc -c < "$0"'
_CAN_WRITE = (
    '[ -d "$0" ] && exit 21; if [ -e "$0" ]; then [ -w "$0" ] || exit 13; '
    'else d=$(dirname -- "$0"); mkdir -p -- "$d" 2>/dev/null; [ -d "$d" ] && [ -w "$d" ] || exit 13; fi'
)


_run_templates: ContextVar[dict[tuple[str | None, ...], tuple[str, str | None]]] = ContextVar("blinkvm_run_templates")


def _templates_this_run() -> dict[tuple[str | None, ...], tuple[str, str | None]]:
    try:
        return _run_templates.get()
    except LookupError:
        _run_templates.set({})
        return _run_templates.get()


def _tracked() -> list[str]:
    try:
        return _running.get()
    except LookupError:
        _running.set([])
        return _running.get()


def _run_metadata(task_name: str) -> dict[str, str]:
    try:
        run_id = _run_id.get()
    except LookupError:
        run_id = uuid.uuid4().hex
        _run_id.set(run_id)
    return {**CREATED_BY, "inspect_run_id": run_id, "inspect_task": task_name[:200]}


def _status(error: BaseException) -> int | None:
    return getattr(error, "status", None)


@sandboxenv(name="blinkvm")
class BlinkVMSandboxEnvironment(SandboxEnvironment):
    """An Inspect sandbox in a BlinkVM microVM.

    Use it with `sandbox="blinkvm"` (the default image), `sandbox=("blinkvm", "Dockerfile")` or
    `sandbox=("blinkvm", "compose.yaml")`. A Dockerfile or compose `build`/`image` becomes a BlinkVM template,
    built once and reused while its inputs stay the same. Set `BLINK_SANDBOX_API_KEY` to a BlinkVM API key.
    """

    def __init__(
        self,
        sandbox: AsyncSandbox,
        *,
        user: str | None = None,
        workdir: str | None = None,
        ports: list[int] | None = None,
    ) -> None:
        super().__init__()
        self.sandbox = sandbox
        # Commands run as the image's user, as Docker runs them: root unless the Dockerfile or compose names one.
        self._user = user or "root"
        self._cwd = workdir
        self._pwd = workdir
        self._ports = ports or []

    # ------------------------------------------------------------------ lifecycle

    @classmethod
    def config_files(cls) -> list[str]:
        return ["compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml", "Dockerfile"]

    @classmethod
    def is_docker_compatible(cls) -> bool:
        return True

    @classmethod
    def default_concurrency(cls) -> int | None:
        return None

    @classmethod
    async def task_init(cls, task_name: str, config: SandboxEnvironmentConfigType | None) -> None:
        _running.set([])
        _run_id.set(uuid.uuid4().hex)
        _run_templates.set({})
        # Build the task's template once before the samples start; each sample resolves its own config again.
        await cls._template(_config.resolve(config))

    @staticmethod
    async def _template(spec: _config.SandboxSpec) -> tuple[str | None, str | None]:
        """The template a sample starts from and the default user its Dockerfile names.

        Found once per run: later samples of the run reuse it without hashing the build context again.
        """
        if spec.template:
            return spec.template, None
        if not (spec.dockerfile or spec.image):
            return None, None
        key = (spec.dockerfile, spec.context, spec.image)
        memo = _templates_this_run()
        if key not in memo:
            if spec.dockerfile:
                built = await _templates.template_for_dockerfile(spec.dockerfile, spec.context)
            else:
                assert spec.image is not None
                built = await _templates.template_for_image(spec.image)
            memo[key] = (built.name, built.user)
        return memo[key]

    @classmethod
    async def sample_init(
        cls, task_name: str, config: SandboxEnvironmentConfigType | None, metadata: dict[str, str]
    ) -> dict[str, SandboxEnvironment]:
        spec = _config.resolve(config)
        template, dockerfile_user = await cls._template(spec)
        sample = metadata.get("__sample_id__")
        options: dict[str, Any] = {}
        if spec.size:
            options["size"] = spec.size
        elif spec.cpu_count or spec.memory_mb:
            options.update(cpu_count=spec.cpu_count, memory_mb=spec.memory_mb)
        if spec.allow_internet_access is not None:
            options["allow_internet_access"] = spec.allow_internet_access
        sandbox = await _create(
            template,
            timeout=spec.timeout or DEFAULT_LIFETIME,
            envs=spec.envs or None,
            metadata={
                **spec.metadata,
                **_run_metadata(task_name),
                **({"inspect_sample": str(sample)[:200]} if sample is not None else {}),
            },
            **options,
        )
        _tracked().append(sandbox.sandbox_id)
        trace_message(logger, "blinkvm", f"Created sandbox {sandbox.sandbox_id} for task '{task_name}'")
        env = cls(sandbox, user=spec.user or dockerfile_user, workdir=spec.workdir, ports=spec.ports)
        if spec.workdir:
            await env.exec(["mkdir", "-p", spec.workdir], cwd="/", user="root")
        return {"default": env}

    @classmethod
    async def sample_cleanup(
        cls,
        task_name: str,
        config: SandboxEnvironmentConfigType | None,
        environments: dict[str, SandboxEnvironment],
        interrupted: bool,
    ) -> None:
        for env in environments.values():
            sandbox = env.as_type(BlinkVMSandboxEnvironment).sandbox
            try:
                await AsyncSandbox.kill(sandbox.sandbox_id)
                trace_message(logger, "blinkvm", f"Deleted sandbox {sandbox.sandbox_id}")
                running = _tracked()
                if sandbox.sandbox_id in running:
                    running.remove(sandbox.sandbox_id)
            except Exception as error:  # noqa: BLE001 - task_cleanup tries again
                logger.warning(f"Could not delete BlinkVM sandbox {sandbox.sandbox_id}: {error}")

    @classmethod
    async def task_cleanup(cls, task_name: str, config: SandboxEnvironmentConfigType | None, cleanup: bool) -> None:
        if not cleanup:
            return
        done: set[str] = set()
        for sandbox_id in list(_tracked()):
            try:
                await AsyncSandbox.kill(sandbox_id)
                done.add(sandbox_id)
            except Exception as error:  # noqa: BLE001
                logger.warning(f"Could not delete BlinkVM sandbox {sandbox_id}: {error}")
        # Sandboxes whose create answered after a cancel never reached the list: find them by this run's id.
        try:
            run_id = _run_id.get()
        except LookupError:
            run_id = None
        if run_id:
            try:
                async for info in _list({"inspect_run_id": run_id}):
                    if info.sandbox_id not in done:
                        await AsyncSandbox.kill(info.sandbox_id)
            except Exception as error:  # noqa: BLE001
                logger.warning(f"Could not list BlinkVM sandboxes for cleanup: {error}")
        _tracked().clear()

    @classmethod
    async def cli_cleanup(cls, id: str | None) -> None:
        if id is not None:
            deleted = await AsyncSandbox.kill(id)
            print(f"Deleted sandbox {id}" if deleted else f"Sandbox {id} was already gone")
            return
        ids = [info.sandbox_id async for info in _list(CREATED_BY)]
        for sandbox_id in ids:
            await AsyncSandbox.kill(sandbox_id)
        print(f"Deleted {len(ids)} BlinkVM sandbox(es) created by Inspect.", file=sys.stderr)

    # ------------------------------------------------------------------ commands

    async def exec(
        self,
        cmd: list[str],
        input: str | bytes | None = None,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        user: str | None = None,
        timeout: int | None = None,
        timeout_retry: bool = True,
        concurrency: bool = True,
    ) -> ExecResult[str]:
        user = user or self._user
        if cwd is not None and not posixpath.isabs(cwd):
            cwd = posixpath.join(await self._working_dir(), cwd)
        elif cwd is None:
            cwd = self._cwd
        stdin_file = None
        if input is not None:
            stdin_file = f"/tmp/.inspect-stdin-{uuid.uuid4().hex}"
            await self._upload(stdin_file, input.encode() if isinstance(input, str) else input, user)
        argv = await self._argv(cmd, stdin_file, user)

        attempts = [timeout]
        if timeout_retry:
            # The command's own deadline is never retried; a lost answer is, with shorter waits.
            attempts += [min(timeout, 60) if timeout else 60, min(timeout, 30) if timeout else 30]
        last: BaseException | None = None
        for attempt in attempts:
            try:
                result = await self._run(argv, cwd=cwd, env=env, user=user, timeout=attempt)
            except TimeoutException as error:
                if error.code == "command_timeout":
                    raise SandboxTimeoutError(f"Command timed out after {timeout} seconds", reason="command") from error
                last = error
                continue
            if result.returncode == 126 and _NOT_EXECUTABLE.match(result.stderr.strip()):
                raise PermissionError(errno.EACCES, "Permission denied", cmd[0])
            return result
        raise SandboxTimeoutError(f"No answer from the sandbox for {cmd[:1]}", reason="no_response") from last

    async def _argv(self, cmd: list[str], stdin_file: str | None, user: str | None) -> list[str]:
        """The argv the API runs: `cmd` through `/bin/sh`, so a missing program fails as a command (127).

        A command larger than the exec request allows goes to a script file the shell runs and removes.
        """
        if sum(len(arg.encode()) + 8 for arg in cmd) <= INLINE_ARGV_BYTES:
            if stdin_file is None:
                return ["/bin/sh", "-c", _RUN, "sh", *cmd]
            return ["/bin/sh", "-c", _RUN_WITH_INPUT, stdin_file, *cmd]
        script = f"/tmp/.inspect-cmd-{uuid.uuid4().hex}.sh"
        line = shlex.join(cmd) + (f" < {shlex.quote(stdin_file)}" if stdin_file else "")
        cleanup = f"rm -f -- {shlex.quote(stdin_file)}; " if stdin_file else ""
        body = f'rm -f -- "$0"\n{line}\ncode=$?; {cleanup}exit $code\n'
        await self._upload(script, body.encode(), user)
        return ["/bin/sh", script]

    async def _run(
        self, argv: list[str], *, cwd: str | None, env: dict[str, str] | None, user: str | None, timeout: int | None
    ) -> ExecResult[str]:
        for attempt in range(3):
            try:
                result = await self.sandbox.commands.run(argv, cwd=cwd, envs=env, user=user, timeout=timeout or 0)
                stdout, stderr, code = result.stdout, result.stderr, result.exit_code
                break
            except CommandExitException as error:
                stdout, stderr, code = error.stdout, error.stderr, _exit_code(error)
                break
            except InvalidArgumentException as error:
                if "unknown user" in str(error):
                    raise SandboxUserUnsupportedError(f"BlinkVM sandbox has no user {user!r}") from error
                raise
            except AuthenticationException as error:
                # 403 from exec: the user may not enter the working directory.
                if error.status == 403 and "permission denied" in str(error).lower():
                    where = cwd or "the working directory"
                    raise PermissionError(errno.EACCES, f"{user} cannot run commands in", where) from error
                raise
            except SandboxNotFoundException as error:
                raise SandboxUnavailableError(f"BlinkVM sandbox {self.sandbox.sandbox_id} is gone") from error
            except RateLimitException:
                # Refused before it ran: the team's concurrency or rate limit.
                if attempt == 2:
                    raise
                await asyncio.sleep(2**attempt)
        else:  # pragma: no cover - the loop always breaks or raises
            raise RuntimeError("unreachable")
        limit = SandboxEnvironmentLimits.MAX_EXEC_OUTPUT_SIZE
        for stream in (stdout, stderr):
            if len(stream.encode()) > limit:
                raise OutputLimitExceededError(
                    limit_str=SandboxEnvironmentLimits.MAX_EXEC_OUTPUT_SIZE_STR, truncated_output=stream[-limit:]
                )
        return ExecResult(success=code == 0, returncode=code, stdout=stdout, stderr=stderr)

    async def _working_dir(self) -> str:
        """The folder commands run in when they name none: relative paths resolve against it."""
        if self._pwd is None:
            result = await self._run(["/bin/sh", "-c", "pwd"], cwd=None, env=None, user=self._user, timeout=30)
            path = result.stdout.strip()
            if not result.success or not posixpath.isabs(path):
                raise RuntimeError(f"Could not find the sandbox's working directory: {result.stderr.strip()}")
            self._pwd = path
        return self._pwd

    async def _absolute(self, file: str) -> str:
        return file if posixpath.isabs(file) else posixpath.join(await self._working_dir(), file)

    @staticmethod
    def _is_root(user: str) -> bool:
        return user in ("root", "0")

    async def _check(self, script: str, path: str, user: str | None) -> str:
        """Run a permission check as `user`; raise the error its exit code names, else return its stdout.

        BlinkVM's file API does not apply the user's file permissions, so a check as that user comes first.
        """
        result = await self._run(["/bin/sh", "-c", script, path], cwd="/", env=None, user=user, timeout=60)
        if result.returncode == 2:
            raise FileNotFoundError(errno.ENOENT, "No such file or directory", path)
        if result.returncode == 21:
            raise IsADirectoryError(errno.EISDIR, "Is a directory", path)
        if result.returncode == 13:
            raise PermissionError(errno.EACCES, "Permission denied", path)
        if result.returncode != 0:
            raise RuntimeError(f"Could not check {path}: {result.stderr.strip()}")
        return result.stdout

    # ------------------------------------------------------------------ files

    async def write_file(self, file: str, contents: str | bytes, *, user: str | None = None) -> None:
        path = await self._absolute(file)
        user = user or self._user
        if self._is_root(user):
            info = await self._get_info(path)
            if info is not None and info.type == FileType.DIR:
                raise IsADirectoryError(errno.EISDIR, "Is a directory", path)
        else:
            await self._check(_CAN_WRITE, path, user)
        await self._upload(path, contents.encode("utf-8") if isinstance(contents, str) else contents, user)

    async def _upload(self, path: str, data: bytes, user: str | None) -> None:
        try:
            await self.sandbox.files.write(path, data, user=user, request_timeout=FILE_REQUEST_TIMEOUT)
        except SandboxNotFoundException as error:
            raise SandboxUnavailableError(f"BlinkVM sandbox {self.sandbox.sandbox_id} is gone") from error
        except SandboxException as error:
            raise _file_error(error, path) from error

    async def _get_info(self, path: str) -> Any:
        try:
            return await self.sandbox.files.get_info(path)
        except SandboxNotFoundException as error:
            raise SandboxUnavailableError(f"BlinkVM sandbox {self.sandbox.sandbox_id} is gone") from error
        except (FileNotFoundException, NotFoundException):
            return None

    @overload
    async def read_file(self, file: str, text: Literal[True] = True, *, user: str | None = None) -> str: ...

    @overload
    async def read_file(self, file: str, text: Literal[False], *, user: str | None = None) -> bytes: ...

    async def read_file(self, file: str, text: bool = True, *, user: str | None = None) -> str | bytes:
        path = await self._absolute(file)
        user = user or self._user
        if self._is_root(user):
            info = await self._get_info(path)
            if info is None:
                raise FileNotFoundError(errno.ENOENT, "No such file or directory", path)
            if info.type == FileType.DIR:
                raise IsADirectoryError(errno.EISDIR, "Is a directory", path)
            size = info.size or 0
        else:
            size = int((await self._check(_CAN_READ, path, user)).strip() or 0)
        if size > SandboxEnvironmentLimits.MAX_READ_FILE_SIZE:
            raise _too_large()
        try:
            data = bytes(await self.sandbox.files.read(path, format="bytes", request_timeout=FILE_REQUEST_TIMEOUT))
        except SandboxNotFoundException as error:
            raise SandboxUnavailableError(f"BlinkVM sandbox {self.sandbox.sandbox_id} is gone") from error
        except SandboxException as error:
            raise _file_error(error, path) from error
        if len(data) > SandboxEnvironmentLimits.MAX_READ_FILE_SIZE:
            raise _too_large()
        if not text:
            return data
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError as error:
            raise UnicodeDecodeError(
                error.encoding, error.object, error.start, error.end, f"Failed to decode {path}: {error.reason}"
            ) from error

    # ------------------------------------------------------------------ connection

    async def connection(self, *, user: str | None = None) -> SandboxConnection:
        ports: list[PortMapping] = []
        for port in self._ports:
            host = self.sandbox.ports.host(port)
            ports.append(
                PortMapping(container_port=port, protocol="tcp", mappings=[HostMapping(host_ip=host, host_port=443)])
            )
        return SandboxConnection(
            type="blinkvm",
            command=f"blinkvm shell {shlex.quote(self.sandbox.sandbox_id)}",
            ports=ports or None,
            container=self.sandbox.sandbox_id,
        )


async def _create(template: str | None, **options: Any) -> AsyncSandbox:
    """Create a sandbox, waiting while the team is at its concurrency limit (more samples than vCPUs)."""
    deadline = time.monotonic() + CREATE_WAIT
    delay = 5.0
    while True:
        try:
            return await AsyncSandbox.create(template, **options)
        except RateLimitException as error:
            if time.monotonic() + delay > deadline:
                raise
            trace_message(logger, "blinkvm", f"Waiting {delay:.0f}s for room to create a sandbox: {error}")
            await asyncio.sleep(delay)
            delay = min(delay * 2, 60.0)


def _exit_code(error: CommandExitException) -> int:
    """The exit code a shell reports: 128 + the signal's number for a command a signal ended."""
    code = error.exit_code if error.exit_code is not None else 1
    if code < 0 and error.error and error.error.startswith("killed by "):
        try:
            return 128 + signal.Signals[error.error.removeprefix("killed by ").strip()].value
        except KeyError:
            return code
    return code


def _too_large() -> OutputLimitExceededError:
    return OutputLimitExceededError(limit_str=SandboxEnvironmentLimits.MAX_READ_FILE_SIZE_STR, truncated_output=None)


def _file_error(error: SandboxException, path: str) -> Exception:
    """The Python error Inspect expects for a BlinkVM file error."""
    message = str(error).lower()
    if isinstance(error, (FileNotFoundException, NotFoundException)) or "no such file" in message:
        return FileNotFoundError(errno.ENOENT, "No such file or directory", path)
    if "is_a_directory" in message or "is a directory" in message:
        return IsADirectoryError(errno.EISDIR, "Is a directory", path)
    if _status(error) == 403 or "permission denied" in message:
        return PermissionError(errno.EACCES, "Permission denied", path)
    if "unknown user" in message:
        return SandboxUserUnsupportedError(f"BlinkVM sandbox cannot use that user for {path}")
    return error


async def _list(metadata: dict[str, str]) -> Any:
    paginator = AsyncSandbox.list(query=SandboxQuery(metadata=metadata))
    while paginator.has_next:
        for info in await paginator.next_items():
            yield info
