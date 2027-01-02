"""BlinkVM sandbox client for the OpenAI Agents SDK."""

from __future__ import annotations

import io
import posixpath
import uuid
from pathlib import Path, PurePosixPath
from typing import Any, Literal

from agents.sandbox.errors import (
    ExecTimeoutError,
    ExecTransportError,
    WorkspaceArchiveReadError,
    WorkspaceArchiveWriteError,
    WorkspaceReadNotFoundError,
    WorkspaceStartError,
)
from agents.sandbox.manifest import Manifest
from agents.sandbox.session import SandboxSession, SandboxSessionState
from agents.sandbox.session.base_sandbox_session import BaseSandboxSession
from agents.sandbox.session.sandbox_client import BaseSandboxClient, BaseSandboxClientOptions
from agents.sandbox.snapshot import SnapshotBase, SnapshotSpec, resolve_snapshot
from agents.sandbox.types import ExecResult, User
from agents.sandbox.util.tar_utils import validate_tar_bytes
from blinkvm import (
    AsyncSandbox,
    CommandExitException,
    FileNotFoundException,
    SandboxNotFoundException,
    TimeoutException,
)
from pydantic import ConfigDict, Field

BACKEND_ID = "blinkvm"
EXEC_USER = "root"
"""Commands and file operations run as root inside the microVM, so any workspace root works."""


class BlinkVMSandboxClientOptions(BaseSandboxClientOptions):
    """Options for creating a BlinkVM sandbox."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["blinkvm"] = "blinkvm"
    template: str | None = None
    """Template to boot from. Defaults to BlinkVM's `default` image (Debian 12, Python 3, Node.js 22)."""
    lifetime_s: float = Field(default=3600, gt=0)
    """Seconds the sandbox lives, at most 24 hours. Paused time doesn't count."""
    size: str | None = None
    """A BlinkVM size name (`small`, `medium`, `large`, ...)."""
    envs: dict[str, str] | None = None
    """Environment variables for every command."""
    metadata: dict[str, str] | None = None
    """Sandbox metadata, visible in the BlinkVM API and console."""
    allow_internet_access: bool | None = None
    """`False` blocks all outbound traffic."""


class BlinkVMSandboxSessionState(SandboxSessionState):
    """What a runner persists to resume a BlinkVM session."""

    type: Literal["blinkvm"] = "blinkvm"
    sandbox_id: str = ""
    template: str | None = None
    lifetime_s: float = 3600
    size: str | None = None
    envs: dict[str, str] | None = None
    metadata: dict[str, str] | None = None
    allow_internet_access: bool | None = None


def _create_kwargs(state: BlinkVMSandboxSessionState) -> dict[str, Any]:
    kwargs: dict[str, Any] = {"timeout": state.lifetime_s}
    if state.size:
        kwargs["size"] = state.size
    if state.envs:
        kwargs["envs"] = dict(state.envs)
    if state.metadata:
        kwargs["metadata"] = dict(state.metadata)
    if state.allow_internet_access is not None:
        kwargs["allow_internet_access"] = state.allow_internet_access
    return kwargs


class BlinkVMSandboxSession(BaseSandboxSession):
    """A sandbox session backed by one BlinkVM microVM."""

    def __init__(
        self,
        *,
        state: BlinkVMSandboxSessionState,
        connection: dict[str, Any],
        sandbox: AsyncSandbox | None = None,
    ) -> None:
        self.state = state
        self._connection = connection
        self._sandbox = sandbox

    @classmethod
    def from_state(
        cls,
        state: BlinkVMSandboxSessionState,
        *,
        connection: dict[str, Any],
        sandbox: AsyncSandbox | None = None,
    ) -> BlinkVMSandboxSession:
        """Build a session for `state`, attached to `sandbox` when one is given."""
        return cls(state=state, connection=connection, sandbox=sandbox)

    @property
    def sandbox(self) -> AsyncSandbox | None:
        """The underlying `blinkvm.AsyncSandbox`, for ports, pause and snapshots."""
        return self._sandbox

    async def _ensure_sandbox(self) -> AsyncSandbox:
        if self._sandbox is None:
            self._sandbox = await AsyncSandbox.create(
                self.state.template, **_create_kwargs(self.state), **self._connection
            )
            self.state.sandbox_id = self._sandbox.sandbox_id
        return self._sandbox

    async def _ensure_backend_started(self) -> None:
        await self._ensure_sandbox()

    async def _prepare_backend_workspace(self) -> None:
        root = PurePosixPath(posixpath.normpath(self.state.manifest.root))
        sandbox = await self._ensure_sandbox()
        try:
            await sandbox.commands.run(["mkdir", "-p", "--", root.as_posix()], user=EXEC_USER, timeout=60)
        except CommandExitException as exc:
            raise WorkspaceStartError(
                path=Path(root.as_posix()), context={"exit_code": exc.exit_code, "stderr": exc.stderr}
            ) from exc
        except Exception as exc:
            raise WorkspaceStartError(path=Path(root.as_posix()), cause=exc) from exc

    def _prepare_exec_command(
        self,
        *command: str | Path,
        shell: bool | list[str],
        user: str | User | None,
    ) -> list[str]:
        if user is not None:
            name = user.name if isinstance(user, User) else user
            if name != EXEC_USER:
                raise ValueError("BlinkVM sessions run commands as root; per-command users are not supported")
            user = None
        return super()._prepare_exec_command(*command, shell=shell, user=user)

    async def _exec_internal(self, *command: str | Path, timeout: float | None = None) -> ExecResult:
        argv = [str(part) for part in command]
        if not argv:
            return ExecResult(stdout=b"", stderr=b"", exit_code=0)
        sandbox = await self._ensure_sandbox()
        cwd = self.state.manifest.root if self.state.workspace_root_ready else None
        try:
            result = await sandbox.commands.run(argv, user=EXEC_USER, cwd=cwd, timeout=timeout or 0)
            stdout, stderr, exit_code = result.stdout, result.stderr, result.exit_code
        except CommandExitException as exc:
            stdout, stderr, exit_code = exc.stdout, exc.stderr, exc.exit_code
        except TimeoutException as exc:
            raise ExecTimeoutError(command=argv, timeout_s=timeout, cause=exc) from exc
        except Exception as exc:
            raise ExecTransportError(
                command=argv,
                context={"backend": BACKEND_ID, "sandbox_id": self.state.sandbox_id},
                cause=exc,
                retryable=getattr(exc, "retryable", None),
            ) from exc
        return ExecResult(
            stdout=(stdout or "").encode("utf-8"), stderr=(stderr or "").encode("utf-8"), exit_code=exit_code
        )

    def _reject_user(self, user: str | User | None) -> None:
        if user is None:
            return
        name = user.name if isinstance(user, User) else user
        if name != EXEC_USER:
            raise ValueError("BlinkVM sessions read and write files as root; per-call users are not supported")

    async def read(self, path: Path, *, user: str | User | None = None) -> io.IOBase:
        """Read a workspace file as bytes."""
        self._reject_user(user)
        normalized = await self._validate_remote_path_access(path)
        sandbox = await self._ensure_sandbox()
        try:
            payload = await sandbox.files.read(normalized.as_posix(), format="bytes", user=EXEC_USER)
        except FileNotFoundException as exc:
            raise WorkspaceReadNotFoundError(path=normalized, cause=exc) from exc
        except Exception as exc:
            raise WorkspaceArchiveReadError(
                path=normalized, cause=exc, retryable=getattr(exc, "retryable", None)
            ) from exc
        return io.BytesIO(bytes(payload))

    async def write(self, path: Path, data: io.IOBase, *, user: str | User | None = None) -> None:
        """Write bytes to a workspace file, creating parent folders."""
        self._reject_user(user)
        normalized = await self._validate_remote_path_access(path, for_write=True)
        raw = data.read()
        payload = raw.encode("utf-8") if isinstance(raw, str) else bytes(raw)
        sandbox = await self._ensure_sandbox()
        try:
            await sandbox.files.write(normalized.as_posix(), payload, user=EXEC_USER)
        except Exception as exc:
            raise WorkspaceArchiveWriteError(
                path=normalized, cause=exc, retryable=getattr(exc, "retryable", None)
            ) from exc

    async def running(self) -> bool:
        """Whether the microVM is running."""
        if self._sandbox is None:
            return False
        try:
            return bool(await self._sandbox.is_running())
        except Exception:
            return False

    def _archive_path(self) -> str:
        return f"/tmp/openai-agents-{self.state.session_id.hex}.tar"

    async def persist_workspace(self) -> io.IOBase:
        """Tar the workspace (paths relative to its root) and return the archive."""
        root = self._workspace_root_path()
        archive = self._archive_path()
        excludes = [
            f"--exclude=./{rel.as_posix()}"
            for rel in sorted(self._persist_workspace_skip_relpaths(), key=lambda item: item.as_posix())
        ]
        sandbox = await self._ensure_sandbox()
        try:
            command = ["tar", "cf", archive, "--no-wildcards", "-C", root.as_posix(), *excludes, "."]
            result = await self._exec_internal(*command, timeout=600)
            if not result.ok():
                raise WorkspaceArchiveReadError(
                    path=root, context={"exit_code": result.exit_code, "stderr": result.stderr.decode()}
                )
            payload = await sandbox.files.read(archive, format="bytes", user=EXEC_USER)
            return io.BytesIO(bytes(payload))
        except WorkspaceArchiveReadError:
            raise
        except Exception as exc:
            raise WorkspaceArchiveReadError(path=root, cause=exc) from exc
        finally:
            await self._remove_quietly(archive)

    async def hydrate_workspace(self, data: io.IOBase) -> None:
        """Extract an archive from `persist_workspace` into the workspace root."""
        root = self._workspace_root_path()
        raw = data.read()
        raw = raw.encode("utf-8") if isinstance(raw, str) else bytes(raw)
        try:
            validate_tar_bytes(raw, allow_external_symlink_targets=False)
        except (OSError, ValueError) as exc:
            raise WorkspaceArchiveWriteError(path=root, cause=exc) from exc
        archive = self._archive_path()
        sandbox = await self._ensure_sandbox()
        try:
            await sandbox.files.write(archive, raw, user=EXEC_USER)
            result = await self._exec_internal("mkdir", "-p", "--", root.as_posix(), timeout=60)
            if result.ok():
                result = await self._exec_internal("tar", "xf", archive, "-C", root.as_posix(), timeout=600)
            if not result.ok():
                raise WorkspaceArchiveWriteError(
                    path=root, context={"exit_code": result.exit_code, "stderr": result.stderr.decode()}
                )
        except WorkspaceArchiveWriteError:
            raise
        except Exception as exc:
            raise WorkspaceArchiveWriteError(path=root, cause=exc) from exc
        finally:
            await self._remove_quietly(archive)

    async def _remove_quietly(self, path: str) -> None:
        try:
            await self._exec_internal("rm", "-f", "--", path, timeout=30)
        except Exception:
            pass

    async def _shutdown_backend(self) -> None:
        """Delete the microVM. A later resume starts a new one from the saved workspace."""
        sandbox_id = self.state.sandbox_id
        self._sandbox = None
        if sandbox_id:
            await AsyncSandbox.kill(sandbox_id, **self._connection)


class BlinkVMSandboxClient(BaseSandboxClient[BlinkVMSandboxClientOptions]):
    """Creates, resumes and deletes BlinkVM sandbox sessions.

    Pass it to `SandboxRunConfig(client=BlinkVMSandboxClient(), options=BlinkVMSandboxClientOptions())`.
    """

    backend_id = BACKEND_ID
    supports_default_options = True

    def __init__(self, *, api_key: str | None = None, api_url: str | None = None) -> None:
        """Use `api_key` (default: `BLINK_SANDBOX_API_KEY`) and `api_url` (default: the hosted API)."""
        self._connection: dict[str, Any] = {}
        if api_key:
            self._connection["api_key"] = api_key
        if api_url:
            self._connection["api_url"] = api_url

    async def create(
        self,
        *,
        snapshot: SnapshotSpec | SnapshotBase | None = None,
        manifest: Manifest | None = None,
        options: BlinkVMSandboxClientOptions | None = None,
    ) -> SandboxSession:
        """Create a BlinkVM sandbox and return a session for it."""
        options = options or BlinkVMSandboxClientOptions()
        if not isinstance(options, BlinkVMSandboxClientOptions):
            raise TypeError("BlinkVMSandboxClient requires BlinkVMSandboxClientOptions")
        resolved_manifest = self._validate_manifest_for_create(manifest or Manifest())
        if resolved_manifest.mount_targets():
            raise ValueError("BlinkVM sandbox sessions don't support manifest mounts yet; copy the files in instead")
        session_id = uuid.uuid4()
        state = BlinkVMSandboxSessionState(
            session_id=session_id,
            manifest=resolved_manifest,
            snapshot=resolve_snapshot(snapshot, str(session_id)),
            template=options.template,
            lifetime_s=options.lifetime_s,
            size=options.size,
            envs=dict(options.envs) if options.envs else None,
            metadata=dict(options.metadata) if options.metadata else None,
            allow_internet_access=options.allow_internet_access,
        )
        inner = BlinkVMSandboxSession.from_state(state, connection=self._connection)
        await inner._ensure_sandbox()
        return self._wrap_session(inner)

    async def delete(self, session: SandboxSession) -> SandboxSession:
        """Delete the session's microVM."""
        inner = session._inner
        if not isinstance(inner, BlinkVMSandboxSession):
            raise TypeError("BlinkVMSandboxClient.delete expects a BlinkVM session")
        await inner.shutdown()
        return session

    async def resume(self, state: SandboxSessionState) -> SandboxSession:
        """Reattach to the state's microVM, or start a new one that restores the saved workspace."""
        if not isinstance(state, BlinkVMSandboxSessionState):
            raise TypeError("BlinkVMSandboxClient.resume expects a BlinkVMSandboxSessionState")
        state.assert_path_grants_rebound()
        sandbox: AsyncSandbox | None = None
        if state.sandbox_id:
            try:
                # Attaching resumes a paused sandbox.
                sandbox = await AsyncSandbox.connect(state.sandbox_id, **self._connection)
            except SandboxNotFoundException:
                sandbox = None
        inner = BlinkVMSandboxSession.from_state(state, connection=self._connection, sandbox=sandbox)
        if sandbox is None:
            state.sandbox_id = ""
            state.workspace_root_ready = False
            await inner._ensure_sandbox()
        inner._set_start_state_preserved(sandbox is not None)
        return self._wrap_session(inner)

    def deserialize_session_state(self, payload: dict[str, object]) -> SandboxSessionState:
        """Parse a state saved by `serialize_session_state`."""
        return self._deserialize_session_state_payload(payload, BlinkVMSandboxSessionState)
