"""BlinkVM sandbox backend for Deep Agents."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from blinkvm import (
    CommandExitException,
    FileNotFoundException,
    Sandbox,
    SandboxException,
    TimeoutException,
)
from deepagents.backends.protocol import (
    ExecuteResponse,
    FileDownloadResponse,
    FileOperationError,
    FileUploadResponse,
)
from deepagents.backends.sandbox import BaseSandbox

if TYPE_CHECKING:
    from types import TracebackType

DEFAULT_COMMAND_TIMEOUT = 30 * 60
"""Seconds a command may run when `execute` gets no `timeout`."""

TIMEOUT_EXIT_CODE = 124
"""Exit code reported for a command stopped by its timeout, as `timeout(1)` does."""


def _file_error(error: Exception) -> FileOperationError | None:
    """Map a BlinkVM file error to a Deep Agents error code, or None when it has none."""
    if isinstance(error, FileNotFoundException):
        return "file_not_found"
    status = getattr(error, "status", None)
    message = str(error).lower()
    if status == 403 or "permission denied" in message:
        return "permission_denied"
    if "is a directory" in message or "is_directory" in message:
        return "is_directory"
    if status in (400, 422):
        return "invalid_path"
    return None


class BlinkVMSandbox(BaseSandbox):
    """Deep Agents backend that runs commands and file operations in a BlinkVM sandbox.

    Wrap a sandbox you created with the `blinkvm` SDK:

        from blinkvm import Sandbox
        from langchain_blinkvm import BlinkVMSandbox

        backend = BlinkVMSandbox(sandbox=Sandbox.create())

    Or let the backend create one and delete it on `close()`:

        with BlinkVMSandbox.create() as backend:
            backend.execute("python3 --version")
    """

    def __init__(
        self,
        *,
        sandbox: Sandbox,
        timeout: int = DEFAULT_COMMAND_TIMEOUT,
        cwd: str | None = None,
        owns_sandbox: bool = False,
    ) -> None:
        """Use an existing BlinkVM sandbox.

        Args:
            sandbox: A sandbox from `blinkvm.Sandbox.create()` or `Sandbox.connect()`.
            timeout: Seconds a command may run when `execute` gets no `timeout`.
            cwd: Directory commands start in. Defaults to the sandbox user's home.
            owns_sandbox: Delete the sandbox on `close()`.

        """
        self._sandbox = sandbox
        self._default_timeout = timeout
        self._cwd = cwd
        self._owns_sandbox = owns_sandbox

    @classmethod
    def create(
        cls,
        *,
        template: str | None = None,
        lifetime: float = 3600,
        timeout: int = DEFAULT_COMMAND_TIMEOUT,
        cwd: str | None = None,
        **create_options: Any,
    ) -> BlinkVMSandbox:
        """Create a new BlinkVM sandbox and a backend that deletes it on `close()`.

        Args:
            template: Template to boot from. Defaults to BlinkVM's `default` image
                (Debian 12 with Python 3 and Node.js 22).
            lifetime: Seconds the sandbox lives, at most 24 hours.
            timeout: Seconds a command may run when `execute` gets no `timeout`.
            cwd: Directory commands start in. Defaults to the sandbox user's home.
            **create_options: Passed to `blinkvm.Sandbox.create`, for example
                `envs`, `metadata`, `size`, `allow_internet_access` or `api_key`.
                The key defaults to `BLINK_SANDBOX_API_KEY`.

        Returns:
            A backend that owns its sandbox.

        """
        sandbox = Sandbox.create(template, timeout=lifetime, **create_options)
        return cls(sandbox=sandbox, timeout=timeout, cwd=cwd, owns_sandbox=True)

    @property
    def id(self) -> str:
        """Return the sandbox id."""
        return self._sandbox.sandbox_id

    @property
    def sandbox(self) -> Sandbox:
        """Return the underlying `blinkvm.Sandbox`, for ports, pause and snapshots."""
        return self._sandbox

    def execute(self, command: str, *, timeout: int | None = None) -> ExecuteResponse:
        """Run a shell command in the sandbox.

        Args:
            command: Shell command string to run in bash.
            timeout: Seconds to wait for the command. `None` uses the backend's
                default; `0` waits without a limit.

        Returns:
            ExecuteResponse with combined stdout and stderr and the exit code.

        """
        effective = self._default_timeout if timeout is None else timeout
        # Commands start in `/`, which the default user can't write: start in $HOME
        # unless a cwd was given.
        full = command if self._cwd else f"cd ~ 2>/dev/null; {command}"
        try:
            result = self._sandbox.commands.run(full, timeout=effective, cwd=self._cwd)
            stdout, stderr, exit_code = result.stdout, result.stderr, result.exit_code
        except CommandExitException as error:
            stdout, stderr, exit_code = error.stdout, error.stderr, error.exit_code
        except TimeoutException:
            return ExecuteResponse(
                output=f"Command timed out after {effective} seconds",
                exit_code=TIMEOUT_EXIT_CODE,
                truncated=False,
            )
        output = stdout or ""
        if stderr:
            output = f"{output}\n{stderr}" if output else stderr
        return ExecuteResponse(output=output, exit_code=exit_code, truncated=False)

    def upload_files(self, files: list[tuple[str, bytes]]) -> list[FileUploadResponse]:
        """Write files into the sandbox. Paths must be absolute."""
        responses: list[FileUploadResponse] = []
        for path, content in files:
            if not path.startswith("/"):
                responses.append(FileUploadResponse(path=path, error="invalid_path"))
                continue
            try:
                self._sandbox.files.write(path, content)
            except SandboxException as error:
                code = _file_error(error)
                if code is None:
                    raise
                responses.append(FileUploadResponse(path=path, error=code))
                continue
            responses.append(FileUploadResponse(path=path, error=None))
        return responses

    def download_files(self, paths: list[str]) -> list[FileDownloadResponse]:
        """Read files from the sandbox as bytes. Paths must be absolute."""
        responses: list[FileDownloadResponse] = []
        for path in paths:
            if not path.startswith("/"):
                responses.append(FileDownloadResponse(path=path, content=None, error="invalid_path"))
                continue
            try:
                content = self._sandbox.files.read(path, format="bytes")
            except SandboxException as error:
                code = _file_error(error)
                if code is None:
                    raise
                responses.append(FileDownloadResponse(path=path, content=None, error=code))
                continue
            responses.append(FileDownloadResponse(path=path, content=bytes(content), error=None))
        return responses

    def close(self) -> None:
        """Delete the sandbox if this backend created it."""
        if self._owns_sandbox:
            self._sandbox.kill()
            self._owns_sandbox = False

    def __enter__(self) -> BlinkVMSandbox:
        """Return the backend."""
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        """Delete the sandbox if this backend created it."""
        self.close()
