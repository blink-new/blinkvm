"""BlinkVM tool spec for LlamaIndex agents."""

from __future__ import annotations

import posixpath
from typing import TYPE_CHECKING, Any

from blinkvm import (
    CommandExitException,
    FileNotFoundException,
    FileType,
    Sandbox,
    SandboxException,
    TimeoutException,
)
from llama_index.core.tools.tool_spec.base import BaseToolSpec

if TYPE_CHECKING:
    from types import TracebackType

    from blinkvm import Execution

DEFAULT_TEMPLATE = "code-interpreter-v1"
"""Template with a Jupyter code server (Python, JavaScript, R, Java, Bash) and a shell."""

DEFAULT_CWD = "/home/user"
"""Directory commands start in and relative file paths resolve against."""

DEFAULT_COMMAND_TIMEOUT = 300
"""Seconds a command or code cell may run."""

DEFAULT_MAX_OUTPUT_CHARS = 20_000
"""Longest tool answer returned to the model; longer output keeps its head and tail."""

_CONNECTION_OPTIONS = ("api_key", "api_url", "domain", "request_timeout", "headers")


class BlinkVMToolSpec(BaseToolSpec):
    """Tools that run code, shell commands and file operations in a BlinkVM sandbox.

    Each sandbox is its own Linux microVM. The sandbox is created on the first tool call,
    so building the tool list costs nothing:

        from llama_index.tools.blinkvm import BlinkVMToolSpec

        with BlinkVMToolSpec() as spec:
            tools = spec.to_tool_list()
            ...

    The API key comes from `BLINK_SANDBOX_API_KEY` unless `api_key` is given.
    """

    spec_functions = ["run_code", "run_command", "read_file", "write_file", "list_files"]

    def __init__(
        self,
        *,
        sandbox: Sandbox | None = None,
        sandbox_id: str | None = None,
        template: str | None = DEFAULT_TEMPLATE,
        lifetime: float = 3600,
        command_timeout: float = DEFAULT_COMMAND_TIMEOUT,
        cwd: str = DEFAULT_CWD,
        max_output_chars: int = DEFAULT_MAX_OUTPUT_CHARS,
        **create_options: Any,
    ) -> None:
        """Set up the tools; the sandbox is created or attached on first use.

        Args:
            sandbox: An existing `blinkvm.Sandbox` to use. It is not deleted on `close()`.
            sandbox_id: Id of an existing sandbox to attach to (a paused one is resumed).
                It is not deleted on `close()`.
            template: Template to boot a new sandbox from. Defaults to `code-interpreter-v1`,
                which `run_code` needs; `None` boots BlinkVM's `default` image, where
                only the shell and file tools work.
            lifetime: Seconds a new or resumed sandbox lives, at most 24 hours.
            command_timeout: Seconds a command or code cell may run.
            cwd: Directory commands start in and relative paths resolve against.
            max_output_chars: Longest answer a tool returns to the model.
            **create_options: Passed to `blinkvm.Sandbox.create`, for example `envs`,
                `metadata`, `size`, `allow_internet_access`, `lifecycle` or `api_key`.

        """
        if sandbox is not None and sandbox_id is not None:
            raise ValueError("pass sandbox or sandbox_id, not both")
        self._sandbox = sandbox
        self._sandbox_id = sandbox.sandbox_id if sandbox is not None else sandbox_id
        self._owns_sandbox = False
        self._template = template
        self._lifetime = lifetime
        self._command_timeout = command_timeout
        self._cwd = cwd
        self._max_output_chars = max_output_chars
        self._create_options = create_options
        self._connection = {k: v for k, v in create_options.items() if k in _CONNECTION_OPTIONS}

    # ------------------------------------------------------------------ lifecycle

    @property
    def sandbox(self) -> Sandbox:
        """Return the sandbox, creating it, or resuming it after `pause()`, when needed."""
        if self._sandbox is None:
            if self._sandbox_id is None:
                self._sandbox = Sandbox.create(self._template, timeout=self._lifetime, **self._create_options)
                self._sandbox_id = self._sandbox.sandbox_id
                self._owns_sandbox = True
            else:
                self._sandbox = Sandbox.connect(self._sandbox_id, timeout=self._lifetime, **self._connection)
        return self._sandbox

    @property
    def sandbox_id(self) -> str | None:
        """Return the sandbox id, or None before the first tool call."""
        return self._sandbox_id

    def pause(self) -> None:
        """Pause the sandbox, keeping its files and memory. The next tool call resumes it."""
        if self._sandbox is not None:
            self._sandbox.pause()
            self._sandbox = None

    def resume(self) -> Sandbox:
        """Resume a paused sandbox now instead of on the next tool call."""
        return self.sandbox

    def close(self) -> None:
        """Delete the sandbox if this spec created it."""
        if self._owns_sandbox and self._sandbox_id is not None:
            Sandbox.kill(self._sandbox_id, **self._connection)
            self._owns_sandbox = False
            self._sandbox = None
            self._sandbox_id = None

    def __enter__(self) -> BlinkVMToolSpec:
        """Return the spec."""
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        """Delete the sandbox if this spec created it."""
        self.close()

    # ---------------------------------------------------------------------- tools

    def run_code(self, code: str, language: str = "python") -> str:
        """Run a code cell in a persistent Jupyter kernel inside the sandbox and return its output.

        Variables and imports stay defined between calls in the same language, as in a
        notebook. The last expression's value is returned as the result.

        Args:
            code: The code to run.
            language: One of "python", "javascript", "typescript", "r", "java" or "bash".

        """
        try:
            execution = self.sandbox.run_code(code, language=language, timeout=self._command_timeout)
        except TimeoutException:
            return f"error: the code ran longer than {self._command_timeout} seconds and was stopped"
        return self._clip(_format_execution(execution))

    def run_command(self, command: str) -> str:
        """Run a shell command in the sandbox (a Linux VM) and return its exit code and output.

        Use it to install packages, run scripts and inspect the system.

        Args:
            command: The bash command to run.

        """
        try:
            result = self.sandbox.commands.run(command, timeout=self._command_timeout, cwd=self._cwd)
            stdout, stderr, exit_code = result.stdout, result.stderr, result.exit_code
        except CommandExitException as error:
            stdout, stderr, exit_code = error.stdout, error.stderr, error.exit_code
        except TimeoutException:
            return f"exit_code: 124\nthe command ran longer than {self._command_timeout} seconds and was stopped"
        parts = [f"exit_code: {exit_code}"]
        if stdout:
            parts.append(f"stdout:\n{stdout}")
        if stderr:
            parts.append(f"stderr:\n{stderr}")
        return self._clip("\n".join(parts))

    def read_file(self, path: str) -> str:
        """Read a text file from the sandbox.

        Args:
            path: File path; a relative path is read from the working directory.

        """
        full = self._path(path)
        try:
            return self._clip(self.sandbox.files.read(full))
        except FileNotFoundException:
            return f"error: no such file: {full}"
        except SandboxException as error:
            return _client_error(error, full)

    def write_file(self, path: str, content: str) -> str:
        """Write a text file in the sandbox, creating its folders and replacing any existing file.

        Args:
            path: File path; a relative path is written in the working directory.
            content: The full text of the file.

        """
        full = self._path(path)
        try:
            self.sandbox.files.write(full, content)
        except SandboxException as error:
            return _client_error(error, full)
        return f"wrote {len(content.encode())} bytes to {full}"

    def list_files(self, path: str = ".") -> str:
        """List a directory in the sandbox, one entry per line, folders ending in "/".

        Args:
            path: Directory path; defaults to the working directory.

        """
        full = self._path(path)
        try:
            entries = self.sandbox.files.list(full)
        except FileNotFoundException:
            return f"error: no such directory: {full}"
        except SandboxException as error:
            return _client_error(error, full)
        lines = [f"{e.name}/" if e.type == FileType.DIR else e.name for e in entries]
        return self._clip("\n".join(sorted(lines)) or "(empty directory)")

    # -------------------------------------------------------------------- helpers

    def _path(self, path: str) -> str:
        return posixpath.normpath(posixpath.join(self._cwd, path))

    def _clip(self, text: str) -> str:
        limit = self._max_output_chars
        if len(text) <= limit:
            return text
        half = limit // 2
        return f"{text[:half]}\n... [{len(text) - limit} characters cut] ...\n{text[-half:]}"


def _format_execution(execution: Execution) -> str:
    """Render a code-interpreter run as text for the model."""
    parts: list[str] = []
    stdout = "".join(execution.logs.stdout)
    stderr = "".join(execution.logs.stderr)
    if stdout:
        parts.append(f"stdout:\n{stdout}")
    if stderr:
        parts.append(f"stderr:\n{stderr}")
    for result in execution.results:
        text = getattr(result, "text", None)
        if result.is_main_result and text is not None:
            parts.append(f"result:\n{text}")
        else:
            formats = ", ".join(result.formats())
            parts.append(f"display output ({formats})" + (f":\n{text}" if text else ""))
    if execution.error:
        error = execution.error
        parts.append(f"error: {error.name}: {error.value}\n{error.traceback}".rstrip())
    return "\n\n".join(parts) or "(no output)"


def _client_error(error: SandboxException, path: str) -> str:
    """Return a 4xx file error as text the model can act on; re-raise anything else."""
    status = getattr(error, "status", None)
    if isinstance(status, int) and 400 <= status < 500:
        return f"error: {path}: {error}"
    raise error
