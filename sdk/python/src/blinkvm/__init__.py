"""BlinkVM runs AI-agent sandboxes and GitHub Actions CI jobs on fresh Linux VMs, billed per second (sandboxes with no minimum, CI jobs with a 60-second minimum per job).

    from blinkvm import Sandbox

    with Sandbox.create() as sbx:                        # BLINK_SANDBOX_API_KEY from the environment
        print(sbx.commands.run("node -v").stdout)
        sbx.files.write("/tmp/main.py", "print('hi')")

``AsyncSandbox`` is the asyncio twin. ``SandboxClient`` (and ``NativeSandbox``) is the lower-level client of the same
API, with every native option.
"""

from ._client import (
    REDACTED,
    TOKEN_SCOPES,
    AiAccessState,
    AiModelUsage,
    AiProviderUsage,
    AiUsageReport,
    AsyncProcess,
    AsyncSandboxClient,
    CreateSecretRuleInput,
    CreatedToken,
    ExecEvent,
    ExecResult,
    FileEntry,
    Process,
    RunResult,
    RunTimings,
    RunUsage,
    SandboxClient,
    SandboxError,
    SecretMasker,
    SecretRule,
    SecretRuleInput,
    StreamMasker,
    TokenInfo,
    TokenSandboxes,
    TokenScope,
)
from ._client import AsyncSandbox as AsyncNativeSandbox
from ._client import Sandbox as NativeSandbox
from ._client import SandboxInfo as NativeSandboxInfo
from ._errors import (
    AuthenticationException,
    BuildException,
    CommandExitException,
    ConcurrencyLimitException,
    FileNotFoundException,
    FileUploadException,
    InvalidArgumentException,
    NotEnoughSpaceException,
    NotFoundException,
    PaymentRequiredException,
    RateLimitException,
    SandboxException,
    SandboxNotFoundException,
    SandboxNotRunningException,
    TemplateException,
    TimeoutException,
    TrialError,
    TrialException,
)
from ._sandbox import (
    ALL_TRAFFIC,
    CODE_PORT,
    AsyncCommandHandle,
    AsyncSandbox,
    AsyncSecret,
    AsyncWatchHandle,
    CodeContext,
    CommandResult,
    EntryInfo,
    Execution,
    ExecutionError,
    FilesystemEvent,
    FilesystemEventType,
    FileType,
    OutputMessage,
    ProcessInfo,
    PtySize,
    Result,
    SandboxInfo,
    SandboxLifecycle,
    SandboxMetrics,
    SandboxQuery,
    SandboxState,
    SecretInfo,
    SnapshotInfo,
    WriteEntry,
    WriteInfo,
)
from ._sync import CommandHandle, PtyHandle, Sandbox, Secret, WatchHandle
from ._template import (
    AsyncTemplate,
    BuildInfo,
    LogEntry,
    ReadyCmd,
    Template,
    default_build_logger,
    wait_for_file,
    wait_for_port,
    wait_for_process,
    wait_for_timeout,
    wait_for_url,
)

__all__ = [
    "ALL_TRAFFIC", "CODE_PORT", "REDACTED", "TOKEN_SCOPES",
    "AiAccessState", "AiModelUsage", "AiProviderUsage", "AiUsageReport",
    "AsyncCommandHandle", "AsyncNativeSandbox", "AsyncProcess", "AsyncSandbox", "AsyncSandboxClient", "AsyncSecret",
    "AsyncTemplate", "AsyncWatchHandle", "AuthenticationException", "BuildException", "BuildInfo", "CodeContext",
    "CommandExitException", "CommandHandle", "CommandResult", "CreateSecretRuleInput", "CreatedToken", "EntryInfo",
    "ExecEvent", "ExecResult", "Execution", "ExecutionError", "FileEntry", "FileNotFoundException", "FileType",
    "FileUploadException", "FilesystemEvent", "FilesystemEventType", "InvalidArgumentException", "LogEntry",
    "NativeSandbox", "NativeSandboxInfo", "NotEnoughSpaceException", "NotFoundException", "OutputMessage", "PaymentRequiredException", "Process",
    "ProcessInfo", "PtyHandle", "PtySize", "RateLimitException", "ConcurrencyLimitException", "ReadyCmd", "Result", "RunResult", "RunTimings",
    "RunUsage", "Sandbox", "SandboxClient", "SandboxError", "SandboxException", "SandboxInfo", "SandboxLifecycle",
    "SandboxMetrics", "SandboxNotFoundException", "SandboxNotRunningException", "SandboxQuery", "SandboxState",
    "Secret", "SecretInfo",
    "SecretMasker", "SecretRule", "SecretRuleInput", "SnapshotInfo", "StreamMasker", "Template", "TemplateException",
    "TimeoutException", "TrialError", "TrialException", "TokenInfo", "TokenSandboxes", "TokenScope", "WatchHandle", "WriteEntry", "WriteInfo",
    "default_build_logger", "wait_for_file", "wait_for_port", "wait_for_process", "wait_for_timeout", "wait_for_url",
]
try:
    from importlib.metadata import version as _version

    __version__ = _version("blinkvm")
except Exception:  # noqa: BLE001 - run from source
    __version__ = "1.0.9"
