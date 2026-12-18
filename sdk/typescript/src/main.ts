/**
 * blinkvm: isolated Linux sandboxes (microVMs) for AI agents.
 *
 *     import { Sandbox } from "@blinkdotnew/blinkvm";
 *     const sbx = await Sandbox.create();
 *     console.log((await sbx.commands.run("node -v")).stdout);
 *     await sbx.kill();
 *
 * `Sandbox` is the main API. `SandboxClient` (and the `NativeSandbox` it returns) is the lower-level client of the same
 * API, with every native option.
 */

export {
  AuthenticationError,
  BuildError,
  CommandExitError,
  type CommandResult,
  ConcurrencyLimitError,
  FileNotFoundError,
  FileUploadError,
  InvalidArgumentError,
  NotEnoughSpaceError,
  NotFoundError,
  RateLimitError,
  SandboxNotFoundError,
  SandboxNotRunningError,
  TemplateError,
  TimeoutError,
  TrialError,
} from "./errors.js";
export * from "./index.js";
export {
  type ProcessInfo as NativeProcessInfo,
  Pty as NativePty,
  Sandbox as NativeSandbox,
  type SandboxInfo as NativeSandboxInfo,
  type SnapshotInfo as NativeSnapshotInfo,
} from "./index.js";
export {
  ALL_TRAFFIC,
  CODE_PORT,
  type CodeContext,
  type CommandConnectOpts,
  CommandHandle,
  CommandInputHandle,
  type CommandRequestOpts,
  type CommandStartOpts,
  Commands,
  type ConnectionOpts,
  type ConnectQuietOpts,
  type CreateSnapshotOpts,
  DEFAULT_API_URL,
  type EntryInfo,
  type Execution,
  type ExecutionError,
  Filesystem,
  type FilesystemEvent,
  FilesystemEventType,
  FileType,
  type ForkInterrupted,
  type Logs,
  type OutputMessage,
  Ports,
  type ProcessInfo,
  Pty,
  type PtyCreateOpts,
  PtyHandle,
  Result,
  type RunCodeOpts,
  Sandbox,
  Sandbox as default,
  type SandboxConnectOpts,
  type SandboxInfo,
  type SandboxLifecycle,
  type SandboxListOpts,
  type SandboxMetrics,
  type SandboxNetworkOpts,
  type SandboxOpts,
  SandboxPaginator,
  type SandboxState,
  Secret,
  type SecretInfo,
  type SnapshotInfo,
  SnapshotPaginator,
  type UploadData,
  WatchHandle,
  type WriteEntry,
  type WriteInfo,
} from "./sandbox.js";
export {
  type BuildInfo,
  type BuildOptions,
  defaultBuildLogger,
  LogEntry,
  ReadyCmd,
  Template,
  TemplateBase,
  type TemplateOptions,
  waitForFile,
  waitForPort,
  waitForProcess,
  waitForTimeout,
  waitForURL,
} from "./template.js";
