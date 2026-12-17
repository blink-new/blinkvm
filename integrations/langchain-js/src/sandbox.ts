import {
  BaseSandbox,
  type BackendFactory,
  type ExecuteResponse,
  type FileDownloadResponse,
  type FileOperationError,
  type FileUploadResponse,
} from 'deepagents';
import { CommandExitError, Sandbox } from '@blinkdotnew/blinkvm';
import type { ConnectionOpts, SandboxOpts } from '@blinkdotnew/blinkvm';

/** Seconds a command may run when no `timeout` is set. */
export const DEFAULT_COMMAND_TIMEOUT = 30 * 60;

/** Exit code reported for a command stopped by its timeout, as `timeout(1)` does. */
export const TIMEOUT_EXIT_CODE = 124;

export interface BlinkVMSandboxOptions {
  /** BlinkVM API key. Defaults to `BLINK_SANDBOX_API_KEY`. */
  apiKey?: string;
  /** BlinkVM API URL. Defaults to the hosted API. */
  apiUrl?: string;
  /** Template to boot from. Defaults to BlinkVM's `default` image (Debian 12, Node.js 22, Python 3). */
  template?: string;
  /** Sandbox lifetime in seconds, at most 24 hours. Default 1 hour. */
  lifetime?: number;
  /** A BlinkVM size name (`small`, `medium`, `large`, ...). */
  size?: string;
  /** Environment variables set in the sandbox. */
  envs?: Record<string, string>;
  /** Metadata stored on the sandbox. */
  metadata?: Record<string, string>;
  /** `false` blocks all outbound traffic. */
  allowInternetAccess?: boolean;
  /** Seconds a command may run. Default 30 minutes; `0` waits without a limit. */
  timeout?: number;
  /** Directory commands start in. Defaults to the sandbox user's home. */
  cwd?: string;
  /** Files written into the sandbox right after it starts, by absolute path. */
  initialFiles?: Record<string, string | Uint8Array>;
}

export type BlinkVMSandboxErrorCode =
  | 'NOT_INITIALIZED'
  | 'ALREADY_INITIALIZED'
  | 'SANDBOX_CREATION_FAILED'
  | 'SANDBOX_NOT_FOUND'
  | 'COMMAND_FAILED'
  | 'FILE_OPERATION_FAILED';

export class BlinkVMSandboxError extends Error {
  override readonly name = 'BlinkVMSandboxError';

  constructor(
    message: string,
    readonly code: BlinkVMSandboxErrorCode,
    override readonly cause?: Error,
  ) {
    super(message);
  }
}

function fileError(error: unknown): FileOperationError | null {
  const name = (error as { name?: string })?.name;
  const status = (error as { status?: number })?.status;
  const message = String((error as { message?: string })?.message ?? error).toLowerCase();
  // A deleted or expired sandbox is not a per-file error: let it surface.
  if (name === 'SandboxNotFoundError') return null;
  if (name === 'FileNotFoundError' || name === 'NotFoundError' || status === 404) return 'file_not_found';
  if (status === 403 || message.includes('permission denied')) return 'permission_denied';
  if (message.includes('is a directory') || message.includes('is_directory')) return 'is_directory';
  if (status === 400 || status === 422 || name === 'InvalidArgumentError') return 'invalid_path';
  return null;
}

/**
 * A Deep Agents backend that runs commands and file operations in a BlinkVM Linux microVM.
 *
 * ```ts
 * import { createDeepAgent } from 'deepagents';
 * import { BlinkVMSandbox } from '@blinkdotnew/langchain-blinkvm';
 *
 * const sandbox = await BlinkVMSandbox.create();
 * try {
 *   const agent = createDeepAgent({ model: 'anthropic:claude-sonnet-5-5', backend: sandbox });
 *   await agent.invoke({ messages: [{ role: 'user', content: 'Run python3 --version' }] });
 * } finally {
 *   await sandbox.close();
 * }
 * ```
 */
export class BlinkVMSandbox extends BaseSandbox {
  #sandbox: Sandbox | null = null;
  #id: string;
  readonly #options: BlinkVMSandboxOptions;

  constructor(options: BlinkVMSandboxOptions = {}) {
    super();
    this.#options = options;
    this.#id = `blinkvm-sandbox-${Date.now().toString(36)}`;
  }

  /** The BlinkVM sandbox id once initialized; a temporary id before. */
  get id(): string {
    return this.#id;
  }

  /** The `@blinkdotnew/blinkvm` sandbox, for ports, pause, snapshots and other native calls. */
  get instance(): Sandbox {
    if (!this.#sandbox) {
      throw new BlinkVMSandboxError(
        'Sandbox not initialized. Call initialize() or use BlinkVMSandbox.create()',
        'NOT_INITIALIZED',
      );
    }
    return this.#sandbox;
  }

  get isRunning(): boolean {
    return this.#sandbox !== null;
  }

  #connection(): ConnectionOpts {
    const o = this.#options;
    return { ...(o.apiKey ? { apiKey: o.apiKey } : {}), ...(o.apiUrl ? { apiUrl: o.apiUrl } : {}) };
  }

  /** Create the BlinkVM sandbox. `BlinkVMSandbox.create()` does this for you. */
  async initialize(): Promise<void> {
    if (this.#sandbox) {
      throw new BlinkVMSandboxError('Sandbox is already initialized.', 'ALREADY_INITIALIZED');
    }
    const o = this.#options;
    const createOptions: SandboxOpts = {
      ...this.#connection(),
      ...(o.template ? { template: o.template } : {}),
      timeoutMs: (o.lifetime ?? 3600) * 1000,
      ...(o.size ? { size: o.size } : {}),
      ...(o.envs ? { envs: o.envs } : {}),
      ...(o.metadata ? { metadata: o.metadata } : {}),
      ...(o.allowInternetAccess !== undefined ? { allowInternetAccess: o.allowInternetAccess } : {}),
    };
    try {
      this.#sandbox = await Sandbox.create(createOptions);
    } catch (error) {
      throw new BlinkVMSandboxError(
        `Failed to create BlinkVM sandbox: ${error instanceof Error ? error.message : String(error)}`,
        'SANDBOX_CREATION_FAILED',
        error instanceof Error ? error : undefined,
      );
    }
    this.#id = this.#sandbox.sandboxId;

    if (o.initialFiles) {
      const encoder = new TextEncoder();
      const files = Object.entries(o.initialFiles).map(
        ([path, content]): [string, Uint8Array] => [path, typeof content === 'string' ? encoder.encode(content) : content],
      );
      const failed = (await this.uploadFiles(files)).filter((r) => r.error !== null);
      if (failed.length > 0) {
        throw new BlinkVMSandboxError(
          `Failed to upload initial files: ${failed.map((f) => `${f.path}: ${f.error}`).join(', ')}`,
          'FILE_OPERATION_FAILED',
        );
      }
    }
  }

  /** Run a shell command. Output is stdout followed by stderr. */
  async execute(command: string): Promise<ExecuteResponse> {
    const sandbox = this.instance;
    const seconds = this.#options.timeout ?? DEFAULT_COMMAND_TIMEOUT;
    const cwd = this.#options.cwd;
    // Commands start in `/`, which the default user can't write: start in $HOME unless a cwd was given.
    const full = cwd ? command : `cd ~ 2>/dev/null; ${command}`;
    let stdout: string;
    let stderr: string;
    let exitCode: number;
    try {
      const result = await sandbox.commands.run(full, { timeoutMs: seconds * 1000, ...(cwd ? { cwd } : {}) });
      ({ stdout, stderr, exitCode } = result);
    } catch (error) {
      if (error instanceof CommandExitError) {
        ({ stdout, stderr, exitCode } = error);
      } else if ((error as { name?: string })?.name === 'TimeoutError') {
        return { output: `Command timed out after ${seconds} seconds`, exitCode: TIMEOUT_EXIT_CODE, truncated: false };
      } else {
        throw new BlinkVMSandboxError(
          `Command execution failed: ${error instanceof Error ? error.message : String(error)}`,
          'COMMAND_FAILED',
          error instanceof Error ? error : undefined,
        );
      }
    }
    let output = stdout ?? '';
    if (stderr) output = output ? `${output}\n${stderr}` : stderr;
    return { output, exitCode, truncated: false };
  }

  /** Write files into the sandbox. Paths must be absolute; parent directories are created. */
  async uploadFiles(files: Array<[string, Uint8Array]>): Promise<FileUploadResponse[]> {
    const sandbox = this.instance;
    const results: FileUploadResponse[] = [];
    for (const [path, content] of files) {
      if (!path.startsWith('/')) {
        results.push({ path, error: 'invalid_path' });
        continue;
      }
      try {
        await sandbox.files.write(path, content);
        results.push({ path, error: null });
      } catch (error) {
        const code = fileError(error);
        if (code === null) throw error;
        results.push({ path, error: code });
      }
    }
    return results;
  }

  /** Read files from the sandbox as bytes. Paths must be absolute. */
  async downloadFiles(paths: string[]): Promise<FileDownloadResponse[]> {
    const sandbox = this.instance;
    const results: FileDownloadResponse[] = [];
    for (const path of paths) {
      if (!path.startsWith('/')) {
        results.push({ path, content: null, error: 'invalid_path' });
        continue;
      }
      try {
        const content = await sandbox.files.read(path, { format: 'bytes' });
        results.push({ path, content: new Uint8Array(content), error: null });
      } catch (error) {
        const code = fileError(error);
        if (code === null) throw error;
        results.push({ path, content: null, error: code });
      }
    }
    return results;
  }

  /** Delete the sandbox. The backend can't be used afterwards. */
  async close(): Promise<void> {
    const sandbox = this.#sandbox;
    this.#sandbox = null;
    if (sandbox) await Sandbox.kill(sandbox.sandboxId, this.#connection());
  }

  /** Same as `close()`. */
  async kill(): Promise<void> {
    await this.close();
  }

  /** Create and initialize a sandbox in one step. */
  static async create(options?: BlinkVMSandboxOptions): Promise<BlinkVMSandbox> {
    const sandbox = new BlinkVMSandbox(options);
    await sandbox.initialize();
    return sandbox;
  }

  /** Reconnect to an existing BlinkVM sandbox by id, resuming it if it is paused. */
  static async fromId(
    id: string,
    options?: Omit<BlinkVMSandboxOptions, 'initialFiles'>,
  ): Promise<BlinkVMSandbox> {
    const backend = new BlinkVMSandbox(options);
    try {
      backend.#sandbox = await Sandbox.connect(id, backend.#connection());
    } catch (error) {
      throw new BlinkVMSandboxError(
        `Sandbox not found: ${id}`,
        'SANDBOX_NOT_FOUND',
        error instanceof Error ? error : undefined,
      );
    }
    backend.#id = id;
    return backend;
  }
}

export type AsyncBlinkVMSandboxFactory = () => Promise<BlinkVMSandbox>;

/** A factory that creates a new sandbox on every call. Close each one when done. */
export function createBlinkVMSandboxFactory(options?: BlinkVMSandboxOptions): AsyncBlinkVMSandboxFactory {
  return () => BlinkVMSandbox.create(options);
}

/** A backend factory that always returns the same, already initialized sandbox. */
export function createBlinkVMSandboxFactoryFromSandbox(sandbox: BlinkVMSandbox): BackendFactory {
  return () => sandbox;
}
