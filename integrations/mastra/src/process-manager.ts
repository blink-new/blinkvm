import { ProcessHandle, SandboxProcessManager } from '@mastra/core/workspace';
import type { CommandResult, ProcessInfo, SpawnProcessOptions } from '@mastra/core/workspace';
import { CommandExitError } from '@blinkdotnew/blinkvm';
import type { CommandHandle } from '@blinkdotnew/blinkvm';

import type { BlinkVMSandbox } from './sandbox.js';

/** Exit code reported for a process stopped by its timeout, as `timeout(1)` does. */
const TIMEOUT_EXIT_CODE = 124;

class BlinkVMProcessHandle extends ProcessHandle {
  readonly pid: string;
  private readonly _handle: CommandHandle;
  private readonly _startTime: number;
  private _exitCode: number | undefined;
  private _waitPromise?: Promise<CommandResult>;
  private _killed = false;

  constructor(handle: CommandHandle, startTime: number, options?: SpawnProcessOptions) {
    super(options);
    this.pid = String(handle.pid);
    this._handle = handle;
    this._startTime = startTime;
  }

  get exitCode(): number | undefined {
    return this._exitCode;
  }

  wait(): Promise<CommandResult> {
    this._waitPromise ??= this._doWait();
    return this._waitPromise;
  }

  private async _doWait(): Promise<CommandResult> {
    let exitCode: number;
    let timedOut = false;
    let error: string | undefined;
    try {
      exitCode = (await this._handle.wait()).exitCode;
    } catch (err) {
      if (err instanceof CommandExitError) {
        exitCode = err.exitCode;
      } else if ((err as { name?: string })?.name === 'TimeoutError') {
        exitCode = TIMEOUT_EXIT_CODE;
        timedOut = true;
      } else {
        exitCode = this._killed ? 137 : 1;
        error = err instanceof Error ? err.message : String(err);
      }
    }
    this._exitCode = exitCode;
    return {
      success: exitCode === 0,
      exitCode,
      stdout: this.stdout,
      stderr: this.stderr || error || '',
      executionTimeMs: Date.now() - this._startTime,
      killed: this._killed,
      timedOut,
    };
  }

  async kill(): Promise<boolean> {
    if (this._exitCode !== undefined) return false;
    this._killed = true;
    try {
      return await this._handle.kill();
    } catch {
      return false;
    }
  }

  async sendStdin(data: string): Promise<void> {
    await this._handle.sendStdin(data);
  }

  async closeStdin(): Promise<void> {
    await this._handle.closeStdin();
  }
}

/** Runs each Mastra process as a background BlinkVM command with live output. */
export class BlinkVMProcessManager extends SandboxProcessManager<BlinkVMSandbox> {
  async spawn(command: string, options: SpawnProcessOptions = {}): Promise<ProcessHandle> {
    const env = Object.fromEntries(
      Object.entries(options.env ?? {}).filter((entry): entry is [string, string] => entry[1] !== undefined),
    );
    const cwd = options.cwd ?? this.sandbox.workingDirectory;
    // Output can arrive before the handle exists; hold it until then.
    let handle: BlinkVMProcessHandle | undefined;
    const early: Array<['out' | 'err', string]> = [];
    const route = (stream: 'out' | 'err') => (data: string) => {
      if (!handle) {
        early.push([stream, data]);
      } else if (stream === 'out') {
        handle.emitStdout(data);
      } else {
        handle.emitStderr(data);
      }
    };
    const startTime = Date.now();
    const native = await this.sandbox.blinkvm.commands.run(command, {
      background: true,
      ...(cwd ? { cwd } : {}),
      ...(Object.keys(env).length > 0 ? { envs: env } : {}),
      // 0 = no deadline; the SDK's own default would stop a process after 60 s.
      timeoutMs: options.timeout ?? 0,
      stdin: options.stdinMode !== 'ignore',
      onStdout: route('out'),
      onStderr: route('err'),
    });
    handle = new BlinkVMProcessHandle(native, startTime, options);
    for (const [stream, data] of early) {
      if (stream === 'out') handle.emitStdout(data);
      else handle.emitStderr(data);
    }
    this._tracked.set(handle.pid, handle);
    return handle;
  }

  async list(): Promise<ProcessInfo[]> {
    return Array.from(this._tracked.values()).map(handle => ({
      pid: handle.pid,
      command: handle.command,
      running: handle.exitCode === undefined,
      ...(handle.exitCode !== undefined ? { exitCode: handle.exitCode } : {}),
    }));
  }
}

