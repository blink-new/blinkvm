import { posix } from 'node:path';
import { Sandbox } from '@blinkdotnew/blinkvm';
import type { CommandResult, ConnectionOpts, SandboxOpts } from '@blinkdotnew/blinkvm';

/** Where commands start and relative paths resolve unless `workingDirectory` says otherwise: the default image's user home. */
export const DEFAULT_WORKING_DIRECTORY = '/home/user';

/** How to get the BlinkVM sandbox: create one, reattach to one by id, or use one you already have. */
export interface BlinkVMSandboxOptions {
  /** BlinkVM API key. Defaults to `BLINK_SANDBOX_API_KEY`, then `BLINKVM_API_KEY`. */
  apiKey?: string;
  /** BlinkVM API URL. Defaults to the hosted API. */
  apiUrl?: string;
  /** Template to boot from. Defaults to BlinkVM's `default` image (Debian 12, Node.js 22, Python 3). */
  template?: string;
  /** A BlinkVM size name (`small`, `medium`, `large`, ...). */
  size?: string;
  /** Sandbox lifetime in ms, at most 24 hours. Default 1 hour. */
  lifetimeMs?: number;
  /** Metadata stored on the sandbox. */
  metadata?: Record<string, string>;
  /** Environment variables for every command. */
  envs?: Record<string, string>;
  /** `false` blocks all outbound traffic. */
  allowInternetAccess?: boolean;
  /** Reattach to this BlinkVM sandbox (resuming it if paused) instead of creating one. You own its lifetime. */
  sandboxId?: string;
  /** Use this `@blinkdotnew/blinkvm` sandbox. You own its lifetime. */
  sandbox?: Sandbox;
  /** Directory commands start in and relative paths resolve against. Defaults to `/home/user`. */
  workingDirectory?: string;
}

/**
 * Gets the BlinkVM sandbox on first use. `close()` deletes it only if this helper created it;
 * a `sandbox` or `sandboxId` you pass stays yours. Concurrent first calls share one create.
 */
export class LazySandbox {
  private _sandbox: Sandbox | undefined;
  private _pending: Promise<Sandbox> | undefined;
  private _created = false;

  constructor(private readonly options: BlinkVMSandboxOptions) {
    this._sandbox = options.sandbox;
  }

  get sandboxId(): string | undefined {
    return this._sandbox?.sandboxId ?? this.options.sandboxId;
  }

  get workingDirectory(): string {
    return this.options.workingDirectory ?? DEFAULT_WORKING_DIRECTORY;
  }

  get(): Promise<Sandbox> {
    if (this._sandbox) return Promise.resolve(this._sandbox);
    this._pending ??= this._open().then(
      sandbox => {
        this._sandbox = sandbox;
        this._pending = undefined;
        return sandbox;
      },
      error => {
        this._pending = undefined;
        throw error;
      },
    );
    return this._pending;
  }

  /** Deletes the sandbox if this helper created it. Safe to call more than once. */
  async close(): Promise<void> {
    const pending = this._pending;
    if (pending) await pending.catch(() => {});
    const sandbox = this._sandbox;
    if (!sandbox || !this._created) return;
    this._sandbox = undefined;
    this._created = false;
    await Sandbox.kill(sandbox.sandboxId, connection(this.options));
  }

  private async _open(): Promise<Sandbox> {
    const o = this.options;
    if (o.sandboxId) {
      try {
        return await Sandbox.connect(o.sandboxId, connection(o));
      } catch (error) {
        if ((error as { name?: string })?.name !== 'SandboxNotFoundError') throw error;
      }
    }
    const sandbox = await Sandbox.create(createOptions(o));
    this._created = true;
    return sandbox;
  }
}

export function connection(o: BlinkVMSandboxOptions): ConnectionOpts {
  return {
    ...(o.apiKey ? { apiKey: o.apiKey } : {}),
    ...(o.apiUrl ? { apiUrl: o.apiUrl } : {}),
  };
}

export function createOptions(o: BlinkVMSandboxOptions): SandboxOpts {
  return {
    ...connection(o),
    ...(o.template ? { template: o.template } : {}),
    timeoutMs: o.lifetimeMs ?? 3_600_000,
    ...(o.size ? { size: o.size } : {}),
    ...(o.metadata ? { metadata: o.metadata } : {}),
    ...(o.envs ? { envs: o.envs } : {}),
    ...(o.allowInternetAccess !== undefined ? { allowInternetAccess: o.allowInternetAccess } : {}),
  };
}

/** `path` as an absolute path, relative ones resolved against `base`. */
export function resolvePath(base: string, path: string): string {
  return posix.isAbsolute(path) ? path : posix.join(base, path);
}

/** A finished command's result; a non-zero exit is a result, not an error. */
export async function settle(run: Promise<CommandResult>): Promise<CommandResult> {
  try {
    return await run;
  } catch (error) {
    const exit = error as { name?: string; result?: CommandResult };
    if (exit?.name === 'CommandExitError' && exit.result) return exit.result;
    throw error;
  }
}

/** Keeps the first `max` characters and says how many were cut. */
export function truncate(text: string, max: number): string {
  if (text.length <= max) return text;
  return `${text.slice(0, max)}\n[Output truncated: ${text.length - max} characters omitted.]`;
}
