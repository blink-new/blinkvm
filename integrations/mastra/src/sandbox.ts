import { MastraSandbox, SandboxNotReadyError } from '@mastra/core/workspace';
import type {
  MastraSandboxOptions,
  ProviderStatus,
  SandboxInfo,
  SandboxStartResult,
} from '@mastra/core/workspace';
import { Sandbox } from '@blinkdotnew/blinkvm';
import type { ConnectionOpts, SandboxOpts } from '@blinkdotnew/blinkvm';

import { BlinkVMProcessManager } from './process-manager.js';

/** Where commands start unless `workingDirectory` says otherwise: the default image's user home. */
const DEFAULT_WORKING_DIRECTORY = '/home/user';

export interface BlinkVMSandboxOptions extends Omit<MastraSandboxOptions, 'processes'> {
  /** Logical id for this sandbox in Mastra. Generated when omitted. */
  id?: string;
  /** BlinkVM API key. Defaults to `BLINK_SANDBOX_API_KEY`, then `BLINKVM_API_KEY`. */
  apiKey?: string;
  /** BlinkVM API URL. Defaults to the hosted API. */
  apiUrl?: string;
  /** Template to boot from. Defaults to BlinkVM's `default` image (Debian 12, Node.js 22, Python 3). */
  template?: string;
  /** Reattach to this BlinkVM sandbox on start (resuming it if paused) instead of creating one. */
  sandboxId?: string;
  /** Sandbox lifetime in ms, at most 24 hours. Default 1 hour. Paused time doesn't count. */
  lifetimeMs?: number;
  /** A BlinkVM size name (`small`, `medium`, `large`, ...). */
  size?: string;
  /** Metadata stored on the sandbox. */
  metadata?: Record<string, string>;
  /** `false` blocks all outbound traffic. */
  allowInternetAccess?: boolean;
  /** Default timeout in ms for foreground commands. None by default. */
  timeout?: number;
  /** Directory commands start in. Defaults to `/home/user`. */
  workingDirectory?: string;
  /** Replaces the instructions this sandbox gives the agent. */
  instructions?: string;
}

/**
 * A Mastra workspace sandbox backed by a BlinkVM Linux microVM.
 *
 * `stop()` pauses the microVM (memory and running processes are kept); the next
 * `start()` resumes it. `destroy()` deletes it.
 */
export class BlinkVMSandbox extends MastraSandbox {
  readonly id: string;
  readonly name = 'BlinkVMSandbox';
  readonly provider = 'blinkvm';
  status: ProviderStatus = 'pending';
  declare readonly processes: BlinkVMProcessManager;

  private _sandbox: Sandbox | null = null;
  private _sandboxId?: string;
  private _createdAt: Date | null = null;
  private readonly _options: BlinkVMSandboxOptions;

  constructor(options: BlinkVMSandboxOptions = {}) {
    super({
      ...options,
      name: 'BlinkVMSandbox',
      processes: new BlinkVMProcessManager(),
      workingDirectory: options.workingDirectory ?? DEFAULT_WORKING_DIRECTORY,
    });
    this.id = options.id ?? `blinkvm-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
    this._options = options;
    this._sandboxId = options.sandboxId;
    if (options.timeout !== undefined) this.defaultCommandTimeout = options.timeout;
  }

  /** The `@blinkdotnew/blinkvm` sandbox, for ports, files, snapshots and other native calls. */
  get blinkvm(): Sandbox {
    if (!this._sandbox) throw new SandboxNotReadyError(this.id);
    return this._sandbox;
  }

  /** The BlinkVM sandbox id. Persist it and pass it as `sandboxId` to reattach later. */
  get sandboxId(): string | undefined {
    return this._sandbox?.sandboxId ?? this._sandboxId;
  }

  private _connection(): ConnectionOpts {
    return {
      ...(this._options.apiKey ? { apiKey: this._options.apiKey } : {}),
      ...(this._options.apiUrl ? { apiUrl: this._options.apiUrl } : {}),
    };
  }

  private _createOptions(): SandboxOpts {
    const o = this._options;
    return {
      ...this._connection(),
      ...(o.template ? { template: o.template } : {}),
      timeoutMs: o.lifetimeMs ?? 3_600_000,
      ...(o.size ? { size: o.size } : {}),
      metadata: { ...o.metadata, mastraSandboxId: this.id },
      ...(o.allowInternetAccess !== undefined ? { allowInternetAccess: o.allowInternetAccess } : {}),
    };
  }

  async start(): Promise<SandboxStartResult> {
    if (this._sandboxId) {
      try {
        // Connecting resumes a paused sandbox.
        this._sandbox = await Sandbox.connect(this._sandboxId, this._connection());
        this._createdAt ??= new Date();
        return { outcome: 'connected' };
      } catch (error) {
        if ((error as { name?: string })?.name !== 'SandboxNotFoundError') throw error;
      }
    }
    this._sandbox = await Sandbox.create(this._createOptions());
    this._sandboxId = this._sandbox.sandboxId;
    this._createdAt = new Date();
    return { outcome: 'created' };
  }

  async stop(): Promise<void> {
    if (!this._sandbox) return;
    await this._sandbox.pause();
    this._sandbox = null;
  }

  async destroy(): Promise<void> {
    const id = this.sandboxId;
    this._sandbox = null;
    this._sandboxId = undefined;
    if (id) await Sandbox.kill(id, this._connection());
  }

  async getInfo(): Promise<SandboxInfo> {
    return {
      id: this.id,
      name: this.name,
      provider: this.provider,
      status: this.status,
      createdAt: this._createdAt ?? new Date(),
      metadata: { ...(this.sandboxId ? { blinkvmSandboxId: this.sandboxId } : {}) },
    };
  }

  getInstructions(): string {
    if (this._options.instructions) return this._options.instructions;
    const parts = [
      'BlinkVM sandbox: an isolated Linux microVM (Debian 12 with Node.js 22, Python 3 and git unless a template says otherwise).',
      `Commands start in ${this.workingDirectory ?? DEFAULT_WORKING_DIRECTORY} and run as the user "user", who may use sudo.`,
    ];
    parts.push(
      this._options.allowInternetAccess === false ? 'Outbound internet access is blocked.' : 'Outbound internet access is allowed.',
    );
    parts.push(
      this._options.timeout !== undefined
        ? `Default command timeout: ${Math.ceil(this._options.timeout / 1000)}s.`
        : 'Commands run until they exit unless a timeout is set.',
    );
    return parts.join(' ');
  }
}
