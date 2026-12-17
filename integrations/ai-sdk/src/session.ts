import type { CommandHandle, Sandbox } from '@blinkdotnew/blinkvm';
import type {
  Experimental_SandboxDirectoryEntry as SandboxDirectoryEntry,
  Experimental_SandboxFileStat as SandboxFileStat,
  Experimental_SandboxProcess as SandboxProcess,
  Experimental_SandboxSession as SandboxSession,
} from 'ai';

import { LazySandbox, resolvePath, settle } from './sandbox.js';
import type { BlinkVMSandboxOptions } from './sandbox.js';

export interface BlinkVMSandboxSessionOptions extends BlinkVMSandboxOptions {
  /** Kill a `run` or `spawn` command after this many ms. Default 0: no limit (the caller's `abortSignal` still kills it). */
  commandTimeoutMs?: number;
}

// Exit codes of the path scripts, distinct from the ones bash and coreutils use for their own errors.
const NOT_FOUND = 3;
const WRONG_TYPE = 4;

// The path scripts read the path from $P (an environment variable, so it is never parsed as shell).
// `[ -e ]` is false both for missing paths and for paths that cannot be resolved, so open the path to tell them apart.
const EXIT_MISSING = `
exit_missing() {
  error=$(LC_ALL=C; : 2>&1 < "$P")
  case $error in
    *": No such file or directory" | *": Not a directory") exit ${NOT_FOUND} ;;
  esac
  echo "\${error:-Cannot access $P}" >&2
  exit 1
}
`;

const STAT_SCRIPT = `${EXIT_MISSING}
[ -e "$P" ] || exit_missing
if [ -f "$P" ]; then type=file; elif [ -d "$P" ]; then type=directory; else type=other; fi
size=$(stat -L -c %s -- "$P") || exit 1
printf '%s %s' "$type" "$size"
`;

const LIST_SCRIPT = `${EXIT_MISSING}
if [ ! -d "$P" ]; then
  [ -e "$P" ] || exit_missing
  echo "Not a directory" >&2
  exit ${WRONG_TYPE}
fi
cd -P -- "$P" || exit 1
[ -r . ] || { echo "Permission denied" >&2; exit 1; }
shopt -s dotglob nullglob
for name in *; do
  if [ -L "$name" ]; then type=symlink
  elif [ -f "$name" ]; then type=file
  elif [ -d "$name" ]; then type=directory
  else type=other
  fi
  printf '%s %s\\0' "$type" "$name"
done
`;

const DELETE_SCRIPT = `${EXIT_MISSING}
if [ -d "$P" ] && [ ! -L "$P" ]; then
  echo "Is a directory" >&2
  exit ${WRONG_TYPE}
fi
[ -e "$P" ] || [ -L "$P" ] || exit_missing
rm -f -- "$P"
`;

// `ai` exports the session type but not each method's options, so they are read off the methods.
type Options<K extends keyof SandboxSession> = SandboxSession[K] extends (options: infer O) => unknown ? O : never;
type RunOptions = Options<'run'>;
type SpawnOptions = Omit<RunOptions, 'maxOutputLength'> & { stdin?: boolean };
type SpawnOptionsWithStdin = SpawnOptions & { stdin: true };
type SpawnOptionsWithoutStdin = SpawnOptions & { stdin?: false };
type WritableSandboxProcess = SandboxProcess & { readonly stdin: WritableStream<Uint8Array> };
type ReadFileOptions = Options<'readFile'>;
type ReadBinaryFileOptions = Options<'readBinaryFile'>;
type ReadTextFileOptions = Options<'readTextFile'>;
type WriteFileOptions = Options<'writeFile'>;
type WriteBinaryFileOptions = Options<'writeBinaryFile'>;
type WriteTextFileOptions = Options<'writeTextFile'>;
type StatOptions = Options<'stat'>;
type ListDirectoryOptions = Options<'listDirectory'>;
type DeleteFileOptions = Options<'deleteFile'>;

const isNotFound = (error: unknown) =>
  ['FileNotFoundError', 'NotFoundError'].includes((error as { name?: string })?.name ?? '');

const signalOpts = (signal: AbortSignal | undefined) => (signal ? { signal } : {});

/**
 * An AI SDK `Experimental_SandboxSession` backed by a BlinkVM Linux microVM. Pass it as `experimental_sandbox`
 * to `generateText`, `streamText` or `ToolLoopAgent`, for tools such as `@ai-sdk/tool-bash`.
 *
 * The sandbox is created on first use (or reattached with `sandboxId`, or yours with `sandbox`).
 * `close()` (or `await using`) deletes a sandbox the session created.
 */
export class BlinkVMSandboxSession implements SandboxSession, AsyncDisposable {
  private readonly lazy: LazySandbox;
  private readonly commandTimeoutMs: number;

  constructor(private readonly options: BlinkVMSandboxSessionOptions = {}) {
    this.lazy = new LazySandbox(options);
    this.commandTimeoutMs = options.commandTimeoutMs ?? 0;
  }

  /** The `@blinkdotnew/blinkvm` sandbox, created on the first call. */
  sandbox(): Promise<Sandbox> {
    return this.lazy.get();
  }

  /** The BlinkVM sandbox id, once there is one. */
  get sandboxId(): string | undefined {
    return this.lazy.sandboxId;
  }

  /** Deletes the sandbox if this session created it. */
  close(): Promise<void> {
    return this.lazy.close();
  }

  [Symbol.asyncDispose](): Promise<void> {
    return this.close();
  }

  get description(): string {
    return [
      'BlinkVM sandbox: an isolated Linux microVM (Debian 12 with Node.js 22, Python 3 and git unless a template says otherwise).',
      `Commands run in bash as the user "user", who may use sudo, and start in ${this.lazy.workingDirectory}.`,
      this.options.allowInternetAccess === false ? 'Outbound internet access is blocked.' : 'Outbound internet access is allowed.',
      'Files persist for the lifetime of the sandbox.',
    ].join('\n');
  }

  private path(path: string): string {
    return resolvePath(this.lazy.workingDirectory, path);
  }

  async run({ command, workingDirectory, env, abortSignal, maxOutputLength }: RunOptions) {
    abortSignal?.throwIfAborted();
    const handle = await this.start(command, { workingDirectory, env, stdin: false });
    const onAbort = () => void handle.kill().catch(() => {});
    abortSignal?.addEventListener('abort', onAbort, { once: true });
    try {
      const { exitCode, stdout, stderr } = await settle(handle.wait()).catch(error => {
        abortSignal?.throwIfAborted();
        throw error;
      });
      abortSignal?.throwIfAborted();
      if (maxOutputLength === undefined) return { exitCode, stdout, stderr };
      return {
        exitCode,
        stdout: stdout.slice(0, maxOutputLength),
        stderr: stderr.slice(0, maxOutputLength),
        stdoutLength: stdout.length,
        stderrLength: stderr.length,
      };
    } finally {
      abortSignal?.removeEventListener('abort', onAbort);
    }
  }

  spawn(options: SpawnOptionsWithStdin): Promise<WritableSandboxProcess>;
  spawn(options: SpawnOptionsWithoutStdin): Promise<SandboxProcess>;
  spawn(options: SpawnOptions): Promise<SandboxProcess | WritableSandboxProcess>;
  async spawn({ command, workingDirectory, env, abortSignal, stdin }: SpawnOptions) {
    abortSignal?.throwIfAborted();
    const encoder = new TextEncoder();
    const out = byteStream();
    const err = byteStream();
    const handle = await this.start(command, {
      workingDirectory,
      env,
      stdin: stdin === true,
      onStdout: data => out.push(encoder.encode(data)),
      onStderr: data => err.push(encoder.encode(data)),
    });

    const exited = settle(handle.wait()).then(
      result => {
        out.close();
        err.close();
        return { exitCode: result.exitCode };
      },
      error => {
        out.error(error);
        err.error(error);
        throw error;
      },
    );
    exited.catch(() => {});

    let aborted: Promise<never> | undefined;
    const onAbort = () => {
      aborted = Promise.reject(abortSignal!.reason);
      aborted.catch(() => {});
      void handle.kill().catch(() => {});
    };
    if (abortSignal) {
      if (abortSignal.aborted) onAbort();
      else abortSignal.addEventListener('abort', onAbort, { once: true });
      exited.finally(() => abortSignal.removeEventListener('abort', onAbort)).catch(() => {});
    }

    const process: SandboxProcess = {
      pid: handle.pid,
      stdout: out.stream,
      stderr: err.stream,
      wait: () => aborted ?? exited,
      kill: async () => {
        await handle.kill().catch(() => {});
      },
    };
    if (stdin !== true) return process;
    return { ...process, stdin: stdinStream(handle) } satisfies WritableSandboxProcess;
  }

  async readFile({ path, abortSignal }: ReadFileOptions): Promise<ReadableStream<Uint8Array> | null> {
    abortSignal?.throwIfAborted();
    const sandbox = await this.lazy.get();
    try {
      return await sandbox.files.read(this.path(path), { format: 'stream', ...signalOpts(abortSignal) });
    } catch (error) {
      if (isNotFound(error)) return null;
      throw error;
    }
  }

  async readBinaryFile({ path, abortSignal }: ReadBinaryFileOptions): Promise<Uint8Array | null> {
    abortSignal?.throwIfAborted();
    const sandbox = await this.lazy.get();
    try {
      return await sandbox.files.read(this.path(path), { format: 'bytes', ...signalOpts(abortSignal) });
    } catch (error) {
      if (isNotFound(error)) return null;
      throw error;
    }
  }

  async readTextFile({ path, encoding = 'utf-8', startLine, endLine, abortSignal }: ReadTextFileOptions) {
    const bytes = await this.readBinaryFile({ path, abortSignal });
    if (bytes == null) return null;
    const text = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString(encoding as BufferEncoding);
    return extractLines(text, startLine, endLine);
  }

  async writeFile({ path, content, abortSignal }: WriteFileOptions): Promise<void> {
    await this.writeBinaryFile({ path, content: await collect(content), abortSignal });
  }

  async writeBinaryFile({ path, content, abortSignal }: WriteBinaryFileOptions): Promise<void> {
    abortSignal?.throwIfAborted();
    const sandbox = await this.lazy.get();
    await sandbox.files.write(this.path(path), content, signalOpts(abortSignal));
  }

  async writeTextFile({ path, content, encoding = 'utf-8', abortSignal }: WriteTextFileOptions): Promise<void> {
    const buffer = Buffer.from(content, encoding as BufferEncoding);
    await this.writeBinaryFile({
      path,
      content: new Uint8Array(buffer.buffer, buffer.byteOffset, buffer.byteLength),
      abortSignal,
    });
  }

  async stat({ path, abortSignal }: StatOptions): Promise<SandboxFileStat | null> {
    const { exitCode, stdout, stderr } = await this.script(STAT_SCRIPT, path, abortSignal);
    if (exitCode === NOT_FOUND) return null;
    if (exitCode !== 0) throw new Error(`stat ${path} failed: ${stderr.trim() || `exit ${exitCode}`}`);
    const [type, size] = stdout.trim().split(' ');
    return { type: type as SandboxFileStat['type'], size: Number(size) };
  }

  async listDirectory({ path, abortSignal }: ListDirectoryOptions): Promise<SandboxDirectoryEntry[] | null> {
    const { exitCode, stdout, stderr } = await this.script(LIST_SCRIPT, path, abortSignal);
    if (exitCode === NOT_FOUND) return null;
    if (exitCode !== 0) throw new Error(`list ${path} failed: ${stderr.trim() || `exit ${exitCode}`}`);
    return stdout
      .split('\0')
      .filter(Boolean)
      .map(entry => {
        const space = entry.indexOf(' ');
        return { type: entry.slice(0, space) as SandboxDirectoryEntry['type'], name: entry.slice(space + 1) };
      });
  }

  async deleteFile({ path, abortSignal }: DeleteFileOptions): Promise<boolean> {
    const { exitCode, stderr } = await this.script(DELETE_SCRIPT, path, abortSignal);
    if (exitCode === NOT_FOUND) return false;
    if (exitCode !== 0) throw new Error(`delete ${path} failed: ${stderr.trim() || `exit ${exitCode}`}`);
    return true;
  }

  private async script(script: string, path: string, abortSignal: AbortSignal | undefined) {
    abortSignal?.throwIfAborted();
    const sandbox = await this.lazy.get();
    return settle(
      sandbox.commands.run(script, {
        cwd: this.lazy.workingDirectory,
        envs: { P: this.path(path) },
        timeoutMs: 60_000,
        ...signalOpts(abortSignal),
      }),
    );
  }

  /** Starts `command` in the background, in bash, with stdin closed unless asked for. */
  private async start(
    command: string,
    o: {
      workingDirectory?: string;
      env?: Record<string, string>;
      stdin: boolean;
      onStdout?: (data: string) => void;
      onStderr?: (data: string) => void;
    },
  ): Promise<CommandHandle> {
    const sandbox = await this.lazy.get();
    return sandbox.commands.run(o.stdin ? command : `exec </dev/null\n${command}`, {
      background: true,
      cwd: o.workingDirectory === undefined ? this.lazy.workingDirectory : this.path(o.workingDirectory),
      timeoutMs: this.commandTimeoutMs,
      ...(o.env ? { envs: o.env } : {}),
      ...(o.onStdout ? { onStdout: o.onStdout } : {}),
      ...(o.onStderr ? { onStderr: o.onStderr } : {}),
    });
  }
}

/** A byte stream fed by callbacks; chunks pushed after the reader cancels are dropped. */
function byteStream() {
  let controller!: ReadableStreamDefaultController<Uint8Array>;
  let open = true;
  const stream = new ReadableStream<Uint8Array>({
    start: c => {
      controller = c;
    },
    cancel: () => {
      open = false;
    },
  });
  return {
    stream,
    push(chunk: Uint8Array) {
      if (open) controller.enqueue(chunk);
    },
    close() {
      if (open) controller.close();
      open = false;
    },
    error(reason: unknown) {
      if (open) controller.error(reason);
      open = false;
    },
  };
}

function stdinStream(handle: CommandHandle): WritableStream<Uint8Array> {
  // Closing stdin of a process that already exited is not an error. BlinkVM answers 404 `session_not_found`
  // once the process is gone, and "file already closed" while it is exiting.
  const close = () =>
    handle.closeStdin().catch(error => {
      const e = error as { code?: string; message?: string };
      if (e?.code !== 'session_not_found' && !/already closed/i.test(String(e?.message))) throw error;
    });
  return new WritableStream<Uint8Array>({
    write: chunk => handle.sendStdin(chunk),
    close,
    abort: () => close().catch(() => {}),
  });
}

async function collect(stream: ReadableStream<Uint8Array>): Promise<Uint8Array> {
  const chunks: Uint8Array[] = [];
  let length = 0;
  for await (const chunk of stream as unknown as AsyncIterable<Uint8Array>) {
    chunks.push(chunk);
    length += chunk.byteLength;
  }
  const bytes = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return bytes;
}

/** A 1-based inclusive line range, keeping the file's line ending (as the AI SDK's sandboxes do). */
function extractLines(text: string, startLine?: number, endLine?: number): string {
  if (startLine == null && endLine == null) return text;
  const ending = text.includes('\r\n') ? '\r\n' : text.includes('\n') ? '\n' : text.includes('\r') ? '\r' : '\n';
  const lines = text.split(ending);
  const start = Math.max(1, startLine ?? 1) - 1;
  const end = Math.min(lines.length, endLine ?? lines.length);
  return lines.slice(start, end).join(ending);
}
