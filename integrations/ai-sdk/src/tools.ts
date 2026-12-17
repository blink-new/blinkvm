import { randomUUID } from 'node:crypto';
import type { Sandbox } from '@blinkdotnew/blinkvm';
import { tool } from 'ai';
import type { Tool } from 'ai';
import { z } from 'zod';

import { LazySandbox, resolvePath, settle, truncate } from './sandbox.js';
import type { BlinkVMSandboxOptions } from './sandbox.js';

export interface BlinkVMToolsOptions extends BlinkVMSandboxOptions {
  /** Kill a command or code run after this many ms. Default 120 000; 0 for no limit. */
  commandTimeoutMs?: number;
  /** Characters kept from each output stream and from files read. Default 30 000. */
  maxOutputLength?: number;
}

const LANGUAGES = {
  python: { extension: 'py', command: 'python3' },
  javascript: { extension: 'mjs', command: 'node' },
} as const;

interface CommandOutput {
  stdout: string;
  stderr: string;
  exitCode: number;
}

/** The four tools; they share one sandbox. */
export type BlinkVMToolSet = {
  runCode: Tool<{ language: 'python' | 'javascript'; code: string }, CommandOutput>;
  runCommand: Tool<{ command: string }, CommandOutput>;
  readFile: Tool<{ path: string }, { path: string; content: string }>;
  writeFile: Tool<{ path: string; content: string }, { path: string; bytes: number }>;
};

const commandOutput = z.object({ stdout: z.string(), stderr: z.string(), exitCode: z.number() });

function makeTools(lazy: LazySandbox, options: BlinkVMToolsOptions): BlinkVMToolSet {
  const timeoutMs = options.commandTimeoutMs ?? 120_000;
  const max = options.maxOutputLength ?? 30_000;
  const cwd = lazy.workingDirectory;

  const exec = async (sandbox: Sandbox, command: string, signal: AbortSignal | undefined) => {
    const result = await settle(sandbox.commands.run(command, { cwd, timeoutMs, ...(signal ? { signal } : {}) }));
    return { stdout: truncate(result.stdout, max), stderr: truncate(result.stderr, max), exitCode: result.exitCode };
  };

  return {
    runCode: tool({
      description:
        'Run a Python or JavaScript (Node.js) program in an isolated BlinkVM Linux sandbox and return its stdout, stderr and exit code. ' +
        'Each run is a fresh process; files written to the sandbox persist between runs. Print what you need to see.',
      inputSchema: z.object({
        language: z.enum(['python', 'javascript']).default('python').describe('Language of the program.'),
        code: z.string().describe('The complete program to run.'),
      }),
      outputSchema: commandOutput,
      execute: async ({ language, code }, { abortSignal }) => {
        const sandbox = await lazy.get();
        const { extension, command } = LANGUAGES[language];
        const file = `/tmp/blinkvm-ai-sdk/${randomUUID()}.${extension}`;
        await sandbox.files.write(file, code, abortSignal ? { signal: abortSignal } : {});
        return exec(sandbox, `${command} ${file}; status=$?; rm -f ${file}; exit $status`, abortSignal);
      },
    }),

    runCommand: tool({
      description:
        `Run a bash command in an isolated BlinkVM Linux sandbox (Debian with Python 3, Node.js and git) and return its stdout, stderr and exit code. ` +
        `Commands start in ${cwd}; the user may use sudo.`,
      inputSchema: z.object({
        command: z.string().describe('The bash command or script to run.'),
      }),
      outputSchema: commandOutput,
      execute: async ({ command }, { abortSignal }) => exec(await lazy.get(), command, abortSignal),
    }),

    readFile: tool({
      description: `Read a text file from the BlinkVM sandbox. Relative paths resolve against ${cwd}.`,
      inputSchema: z.object({
        path: z.string().describe('Path of the file to read.'),
      }),
      outputSchema: z.object({ path: z.string(), content: z.string() }),
      execute: async ({ path }, { abortSignal }) => {
        const sandbox = await lazy.get();
        const absolute = resolvePath(cwd, path);
        const content = await sandbox.files.read(absolute, abortSignal ? { signal: abortSignal } : {});
        return { path: absolute, content: truncate(content, max) };
      },
    }),

    writeFile: tool({
      description: `Write a text file in the BlinkVM sandbox, creating parent folders and replacing any existing file. Relative paths resolve against ${cwd}.`,
      inputSchema: z.object({
        path: z.string().describe('Path of the file to write.'),
        content: z.string().describe('The full content of the file.'),
      }),
      outputSchema: z.object({ path: z.string(), bytes: z.number() }),
      execute: async ({ path, content }, { abortSignal }) => {
        const sandbox = await lazy.get();
        const absolute = resolvePath(cwd, path);
        await sandbox.files.write(absolute, content, abortSignal ? { signal: abortSignal } : {});
        return { path: absolute, bytes: Buffer.byteLength(content) };
      },
    }),
  };
}


export interface BlinkVMTools extends AsyncDisposable {
  /** `runCode`, `runCommand`, `readFile` and `writeFile`, sharing one sandbox. Pass them to `generateText({ tools })`. */
  readonly tools: BlinkVMToolSet;
  /** The sandbox the tools use, created on the first call. */
  sandbox(): Promise<Sandbox>;
  /** The BlinkVM sandbox id, once there is one. */
  readonly sandboxId: string | undefined;
  /** Deletes the sandbox if these tools created it. */
  close(): Promise<void>;
}

/**
 * AI SDK tools that run code, run commands, and read and write files in one BlinkVM sandbox.
 *
 * The sandbox is created on the first tool call (or reattached with `sandboxId`, or yours with `sandbox`).
 * Call `close()` (or use `await using`) to delete a sandbox the tools created.
 */
export function createBlinkVMTools(options: BlinkVMToolsOptions = {}): BlinkVMTools {
  const lazy = new LazySandbox(options);
  const close = () => lazy.close();
  return {
    tools: makeTools(lazy, options),
    sandbox: () => lazy.get(),
    get sandboxId() {
      return lazy.sandboxId;
    },
    close,
    [Symbol.asyncDispose]: close,
  };
}
