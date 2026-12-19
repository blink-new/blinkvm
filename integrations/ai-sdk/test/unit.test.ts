import { generateText, isStepCount } from 'ai';
import { MockLanguageModelV4 } from 'ai/test';
import { afterEach, describe, expect, it, vi } from 'vitest';

const sdk = vi.hoisted(() => {
  class CommandExitError extends Error {
    constructor(readonly result: { stdout: string; stderr: string; exitCode: number }) {
      super(`exit ${result.exitCode}`);
      this.name = 'CommandExitError';
    }
  }
  const native = (id = 'sbx-1') => ({
    sandboxId: id,
    commands: { run: vi.fn() },
    files: { read: vi.fn(), write: vi.fn(async (..._args: unknown[]) => ({})) },
  });
  const Sandbox = { create: vi.fn(), connect: vi.fn(), kill: vi.fn(async () => true) };
  return { CommandExitError, Sandbox, native };
});

vi.mock('@blinkdotnew/blinkvm', () => ({ Sandbox: sdk.Sandbox, CommandExitError: sdk.CommandExitError }));

import { BlinkVMSandboxSession, createBlinkVMTools } from '../src/index.js';

const call = { toolCallId: 't', messages: [], context: {} };
const ok = (stdout = '', stderr = '') => ({ exitCode: 0, stdout, stderr });

/** A background command handle that emits `stdout`, then exits with `exitCode`. */
function handle(pid: number, exitCode: number, stdout = '') {
  return (_cmd: string, opts: { onStdout?: (d: string) => void }) => {
    if (stdout) opts.onStdout?.(stdout);
    return Promise.resolve({
      pid,
      wait: vi.fn(async () => {
        if (exitCode !== 0) throw new sdk.CommandExitError({ stdout, stderr: 'bad', exitCode });
        return ok(stdout);
      }),
      kill: vi.fn(async () => true),
      sendStdin: vi.fn(async () => {}),
      closeStdin: vi.fn(async () => {}),
    });
  };
}

afterEach(() => vi.clearAllMocks());

describe('createBlinkVMTools', () => {
  it('creates one sandbox on first use with mapped options, and deletes it on close', async () => {
    const native = sdk.native();
    sdk.Sandbox.create.mockResolvedValue(native);
    native.commands.run.mockResolvedValue(ok('hi\n'));
    const blinkvm = createBlinkVMTools({ apiKey: 'odr_k', template: 'py', size: 'medium', lifetimeMs: 1000, metadata: { a: 'b' } });
    expect(sdk.Sandbox.create).not.toHaveBeenCalled();

    await Promise.all([
      blinkvm.tools.runCommand.execute!({ command: 'echo hi' }, call),
      blinkvm.tools.runCommand.execute!({ command: 'echo hi' }, call),
    ]);

    expect(sdk.Sandbox.create).toHaveBeenCalledTimes(1);
    expect(sdk.Sandbox.create).toHaveBeenCalledWith({
      apiKey: 'odr_k',
      template: 'py',
      timeoutMs: 1000,
      size: 'medium',
      metadata: { a: 'b' },
    });
    expect(blinkvm.sandboxId).toBe('sbx-1');
    await blinkvm.close();
    await blinkvm.close();
    expect(sdk.Sandbox.kill).toHaveBeenCalledTimes(1);
    expect(sdk.Sandbox.kill).toHaveBeenCalledWith('sbx-1', { apiKey: 'odr_k' });
  });

  it('returns a failed command as a result, in the working directory, with output truncated', async () => {
    const native = sdk.native();
    sdk.Sandbox.create.mockResolvedValue(native);
    native.commands.run.mockRejectedValue(new sdk.CommandExitError({ stdout: 'x'.repeat(12), stderr: 'boom', exitCode: 2 }));
    const blinkvm = createBlinkVMTools({ maxOutputLength: 5, commandTimeoutMs: 9000 });

    const result = await blinkvm.tools.runCommand.execute!({ command: 'false' }, call);

    expect(result).toEqual({ exitCode: 2, stdout: 'xxxxx\n[Output truncated: 7 characters omitted.]', stderr: 'boom' });
    expect(native.commands.run).toHaveBeenCalledWith('false', { cwd: '/home/user', timeoutMs: 9000 });
  });

  it('runs Python and JavaScript programs from a temporary file', async () => {
    const native = sdk.native();
    sdk.Sandbox.create.mockResolvedValue(native);
    native.commands.run.mockResolvedValue(ok('42\n'));
    const blinkvm = createBlinkVMTools();

    expect(await blinkvm.tools.runCode.execute!({ language: 'python', code: 'print(6*7)' }, call)).toEqual(ok('42\n'));
    await blinkvm.tools.runCode.execute!({ language: 'javascript', code: 'console.log(42)' }, call);

    const [pyPath, pyCode] = native.files.write.mock.calls[0] as unknown as [string, string];
    expect(pyPath).toMatch(/^\/tmp\/blinkvm-ai-sdk\/.+\.py$/);
    expect(pyCode).toBe('print(6*7)');
    expect(native.commands.run.mock.calls[0]![0]).toBe(`python3 ${pyPath}; status=$?; rm -f ${pyPath}; exit $status`);
    expect(native.commands.run.mock.calls[1]![0]).toMatch(/^node \/tmp\/blinkvm-ai-sdk\/.+\.mjs;/);
  });

  it('reads and writes files, resolving relative paths against the working directory', async () => {
    const native = sdk.native();
    sdk.Sandbox.create.mockResolvedValue(native);
    native.files.read.mockResolvedValue('hello');
    const blinkvm = createBlinkVMTools({ workingDirectory: '/work' });

    expect(await blinkvm.tools.writeFile.execute!({ path: 'a/b.txt', content: 'héllo' }, call)).toEqual({ path: '/work/a/b.txt', bytes: 6 });
    expect(native.files.write).toHaveBeenCalledWith('/work/a/b.txt', 'héllo', {});
    expect(await blinkvm.tools.readFile.execute!({ path: '/etc/hostname' }, call)).toEqual({ path: '/etc/hostname', content: 'hello' });
  });

  it('reattaches by sandboxId, falls back to a new sandbox when it is gone, and keeps sandboxes it did not create', async () => {
    sdk.Sandbox.connect.mockResolvedValueOnce(sdk.native('sbx-old'));
    const a = createBlinkVMTools({ sandboxId: 'sbx-old' });
    expect((await a.sandbox()).sandboxId).toBe('sbx-old');
    await a.close();
    expect(sdk.Sandbox.kill).not.toHaveBeenCalled();

    sdk.Sandbox.connect.mockRejectedValueOnce(Object.assign(new Error('gone'), { name: 'SandboxNotFoundError' }));
    sdk.Sandbox.create.mockResolvedValueOnce(sdk.native('sbx-new'));
    const b = createBlinkVMTools({ sandboxId: 'sbx-old' });
    expect((await b.sandbox()).sandboxId).toBe('sbx-new');

    const mine = sdk.native('sbx-mine');
    const c = createBlinkVMTools({ sandbox: mine as never });
    expect(await c.sandbox()).toBe(mine);
    await c.close();
    expect(sdk.Sandbox.kill).not.toHaveBeenCalled();
    expect(sdk.Sandbox.create).toHaveBeenCalledTimes(1);
  });

  it('works as generateText tools', async () => {
    const native = sdk.native();
    sdk.Sandbox.create.mockResolvedValue(native);
    native.commands.run.mockResolvedValue(ok('Linux\n'));
    const usage = {
      inputTokens: { total: 1, noCache: 1, cacheRead: 0, cacheWrite: 0 },
      outputTokens: { total: 1, text: 1, reasoning: 0 },
    };
    const model = new MockLanguageModelV4({
      doGenerate: [
        {
          content: [{ type: 'tool-call', toolCallId: 'c1', toolName: 'runCommand', input: JSON.stringify({ command: 'uname' }) }],
          finishReason: { unified: 'tool-calls', raw: undefined },
          usage,
          warnings: [],
        },
        { content: [{ type: 'text', text: 'done' }], finishReason: { unified: 'stop', raw: undefined }, usage, warnings: [] },
      ],
    });
    const blinkvm = createBlinkVMTools();

    const result = await generateText({ model, prompt: 'uname?', tools: blinkvm.tools, stopWhen: isStepCount(3) });

    expect(result.text).toBe('done');
    expect(result.steps[0]!.toolResults[0]!.output).toEqual(ok('Linux\n'));
    expect(model.doGenerateCalls[0]!.tools!.map(t => t.name)).toEqual(['runCode', 'runCommand', 'readFile', 'writeFile']);
  });
});

describe('BlinkVMSandboxSession', () => {
  const session = () => {
    const native = sdk.native();
    sdk.Sandbox.create.mockResolvedValue(native);
    return { native, s: new BlinkVMSandboxSession({ commandTimeoutMs: 5000 }) };
  };

  it('runs commands in the background with stdin closed and bounds output', async () => {
    const { native, s } = session();
    native.commands.run.mockImplementationOnce(handle(7, 1, 'abcdef'));

    const result = await s.run({ command: 'echo', workingDirectory: 'sub', env: { A: 'b' }, maxOutputLength: 3 });

    expect(result).toEqual({ exitCode: 1, stdout: 'abc', stderr: 'bad', stdoutLength: 6, stderrLength: 3 });
    expect(native.commands.run).toHaveBeenCalledWith('exec </dev/null\necho', {
      background: true,
      cwd: '/home/user/sub',
      timeoutMs: 5000,
      envs: { A: 'b' },
    });
  });

  it('kills a run when its signal aborts', async () => {
    const { native, s } = session();
    let finish!: () => void;
    const kill = vi.fn(async () => {
      finish();
      return true;
    });
    native.commands.run.mockResolvedValueOnce({
      pid: 1,
      wait: () => new Promise(r => (finish = () => r(ok()))),
      kill,
    });
    const abort = new AbortController();
    const running = s.run({ command: 'sleep 100', abortSignal: abort.signal });
    await vi.waitFor(() => expect(native.commands.run).toHaveBeenCalled());
    abort.abort(new Error('stop'));
    await expect(running).rejects.toThrow('stop');
    expect(kill).toHaveBeenCalled();
  });

  it('spawns a process that streams output, takes stdin and exits', async () => {
    const { native, s } = session();
    native.commands.run.mockImplementationOnce(handle(9, 0, 'tick\n'));

    const p = await s.spawn({ command: 'cat', stdin: true });
    const writer = p.stdin.getWriter();
    await writer.write(new TextEncoder().encode('x'));
    await writer.close();

    expect(await p.wait()).toEqual({ exitCode: 0 });
    expect(await new Response(p.stdout).text()).toBe('tick\n');
    expect(p.pid).toBe(9);
    const h = await native.commands.run.mock.results[0]!.value;
    expect(h.sendStdin).toHaveBeenCalledWith(new TextEncoder().encode('x'));
    expect(h.closeStdin).toHaveBeenCalled();
    expect(native.commands.run.mock.calls[0]![0]).toBe('cat');
  });

  it('treats closing stdin of a process that already exited as done', async () => {
    const { native, s } = session();
    native.commands.run.mockImplementationOnce(handle(3, 0));
    const p = await s.spawn({ command: 'true', stdin: true });
    const h = await native.commands.run.mock.results[0]!.value;
    h.closeStdin.mockRejectedValueOnce(Object.assign(new Error('no such session'), { code: 'session_not_found' }));
    await p.stdin.getWriter().close();
    expect(await p.wait()).toEqual({ exitCode: 0 });
  });

  it('reads files as text, bytes and line ranges, and returns null for missing files', async () => {
    const { native, s } = session();
    native.files.read.mockResolvedValueOnce(new TextEncoder().encode('a\nb\nc'));
    expect(await s.readTextFile({ path: 'f.txt', startLine: 2, endLine: 9 })).toBe('b\nc');
    expect(native.files.read).toHaveBeenCalledWith('/home/user/f.txt', { format: 'bytes' });

    native.files.read.mockRejectedValueOnce(Object.assign(new Error('nope'), { name: 'FileNotFoundError' }));
    expect(await s.readBinaryFile({ path: '/missing' })).toBeNull();

    native.files.read.mockRejectedValueOnce(new Error('denied'));
    await expect(s.readFile({ path: '/root/x' })).rejects.toThrow('denied');
  });

  it('writes streams, bytes and text', async () => {
    const { native, s } = session();
    await s.writeFile({ path: '/a', content: new Response('hi').body! });
    await s.writeTextFile({ path: 'b', content: 'yo' });
    expect(native.files.write.mock.calls.map(c => [c[0], new TextDecoder().decode(c[1] as Uint8Array)])).toEqual([
      ['/a', 'hi'],
      ['/home/user/b', 'yo'],
    ]);
  });

  it('stats, lists and deletes through path scripts that take the path from the environment', async () => {
    const { native, s } = session();
    native.commands.run
      .mockResolvedValueOnce(ok('file 12'))
      .mockRejectedValueOnce(new sdk.CommandExitError({ stdout: '', stderr: '', exitCode: 3 }))
      .mockResolvedValueOnce(ok('file a b\0directory d\0symlink l\0'))
      .mockResolvedValueOnce(ok())
      .mockRejectedValueOnce(new sdk.CommandExitError({ stdout: '', stderr: 'Is a directory', exitCode: 4 }));

    expect(await s.stat({ path: "it's $(here)" })).toEqual({ type: 'file', size: 12 });
    expect(native.commands.run.mock.calls[0]![1]).toMatchObject({ envs: { P: "/home/user/it's $(here)" } });
    expect(native.commands.run.mock.calls[0]![0]).not.toContain('here');
    expect(await s.stat({ path: '/missing' })).toBeNull();
    expect(await s.listDirectory({ path: '/d' })).toEqual([
      { type: 'file', name: 'a b' },
      { type: 'directory', name: 'd' },
      { type: 'symlink', name: 'l' },
    ]);
    expect(await s.deleteFile({ path: '/f' })).toBe(true);
    await expect(s.deleteFile({ path: '/d' })).rejects.toThrow('Is a directory');
  });

  it('describes the sandbox and deletes the one it created', async () => {
    const { s } = session();
    expect(s.description).toContain('/home/user');
    await s.sandbox();
    await s.close();
    expect(sdk.Sandbox.kill).toHaveBeenCalledWith('sbx-1', {});
  });
});
