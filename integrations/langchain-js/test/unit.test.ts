import { afterEach, describe, expect, it, vi } from 'vitest';

const sdk = vi.hoisted(() => {
  class CommandExitError extends Error {
    readonly stdout: string;
    readonly stderr: string;
    readonly exitCode: number;
    constructor(r: { stdout: string; stderr: string; exitCode: number }) {
      super(`exit ${r.exitCode}`);
      this.name = 'CommandExitError';
      this.stdout = r.stdout;
      this.stderr = r.stderr;
      this.exitCode = r.exitCode;
    }
  }
  const named = (name: string, extra: Record<string, unknown> = {}) =>
    Object.assign(new Error(name), { name, ...extra });
  const native = (id = 'sbx-1') => ({
    sandboxId: id,
    commands: { run: vi.fn() },
    files: { write: vi.fn(async () => ({})), read: vi.fn() },
  });
  const Sandbox = { create: vi.fn(), connect: vi.fn(), kill: vi.fn(async () => true) };
  return { CommandExitError, Sandbox, native, named };
});

vi.mock('@blinkdotnew/blinkvm', () => ({ Sandbox: sdk.Sandbox, CommandExitError: sdk.CommandExitError }));

import { BlinkVMSandbox, BlinkVMSandboxError, TIMEOUT_EXIT_CODE } from '../src/index.js';

afterEach(() => vi.clearAllMocks());

describe('BlinkVMSandbox', () => {
  it('creates a sandbox with the given options and takes its id', async () => {
    sdk.Sandbox.create.mockResolvedValue(sdk.native('sbx-42'));
    const s = await BlinkVMSandbox.create({ apiKey: 'k', template: 't', lifetime: 600, metadata: { a: 'b' } });
    expect(s.id).toBe('sbx-42');
    expect(sdk.Sandbox.create).toHaveBeenCalledWith({ apiKey: 'k', template: 't', timeoutMs: 600_000, metadata: { a: 'b' } });
  });

  it('refuses to run before initialize and to initialize twice', async () => {
    const s = new BlinkVMSandbox();
    await expect(s.execute('true')).rejects.toMatchObject({ code: 'NOT_INITIALIZED' });
    sdk.Sandbox.create.mockResolvedValue(sdk.native());
    await s.initialize();
    await expect(s.initialize()).rejects.toBeInstanceOf(BlinkVMSandboxError);
  });

  it('runs commands from $HOME and joins stdout and stderr', async () => {
    const n = sdk.native();
    n.commands.run.mockResolvedValue({ stdout: 'out', stderr: 'err', exitCode: 0 });
    sdk.Sandbox.create.mockResolvedValue(n);
    const s = await BlinkVMSandbox.create({ timeout: 5 });
    expect(await s.execute('ls')).toEqual({ output: 'out\nerr', exitCode: 0, truncated: false });
    expect(n.commands.run).toHaveBeenCalledWith('cd ~ 2>/dev/null; ls', { timeoutMs: 5000 });
  });

  it('uses cwd as given, reports non-zero exits and timeouts', async () => {
    const n = sdk.native();
    sdk.Sandbox.create.mockResolvedValue(n);
    const s = await BlinkVMSandbox.create({ cwd: '/work' });
    n.commands.run.mockRejectedValueOnce(new sdk.CommandExitError({ stdout: '', stderr: 'nope', exitCode: 2 }));
    expect(await s.execute('false')).toEqual({ output: 'nope', exitCode: 2, truncated: false });
    expect(n.commands.run).toHaveBeenLastCalledWith('false', { timeoutMs: 1_800_000, cwd: '/work' });
    n.commands.run.mockRejectedValueOnce(sdk.named('TimeoutError'));
    expect((await s.execute('sleep 9999')).exitCode).toBe(TIMEOUT_EXIT_CODE);
    n.commands.run.mockRejectedValueOnce(new Error('network down'));
    await expect(s.execute('x')).rejects.toMatchObject({ code: 'COMMAND_FAILED' });
  });

  it('maps file errors per path and keeps going', async () => {
    const n = sdk.native();
    sdk.Sandbox.create.mockResolvedValue(n);
    const s = await BlinkVMSandbox.create();
    n.files.write.mockRejectedValueOnce(sdk.named('SandboxError', { status: 403 }));
    const up = await s.uploadFiles([
      ['/etc/x', new Uint8Array([1])],
      ['rel.txt', new Uint8Array([1])],
      ['/home/user/ok', new Uint8Array([1])],
    ]);
    expect(up.map((r) => r.error)).toEqual(['permission_denied', 'invalid_path', null]);

    n.files.read.mockRejectedValueOnce(sdk.named('FileNotFoundError'));
    n.files.read.mockResolvedValueOnce(new Uint8Array([104, 105]));
    const down = await s.downloadFiles(['/missing', '/home/user/hi']);
    expect(down[0]).toEqual({ path: '/missing', content: null, error: 'file_not_found' });
    expect(new TextDecoder().decode(down[1].content!)).toBe('hi');
  });

  it('rethrows file errors it cannot map', async () => {
    const n = sdk.native();
    sdk.Sandbox.create.mockResolvedValue(n);
    const s = await BlinkVMSandbox.create();
    n.files.read.mockRejectedValueOnce(new Error('connection reset'));
    await expect(s.downloadFiles(['/a'])).rejects.toThrow('connection reset');
    n.files.write.mockRejectedValueOnce(sdk.named('SandboxNotFoundError', { status: 404 }));
    await expect(s.uploadFiles([['/a', new Uint8Array([1])]])).rejects.toMatchObject({ name: 'SandboxNotFoundError' });
  });

  it('uploads initial files and fails creation when one is refused', async () => {
    const n = sdk.native();
    sdk.Sandbox.create.mockResolvedValue(n);
    await BlinkVMSandbox.create({ initialFiles: { '/home/user/a.txt': 'a' } });
    expect(n.files.write).toHaveBeenCalledWith('/home/user/a.txt', new TextEncoder().encode('a'));
    await expect(BlinkVMSandbox.create({ initialFiles: { 'relative.txt': 'a' } })).rejects.toMatchObject({
      code: 'FILE_OPERATION_FAILED',
    });
  });

  it('deletes the sandbox by its id on close, once', async () => {
    sdk.Sandbox.create.mockResolvedValue(sdk.native('sbx-9'));
    const s = await BlinkVMSandbox.create({ apiKey: 'k' });
    await s.close();
    await s.close();
    expect(sdk.Sandbox.kill).toHaveBeenCalledTimes(1);
    expect(sdk.Sandbox.kill).toHaveBeenCalledWith('sbx-9', { apiKey: 'k' });
    expect(s.isRunning).toBe(false);
  });

  it('reconnects by id and reports a missing sandbox', async () => {
    sdk.Sandbox.connect.mockResolvedValueOnce(sdk.native('sbx-7'));
    const s = await BlinkVMSandbox.fromId('sbx-7');
    expect(s.id).toBe('sbx-7');
    expect(s.isRunning).toBe(true);
    sdk.Sandbox.connect.mockRejectedValueOnce(sdk.named('SandboxNotFoundError'));
    await expect(BlinkVMSandbox.fromId('gone')).rejects.toMatchObject({ code: 'SANDBOX_NOT_FOUND' });
  });
});
