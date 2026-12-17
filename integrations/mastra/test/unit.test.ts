import { afterEach, describe, expect, it, vi } from 'vitest';

const sdk = vi.hoisted(() => {
  class CommandExitError extends Error {
    constructor(readonly result: { stdout: string; stderr: string; exitCode: number }) {
      super(`exit ${result.exitCode}`);
      this.name = 'CommandExitError';
    }
    get exitCode() {
      return this.result.exitCode;
    }
  }
  const native = (id = 'sbx-1') => ({
    sandboxId: id,
    commands: { run: vi.fn() },
    pause: vi.fn(async () => true),
  });
  const Sandbox = { create: vi.fn(), connect: vi.fn(), kill: vi.fn(async () => true) };
  return { CommandExitError, Sandbox, native };
});

vi.mock('@blinkdotnew/blinkvm', () => ({ Sandbox: sdk.Sandbox, CommandExitError: sdk.CommandExitError }));

import { BlinkVMSandbox } from '../src/index.js';

/** A background command handle: emits output, then exits with `exitCode`. */
function fakeHandle(pid: number, exitCode: number, emit?: { stdout?: string }) {
  return (_cmd: string, opts: { onStdout?: (d: string) => void }) => {
    if (emit?.stdout) opts.onStdout?.(emit.stdout); // before the handle exists
    return Promise.resolve({
      pid,
      wait: vi.fn(async () => {
        if (exitCode !== 0) throw new sdk.CommandExitError({ stdout: '', stderr: 'bad', exitCode });
        return { exitCode: 0, stdout: '', stderr: '' };
      }),
      kill: vi.fn(async () => true),
      sendStdin: vi.fn(async () => {}),
      closeStdin: vi.fn(async () => {}),
    });
  };
}

afterEach(() => vi.clearAllMocks());

describe('BlinkVMSandbox', () => {
  it('creates with mapped options and tags the sandbox with its Mastra id', async () => {
    const native = sdk.native();
    sdk.Sandbox.create.mockResolvedValue(native);
    const s = new BlinkVMSandbox({ id: 'm1', apiKey: 'odr_k', template: 'py', size: 'medium', lifetimeMs: 1000, metadata: { a: 'b' } });

    await s._start();

    expect(sdk.Sandbox.create).toHaveBeenCalledWith({
      apiKey: 'odr_k',
      template: 'py',
      timeoutMs: 1000,
      size: 'medium',
      metadata: { a: 'b', mastraSandboxId: 'm1' },
    });
    expect(s.sandboxId).toBe('sbx-1');
    expect(s.status).toBe('running');
  });

  it('reattaches by sandboxId and creates a new sandbox when it is gone', async () => {
    sdk.Sandbox.connect.mockResolvedValueOnce(sdk.native('sbx-old'));
    const a = new BlinkVMSandbox({ sandboxId: 'sbx-old' });
    expect(await a._start()).toEqual({ outcome: 'connected' });

    const gone = Object.assign(new Error('gone'), { name: 'SandboxNotFoundError' });
    sdk.Sandbox.connect.mockRejectedValueOnce(gone);
    sdk.Sandbox.create.mockResolvedValueOnce(sdk.native('sbx-new'));
    const b = new BlinkVMSandbox({ sandboxId: 'sbx-old' });
    expect(await b._start()).toEqual({ outcome: 'created' });
    expect(b.sandboxId).toBe('sbx-new');
  });

  it('runs commands as background processes and maps exit codes', async () => {
    const native = sdk.native();
    sdk.Sandbox.create.mockResolvedValue(native);
    native.commands.run.mockImplementationOnce(fakeHandle(7, 0, { stdout: 'early\n' }));
    native.commands.run.mockImplementationOnce(fakeHandle(8, 3));
    const s = new BlinkVMSandbox({ env: { A: '1' } });
    await s._start();

    const ok = await s.executeCommand!('echo', ['hi there']);
    const bad = await s.executeCommand!('false');

    expect(ok).toMatchObject({ success: true, exitCode: 0, stdout: 'early\n' });
    expect(bad).toMatchObject({ success: false, exitCode: 3 });
    expect(native.commands.run.mock.calls[0][0]).toBe("echo 'hi there'");
    expect(native.commands.run.mock.calls[0][1]).toMatchObject({
      background: true,
      cwd: '/home/user',
      envs: { A: '1' },
      timeoutMs: 0,
    });
  });

  it('pauses on stop and deletes on destroy', async () => {
    const native = sdk.native();
    sdk.Sandbox.create.mockResolvedValue(native);
    const s = new BlinkVMSandbox({ apiKey: 'odr_k' });
    await s._start();

    await s._stop();
    expect(native.pause).toHaveBeenCalled();
    expect(s.sandboxId).toBe('sbx-1');

    await s._destroy();
    expect(sdk.Sandbox.kill).toHaveBeenCalledWith('sbx-1', { apiKey: 'odr_k' });
    expect(s.status).toBe('destroyed');
  });

  it('describes itself to the agent', () => {
    const s = new BlinkVMSandbox({ allowInternetAccess: false, timeout: 30_000 });
    expect(s.getInstructions()).toContain('Outbound internet access is blocked.');
    expect(s.getInstructions()).toContain('Default command timeout: 30s.');
    expect(new BlinkVMSandbox({ instructions: 'custom' }).getInstructions()).toBe('custom');
  });
});
