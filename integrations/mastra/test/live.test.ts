import { Workspace } from '@mastra/core/workspace';
import { afterAll, describe, expect, it } from 'vitest';

import { BlinkVMSandbox } from '../src/index.js';

const live = Boolean(process.env.BLINK_SANDBOX_API_KEY || process.env.BLINKVM_API_KEY);
const made: BlinkVMSandbox[] = [];
const sandbox = (options: ConstructorParameters<typeof BlinkVMSandbox>[0] = {}) => {
  const s = new BlinkVMSandbox({ lifetimeMs: 600_000, metadata: { purpose: 'blinkvm-mastra-tests' }, ...options });
  made.push(s);
  return s;
};

afterAll(async () => {
  await Promise.all(made.map(s => s._destroy().catch(() => {})));
});

describe.skipIf(!live)('BlinkVMSandbox (live)', () => {
  it('runs commands with exit codes, env and the default working directory', async () => {
    const s = sandbox({ env: { GREETING: 'hello' } });
    await s._start();
    expect(s.status).toBe('running');

    const ok = await s.executeCommand!('echo "$GREETING" && pwd && test -w .');
    expect(ok.success).toBe(true);
    expect(ok.stdout.split('\n').slice(0, 2)).toEqual(['hello', '/home/user']);

    const failed = await s.executeCommand!('sh', ['-c', 'echo oops >&2; exit 3']);
    expect(failed.exitCode).toBe(3);
    expect(failed.stderr).toContain('oops');

    const timed = await s.executeCommand!('sleep 5', [], { timeout: 1000 });
    expect(timed.success).toBe(false);
  });

  it('streams a background process, takes stdin, and kills it', async () => {
    const s = sandbox();
    await s._start();
    const chunks: string[] = [];
    const handle = await s.processes.spawn('for i in 1 2 3; do echo tick $i; sleep 0.3; done; cat', {
      onStdout: data => chunks.push(data),
    });
    await new Promise(r => setTimeout(r, 1500));
    expect(chunks.join('')).toContain('tick 3');
    await handle.sendStdin('from-stdin\n');
    await new Promise(r => setTimeout(r, 500));
    expect(handle.stdout).toContain('from-stdin');
    expect((await s.processes.list()).some(p => p.pid === handle.pid && p.running)).toBe(true);

    expect(await s.processes.kill(handle.pid)).toBe(true);
    expect(handle.exitCode).not.toBeUndefined();
  });

  it('pauses on stop and resumes on start with files and processes kept', async () => {
    const s = sandbox();
    await s._start();
    await s.executeCommand!('echo kept > state.txt && (sleep 600 >/dev/null 2>&1 & echo $! > sleep.pid)');
    const id = s.sandboxId;

    await s._stop();
    expect(s.status).toBe('stopped');
    await s._start();

    expect(s.sandboxId).toBe(id);
    expect((await s.executeCommand!('cat state.txt')).stdout.trim()).toBe('kept');
    expect((await s.executeCommand!('kill -0 $(cat sleep.pid) && echo alive')).stdout.trim()).toBe('alive');
  });

  it('works as a Mastra Workspace sandbox', async () => {
    const s = sandbox();
    const workspace = new Workspace({ sandbox: s });
    await workspace.init();
    const result = await workspace.sandbox!.executeCommand!('python3 -c "print(6*7)"');
    expect(result.stdout.trim()).toBe('42');
    expect(s.getInstructions()).toContain('BlinkVM sandbox');
    await workspace.destroy();
    expect(s.status).toBe('destroyed');
  });
});

it.skipIf(live)('live tests need BLINK_SANDBOX_API_KEY', () => {});
