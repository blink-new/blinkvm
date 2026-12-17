/**
 * LangChain's sandbox standard tests, run against the hosted BlinkVM API.
 * Needs BLINK_SANDBOX_API_KEY; skipped without it. Run with `npm run test:live`.
 */
import { afterAll, describe, expect, it } from 'vitest';
import { sandboxStandardTests } from '@langchain/sandbox-standard-tests/vitest';

import { BlinkVMSandbox } from '../src/index.js';

const live = Boolean(process.env.BLINK_SANDBOX_API_KEY);
const metadata = { purpose: 'langchain-blinkvm-js-tests' };

// Every sandbox a test creates, so any a test leaves behind is deleted by its own id.
const made: BlinkVMSandbox[] = [];
const track = async (p: Promise<BlinkVMSandbox>) => {
  const s = await p;
  made.push(s);
  return s;
};

afterAll(async () => {
  await Promise.all(made.map((s) => s.close().catch(() => {})));
}, 120_000);

sandboxStandardTests({
  name: 'BlinkVMSandbox',
  skip: !live,
  timeout: 120_000,
  createSandbox: (options) => track(BlinkVMSandbox.create({ lifetime: 900, metadata, ...options })),
  createUninitializedSandbox: () => {
    const s = new BlinkVMSandbox({ lifetime: 900, metadata });
    made.push(s);
    return s;
  },
  closeSandbox: (sandbox) => sandbox.close(),
  resolvePath: (name) => `/home/user/${name}`,
});

describe.skipIf(!live)('BlinkVMSandbox provider-specific (live)', () => {
  it('reconnects by id, then close deletes the sandbox', async () => {
    const s = await track(BlinkVMSandbox.create({ lifetime: 900, metadata }));
    await s.uploadFiles([['/home/user/keep.txt', new TextEncoder().encode('kept')]]);
    const again = await BlinkVMSandbox.fromId(s.id);
    expect((await again.execute('cat keep.txt')).output).toBe('kept');
    await again.close();
    await expect(BlinkVMSandbox.fromId(s.id)).rejects.toMatchObject({ code: 'SANDBOX_NOT_FOUND' });
  });
});
