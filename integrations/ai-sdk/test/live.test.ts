import { createBashTool } from '@ai-sdk/tool-bash';
import { generateText, isStepCount } from 'ai';
import type { LanguageModelV4GenerateResult } from '@ai-sdk/provider';
import { MockLanguageModelV4 } from 'ai/test';
import { Sandbox } from '@blinkdotnew/blinkvm';
import { afterAll, describe, expect, it } from 'vitest';

import { BlinkVMSandboxSession, createBlinkVMTools } from '../src/index.js';

const live = Boolean(process.env.BLINK_SANDBOX_API_KEY || process.env.BLINKVM_API_KEY);
const options = { lifetimeMs: 600_000, metadata: { purpose: 'blinkvm-ai-sdk-tests' } };
const closers: Array<() => Promise<void>> = [];

afterAll(async () => {
  await Promise.all(closers.map(close => close().catch(() => {})));
});

const usage = {
  inputTokens: { total: 1, noCache: 1, cacheRead: 0, cacheWrite: 0 },
  outputTokens: { total: 1, text: 1, reasoning: 0 },
};

/** A model that calls each `[toolName, input]` in turn, one per step, then answers "done". */
function scriptedModel(calls: Array<[string, unknown]>) {
  const steps: LanguageModelV4GenerateResult[] = calls.map(([toolName, input], i) => ({
    content: [{ type: 'tool-call', toolCallId: `call-${i}`, toolName, input: JSON.stringify(input) }],
    finishReason: { unified: 'tool-calls', raw: undefined },
    usage,
    warnings: [],
  }));
  steps.push({ content: [{ type: 'text', text: 'done' }], finishReason: { unified: 'stop', raw: undefined }, usage, warnings: [] });
  return new MockLanguageModelV4({ doGenerate: steps });
}

describe.skipIf(!live)('BlinkVM AI SDK tools (live)', () => {
  it('runs each tool once through generateText', async () => {
    const blinkvm = createBlinkVMTools(options);
    closers.push(() => blinkvm.close());
    const model = scriptedModel([
      ['writeFile', { path: 'data/numbers.txt', content: '3\n4\n5\n' }],
      ['readFile', { path: 'data/numbers.txt' }],
      ['runCode', { language: 'python', code: 'print(sum(int(x) for x in open("data/numbers.txt")))' }],
      ['runCode', { language: 'javascript', code: 'console.log(process.version.startsWith("v"))' }],
      ['runCommand', { command: 'pwd && whoami && uname -s && exit 3' }],
    ]);

    const started = Date.now();
    const result = await generateText({ model, prompt: 'Use the sandbox.', tools: blinkvm.tools, stopWhen: isStepCount(10) });
    console.log(`generateText with 5 BlinkVM tool calls: ${Date.now() - started} ms, sandbox ${blinkvm.sandboxId}`);

    const outputs = result.steps.flatMap(step => step.toolResults.map(r => [r.toolName, r.output]));
    expect(result.steps.flatMap(step => step.content.filter(part => part.type === 'tool-error'))).toEqual([]);
    expect(outputs).toEqual([
      ['writeFile', { path: '/home/user/data/numbers.txt', bytes: 6 }],
      ['readFile', { path: '/home/user/data/numbers.txt', content: '3\n4\n5\n' }],
      ['runCode', { stdout: '12\n', stderr: '', exitCode: 0 }],
      ['runCode', { stdout: 'true\n', stderr: '', exitCode: 0 }],
      ['runCommand', { stdout: '/home/user\nuser\nLinux\n', stderr: '', exitCode: 3 }],
    ]);
    expect(result.text).toBe('done');

    const id = blinkvm.sandboxId!;
    await blinkvm.close();
    expect(await Sandbox.kill(id)).toBe(false); // close() already deleted it
  });
});

describe.skipIf(!live)('BlinkVMSandboxSession (live)', () => {
  const s = new BlinkVMSandboxSession(options);
  closers.push(() => s.close());

  it('runs commands with env, working directory, exit codes and bounded output', async () => {
    expect(await s.run({ command: 'echo "$GREETING" && pwd', env: { GREETING: 'hi' } })).toEqual({
      exitCode: 0,
      stdout: 'hi\n/home/user\n',
      stderr: '',
    });
    await s.run({ command: 'mkdir -p sub' });
    expect((await s.run({ command: 'pwd; echo oops >&2; exit 4', workingDirectory: 'sub' })).exitCode).toBe(4);
    expect(await s.run({ command: 'printf 0123456789', maxOutputLength: 4 })).toMatchObject({ stdout: '0123', stdoutLength: 10 });
    expect((await s.run({ command: 'cat; echo end' })).stdout).toBe('end\n');
  });

  it('kills a run on abort', async () => {
    const started = Date.now();
    await expect(s.run({ command: 'sleep 30', abortSignal: AbortSignal.timeout(1500) })).rejects.toThrow();
    expect(Date.now() - started).toBeLessThan(15_000);
  });

  it('spawns a process that streams output and takes stdin', async () => {
    const p = await s.spawn({ command: 'echo start; read line; echo "got $line"; exit 5', stdin: true });
    const w = p.stdin.getWriter();
    await w.write(new TextEncoder().encode('ping\n'));
    await w.close();
    const [out, exit] = await Promise.all([new Response(p.stdout).text(), p.wait()]);
    expect(out).toBe('start\ngot ping\n');
    expect(exit).toEqual({ exitCode: 5 });
  });

  it('reads, writes, stats, lists and deletes files', async () => {
    await s.writeTextFile({ path: 'dir/a.txt', content: 'one\ntwo\nthree' });
    await s.writeBinaryFile({ path: 'dir/b.bin', content: new Uint8Array([0, 255, 1]) });
    await s.writeFile({ path: '/tmp/c.txt', content: new Response('streamed').body! });

    expect(await s.readTextFile({ path: 'dir/a.txt', startLine: 2, endLine: 2 })).toBe('two');
    expect(Array.from((await s.readBinaryFile({ path: 'dir/b.bin' }))!)).toEqual([0, 255, 1]);
    expect(await new Response(await s.readFile({ path: '/tmp/c.txt' })).text()).toBe('streamed');
    expect(await s.readTextFile({ path: 'dir/missing.txt' })).toBeNull();

    expect(await s.stat({ path: 'dir/a.txt' })).toEqual({ type: 'file', size: 13 });
    expect(await s.stat({ path: 'dir' })).toMatchObject({ type: 'directory' });
    expect(await s.stat({ path: 'nope' })).toBeNull();
    await s.run({ command: 'ln -s a.txt "dir/link me"' });
    const entries = (await s.listDirectory({ path: 'dir' }))!.sort((a, b) => a.name.localeCompare(b.name));
    expect(entries).toEqual([
      { type: 'file', name: 'a.txt' },
      { type: 'file', name: 'b.bin' },
      { type: 'symlink', name: 'link me' },
    ]);
    expect(await s.listDirectory({ path: 'nope' })).toBeNull();
    await expect(s.listDirectory({ path: 'dir/a.txt' })).rejects.toThrow();

    expect(await s.deleteFile({ path: 'dir/link me' })).toBe(true);
    expect(await s.deleteFile({ path: 'dir/link me' })).toBe(false);
    await expect(s.deleteFile({ path: 'dir' })).rejects.toThrow();
  });

  it('runs @ai-sdk/tool-bash through experimental_sandbox', async () => {
    const model = scriptedModel([['bash', { command: 'cat dir/a.txt | wc -l' }]]);
    const result = await generateText({
      model,
      prompt: 'Count lines.',
      tools: { bash: createBashTool() },
      experimental_sandbox: s,
      stopWhen: isStepCount(3),
    });
    expect(result.steps[0]!.toolResults[0]!.output).toMatchObject({ stdout: '2\n', exitCode: 0 });
  });
});

it.skipIf(live)('live tests need BLINK_SANDBOX_API_KEY', () => {});
