/**
 * A Deep Agent whose shell and files live in a BlinkVM sandbox.
 *
 *   npm install @blinkdotnew/langchain-blinkvm deepagents @langchain/anthropic
 *   export BLINK_SANDBOX_API_KEY=odr_...   # https://app.blinkvm.dev
 *   export ANTHROPIC_API_KEY=...
 *   npx tsx examples/deep-agent.ts
 *
 * Without ANTHROPIC_API_KEY it only exercises the sandbox: no model is called.
 */
import { createDeepAgent } from 'deepagents';
import { BlinkVMSandbox } from '../src/index.js';

const sandbox = await BlinkVMSandbox.create({ lifetime: 600 });
try {
  console.log('sandbox:', sandbox.id);
  console.log((await sandbox.execute('node --version && python3 --version')).output);

  if (process.env.ANTHROPIC_API_KEY) {
    const agent = createDeepAgent({
      model: 'anthropic:claude-sonnet-5-5',
      systemPrompt: 'You are a coding assistant. Run code in the sandbox to check your answers.',
      backend: sandbox,
    });
    const result = await agent.invoke({
      messages: [{ role: 'user', content: 'Write and run a script that prints the first 5 primes.' }],
    });
    console.log(result.messages.at(-1)?.content);
  }
} finally {
  await sandbox.close();
}
