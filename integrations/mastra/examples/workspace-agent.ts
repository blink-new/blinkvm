// A Mastra agent whose workspace commands run in a BlinkVM microVM.
//
//   npm install @blinkdotnew/blinkvm-mastra @mastra/core
//   export BLINK_SANDBOX_API_KEY=odr_...   # https://app.blinkvm.dev
//   export ANTHROPIC_API_KEY=...           # omit to only exercise the sandbox
//   npx tsx examples/workspace-agent.ts
import { Agent } from '@mastra/core/agent';
import { Workspace } from '@mastra/core/workspace';

import { BlinkVMSandbox } from '../src/index.js';

const workspace = new Workspace({ sandbox: new BlinkVMSandbox({ lifetimeMs: 600_000 }) });
await workspace.init();
try {
  const probe = await workspace.sandbox!.executeCommand!('uname -sm && python3 --version && node --version');
  console.log(probe.stdout);

  if (process.env.ANTHROPIC_API_KEY) {
    const agent = new Agent({
      id: 'blinkvm-agent',
      name: 'blinkvm-agent',
      instructions: 'You are a coding assistant. Run code in the workspace to check your answers.',
      model: 'anthropic/claude-sonnet-5-5',
      workspace,
    });
    const result = await agent.generate('Write and run a Python script that prints the first 5 primes.');
    console.log(result.text);
  }
} finally {
  await workspace.destroy();
}
