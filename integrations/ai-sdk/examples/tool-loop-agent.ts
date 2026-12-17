// An AI SDK ToolLoopAgent with @ai-sdk/tool-bash running in a BlinkVM sandbox session.
//
//   npm install @blinkdotnew/blinkvm-ai-sdk @ai-sdk/tool-bash ai zod
//   export BLINK_SANDBOX_API_KEY=odr_...   # https://app.blinkvm.dev
//   export AI_GATEWAY_API_KEY=...          # omit to only exercise the sandbox
//   npx tsx examples/tool-loop-agent.ts
import { createBashTool } from '@ai-sdk/tool-bash';
import { ToolLoopAgent } from 'ai';

import { BlinkVMSandboxSession } from '../src/index.js';

const sandbox = new BlinkVMSandboxSession({ lifetimeMs: 600_000 });
try {
  console.log((await sandbox.run({ command: 'df -h / | tail -1' })).stdout);

  if (process.env.AI_GATEWAY_API_KEY) {
    const agent = new ToolLoopAgent({
      model: 'anthropic/claude-sonnet-5.5',
      instructions: sandbox.description,
      tools: { bash: createBashTool() },
    });
    const result = await agent.generate({ prompt: 'How much disk space is free?', experimental_sandbox: sandbox });
    console.log(result.text);
  }
} finally {
  await sandbox.close();
}
