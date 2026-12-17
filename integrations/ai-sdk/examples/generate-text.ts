// An AI SDK agent whose code and commands run in a BlinkVM microVM.
//
//   npm install @blinkdotnew/blinkvm-ai-sdk ai zod
//   export BLINK_SANDBOX_API_KEY=odr_...   # https://app.blinkvm.dev
//   export AI_GATEWAY_API_KEY=...          # omit to only exercise the sandbox
//   npx tsx examples/generate-text.ts
import { generateText, isStepCount } from 'ai';

import { createBlinkVMTools } from '../src/index.js';

const blinkvm = createBlinkVMTools({ lifetimeMs: 600_000 });
try {
  const sandbox = await blinkvm.sandbox();
  console.log((await sandbox.commands.run('uname -sm && python3 --version && node --version')).stdout);

  if (process.env.AI_GATEWAY_API_KEY) {
    const { text } = await generateText({
      model: 'anthropic/claude-sonnet-5.5',
      prompt: 'Write and run a Python script that prints the first 10 prime numbers.',
      tools: blinkvm.tools,
      stopWhen: isStepCount(5),
    });
    console.log(text);
  }
} finally {
  await blinkvm.close();
}
