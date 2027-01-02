# @blinkdotnew/blinkvm-ai-sdk

[BlinkVM](https://blinkvm.dev) sandbox tools for the [Vercel AI SDK](https://ai-sdk.dev). The model's code, shell commands and file edits run in a BlinkVM Linux microVM.

Two ways in:

- `createBlinkVMTools()`: four ready-made tools (`runCode`, `runCommand`, `readFile`, `writeFile`) for `generateText`, `streamText` or `ToolLoopAgent`.
- `BlinkVMSandboxSession`: the AI SDK's `Experimental_SandboxSession`, for `experimental_sandbox` and tools that use it, such as `@ai-sdk/tool-bash`.

## Install

```bash
npm install @blinkdotnew/blinkvm-ai-sdk ai zod
```

Needs Node.js 22 or later and `ai` 7. Create an API key in the [BlinkVM console](https://app.blinkvm.dev) and set it:

```bash
export BLINK_SANDBOX_API_KEY=odr_...
```

## Tools

```ts
import { generateText, isStepCount } from 'ai';
import { createBlinkVMTools } from '@blinkdotnew/blinkvm-ai-sdk';

const blinkvm = createBlinkVMTools();

try {
  const { text } = await generateText({
    model: 'anthropic/claude-sonnet-5.5',
    prompt: 'Write and run a Python script that prints the first 10 prime numbers.',
    tools: blinkvm.tools,
    stopWhen: isStepCount(5),
  });
  console.log(text);
} finally {
  await blinkvm.close(); // deletes the sandbox
}
```

| Tool | Input | Output |
| --- | --- | --- |
| `runCode` | `language` (`python` or `javascript`), `code` | `stdout`, `stderr`, `exitCode` |
| `runCommand` | `command` (bash) | `stdout`, `stderr`, `exitCode` |
| `readFile` | `path` | `path`, `content` |
| `writeFile` | `path`, `content` | `path`, `bytes` |

All four share one sandbox, created on the first tool call, so files written by one are there for the next. A command that exits non-zero comes back as a result with its `exitCode`, so the model can read the error. `blinkvm.sandbox()` returns the underlying [`@blinkdotnew/blinkvm`](https://www.npmjs.com/package/@blinkdotnew/blinkvm) sandbox for ports, preview URLs and snapshots. `await using blinkvm = createBlinkVMTools()` closes it for you.

A runnable script is in [examples/generate-text.ts](examples/generate-text.ts).

## Sandbox session

```ts
import { ToolLoopAgent } from 'ai';
import { createBashTool } from '@ai-sdk/tool-bash';
import { BlinkVMSandboxSession } from '@blinkdotnew/blinkvm-ai-sdk';

await using sandbox = new BlinkVMSandboxSession();

const agent = new ToolLoopAgent({
  model: 'anthropic/claude-sonnet-5.5',
  instructions: sandbox.description,
  tools: { bash: createBashTool() },
});

const result = await agent.generate({
  prompt: 'How much disk space is free?',
  experimental_sandbox: sandbox,
});
```

`BlinkVMSandboxSession` implements every method of `Experimental_SandboxSession`: `run`, `spawn` (streamed output, optional stdin), `readFile`, `readBinaryFile`, `readTextFile`, `writeFile`, `writeBinaryFile`, `writeTextFile`, `stat`, `listDirectory` and `deleteFile`. Aborting a `run` or `spawn` kills the process. Process output is decoded as UTF-8 text by BlinkVM before it reaches the stream, so `spawn` is for text output; use the file methods for binary data.

## Options

Both `createBlinkVMTools(options)` and `new BlinkVMSandboxSession(options)` take:

| Option | Default | Purpose |
| --- | --- | --- |
| `apiKey` | `BLINK_SANDBOX_API_KEY`, then `BLINKVM_API_KEY` | API key |
| `apiUrl` | `https://api.blinkvm.dev` | API endpoint |
| `template` | BlinkVM's `default` image (Debian 12, Node.js 22, Python 3) | Template to boot from |
| `size` | `small` (2 vCPU, 2 GiB) | `small`, `medium` (2 vCPU, 8 GiB) or `large` (4 vCPU, 16 GiB) |
| `lifetimeMs` | 1 hour | Sandbox lifetime, at most 24 hours |
| `metadata` | none | Sandbox metadata |
| `envs` | none | Environment variables for every command |
| `allowInternetAccess` | allowed | `false` blocks outbound traffic |
| `sandboxId` | none | Reattach to this sandbox, resuming it if paused |
| `sandbox` | none | Use this `@blinkdotnew/blinkvm` sandbox |
| `workingDirectory` | `/home/user` | Where commands start and relative paths resolve |
| `commandTimeoutMs` | tools: 120 000; session: none | Kill a command after this long |
| `maxOutputLength` | 30 000 (tools only) | Characters kept from each output and file read |

`close()` deletes the sandbox only when the tools or session created it; a sandbox you pass with `sandbox` or `sandboxId` stays yours.

## Tests

```bash
npm install
npm test                                        # mocked
BLINK_SANDBOX_API_KEY=odr_... npm run test:live # live
```

The live test drives `generateText` with a scripted `MockLanguageModelV4` from `ai/test` that calls each tool once, runs `@ai-sdk/tool-bash` through `experimental_sandbox`, and checks every session method against a real sandbox. It uses no LLM.

## Release

Push a tag `ai-sdk-v<version>` matching `package.json`; [publish-ai-sdk.yml](../../.github/workflows/publish-ai-sdk.yml) tests, builds and publishes to npm with trusted publishing.

## License

MIT
