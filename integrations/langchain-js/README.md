# @blinkdotnew/langchain-blinkvm

[BlinkVM](https://blinkvm.dev) sandbox backend for [LangChain Deep Agents](https://docs.langchain.com/oss/javascript/deepagents/overview) in JavaScript and TypeScript. The agent's shell commands and file tools run in a BlinkVM Linux microVM.

For Python, use [`langchain-blinkvm`](../langchain/).

## Install

```bash
npm install @blinkdotnew/langchain-blinkvm deepagents
```

Needs Node.js 22 or later and `deepagents` 1.13 or later. Create an API key in the [BlinkVM console](https://app.blinkvm.dev) and set it:

```bash
export BLINK_SANDBOX_API_KEY=odr_...
```

## Use it

```ts
import { createDeepAgent } from 'deepagents';
import { BlinkVMSandbox } from '@blinkdotnew/langchain-blinkvm';

const sandbox = await BlinkVMSandbox.create();
try {
  const agent = createDeepAgent({
    model: 'anthropic:claude-sonnet-5-5',
    systemPrompt: 'You are a coding assistant. Run code in the sandbox to check your answers.',
    backend: sandbox,
  });
  const result = await agent.invoke({
    messages: [{ role: 'user', content: 'Write and run a script that prints the first 5 primes.' }],
  });
  console.log(result.messages.at(-1)?.content);
} finally {
  await sandbox.close();
}
```

`close()` deletes the sandbox. A runnable script is in [examples/deep-agent.ts](examples/deep-agent.ts).

## Options

`BlinkVMSandbox.create(options)` takes:

| Option | Default | Meaning |
| --- | --- | --- |
| `apiKey` | `BLINK_SANDBOX_API_KEY` | BlinkVM API key |
| `apiUrl` | hosted API | BlinkVM API URL |
| `template` | `default` (Debian 12, Node.js 22, Python 3) | Template to boot from |
| `lifetime` | `3600` | Sandbox lifetime in seconds, at most 24 hours |
| `size` | | A BlinkVM size name (`small`, `medium`, `large`, ...) |
| `envs` | | Environment variables set in the sandbox |
| `metadata` | | Metadata stored on the sandbox |
| `allowInternetAccess` | | `false` blocks all outbound traffic |
| `timeout` | `1800` | Seconds a command may run; `0` waits without a limit |
| `cwd` | the user's home, `/home/user` | Directory commands start in |
| `initialFiles` | | Files written right after start, by absolute path |

File paths passed to `uploadFiles` and `downloadFiles` must be absolute.

## Reconnect and reuse

- `sandbox.id` is the BlinkVM sandbox id. `BlinkVMSandbox.fromId(id)` reconnects to it later, resuming it if it is paused.
- `createBlinkVMSandboxFactory(options)` returns an async factory that creates a fresh sandbox per call.
- `createBlinkVMSandboxFactoryFromSandbox(sandbox)` returns a `BackendFactory` that reuses one sandbox.
- `sandbox.instance` is the `@blinkdotnew/blinkvm` `Sandbox`, for ports, pause, snapshots and other native calls.

## Tests

```bash
npm test            # unit tests, no network
npm run test:live   # LangChain's sandbox standard tests against BlinkVM; needs BLINK_SANDBOX_API_KEY
```

## License

MIT
