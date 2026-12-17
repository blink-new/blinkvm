# @blinkdotnew/blinkvm-mastra

[BlinkVM](https://blinkvm.dev) sandbox for [Mastra](https://mastra.ai) workspaces. An agent's commands and background processes run in a BlinkVM Linux microVM.

## Install

```bash
npm install @blinkdotnew/blinkvm-mastra @mastra/core
```

Needs Node.js 22 or later and `@mastra/core` 1.80 or later. Create an API key in the [BlinkVM console](https://app.blinkvm.dev) and set it:

```bash
export BLINK_SANDBOX_API_KEY=odr_...
```

## Use it

```ts
import { Agent } from '@mastra/core/agent';
import { Workspace } from '@mastra/core/workspace';
import { BlinkVMSandbox } from '@blinkdotnew/blinkvm-mastra';

const workspace = new Workspace({
  sandbox: new BlinkVMSandbox({ lifetimeMs: 3_600_000 }),
});

const agent = new Agent({
  id: 'dev-agent',
  name: 'dev-agent',
  instructions: 'You are a coding assistant.',
  model: 'anthropic/claude-sonnet-5-5',
  workspace,
});
```

A runnable script is in [examples/workspace-agent.ts](examples/workspace-agent.ts).

## Options

| Option | Default | Purpose |
| --- | --- | --- |
| `apiKey` | `BLINK_SANDBOX_API_KEY`, then `BLINKVM_API_KEY` | API key |
| `apiUrl` | `https://api.blinkvm.dev` | API endpoint |
| `template` | BlinkVM's `default` image (Debian 12, Node.js 22, Python 3) | Template to boot from |
| `sandboxId` | none | Reattach to this sandbox on start, resuming it if paused |
| `lifetimeMs` | 1 hour | Sandbox lifetime, at most 24 hours; paused time doesn't count |
| `size` | `small` (2 vCPU, 2 GiB) | `small`, `medium` (2 vCPU, 8 GiB) or `large` (4 vCPU, 16 GiB) |
| `metadata` | none | Sandbox metadata; `mastraSandboxId` is added |
| `allowInternetAccess` | allowed | `false` blocks outbound traffic |
| `timeout` | none | Default timeout in ms for foreground commands |
| `workingDirectory` | `/home/user` | Where commands start |
| `env` | none | Environment for every command and process |
| `instructions` | generated | Replaces what the sandbox tells the agent |

## Behavior

- `start()` creates a sandbox, or reattaches to `sandboxId`. `sandbox.sandboxId` is the id to persist.
- Commands and processes run in bash as the user `user`, who can use `sudo`. Output streams live, and processes take stdin.
- `stop()` pauses the microVM, keeping memory and running processes; the next `start()` resumes it. `destroy()` deletes it.
- `sandbox.blinkvm` is the underlying [`@blinkdotnew/blinkvm`](https://www.npmjs.com/package/@blinkdotnew/blinkvm) sandbox, for files, preview URLs and snapshots.

## Tests

```bash
npm install
npm test                                        # mocked
BLINK_SANDBOX_API_KEY=odr_... npm run test:live # live
```

## Release

Push a tag `mastra-v<version>` matching `package.json`; [publish-mastra.yml](../../.github/workflows/publish-mastra.yml) tests, builds and publishes to npm with trusted publishing.

## License

MIT
