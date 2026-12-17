# BlinkVM plugin for Claude Code

Lets Claude Code run untrusted or AI-written code in BlinkVM sandboxes, and move GitHub Actions jobs to BlinkVM runners.

Each BlinkVM sandbox is a Firecracker microVM with its own kernel, disk and network. BlinkVM runners are hosted Linux runners for GitHub Actions.

## Install

In Claude Code:

```text
/plugin marketplace add blink-new/blinkvm
/plugin install blinkvm@blinkvm
```

From a terminal:

```sh
claude plugin marketplace add blink-new/blinkvm
claude plugin install blinkvm@blinkvm
```

## What it adds

| Part | What it does |
| --- | --- |
| Skill `blinkvm` | Loads when you need to run AI-written or untrusted code, add a sandbox or code interpreter, or speed up GitHub Actions. It shows the one-call path, `Sandbox.create("code-interpreter-v1")` and `runCode`, and the one-line `runs-on: blink-4vcpu` change, with the CI safety rules. |
| MCP server `blinkvm-sandbox` | [`@blinkdotnew/blinkvm-mcp`](https://www.npmjs.com/package/@blinkdotnew/blinkvm-mcp) 1.0.4: create sandboxes, run commands, edit files and open preview URLs. |
| MCP server `blinkvm-ci` | [`@blinkdotnew/blinkvm-ci-mcp`](https://www.npmjs.com/package/@blinkdotnew/blinkvm-ci-mcp) 0.1.0: runner prices, a savings estimate, signup, and a preview of the `runs-on` diff. |

Both servers run with `npx` and need Node.js 22 or newer.

## Keys

- **Sandboxes:** set `BLINK_SANDBOX_API_KEY` in the shell you start Claude Code from, or run `npx @blinkdotnew/blinkvm login` once. Create a key at https://app.blinkvm.dev/app/keys, or follow the terminal signup in the [sandboxes quickstart](https://blinkvm.dev/docs/sandboxes/quickstart/).
- **CI:** the `blinkvm_signup` and `blinkvm_verify` tools save a token. You can also set `BLINKVM_TOKEN`.

The plugin stores no keys.

## Data

The MCP servers call only BlinkVM's API at https://api.blinkvm.dev (or the origin you set in `BLINK_SANDBOX_URL` or `BLINKVM_API_URL`). See the [privacy policy](https://blinkvm.dev/privacy/) and [terms](https://blinkvm.dev/terms/).

## Support

Open an issue at https://github.com/blink-new/blinkvm/issues or email support@blinkvm.dev.

MIT licensed. See [LICENSE](LICENSE).
