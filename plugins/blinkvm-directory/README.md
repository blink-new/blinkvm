# BlinkVM plugin for Claude Code (directory edition)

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

This edition is the skill alone. The full plugin in this repository's marketplace (`/plugin install blinkvm@blinkvm`) also bundles the `blinkvm-sandbox` and `blinkvm-ci` MCP servers.

## Keys

- **Sandboxes:** set `BLINK_SANDBOX_API_KEY` in the shell you start Claude Code from, or run `npx @blinkdotnew/blinkvm login` once. Create a key at https://app.blinkvm.dev/app/keys, or follow the terminal signup in the [sandboxes quickstart](https://blinkvm.dev/docs/sandboxes/quickstart/).
- **CI:** the `blinkvm-agent` CLI signs you up and saves a token. You can also set `BLINKVM_TOKEN`.

The plugin stores no keys.

## Data

Code written from this skill calls only BlinkVM's API at https://api.blinkvm.dev (or the origin you set in `BLINK_SANDBOX_URL` or `BLINKVM_API_URL`). See the [privacy policy](https://blinkvm.dev/privacy/) and [terms](https://blinkvm.dev/terms/).

## Support

Open an issue at https://github.com/blink-new/blinkvm/issues or email support@blinkvm.dev.

MIT licensed. See [LICENSE](LICENSE).
