# Security policy

## Reporting a vulnerability

Please report security problems privately, never in a public issue, pull request or discussion:

1. **Preferred:** use GitHub's private vulnerability reporting. Open this repository's **Security** tab and choose
   **Report a vulnerability**, or go to https://github.com/blink-new/blinkvm/security/advisories/new.
2. **Or email** support@blinkvm.dev with "Security" in the subject.

Please include what is affected (a package and version, a URL, or a command), the steps to reproduce it, and what
someone could do with it. We aim to acknowledge a report within 3 business days and to keep you updated until it is
fixed. We credit reporters in the advisory unless you ask us not to.

## Scope

- This repository: the BlinkVM microVM engine, Firecracker patches, host daemon, guest agents, isolation suite, and image builders (`engine/`, `host/`, `sandbox/`, `image/`, `templates/`), the SDKs, CLI, and sandbox MCP server (`sdk/`, `cli/`), and the CI agent kit (`mcp/`, `agents/`, `benchmarks/`, `examples/`).
- The BlinkVM Cloud service: https://blinkvm.dev, its API at https://api.blinkvm.dev and the console.

When you test the service, use only an account and sandboxes of your own, never read or change another customer's
data, and stop and report as soon as you find a problem rather than going further. Do not run denial-of-service tests.

## Supported versions

Only the latest release of each package, and the code on `main`, receive security fixes.
