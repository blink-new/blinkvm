# awesome-mcp-servers pull request

Repository: https://github.com/punkpeye/awesome-mcp-servers. Add one line, in alphabetical order, under the "Developer Tools" section of `README.md`. The legend in that README: language emoji first, then scope emoji; follow its current legend exactly when opening the PR (this file avoids emoji, so pick the TypeScript and cloud-service markers from the legend).

## Line to add

```markdown
- [blink-new/blinkvm](https://github.com/blink-new/blinkvm) <TypeScript marker> <cloud marker> - Make GitHub Actions faster and cheaper with BlinkVM hosted runners: live prices, savings estimates from CI minutes, email-code signup, and a safe `runs-on` diff preview that refuses `pull_request_target`.
```

## Commands

```sh
gh repo fork punkpeye/awesome-mcp-servers --clone
cd awesome-mcp-servers
git checkout -b add-blinkvm
# edit README.md, add the line above under Developer Tools in alphabetical order
git commit -am "Add BlinkVM MCP server"
gh pr create --title "Add BlinkVM MCP server" --body-file ../listings/awesome-mcp-servers.md
```

## PR body

Adds BlinkVM, an MCP server that helps coding agents make GitHub Actions faster and cheaper.

- Package: https://www.npmjs.com/package/@blinkdotnew/blinkvm-ci-mcp (MIT, stdio, `npx -y @blinkdotnew/blinkvm-ci-mcp`)
- Official MCP registry: `io.github.blink-new/blinkvm-ci`
- Tools: `blinkvm_pricing`, `blinkvm_estimate_savings`, `blinkvm_switch_workflows_preview`, `blinkvm_signup`, `blinkvm_verify`, `blinkvm_status`
- The workflow tool only returns a diff; it never writes files.
- Benchmark data behind the claims: https://github.com/blink-new/blinkvm/tree/main/benchmarks
