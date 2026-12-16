# Official MCP registry

Registry: https://registry.modelcontextprotocol.io. Server name: `dev.blinkvm/ci`. The `dev.blinkvm/` namespace is proven by a DNS TXT record on `blinkvm.dev` (`v=MCPv1; k=ed25519; p=<public key>`), so it doesn't depend on which GitHub org holds this repository.

The registry stores metadata only and points at the npm package. npm ownership is proven by `"mcpName": "dev.blinkvm/ci"` in [../mcp/package.json](../mcp/package.json), so the npm package must be published first.

## Metadata (from ../mcp/server.json)

- **name:** dev.blinkvm/ci
- **title:** BlinkVM: faster, cheaper GitHub Actions runners
- **description (100 char max):** Faster, cheaper GitHub Actions on BlinkVM hosted runners: prices, savings, signup, runs-on diff.
- **version:** 0.1.0
- **package:** npm `@blinkdotnew/blinkvm-ci-mcp@0.1.0`, transport stdio, runtime hint npx
- **env:** `BLINKVM_TOKEN` (optional, secret), `BLINKVM_API_URL` (optional)
- **repository:** https://github.com/blink-new/blinkvm, subfolder `mcp`
- **websiteUrl:** https://blinkvm.dev/agents/

The file validates against https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json.

## Publish

```sh
brew install mcp-publisher
cd mcp
mcp-publisher login dns --domain=blinkvm.dev --private-key-file <ed25519 key file>   # the key whose public half is in the blinkvm.dev TXT record
mcp-publisher publish           # reads ./server.json
curl -s "https://registry.modelcontextprotocol.io/v0/servers?search=blinkvm" | jq .
```

For later versions, bump `version` in both `package.json` and `server.json` (including `packages[0].version`), publish npm, then run `mcp-publisher publish` again.
