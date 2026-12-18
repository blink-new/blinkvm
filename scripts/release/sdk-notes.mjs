import { readFileSync } from "node:fs";

const { product, version, repository } = JSON.parse(
  readFileSync(new URL("../../sdk/release.json", import.meta.url), "utf8"),
);

console.log(`## ${product} SDKs and CLI ${version}

Download the CLI for macOS, Linux or Windows on x64 or arm64 below. The release includes SHA-256 checksums and a Homebrew formula.

- [TypeScript SDK](${repository}/tree/sdk-v${version}/sdk/typescript)
- [Python SDK](${repository}/tree/sdk-v${version}/sdk/python)
- [MCP server](${repository}/tree/sdk-v${version}/sdk/mcp)
`);
