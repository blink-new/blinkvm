// Stdio smoke test against production: starts the built server, lists tools, calls blinkvm_pricing.
// Usage: npm run build && npm run smoke
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const transport = new StdioClientTransport({ command: process.execPath, args: ["dist/index.js"] });
const client = new Client({ name: "smoke", version: "0.0.0" });
await client.connect(transport);

const { tools } = await client.listTools();
console.log(`tools (${tools.length}): ${tools.map((t) => t.name).join(", ")}`);

const res = await client.callTool({ name: "blinkvm_pricing", arguments: {} });
if (res.isError) {
  console.error(res.content[0].text);
  process.exit(1);
}
const data = JSON.parse(res.content[0].text);
const sizes = data.pricing.sizes ?? [];
console.log(`blinkvm_pricing: ${sizes.length} live sizes from ${data.source}`);
for (const s of sizes) console.log(`  ${s.size.padEnd(18)} $${s.perMinuteUsd}/min`);
// Local estimate prices must match the live API for the base sizes the estimates use (variants such as -kvm and
// -nvme are priced on their own and not modelled locally).
const { BLINK_PER_MINUTE_USD } = await import("../dist/prices.js");
for (const s of sizes) {
  if (!/^linux-(x64|arm64)-\d+cpu$/.test(s.size)) continue;
  const local = BLINK_PER_MINUTE_USD[`${s.os}-${s.arch}`]?.[s.vcpus];
  if (local !== s.perMinuteUsd) {
    console.error(`price drift: ${s.size} live $${s.perMinuteUsd}/min, local $${local}/min`);
    process.exit(1);
  }
}
console.log("local prices match live API");
console.log(`benchmark: ${data.benchmark.wallSpeedup}x, ${data.benchmark.costSavingsPercent}% lower cost`);

const est = await client.callTool({ name: "blinkvm_estimate_savings", arguments: { minutes: { "linux-x64-2": 10000 } } });
const e = JSON.parse(est.content[0].text);
console.log(`blinkvm_estimate_savings(10000 linux-x64-2 min): same-size saves $${e.sameSizeEqualMinutes.monthlySavingsUsd}/mo (${e.sameSizeEqualMinutes.savingsPercent}%)`);

await client.close();
