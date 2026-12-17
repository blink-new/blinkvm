// Claude tool use with a sandbox: the model writes and runs code; the sandbox executes it.
//   npm i @anthropic-ai/sdk   ANTHROPIC_API_KEY, BLINK_SANDBOX_URL, BLINK_SANDBOX_API_KEY
import Anthropic from "@anthropic-ai/sdk";
import { SandboxClient } from "@blinkdotnew/blinkvm";

const anthropic = new Anthropic();
const sbx = await new SandboxClient().create({ ttlSeconds: 1800 });
const tools: Anthropic.Tool[] = [
  {
    name: "run_command",
    description: "Run a bash command in an isolated Linux sandbox and return exit code, stdout and stderr.",
    input_schema: { type: "object", properties: { command: { type: "string" } }, required: ["command"] },
  },
];
const messages: Anthropic.MessageParam[] = [
  { role: "user", content: "Find the 30th prime number by writing and running a Python script." },
];
try {
  for (;;) {
    const res = await anthropic.messages.create({
      model: "claude-opus-5-5",
      max_tokens: 2048,
      tools,
      messages,
    });
    messages.push({ role: "assistant", content: res.content });
    const calls = res.content.filter((b): b is Anthropic.ToolUseBlock => b.type === "tool_use");
    if (calls.length === 0) {
      console.log(res.content.map((b) => (b.type === "text" ? b.text : "")).join(""));
      break;
    }
    const results: Anthropic.ToolResultBlockParam[] = [];
    for (const c of calls) {
      const r = await sbx.exec((c.input as { command: string }).command, { timeoutMs: 120_000 });
      results.push({
        type: "tool_result",
        tool_use_id: c.id,
        content: `exit ${r.exitCode}\n${r.stdout}\n${r.stderr}`,
      });
    }
    messages.push({ role: "user", content: results });
  }
} finally {
  await sbx.delete();
}
