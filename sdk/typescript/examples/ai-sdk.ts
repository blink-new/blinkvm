// AI SDK (the `ai` npm package) with a sandbox as a tool.
//   npm i ai @ai-sdk/anthropic zod
import { anthropic } from "@ai-sdk/anthropic";
import { SandboxClient } from "@blinkdotnew/blinkvm";
import { generateText, stepCountIs, tool } from "ai";
import { z } from "zod";

const sbx = await new SandboxClient().create({ ttlSeconds: 1800 });
try {
  const { text } = await generateText({
    model: anthropic("claude-opus-5-5"),
    stopWhen: stepCountIs(10),
    tools: {
      runCommand: tool({
        description: "Run a bash command in an isolated Linux sandbox.",
        inputSchema: z.object({ command: z.string() }),
        execute: async ({ command }) => {
          const r = await sbx.exec(command, { timeoutMs: 120_000 });
          return { exitCode: r.exitCode, stdout: r.stdout.slice(-20_000), stderr: r.stderr.slice(-5_000) };
        },
      }),
      writeFile: tool({
        description: "Write a text file in the sandbox.",
        inputSchema: z.object({ path: z.string(), content: z.string() }),
        execute: async ({ path, content }) => sbx.files.write(path, content),
      }),
    },
    prompt:
      "Write a Python script that prints the first 10 Fibonacci numbers, run it, and report the output.",
  });
  console.log(text);
} finally {
  await sbx.delete();
}
