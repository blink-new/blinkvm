import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { afterEach, describe, expect, it } from "vitest";
import { createServer } from "../src/server.js";

type Call = { url: string; init: RequestInit };

function fakeFetch(responses: Record<string, { status: number; body: unknown }>, calls: Call[]): typeof fetch {
  return (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    calls.push({ url, init: init ?? {} });
    const path = new URL(url).pathname;
    const r = responses[path] ?? { status: 404, body: { error: { code: "not_found", message: "nope" } } };
    return new Response(JSON.stringify(r.body), { status: r.status, headers: { "content-type": "application/json" } });
  }) as typeof fetch;
}

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

async function connect(env: Record<string, string | undefined>, fetchImpl: typeof fetch) {
  const server = createServer({ env, fetchImpl });
  const [a, b] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "test", version: "0.0.0" });
  await Promise.all([server.connect(a), client.connect(b)]);
  return client;
}

function parse(res: unknown): Record<string, any> {
  const r = res as { content: { text: string }[] };
  return JSON.parse(r.content[0]!.text);
}

describe("MCP server", () => {
  it("lists exactly the six tools with when-to-use descriptions", async () => {
    const client = await connect({}, fakeFetch({}, []));
    const { tools } = await client.listTools();
    expect(tools.map((t) => t.name).sort()).toEqual([
      "blinkvm_estimate_savings",
      "blinkvm_pricing",
      "blinkvm_signup",
      "blinkvm_status",
      "blinkvm_switch_workflows_preview",
      "blinkvm_verify",
    ]);
    for (const name of ["blinkvm_pricing", "blinkvm_estimate_savings", "blinkvm_signup", "blinkvm_switch_workflows_preview"]) {
      expect(tools.find((t) => t.name === name)?.description).toMatch(/faster or cheaper CI/);
    }
    const verify = tools.find((t) => t.name === "blinkvm_verify")!;
    expect((verify.inputSchema as { required?: string[] }).required).toContain("challengeId");
  });

  it("blinkvm_pricing calls GET /api/v1/pricing", async () => {
    const calls: Call[] = [];
    const client = await connect({}, fakeFetch({ "/api/v1/pricing": { status: 200, body: { currency: "usd" } } }, calls));
    const out = parse(await client.callTool({ name: "blinkvm_pricing", arguments: {} }));
    expect(out.pricing).toEqual({ currency: "usd" });
    expect(out.benchmark.wallSpeedup).toBe(2.35);
    expect(out.benchmark.measuredAt).toBe("2026-12-17");
    expect(calls[0]!.url).toBe("https://api.blinkvm.dev/api/v1/pricing");
  });

  it("blinkvm_signup posts email and source", async () => {
    const calls: Call[] = [];
    const client = await connect(
      {},
      fakeFetch({ "/api/v1/agent/signup": { status: 202, body: { ok: true, challengeId: "chl_abc" } } }, calls),
    );
    const out = parse(await client.callTool({ name: "blinkvm_signup", arguments: { email: "dev@example.com" } }));
    expect(out.challengeId).toBe("chl_abc");
    expect(calls[0]!.init.method).toBe("POST");
    expect(JSON.parse(String(calls[0]!.init.body))).toEqual({ email: "dev@example.com", source: "mcp" });
  });

  it("blinkvm_verify saves the token privately, masks it, and status reuses it", async () => {
    const cfg = mkdtempSync(join(tmpdir(), "blinkvm-mcp-cfg-"));
    dirs.push(cfg);
    const calls: Call[] = [];
    const token = "bvm_live_0123456789abcdef";
    const client = await connect(
      { BLINKVM_CONFIG_DIR: cfg },
      fakeFetch(
        {
          "/api/v1/agent/signup/verify": {
            status: 200,
            body: { ok: true, token, team: { slug: "t" }, githubApp: { installed: false, installUrl: "https://github.com/apps/x" } },
          },
          "/api/v1/agent/status": { status: 200, body: { ok: true, githubApp: { installed: true } } },
        },
        calls,
      ),
    );
    const out = parse(
      await client.callTool({
        name: "blinkvm_verify",
        arguments: { email: "dev@example.com", challengeId: "chl_abc", code: "123456" },
      }),
    );
    expect(out.token).not.toContain("0123456789ab");
    expect(JSON.stringify(out)).not.toContain(token);
    const file = join(cfg, "credentials.json");
    expect(JSON.parse(readFileSync(file, "utf8")).token).toBe(token);
    expect(statSync(file).mode & 0o777).toBe(0o600);

    const status = parse(await client.callTool({ name: "blinkvm_status", arguments: {} }));
    expect(status.tokenSource).toBe("credentials_file");
    expect((calls[1]!.init.headers as Record<string, string>).authorization).toBe(`Bearer ${token}`);
  });

  it("blinkvm_verify rejects a missing challengeId at the schema level", async () => {
    const client = await connect({}, fakeFetch({}, []));
    const res = (await client.callTool({ name: "blinkvm_verify", arguments: { email: "a@b.co", code: "123456" } })) as {
      isError?: boolean;
    };
    expect(res.isError).toBe(true);
  });

  it("blinkvm_status errors without a token and prefers BLINKVM_TOKEN", async () => {
    const empty = mkdtempSync(join(tmpdir(), "blinkvm-mcp-cfg-"));
    dirs.push(empty);
    const none = await connect({ BLINKVM_CONFIG_DIR: empty }, fakeFetch({}, []));
    const res = (await none.callTool({ name: "blinkvm_status", arguments: {} })) as { isError?: boolean };
    expect(res.isError).toBe(true);

    const calls: Call[] = [];
    const withEnv = await connect(
      { BLINKVM_TOKEN: "envtok", BLINKVM_CONFIG_DIR: empty },
      fakeFetch({ "/api/v1/agent/status": { status: 200, body: { ok: true } } }, calls),
    );
    const out = parse(await withEnv.callTool({ name: "blinkvm_status", arguments: {} }));
    expect(out.tokenSource).toBe("env");
    expect((calls[0]!.init.headers as Record<string, string>).authorization).toBe("Bearer envtok");
  });

  it("surfaces API errors as tool errors", async () => {
    const client = await connect(
      {},
      fakeFetch({ "/api/v1/agent/signup": { status: 429, body: { error: { code: "rate_limited", message: "slow down" } } } }, []),
    );
    const res = await client.callTool({ name: "blinkvm_signup", arguments: { email: "dev@example.com" } });
    expect((res as { isError?: boolean }).isError).toBe(true);
    expect(parse(res).error).toEqual({ status: 429, code: "rate_limited", message: "slow down" });
  });

  it("refuses non-https API URLs", async () => {
    const client = await connect({ BLINKVM_API_URL: "http://example.com" }, fakeFetch({}, []));
    const res = await client.callTool({ name: "blinkvm_pricing", arguments: {} });
    expect(parse(res).error.code).toBe("invalid_api_url");
  });

  it("blinkvm_switch_workflows_preview returns a diff without writing files", async () => {
    const d = mkdtempSync(join(tmpdir(), "blinkvm-mcp-repo-"));
    dirs.push(d);
    const { mkdirSync } = await import("node:fs");
    mkdirSync(join(d, ".github", "workflows"), { recursive: true });
    const wf = join(d, ".github", "workflows", "ci.yml");
    const text = "on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps: [{run: echo}]\n";
    writeFileSync(wf, text);
    const client = await connect({}, fakeFetch({}, []));
    const out = parse(await client.callTool({ name: "blinkvm_switch_workflows_preview", arguments: { dir: d } }));
    expect(out.summary.switchable).toBe(1);
    expect(out.patch).toContain("+    runs-on: blink # blinkvm:was ubuntu-latest");
    expect(readFileSync(wf, "utf8")).toBe(text);
  });
});
