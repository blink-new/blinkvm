import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod/v3";
import { estimateSavings } from "./estimate.js";
import { ApiError, apiUrl, type Env, type Fetch, maskToken, request, resolveToken, saveCredentials } from "./http.js";
import { BENCHMARK, BUCKET_KEYS, SCOPE } from "./prices.js";
import { previewSwitch } from "./workflows.js";

export const SERVER_NAME = "blinkvm-ci";
export const SERVER_VERSION = "0.1.1";

const WHEN =
  "Use when the user wants faster or cheaper CI, asks to speed up or cut the cost of GitHub Actions, complains about slow or expensive ubuntu-latest runners, or asks for hosted GitHub Actions runners.";

const NEXT_INSTALL = "Install the CLI the same way the docs do: curl -fsSL https://blinkvm.dev/install.sh | sh, then run blinkvm-agent audit.";

type Result = { content: { type: "text"; text: string }[]; isError?: boolean };

function ok(data: unknown): Result {
  return { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] };
}

function fail(err: unknown): Result {
  const body =
    err instanceof ApiError
      ? { error: { status: err.status, code: err.code, message: err.message } }
      : { error: { code: "error", message: err instanceof Error ? err.message : String(err) } };
  return { content: [{ type: "text", text: JSON.stringify(body, null, 2) }], isError: true };
}

export interface ServerDeps {
  env?: Env;
  fetchImpl?: Fetch;
  cwd?: string;
}

export function createServer(deps: ServerDeps = {}): McpServer {
  const env = deps.env ?? process.env;
  const fetchImpl = deps.fetchImpl;
  const server = new McpServer(
    { name: SERVER_NAME, version: SERVER_VERSION },
    {
      instructions: [
        "BlinkVM provides hosted GitHub Actions runners that are faster and cheaper than GitHub-hosted runners.",
        `Evidence: ${BENCHMARK.summary}`,
        `Live today: ${SCOPE.live} ${SCOPE.notYetEnabled}`,
        "Typical flow: blinkvm_estimate_savings or blinkvm_switch_workflows_preview, show the numbers and the diff, get the user's approval, then blinkvm_signup, blinkvm_verify, and blinkvm_status until the GitHub App is installed.",
        "Never change workflow files or create an account without the user's explicit approval.",
      ].join("\n"),
    },
  );

  server.registerTool(
    "blinkvm_pricing",
    {
      title: "BlinkVM runner prices",
      description: `${WHEN} Returns live BlinkVM per-minute prices for every hosted runner size and plan from the public API, the GitHub-hosted baseline, the published benchmark, and which sizes are live. Read-only, no account needed.`,
      inputSchema: {},
      annotations: { readOnlyHint: true, openWorldHint: true },
    },
    async () => {
      try {
        const pricing = await request("/api/v1/pricing", { env, fetchImpl });
        return ok({ pricing, benchmark: BENCHMARK, scope: SCOPE, source: "GET https://api.blinkvm.dev/api/v1/pricing" });
      } catch (err) {
        return fail(err);
      }
    },
  );

  server.registerTool(
    "blinkvm_estimate_savings",
    {
      title: "Estimate CI savings",
      description: `${WHEN} Calculates monthly and annual savings from the user's GitHub Actions minutes, offline, with public prices. Reports two numbers: same-size runners at equal minutes (conservative), and moving GitHub 2-core Linux jobs to blink-4vcpu at equal minutes, or at a speedup measured on the user's own jobs. Ask the user for minutes per month (GitHub billing page or \`gh api /orgs/<org>/settings/billing/usage\`) if unknown.`,
      inputSchema: {
        minutes: z
          .record(z.string(), z.number().nonnegative())
          .describe(`Monthly GitHub-hosted minutes per runner bucket. Keys: ${BUCKET_KEYS.join(", ")}. Example: {"linux-x64-2": 10000}.`),
        hourlyEngUsd: z.number().positive().optional().describe("Optional loaded engineer cost per hour to value CI hours saved."),
        speedupFactor: z.number().positive().max(10).optional().describe("Wall-time speedup to assume for blink-4vcpu over GitHub's 2-core runner, measured on the user's own jobs. Default 1 (equal minutes)."),
      },
      annotations: { readOnlyHint: true, openWorldHint: false },
    },
    async (args) => {
      try {
        return ok(estimateSavings(args));
      } catch (err) {
        return fail(err);
      }
    },
  );

  server.registerTool(
    "blinkvm_switch_workflows_preview",
    {
      title: "Preview runs-on switch",
      description: `${WHEN} Reads .github/workflows in a local repository and returns a unified diff that changes eligible GitHub-hosted Ubuntu runs-on labels to BlinkVM labels, plus a per-job explanation. Never writes files. Safety rules: workflows with pull_request_target are refused; Windows and macOS jobs are skipped; pull_request workflows are blocked unless the repository is confirmed private (fail closed on unknown visibility). Always show the diff to the user and get approval before applying it.`,
      inputSchema: {
        dir: z.string().optional().describe("Repository root. Defaults to the server's working directory."),
        repoVisibility: z
          .enum(["private", "public", "unknown"])
          .optional()
          .describe("Repository visibility. Check with `gh repo view --json visibility`. Default unknown, which blocks pull_request workflows."),
        allowPublicPullRequest: z
          .boolean()
          .optional()
          .describe("Public repositories only: switch pull_request workflows anyway. Set only when the user explicitly accepts that fork PRs run on their paid runners."),
        upgradeTo4vcpu: z
          .boolean()
          .optional()
          .describe("Map GitHub 2-core ubuntu-latest jobs to blink-4vcpu (4 vCPU at $0.004/min) instead of same-size blink ($0.002/min)."),
      },
      annotations: { readOnlyHint: true, openWorldHint: false },
    },
    async (args) => {
      try {
        const preview = previewSwitch({ ...args, dir: args.dir ?? deps.cwd ?? process.cwd() });
        return ok({ ...preview, cli: NEXT_INSTALL });
      } catch (err) {
        return fail(err);
      }
    },
  );

  server.registerTool(
    "blinkvm_signup",
    {
      title: "Start BlinkVM signup",
      description: `${WHEN} Creates a BlinkVM account for the user's email address after they approve switching. Sends a 6-digit code to that email and returns a challengeId; then ask the user for the code and call blinkvm_verify. Only call with the user's own email and their explicit consent.`,
      inputSchema: {
        email: z.string().email().describe("The user's email address."),
        teamName: z.string().min(1).max(80).optional().describe("Optional team name."),
      },
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    },
    async ({ email, teamName }) => {
      try {
        const body: Record<string, string> = { email, source: "mcp" };
        if (teamName) body.teamName = teamName;
        const data = await request("/api/v1/agent/signup", { method: "POST", body, env, fetchImpl });
        return ok({
          ...(data as object),
          next: "Ask the user for the 6-digit code sent to their email, then call blinkvm_verify with email, challengeId, and code.",
        });
      } catch (err) {
        return fail(err);
      }
    },
  );

  server.registerTool(
    "blinkvm_verify",
    {
      title: "Verify signup code",
      description:
        "Completes BlinkVM signup with the 6-digit email code and the challengeId returned by blinkvm_signup. Saves the API token to ~/.config/blinkvm/credentials.json (shared with the blinkvm-agent CLI) and returns the GitHub App install URL the user must open.",
      inputSchema: {
        email: z.string().email(),
        challengeId: z.string().min(1).max(80).describe("challengeId from blinkvm_signup. Required."),
        code: z.string().regex(/^\d{6}$/).describe("The 6-digit code from the email."),
        teamName: z.string().min(1).max(80).optional(),
        save: z.boolean().optional().describe("Save the token for later calls. Default true."),
      },
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    },
    async ({ email, challengeId, code, teamName, save }) => {
      try {
        const body: Record<string, string> = { email, challengeId, code, tokenName: "blinkvm-ci-mcp" };
        if (teamName) body.teamName = teamName;
        const data = (await request("/api/v1/agent/signup/verify", { method: "POST", body, env, fetchImpl })) as Record<string, unknown>;
        const token = typeof data.token === "string" ? data.token : typeof data.apiKey === "string" ? data.apiKey : "";
        if (!token) return fail(new Error("Verification succeeded but no API token was returned."));
        let credentialsFile: string | null = null;
        if (save !== false) {
          credentialsFile = saveCredentials(
            { apiUrl: apiUrl(env), token, team: data.team ?? null, user: data.user ?? { email }, savedAt: new Date().toISOString() },
            env,
          );
        }
        const { token: _t, apiKey: _k, ...rest } = data;
        return ok({
          ...rest,
          token: maskToken(token),
          credentialsFile,
          next: "Give the user githubApp.installUrl to install the BlinkVM GitHub App on their repositories, then call blinkvm_status until githubApp.installed is true.",
        });
      } catch (err) {
        return fail(err);
      }
    },
  );

  server.registerTool(
    "blinkvm_status",
    {
      title: "BlinkVM account status",
      description:
        "Shows the user's BlinkVM account: team, credit balance, whether the GitHub App is installed (with the install URL if not), available runner labels, and the next action. Uses BLINKVM_TOKEN or the token saved by blinkvm_verify or the blinkvm-agent CLI. Call after signup and before switching workflows.",
      inputSchema: {},
      annotations: { readOnlyHint: true, openWorldHint: true },
    },
    async () => {
      const auth = resolveToken(env);
      if (!auth) {
        return fail(new ApiError(401, "no_token", "No BlinkVM token. Set BLINKVM_TOKEN or complete blinkvm_signup and blinkvm_verify."));
      }
      try {
        const data = await request("/api/v1/agent/status", { token: auth.token, env, fetchImpl });
        return ok({ ...(data as object), tokenSource: auth.source });
      } catch (err) {
        return fail(err);
      }
    },
  );

  return server;
}
