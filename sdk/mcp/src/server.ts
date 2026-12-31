#!/usr/bin/env node
/**
 * MCP server for sandboxes: lets any MCP client (Claude Code, Claude Desktop, Cursor, agent frameworks) run one-off
 * commands, create sandboxes and run commands, copy folders and files in and out, manage processes, save snapshots
 * and open preview URLs in them.
 *
 * Configure with BLINK_SANDBOX_API_KEY (BLINK_SANDBOX_URL defaults to https://api.blinkvm.dev; a self-hosted deployment
 * sets it, or SANDBOX_API_URL and SANDBOX_API_KEY), or log in once with the CLI. Recommended: pass a scoped token minted with the CLI (token create --sandbox sbx_... --expires 8h); the
 * server inspects GET /v1/tokens/self, never renews it, and hides any tool the token's scopes cannot call. When given a
 * team token (no `parent`), the server keeps it only to mint and rotate (via POST /v1/tokens/{kid}/rotate) a 1-hour
 * child token limited to `sandboxes: "created"` and `scopes: ["create", "read", "exec", "write", "lifecycle"]` (adding
 * `"fork"` only with `--allow-fork`), so a prompt-injected agent cannot touch the team's other sandboxes and renewal
 * never orphans sandboxes this server created.
 *
 * Optional: SANDBOX_ID, a sandbox the tools use when a call names none (a single-sandbox scoped token also defaults to
 * its sandbox); SANDBOX_DEFAULTS, JSON create options (size, image, network...); SANDBOX_DIRECT_DATA_PLANE, "never" to
 * keep every sandbox on the controller's relay (where previews, snapshots and fork work today).
 *
 *   { "mcpServers": { "sandbox": { "command": "npx", "args": ["@blinkdotnew/blinkvm-mcp"],
 *       "env": { "BLINK_SANDBOX_API_KEY": "<scoped or team token>" } } } }
 *
 * Speaks MCP over stdio (newline-delimited JSON-RPC 2.0).
 */
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  type CreatedToken,
  type CreateOptions,
  Sandbox,
  SandboxClient,
  SandboxError,
  type SandboxInfo,
  SecretMasker,
  type SecretRule,
  type SecretRuleInput,
  type TokenInfo,
  type TokenScope,
} from "@blinkdotnew/blinkvm/native";

const SECRET_RULE_NAME_RE = /^[A-Za-z_][A-Za-z0-9_-]{0,127}$/;
/**
 * Every BlinkVM key wherever text holds one: a sandbox key (`odr_sk_...`), an API key (`odr_...`), a SCIM token
 * (`scim_...`) and a sandbox key's E2B form (`e2b_` and the key in hex, either letter case). KEY_IN_TEXT in
 * src/secret-keys.ts. The masker masks only the keys it was given; this takes out any other in an error.
 */
const KEY_IN_TEXT_RE = /(?:odr|scim)_[A-Za-z0-9_-]{32,}|[eE]2[bB]_[0-9A-Fa-f]{40,}/g;
const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const SECRET_ENV_ALLOWLIST_VAR = "SANDBOX_MCP_SECRET_ENV_ALLOWLIST";
const VALUE_FROM_ENV_REFUSED =
  "secret environment variable is unavailable or not permitted for the requested hosts";
const DENIED_SECRET_ENV_VARS = new Set([
  "SANDBOX_API_KEY",
  "SANDBOX_TOKEN",
  "SANDBOX_SECRET",
  "SANDBOX_SECRETS_KEY",
  "SANDBOX_SECRETS_KEYS_PREVIOUS",
  "SANDBOX_ADMIN_TOKEN",
  "SANDBOX_SIGNING_KEY",
  "SANDBOX_HOST_CA_KEY",
  "SANDBOX_IMAGE_SIGNING_KEY",
  SECRET_ENV_ALLOWLIST_VAR,
]);

function assertRuleName(raw: unknown): string {
  if (typeof raw !== "string" || !SECRET_RULE_NAME_RE.test(raw)) {
    throw new Error(
      "invalid secret rule name: must start with a letter or underscore and use letters, digits, underscores or hyphens (1-128 chars)",
    );
  }
  return raw;
}

function isDeniedEnvVar(name: string): boolean {
  const upper = name.toUpperCase();
  return (
    DENIED_SECRET_ENV_VARS.has(upper) ||
    upper.endsWith("_SANDBOX_API_KEY") ||
    upper.endsWith("_SANDBOX_TOKEN")
  );
}

function normalizeHostPattern(raw: unknown): string | null {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > 253) return null;
  if (/[\s/:?#\\@[\]]/.test(raw)) return null;
  const lower = raw.toLowerCase();
  if (lower === "*" || lower === "*." || lower === "*.*") return null;
  const wildcard = lower.startsWith("*.");
  const domain = wildcard ? lower.slice(2) : lower;
  if (domain.includes("*") || domain.startsWith(".") || domain.endsWith(".") || domain.includes("..")) {
    return null;
  }
  const labels = domain.split(".");
  if (labels.length < 2) return null;
  for (const label of labels) {
    if (!DNS_LABEL_RE.test(label)) return null;
  }
  const isNum = (l: string) => /^\d+$/.test(l) || /^0x[0-9a-f]+$/.test(l);
  const tld = labels[labels.length - 1] as string;
  if (isNum(tld) || labels.every(isNum)) return null;
  if (
    domain === "localhost" ||
    domain === "local" ||
    domain === "internal" ||
    domain === "metadata.goog" ||
    domain.endsWith(".localhost") ||
    domain.endsWith(".local") ||
    domain.endsWith(".internal") ||
    domain.endsWith(".metadata.goog")
  ) {
    return null;
  }
  return lower;
}

function hostCoveredBy(requested: string, pinned: string): boolean {
  if (requested === pinned) return true;
  if (!pinned.startsWith("*.")) return false;
  const base = pinned.slice(2);
  const target = requested.startsWith("*.") ? requested.slice(2) : requested;
  return target.length > base.length + 1 && target.endsWith(`.${base}`);
}

function loadSecretEnvAllowlist(): Record<string, string[]> | null {
  const raw = process.env[SECRET_ENV_ALLOWLIST_VAR];
  if (!raw?.trim()) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
  return parsed as Record<string, string[]>;
}

function resolveValueFromEnv(
  envNameRaw: unknown,
  requestedHostsRaw: unknown,
): { value: string; hosts: string[] } {
  if (typeof envNameRaw !== "string" || envNameRaw.length === 0 || isDeniedEnvVar(envNameRaw)) {
    throw new Error(VALUE_FROM_ENV_REFUSED);
  }
  const allowlist = loadSecretEnvAllowlist();
  if (!allowlist || !Object.hasOwn(allowlist, envNameRaw)) {
    throw new Error(VALUE_FROM_ENV_REFUSED);
  }
  const rawPinned = allowlist[envNameRaw];
  if (!Array.isArray(rawPinned) || rawPinned.length === 0) {
    throw new Error(VALUE_FROM_ENV_REFUSED);
  }
  const pinned: string[] = [];
  for (const entry of rawPinned) {
    const norm = normalizeHostPattern(entry);
    if (!norm) throw new Error(VALUE_FROM_ENV_REFUSED);
    if (!pinned.includes(norm)) pinned.push(norm);
  }
  let hosts: string[];
  if (requestedHostsRaw === undefined || requestedHostsRaw === null) {
    hosts = pinned;
  } else {
    if (!Array.isArray(requestedHostsRaw) || requestedHostsRaw.length === 0) {
      throw new Error(VALUE_FROM_ENV_REFUSED);
    }
    hosts = [];
    for (const entry of requestedHostsRaw) {
      const norm = normalizeHostPattern(entry);
      if (!norm || !pinned.some((p) => hostCoveredBy(norm, p))) {
        throw new Error(VALUE_FROM_ENV_REFUSED);
      }
      if (!hosts.includes(norm)) hosts.push(norm);
    }
  }
  if (!Object.hasOwn(process.env, envNameRaw)) {
    throw new Error(VALUE_FROM_ENV_REFUSED);
  }
  const value = process.env[envNameRaw];
  if (typeof value !== "string" || value.length === 0) {
    throw new Error(VALUE_FROM_ENV_REFUSED);
  }
  return { value, hosts };
}

function extractSecretRuleValues(raw: unknown): string[] {
  if (!raw || typeof raw !== "object") return [];
  const entries = Array.isArray(raw) ? raw : Object.values(raw as Record<string, unknown>);
  const out: string[] = [];
  for (const item of entries) {
    if (item && typeof item === "object" && typeof (item as { value?: unknown }).value === "string") {
      out.push((item as { value: string }).value);
    }
  }
  return out;
}

function formatRedactedError(err: unknown, values: string[]): string {
  const hasShort = values.some((v) => v.length >= 1 && v.length < 4);
  if (hasShort) {
    return err instanceof SandboxError
      ? `${err.code}: request failed (HTTP ${err.status})`
      : "request failed";
  }
  const raw =
    err instanceof SandboxError
      ? `${err.code}: ${err.message}`
      : String(err instanceof Error ? err.message : err);
  const needles = new Set<string>();
  const add = (s: string) => {
    if (s.length >= 4) needles.add(s);
  };
  for (const v of values) {
    if (!v || v.length < 4) continue;
    add(v);
    add(JSON.stringify(v).slice(1, -1));
    const url = encodeURIComponent(v);
    add(url);
    if (url.includes("%20")) add(url.replace(/%20/g, "+"));
    const b64 = Buffer.from(v, "utf8").toString("base64");
    add(b64);
    add(b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""));
  }
  let out = raw;
  for (const needle of [...needles].sort((a, b) => b.length - a.length)) {
    if (out.includes(needle)) out = out.split(needle).join("[REDACTED]");
  }
  return out;
}

const PROTOCOL = "2025-06-18";
const MAX_TEXT = 60_000;
const CHILD_TTL = "1h";
const DEFAULT_CHILD_TTL_MS = 3_600_000;
const BASE_CHILD_SCOPES: readonly TokenScope[] = ["create", "read", "exec", "write", "lifecycle"];

type Json = Record<string, unknown>;

type ToolResult = string | { text: string; preMasked: true };

interface Tool {
  name: string;
  description: string;
  scopes: readonly TokenScope[];
  /** Additional scopes required only when specific call arguments are provided (e.g. `run` with `push` or `warm`). */
  extraScopes?: (args: Json) => readonly TokenScope[];
  inputSchema: Json;
  run(args: Json): Promise<ToolResult>;
}

interface AuthState {
  mode: "scoped" | "team" | "legacy";
  client: SandboxClient;
  /** Active token scopes; null in legacy mode (controller predates /v1/tokens/self). */
  scopes: Set<TokenScope> | null;
  /** Default sandbox ID when a scoped token is pinned to exactly one sandbox. */
  defaultSandboxId: string | undefined;
}

/** Parses an ISO timestamp string or Unix timestamp (seconds or milliseconds) to epoch ms, or undefined. */
export function parseExpMs(exp: number | string | null | undefined): number | undefined {
  if (typeof exp === "number" && Number.isFinite(exp) && exp > 0) {
    return exp >= 1e12 ? exp : exp * 1000;
  }
  if (typeof exp === "string" && exp.trim()) {
    const ms = Date.parse(exp);
    if (Number.isFinite(ms)) return ms;
  }
  return undefined;
}

function parseArgs(argv: string[]): { allowFork: boolean } {
  let allowFork = false;
  for (const a of argv) {
    if (a === "--allow-fork") allowFork = true;
  }
  return { allowFork };
}

function directOption(): { directDataPlane?: "auto" | "always" | "never" } {
  const direct = process.env.SANDBOX_DIRECT_DATA_PLANE;
  return direct === "auto" || direct === "always" || direct === "never" ? { directDataPlane: direct } : {};
}

function asStringMap(v: unknown): Record<string, string> | undefined {
  if (!v || typeof v !== "object" || Array.isArray(v)) return undefined;
  const out: Record<string, string> = {};
  for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
    if (typeof val === "string") out[k] = val;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function clip(s: string): string {
  return s.length > MAX_TEXT
    ? `${s.slice(0, MAX_TEXT / 2)}\n…[${s.length - MAX_TEXT} characters cut]…\n${s.slice(-MAX_TEXT / 2)}`
    : s;
}

const sid = { sandboxId: { type: "string", description: "Sandbox ID (sbx_...); defaults to SANDBOX_ID" } };
const strMap = { type: "object", additionalProperties: { type: "string" } };
const RUN_TAIL = 20_000;

/** The last `n` characters, marked when cut. */
function tail(s: string, n = RUN_TAIL): string {
  return s.length > n ? `…[${s.length - n} characters cut]…\n${s.slice(-n)}` : s;
}

/** Earlier tool names, still accepted by tools/call (not listed). */
const ALIASES: Record<string, string> = {
  create_sandbox: "create",
  run_command: "exec",
  preview_url: "preview",
  list_sandboxes: "list",
  pause_sandbox: "pause",
  resume_sandbox: "resume",
  fork_sandbox: "fork",
  delete_sandbox: "delete",
};

function createMcpHandler(opts: { allowFork?: boolean } = {}) {
  const allowFork = opts.allowFork === true;
  const sandboxes = new Map<string, Sandbox>();
  const secretMasker = new SecretMasker();
  /** An error's text with the sandbox's secrets, this server's keys and any other BlinkVM key masked. */
  const maskErrorText = (text: string): string =>
    secretMasker.maskError(text).replace(KEY_IN_TEXT_RE, "[REDACTED]");
  const envApiKeys = new Set<string>();
  for (const k of [process.env.BLINK_SANDBOX_API_KEY, process.env.SANDBOX_API_KEY]) {
    if (k) {
      envApiKeys.add(k);
      secretMasker.addCredential(k);
    }
  }
  let activeChildToken: string | undefined;

  function setActiveChildToken(token: string): void {
    const prev = activeChildToken;
    activeChildToken = token;
    secretMasker.addCredential(token);
    if (prev && prev !== token && !envApiKeys.has(prev)) {
      secretMasker._removeCredential(prev);
    }
  }

  function registerDefaultSecrets(): void {
    try {
      const raw = process.env.SANDBOX_DEFAULTS;
      if (!raw) return;
      const parsed = JSON.parse(raw) as { secrets?: unknown };
      const s = asStringMap(parsed?.secrets);
      if (s) secretMasker.addRecord(s);
    } catch {
      // Invalid SANDBOX_DEFAULTS JSON is surfaced when create/run calls createDefaults().
    }
  }
  registerDefaultSecrets();

  function maskJsonValue(v: unknown): unknown {
    if (typeof v === "string") return secretMasker.mask(v);
    if (Array.isArray(v)) return v.map((item) => maskJsonValue(item));
    if (v && typeof v === "object") {
      const out: Record<string, unknown> = {};
      for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
        out[k] = maskJsonValue(val);
      }
      return out;
    }
    return v;
  }

  function jsonText(v: unknown): ToolResult {
    return { text: JSON.stringify(maskJsonValue(v)), preMasked: true };
  }

  function maskBytes(input: Uint8Array): Uint8Array {
    if (secretMasker.empty || input.length === 0) return input;
    const stream = secretMasker._byteStream();
    const head = stream.feed(input);
    const tailBytes = stream.flush();
    if (tailBytes.length === 0) return head;
    if (head.length === 0) return tailBytes;
    const out = new Uint8Array(head.length + tailBytes.length);
    out.set(head, 0);
    out.set(tailBytes, head.length);
    return out;
  }

  function mergeSecrets(
    a?: Record<string, string>,
    b?: Record<string, string>,
  ): Record<string, string> | undefined {
    if (!a && !b) return undefined;
    const merged = { ...(a ?? {}), ...(b ?? {}) };
    secretMasker.addRecord(merged);
    return Object.keys(merged).length > 0 ? merged : undefined;
  }

  function createDefaults(): CreateOptions {
    const d = JSON.parse(process.env.SANDBOX_DEFAULTS ?? "{}") as CreateOptions;
    const cleanSecrets = asStringMap(d.secrets);
    if (cleanSecrets) {
      secretMasker.addRecord(cleanSecrets);
      d.secrets = cleanSecrets;
    } else {
      delete d.secrets;
    }
    return d;
  }

  let parentClient: SandboxClient | undefined;
  let authState: AuthState | undefined;
  let authPending: Promise<AuthState> | undefined;

  // Team-token child lifecycle state (never used for user-supplied scoped tokens).
  let childScopes: TokenScope[] = [];
  let childKid: string | undefined;
  let childExpMs = 0;
  let childRenewMarginMs = 300_000;
  let childTokenGen = 0;
  let renewTimer: ReturnType<typeof setTimeout> | undefined;
  let renewPending: Promise<void> | undefined;
  let closed = false;

  const MAX_TIMER_MS = 2_000_000_000; // < 2^31 - 1 ms so Node's setTimeout never overflows to 1 ms

  function scheduleRenewal(expMs: number, expectedGen: number): void {
    clearTimeout(renewTimer);
    if (closed) return;
    const remaining = expMs - Date.now();
    const margin = remaining > 0 ? Math.min(300_000, Math.max(50, Math.floor(remaining * 0.2))) : 0;
    childRenewMarginMs = margin;
    const delay = remaining > 0 ? Math.max(50, remaining - margin) : 1_000;
    if (delay > MAX_TIMER_MS) {
      renewTimer = setTimeout(() => {
        if (!closed && childTokenGen === expectedGen) scheduleRenewal(expMs, expectedGen);
      }, MAX_TIMER_MS);
      (renewTimer as { unref?: () => void }).unref?.();
      return;
    }
    renewTimer = setTimeout(() => {
      if (closed || childTokenGen !== expectedGen) return;
      void renewChild(expectedGen).catch((err) => {
        // Stop retrying if the parent team token itself was revoked or expired, the child was revoked, or the server closed.
        if (
          closed ||
          childTokenGen !== expectedGen ||
          (err instanceof SandboxError && (err.status === 401 || err.status === 409))
        )
          return;
        renewTimer = setTimeout(() => {
          if (!closed && childTokenGen === expectedGen) void renewChild(expectedGen).catch(() => {});
        }, 10_000);
        (renewTimer as { unref?: () => void }).unref?.();
      });
    }, delay);
    (renewTimer as { unref?: () => void }).unref?.();
  }

  function parseChildResponse(created: CreatedToken, requestedScopes: TokenScope[]) {
    if (!created || typeof created !== "object") {
      throw new SandboxError(
        502,
        "invalid_token_response",
        "controller returned a malformed child token response",
      );
    }
    if (typeof created.token !== "string" || created.token.trim().length === 0) {
      throw new SandboxError(
        502,
        "invalid_token_response",
        "controller returned a child token without a secret token value",
      );
    }
    if (typeof created.kid !== "string" || created.kid.trim().length === 0) {
      throw new SandboxError(
        502,
        "invalid_token_response",
        "controller returned a child token without a kid",
      );
    }
    if (!Array.isArray(created.scopes) || !created.scopes.every((s) => typeof s === "string")) {
      throw new SandboxError(
        502,
        "invalid_token_response",
        "controller returned a child token without a valid scopes list",
      );
    }
    // Intersect returned scopes against requested scopes so an explicit empty grant [] stays [] and
    // unexpected extra scopes from a controller never widen tool visibility.
    const requestedSet = new Set<string>(requestedScopes);
    const granted = created.scopes.filter((s): s is TokenScope => requestedSet.has(s));
    const expMs = parseExpMs(created.exp ?? created.expiresAt) ?? Date.now() + DEFAULT_CHILD_TTL_MS;
    return { token: created.token, kid: created.kid, expMs, scopes: granted };
  }

  async function mintChild(parent: SandboxClient, scopes: TokenScope[]) {
    const created = await parent.tokens.create({
      sandboxes: "created",
      scopes,
      expiresIn: CHILD_TTL,
    });
    return parseChildResponse(created, scopes);
  }

  async function rotateOrMintChild(parent: SandboxClient, scopes: TokenScope[]) {
    if (childKid) {
      try {
        // Rotate the existing child token via POST /v1/tokens/{kid}/rotate so the controller preserves
        // its `ownerGroup` and never orphans sandboxes created under `sandboxes: "created"`.
        const rotated = await parent.tokens.rotate(childKid, { expiresIn: CHILD_TTL });
        return parseChildResponse(rotated, scopes);
      } catch (err) {
        // Fall back to minting a new child only when an older controller does not implement /rotate yet.
        // Revoked child tokens (409), missing child tokens ("token ... not found"), and auth errors surface.
        const missingRoute =
          err instanceof SandboxError &&
          (err.status === 501 || (err.status === 404 && !/\btoken\b.*\bnot found\b/i.test(err.message)));
        if (!missingRoute) throw err;
        process.stderr.write(
          "sandbox mcp warning: controller does not support POST /v1/tokens/{kid}/rotate; " +
            "minting a new child token (sandboxes created under the previous child token may not remain accessible)\n",
        );
      }
    }
    return mintChild(parent, scopes);
  }

  async function renewChild(expectedGen?: number): Promise<void> {
    if (!parentClient || authState?.mode !== "team") return;
    if (expectedGen !== undefined && childTokenGen !== expectedGen) return;
    if (renewPending) return renewPending;
    const parent = parentClient;
    const working = authState.client;
    renewPending = (async () => {
      if (expectedGen !== undefined && childTokenGen !== expectedGen) return;
      const fresh = await rotateOrMintChild(parent, childScopes);
      working._setApiKey(fresh.token);
      setActiveChildToken(fresh.token);
      childKid = fresh.kid;
      childExpMs = fresh.expMs;
      childTokenGen++;
      if (authState) authState.scopes = new Set<TokenScope>(fresh.scopes);
      scheduleRenewal(fresh.expMs, childTokenGen);
    })().finally(() => {
      renewPending = undefined;
    });
    return renewPending;
  }

  function isValidTokenSelf(info: unknown): info is TokenInfo {
    if (!info || typeof info !== "object") return false;
    const rec = info as Record<string, unknown>;
    if (typeof rec.kid !== "string" || rec.kid.trim().length === 0) return false;
    if (!Array.isArray(rec.scopes) || !rec.scopes.every((s) => typeof s === "string")) return false;
    if (rec.parent !== undefined && rec.parent !== null && typeof rec.parent !== "string") return false;
    if (
      rec.sandboxes !== undefined &&
      rec.sandboxes !== "*" &&
      rec.sandboxes !== "created" &&
      !(Array.isArray(rec.sandboxes) && rec.sandboxes.every((s) => typeof s === "string"))
    ) {
      return false;
    }
    return true;
  }

  async function initAuth(): Promise<AuthState> {
    const direct = directOption();
    const parent = new SandboxClient(direct);
    parentClient = parent;

    let info: TokenInfo;
    try {
      info = await parent.tokens.self();
    } catch (err) {
      // Older controllers without /v1/tokens/self: warn on stderr and fall back to legacy mode.
      // Auth errors (401/403) and all other failures always surface.
      if (err instanceof SandboxError && (err.status === 404 || err.status === 501)) {
        process.stderr.write(
          `sandbox mcp warning: GET /v1/tokens/self returned ${err.status}; ` +
            "falling back to legacy mode without child-token isolation or scope filtering\n",
        );
        authState = { mode: "legacy", client: parent, scopes: null, defaultSandboxId: undefined };
        return authState;
      }
      throw err;
    }

    // Fail closed on malformed HTTP 200 responses instead of falling back to the raw root token.
    if (!isValidTokenSelf(info)) {
      throw new SandboxError(
        502,
        "invalid_token_info",
        "GET /v1/tokens/self returned a malformed token record",
      );
    }

    // Recommended path: user supplied a scoped child token (has a parent). Never renew it; enforce its scopes.
    if (typeof info.parent === "string" && info.parent.length > 0) {
      const defaultSandboxId =
        Array.isArray(info.sandboxes) && info.sandboxes.length === 1 ? info.sandboxes[0] : undefined;
      authState = {
        mode: "scoped",
        client: parent,
        scopes: new Set<TokenScope>(info.scopes),
        defaultSandboxId,
      };
      return authState;
    }

    // Team-token path (no parent): keep the team token only to mint and rotate a 1-hour child limited to
    // sandboxes it creates and BASE_CHILD_SCOPES (+ "fork" only with --allow-fork).
    const requested: TokenScope[] = allowFork ? [...BASE_CHILD_SCOPES, "fork"] : [...BASE_CHILD_SCOPES];
    const parentScopes = new Set<string>(info.scopes);
    childScopes = parentScopes.has("*") ? requested : requested.filter((s) => parentScopes.has(s));
    const child = await mintChild(parent, childScopes);
    const working = new SandboxClient({
      baseUrl: parent.baseUrl,
      apiKey: child.token,
      ...direct,
    });
    setActiveChildToken(child.token);
    childKid = child.kid;
    childExpMs = child.expMs;
    childTokenGen = 1;
    authState = {
      mode: "team",
      client: working,
      scopes: new Set<TokenScope>(child.scopes),
      defaultSandboxId: undefined,
    };
    scheduleRenewal(child.expMs, childTokenGen);
    return authState;
  }

  async function ensureAuth(): Promise<AuthState> {
    if (authState) {
      if (authState.mode === "team" && Date.now() >= childExpMs - childRenewMarginMs) {
        await renewChild(childTokenGen);
      }
      return authState;
    }
    authPending ??= initAuth().finally(() => {
      authPending = undefined;
    });
    return authPending;
  }

  async function api(): Promise<SandboxClient> {
    return (await ensureAuth()).client;
  }

  async function sandbox(args: Json): Promise<Sandbox> {
    const state = await ensureAuth();
    const id = String(args.sandboxId || process.env.SANDBOX_ID || state.defaultSandboxId || "");
    if (!id) throw new Error("sandboxId is required (or set SANDBOX_ID)");
    const known = sandboxes.get(id);
    if (known) return known;
    // A scoped token without "read" (e.g. write-only or lifecycle-only) cannot call GET /v1/sandboxes/:id;
    // build a relay handle directly so its permitted calls still reach the controller.
    if (state.scopes && !state.scopes.has("read")) {
      const stub: SandboxInfo = {
        id,
        status: "running",
        size: "",
        image: "",
        labels: {},
        metadata: {},
        network: { mode: "open" },
        createdAt: "",
        expiresAt: "",
        envNames: [],
        dataPlane: null,
        memorySnapshots: false,
        usage: { seconds: 0, costUsd: 0 },
        timings: {},
      };
      const s = new Sandbox(state.client, stub);
      sandboxes.set(id, s);
      return s;
    }
    const s = await state.client.get(id);
    sandboxes.set(id, s);
    return s;
  }

  const tools: Tool[] = [
    {
      name: "run",
      scopes: ["create", "exec", "lifecycle"],
      extraScopes(args) {
        const extra: TokenScope[] = [];
        if (args.push) extra.push("write");
        if (args.warm) extra.push("read");
        return extra;
      },
      description:
        "Run one command in a fresh sandbox and clean up: create, optionally copy a local folder in, run, delete. Use it for one-off jobs (tests, builds, scripts); use create then exec when you need several commands in the same sandbox.",
      inputSchema: {
        type: "object",
        required: ["command"],
        properties: {
          command: { type: "string" },
          push: {
            type: "string",
            description: "Local folder (on this machine) to copy to /work first; the command then runs there",
          },
          size: { type: "string", description: "small, medium, large (arm64) or -x64 variants" },
          image: {
            type: "string",
            description: "Container image, e.g. python:3.12, node:22, or template:<name>",
          },
          snapshot: { type: "string", description: "Start from this named snapshot" },
          env: strMap,
          secrets: {
            ...strMap,
            description: "Secret environment variables (masked in outputs and errors)",
          },
          timeoutSeconds: { type: "integer", description: "Kill the command after this long. Default 600." },
          warm: {
            type: "boolean",
            description: "Pause the sandbox afterwards and reuse it on the next run of the same folder",
          },
        },
      },
      async run(args) {
        const d = createDefaults();
        const secrets = mergeSecrets(d.secrets, asStringMap(args.secrets));
        const env = d.env || args.env ? { ...(d.env ?? {}), ...(asStringMap(args.env) ?? {}) } : undefined;
        const r = await (await api()).run(String(args.command), {
          ...(d.size ? { size: d.size } : {}),
          ...(d.image ? { image: d.image } : {}),
          ...(args.push ? { push: String(args.push) } : {}),
          ...(args.size ? { size: String(args.size) } : {}),
          ...(args.image ? { image: String(args.image) } : {}),
          ...(args.snapshot ? { snapshot: String(args.snapshot) } : {}),
          ...(env ? { env } : {}),
          ...(secrets ? { secrets } : {}),
          timeoutMs: Number(args.timeoutSeconds ?? 600) * 1000,
          ...(args.warm ? { warm: true } : {}),
        });
        return `exit code ${r.exitCode}\n--- stdout\n${tail(secretMasker.mask(r.stdout))}\n--- stderr\n${tail(secretMasker.mask(r.stderr))}\n--- ${secretMasker.mask(r.summary)}`;
      },
    },
    {
      name: "create",
      scopes: ["create"],
      extraScopes(args) {
        return args.secretRules ? ["secrets"] : [];
      },
      description:
        "Create an isolated Linux sandbox (its own machine) and wait until it runs; returns its ID. Use it with exec for several commands in one place, and delete it when done.",
      inputSchema: {
        type: "object",
        properties: {
          size: { type: "string", description: "small, medium, large (arm64) or -x64 variants" },
          image: {
            type: "string",
            description: "Container image, e.g. python:3.12, node:22, or template:<name>",
          },
          snapshot: { type: "string", description: "Start from this named snapshot (its image and files)" },
          env: strMap,
          secrets: {
            ...strMap,
            description: "Secret environment variables (masked in outputs and errors)",
          },
          network: {
            type: "object",
            description:
              '{"mode":"open"} (default), {"mode":"none"}, or {"mode":"allowlist","allow":["pypi.org","*.github.com"]}',
          },
          ttlSeconds: { type: "integer", description: "Lifetime; deleted afterwards. Default 3600." },
          labels: strMap,
        },
      },
      async run(args) {
        const { secrets: defaultSecrets, ...restDefaults } = createDefaults();
        const { secrets: rawSecrets, ...restArgs } = args;
        const secrets = mergeSecrets(asStringMap(defaultSecrets), asStringMap(rawSecrets));
        const merged: CreateOptions = {
          ttlSeconds: 3600,
          ...restDefaults,
          ...(restArgs as CreateOptions),
          ...(secrets ? { secrets } : {}),
        };
        const secretValues = extractSecretRuleValues((merged as Record<string, unknown>).secretRules);
        let s: Sandbox;
        try {
          s = await (await api()).create(merged);
        } catch (err) {
          if (err instanceof SandboxError && err.code === "token_expired") throw err;
          if (secretValues.length > 0) {
            throw new Error(maskErrorText(formatRedactedError(err, secretValues)));
          }
          throw err;
        }
        sandboxes.set(s.id, s);
        return jsonText({
          sandboxId: s.id,
          status: s.status,
          path: s.path,
          size: s.info.size,
          image: s.info.image,
          expiresAt: s.info.expiresAt,
        });
      },
    },
    {
      name: "exec",
      scopes: ["exec"],
      description:
        "Run a shell command in an existing sandbox (bash -c) and return its exit code, stdout and stderr. For servers or long jobs set background: true and read output with process_output.",
      inputSchema: {
        type: "object",
        required: ["command"],
        properties: {
          ...sid,
          command: { type: "string" },
          cwd: { type: "string" },
          env: strMap,
          timeoutMs: { type: "integer", description: "Kill the command after this long. Default 600000." },
          background: { type: "boolean" },
        },
      },
      async run(args) {
        const s = await sandbox(args);
        const opts = {
          ...(args.cwd ? { cwd: String(args.cwd) } : {}),
          ...(args.env ? { env: args.env as Record<string, string> } : {}),
          timeoutMs: Number(args.timeoutMs ?? 600_000),
        };
        if (args.background) {
          const p = await s.spawn(String(args.command), opts);
          return jsonText({
            pid: p.pid,
            note: "running in the background; use process_output to read it",
          });
        }
        const r = await s.exec(String(args.command), opts);
        return `exit code ${r.exitCode}\n--- stdout\n${clip(secretMasker.mask(r.stdout))}\n--- stderr\n${clip(secretMasker.mask(r.stderr))}`;
      },
    },
    {
      name: "push",
      scopes: ["write"],
      description:
        "Copy a folder from the machine this server runs on into a sandbox (git-aware: inside a repository only the files git tracks or would track).",
      inputSchema: {
        type: "object",
        required: ["dir"],
        properties: {
          ...sid,
          dir: { type: "string", description: "Local folder" },
          to: { type: "string", description: "Destination in the sandbox. Default /work." },
        },
      },
      async run(args) {
        const r = await (await sandbox(args)).push(String(args.dir), args.to ? { to: String(args.to) } : {});
        return `pushed ${r.files} files (${r.bytes} bytes compressed) to ${r.path}`;
      },
    },
    {
      name: "pull",
      scopes: ["read"],
      description: "Copy a folder out of a sandbox onto the machine this server runs on.",
      inputSchema: {
        type: "object",
        required: ["path", "dir"],
        properties: {
          ...sid,
          path: { type: "string", description: "Folder in the sandbox" },
          dir: { type: "string", description: "Local folder to extract into" },
        },
      },
      async run(args) {
        const r = await (await sandbox(args)).pull(String(args.path), String(args.dir));
        return `pulled ${r.files} files into ${r.dir}`;
      },
    },
    {
      name: "read_file",
      scopes: ["read"],
      description: "Read a file from a sandbox (text; binary files come back base64).",
      inputSchema: { type: "object", required: ["path"], properties: { ...sid, path: { type: "string" } } },
      async run(args) {
        const s = await sandbox(args);
        const b = await s.files.read(String(args.path));
        try {
          return clip(s._mask(secretMasker.mask(new TextDecoder("utf-8", { fatal: true }).decode(b))));
        } catch {
          const masked = s._maskBytes(maskBytes(b)).subarray(0, 2_000_000);
          return { text: `base64:${Buffer.from(masked).toString("base64")}`, preMasked: true };
        }
      },
    },
    {
      name: "write_file",
      scopes: ["write"],
      description: "Write a text file in a sandbox, creating parent directories.",
      inputSchema: {
        type: "object",
        required: ["path", "content"],
        properties: {
          ...sid,
          path: { type: "string" },
          content: { type: "string" },
          mode: { type: "string", description: "Octal, e.g. 0755" },
        },
      },
      async run(args) {
        const r = await (await sandbox(args)).files.write(
          String(args.path),
          String(args.content),
          args.mode ? { mode: String(args.mode) } : {},
        );
        return `wrote ${r.size} bytes to ${r.path}`;
      },
    },
    {
      name: "list_files",
      scopes: ["read"],
      description: "List a directory in a sandbox.",
      inputSchema: {
        type: "object",
        required: ["path"],
        properties: { ...sid, path: { type: "string" }, recursive: { type: "boolean" } },
      },
      async run(args) {
        const entries = await (await sandbox(args)).files.list(String(args.path), {
          recursive: args.recursive === true,
        });
        return clip(
          entries
            .map((e) => `${e.type === "dir" ? "d" : "-"} ${String(e.size).padStart(10)} ${e.path}`)
            .join("\n"),
        );
      },
    },
    {
      name: "process_output",
      scopes: ["read"],
      description: "Output of a background process so far (and its exit code once it has exited).",
      inputSchema: { type: "object", required: ["pid"], properties: { ...sid, pid: { type: "integer" } } },
      async run(args) {
        const s = await sandbox(args);
        let out = "";
        let exit: number | undefined;
        const decoders = { stdout: new TextDecoder(), stderr: new TextDecoder() };
        const maskers = { stdout: secretMasker.stream(), stderr: secretMasker.stream() };
        const res = await s._dp(`/processes/${Number(args.pid)}/output?follow=0`);
        for (const line of (await res.text()).split("\n")) {
          if (!line.trim()) continue;
          const e = JSON.parse(line) as { type: string; data?: string; base64?: string; exitCode?: number };
          if (e.type === "stdout" || e.type === "stderr") {
            const text =
              e.base64 !== undefined
                ? decoders[e.type].decode(
                    Uint8Array.from(atob(e.base64), (c) => c.charCodeAt(0)),
                    { stream: true },
                  )
                : (e.data ?? "");
            out += maskers[e.type].feed(text);
          }
          if (e.type === "exit") exit = e.exitCode;
        }
        for (const t of ["stdout", "stderr"] as const) {
          out += maskers[t].feed(decoders[t].decode()) + maskers[t].flush();
        }
        return `${exit === undefined ? "still running" : `exited with ${exit}`}\n${clip(s._mask(secretMasker.mask(out)))}`;
      },
    },
    {
      name: "list_processes",
      scopes: ["read"],
      description: "List processes in a sandbox.",
      inputSchema: { type: "object", properties: { ...sid } },
      async run(args) {
        const ps = await (await sandbox(args)).processes.list();
        return (
          ps
            .map((p) => `${p.pid}\t${p.running ? "running" : `exited ${p.exitCode}`}\t${p.cmd.join(" ")}`)
            .join("\n") || "no processes"
        );
      },
    },
    {
      name: "kill_process",
      scopes: ["exec"],
      description: "Kill a process in a sandbox.",
      inputSchema: {
        type: "object",
        required: ["pid"],
        properties: { ...sid, pid: { type: "integer" }, signal: { type: "string" } },
      },
      async run(args) {
        await (await sandbox(args)).processes.kill(Number(args.pid), String(args.signal ?? "SIGKILL"));
        return `signalled ${args.pid}`;
      },
    },
    {
      name: "preview",
      scopes: ["read"],
      description: "A signed URL to open a web server running on a port inside the sandbox in a browser.",
      inputSchema: {
        type: "object",
        required: ["port"],
        properties: { ...sid, port: { type: "integer" }, ttlSeconds: { type: "integer" } },
      },
      async run(args) {
        return (await sandbox(args)).preview(Number(args.port), {
          ttlSeconds: Number(args.ttlSeconds ?? 3600),
        });
      },
    },
    {
      name: "snapshot",
      scopes: ["fork"],
      description:
        "Save a sandbox's files under a name while it keeps running; create or run with snapshot: <name> starts new sandboxes from it. Saving an existing name replaces it.",
      inputSchema: { type: "object", required: ["name"], properties: { ...sid, name: { type: "string" } } },
      async run(args) {
        return jsonText(await (await sandbox(args)).snapshot(String(args.name)));
      },
    },
    {
      name: "list",
      scopes: ["read"],
      description: "List this team's sandboxes.",
      inputSchema: { type: "object", properties: { status: { type: "string" } } },
      async run(args) {
        const list = await (await api()).list(args.status ? { status: String(args.status) } : {});
        return list.map((s) => `${s.id}\t${s.status}\t${s.size}\t${s.image}`).join("\n") || "no sandboxes";
      },
    },
    {
      name: "get",
      scopes: ["read"],
      description: "A sandbox's state: status, size, image, labels, expiry, usage so far.",
      inputSchema: { type: "object", properties: { ...sid } },
      async run(args) {
        const s = await sandbox(args);
        const i = await s.refresh();
        return jsonText({
          sandboxId: i.id,
          status: i.status,
          size: i.size,
          image: i.image,
          labels: i.labels,
          createdAt: i.createdAt,
          expiresAt: i.expiresAt,
          usage: i.usage,
          ...(i.error ? { error: i.error } : {}),
        });
      },
    },
    {
      name: "logs",
      scopes: ["read"],
      description: "A sandbox's lifecycle events (created, started, paused, failed...), oldest first.",
      inputSchema: { type: "object", properties: { ...sid } },
      async run(args) {
        const { events } = await (await sandbox(args)).logs();
        return (
          events
            .map((e) => `${new Date(e.at).toISOString()}\t${e.type}${e.message ? `\t${e.message}` : ""}`)
            .join("\n") || "no events"
        );
      },
    },
    {
      name: "pause",
      scopes: ["lifecycle"],
      description:
        "Pause a sandbox: its files are kept and the machine is released. A paused sandbox pays no compute; its stored state is free up to 50 GiB per team, then $0.10 per GiB-month.",
      inputSchema: { type: "object", properties: { ...sid } },
      async run(args) {
        return jsonText((await (await sandbox(args)).pause()).status);
      },
    },
    {
      name: "resume",
      scopes: ["lifecycle"],
      description: "Resume a paused sandbox.",
      inputSchema: { type: "object", properties: { ...sid } },
      async run(args) {
        return jsonText((await (await sandbox(args)).resume()).status);
      },
    },
    {
      name: "fork",
      scopes: ["fork"],
      description:
        "Copy a sandbox's current files into a new sandbox, e.g. to try two approaches from one state. The new sandbox starts without the first one's secrets unless copySecrets is true.",
      inputSchema: {
        type: "object",
        properties: {
          ...sid,
          copySecrets: {
            type: "boolean",
            description: "Give the new sandbox this sandbox's secrets (default false).",
          },
        },
      },
      async run(args) {
        const f = await (await sandbox(args)).fork({ copySecrets: args.copySecrets === true });
        sandboxes.set(f.id, f);
        return jsonText({ sandboxId: f.id, status: f.status });
      },
    },
    {
      name: "set_secret_rule",
      scopes: ["secrets"],
      description:
        "Create or update a write-only secret rule injected by the host egress proxy for matching destination hosts. Only the placeholder enters the sandbox environment; the real value is sealed at rest and never returned.",
      inputSchema: {
        type: "object",
        required: ["name"],
        properties: {
          ...sid,
          name: {
            type: "string",
            description:
              "Rule name (e.g. OPENAI_API_KEY or github-token); non-alphanumeric characters normalize to uppercase underscores for the placeholder env var (e.g. github-token becomes GITHUB_TOKEN)",
          },
          value: {
            type: "string",
            description: "Write-only secret value (mutually exclusive with valueFromEnv)",
          },
          valueFromEnv: {
            type: "string",
            description:
              "Name of an operator-allowlisted environment variable on the MCP server host (disabled unless SANDBOX_MCP_SECRET_ENV_ALLOWLIST maps the variable to pinned destination host patterns; mutually exclusive with value)",
          },
          hosts: {
            type: "array",
            items: { type: "string" },
            description:
              'Allowed destination hostnames or "*.domain" patterns (required with value; with valueFromEnv, defaults to the variable\'s pinned patterns or must be a subset of them)',
          },
          placeholder: {
            type: "string",
            description: "Optional placeholder token visible inside the sandbox (auto-generated if omitted)",
          },
          header: {
            type: "string",
            description:
              'HTTP header to inject (default "Authorization", or provider default in ai-provider mode)',
          },
          prefix: {
            type: "string",
            description: 'Optional prefix before the secret value (e.g. "Bearer ")',
          },
          kind: {
            type: "string",
            enum: ["header", "ai-provider"],
            description:
              '"header" (default) or "ai-provider" (enables AI usage tracking and ai-access kill switch)',
          },
          provider: {
            type: "string",
            description: 'AI provider name when kind is "ai-provider" (e.g. "openai", "anthropic", "google")',
          },
        },
      },
      async run(args) {
        const name = assertRuleName(args.name);
        const hasValue = args.value !== undefined && args.value !== null;
        const hasValueFromEnv = args.valueFromEnv !== undefined && args.valueFromEnv !== null;
        if (hasValue && hasValueFromEnv) {
          throw new Error("pass either value or valueFromEnv, not both");
        }
        if (!hasValue && !hasValueFromEnv) {
          throw new Error("value or valueFromEnv is required");
        }
        let value: string;
        let hosts: string[];
        if (hasValueFromEnv) {
          ({ value, hosts } = resolveValueFromEnv(args.valueFromEnv, args.hosts));
        } else {
          if (typeof args.value !== "string" || args.value.length === 0) {
            throw new Error("value must be a non-empty string");
          }
          if (!Array.isArray(args.hosts) || args.hosts.length === 0) {
            throw new Error("hosts must be a non-empty array of host patterns");
          }
          value = args.value;
          hosts = args.hosts.map(String);
        }
        const input: SecretRuleInput = {
          value,
          hosts,
          ...(typeof args.placeholder === "string" ? { placeholder: args.placeholder } : {}),
          ...(typeof args.header === "string" ? { header: args.header } : {}),
          ...(typeof args.prefix === "string" ? { prefix: args.prefix } : {}),
          ...(args.kind === "header" || args.kind === "ai-provider" ? { kind: args.kind } : {}),
          ...(typeof args.provider === "string" ? { provider: args.provider } : {}),
        };
        try {
          const rule = await (await sandbox(args)).setSecretRule(name, input);
          return JSON.stringify({
            name: rule.name,
            placeholder: rule.placeholder,
            hosts: rule.hosts,
            header: rule.header,
            prefix: rule.prefix,
            kind: rule.kind,
            ...(rule.provider ? { provider: rule.provider } : {}),
            createdAt: rule.createdAt,
            updatedAt: rule.updatedAt,
          });
        } catch (err) {
          if (err instanceof SandboxError && err.code === "token_expired") throw err;
          throw new Error(maskErrorText(formatRedactedError(err, [value])));
        }
      },
    },
    {
      name: "list_secret_rules",
      scopes: ["secrets"],
      description:
        "List a sandbox's egress-proxy secret rules (metadata and placeholders only; secret values are write-only and never returned).",
      inputSchema: { type: "object", properties: { ...sid } },
      async run(args) {
        const s = await sandbox(args);
        const res = await (await api()).json<{ rules: SecretRule[]; aiEnabled: boolean }>(
          `/v1/sandboxes/${s.id}/secret-rules`,
          { idempotent: true },
        );
        return JSON.stringify({
          rules: (res.rules ?? []).map((r) => ({
            name: r.name,
            placeholder: r.placeholder,
            hosts: r.hosts,
            header: r.header,
            prefix: r.prefix,
            kind: r.kind,
            ...(r.provider ? { provider: r.provider } : {}),
            createdAt: r.createdAt,
            updatedAt: r.updatedAt,
          })),
          aiEnabled: res.aiEnabled,
        });
      },
    },
    {
      name: "delete_secret_rule",
      scopes: ["secrets"],
      description: "Delete a write-only secret rule from a sandbox and push the live removal to the host.",
      inputSchema: {
        type: "object",
        required: ["name"],
        properties: { ...sid, name: { type: "string", description: "Secret rule name to delete" } },
      },
      async run(args) {
        const name = assertRuleName(args.name);
        await (await sandbox(args)).deleteSecretRule(name);
        return `deleted secret rule ${name}`;
      },
    },
    {
      name: "set_ai_access",
      scopes: ["secrets"],
      description: "Enable or disable AI-provider egress access for a sandbox live.",
      inputSchema: {
        type: "object",
        required: ["enabled"],
        properties: {
          ...sid,
          enabled: {
            type: "boolean",
            description: "true to allow AI-provider egress requests; false to block them",
          },
        },
      },
      async run(args) {
        if (typeof args.enabled !== "boolean") throw new Error("enabled must be a boolean");
        return JSON.stringify(await (await sandbox(args)).setAiAccess(args.enabled));
      },
    },
    {
      name: "ai_usage",
      scopes: ["read"],
      description: "Read per-sandbox AI-provider token usage recorded by the host egress proxy.",
      inputSchema: { type: "object", properties: { ...sid } },
      async run(args) {
        return JSON.stringify(await (await sandbox(args)).aiUsage());
      },
    },
    {
      name: "delete",
      scopes: ["lifecycle"],
      description: "Delete a sandbox and its machine.",
      inputSchema: { type: "object", properties: { ...sid } },
      async run(args) {
        const s = await sandbox(args);
        await s.delete();
        sandboxes.delete(s.id);
        return `deleted ${s.id}`;
      },
    },
  ];

  function missingScopes(tool: Tool, scopes: Set<TokenScope> | null, args?: Json): TokenScope[] {
    if (scopes === null || (scopes as Set<string>).has("*")) return [];
    const needed = args && tool.extraScopes ? [...tool.scopes, ...tool.extraScopes(args)] : tool.scopes;
    return [...new Set(needed)].filter((s) => !scopes.has(s));
  }

  function formatError(err: unknown): string {
    const raw =
      err instanceof SandboxError
        ? `${err.code}: ${err.message}` // the message ends with "Fix: ..." when the API names one
        : String(err instanceof Error ? err.message : err);
    return maskErrorText(raw);
  }

  function renderResult(result: ToolResult): string {
    return typeof result === "string" ? secretMasker.mask(result) : result.text;
  }

  function close(): void {
    closed = true;
    clearTimeout(renewTimer);
    authState?.client.close();
    parentClient?.close();
  }

  async function handle(
    msg: { id?: unknown; method?: string; params?: Json },
    send: (payload: unknown) => void,
  ): Promise<void> {
    const { id, method, params } = msg;
    if (method === undefined) return;
    if (id === undefined) return; // notifications (initialized, cancelled) need no answer
    const reply = (result: unknown) => send({ jsonrpc: "2.0", id, result });
    const replyError = (code: number, message: string) =>
      send({ jsonrpc: "2.0", id, error: { code, message: maskErrorText(message) } });

    switch (method) {
      case "initialize":
        return reply({
          protocolVersion: (params?.protocolVersion as string) ?? PROTOCOL,
          capabilities: { tools: {} },
          serverInfo: { name: "sandbox", version: "1.0.10" },
          instructions:
            "Sandboxes are isolated Linux machines. For a one-off command use run (it creates, runs and deletes). For several steps, create one (or use SANDBOX_ID), run commands with exec, move folders with push/pull and files with read_file/write_file, and delete it when finished.",
        });
      case "ping":
        return reply({});
      case "tools/list": {
        try {
          const state = await ensureAuth();
          const visible = tools
            .filter((t) => missingScopes(t, state.scopes).length === 0)
            .map(({ name, description, inputSchema }) => ({ name, description, inputSchema }));
          return reply({ tools: visible });
        } catch (err) {
          return replyError(-32001, formatError(err));
        }
      }
      case "tools/call": {
        const name = String(params?.name);
        const tool = tools.find((t) => t.name === (ALIASES[name] ?? name));
        if (!tool) return replyError(-32602, `unknown tool ${String(params?.name)}`);
        try {
          const state = await ensureAuth();
          const toolArgs = (params?.arguments as Json) ?? {};
          const missing = missingScopes(tool, state.scopes, toolArgs);
          if (missing.length > 0) {
            return reply({
              content: [
                {
                  type: "text",
                  text: `scope_required: tool "${tool.name}" requires scope ${missing.join(", ")}`,
                },
              ],
              isError: true,
            });
          }
          const tokenGen = childTokenGen;
          try {
            const text = renderResult(await tool.run(toolArgs));
            return reply({ content: [{ type: "text", text }] });
          } catch (err) {
            // In team-token mode only, a 401 token_expired (e.g. after machine sleep) was rejected before the action
            // ran; rotate to a fresh child token (at most once per generation) and retry once. User-supplied scoped
            // tokens are never renewed.
            if (state.mode === "team" && err instanceof SandboxError && err.code === "token_expired") {
              await renewChild(tokenGen);
              const text = renderResult(await tool.run(toolArgs));
              return reply({ content: [{ type: "text", text }] });
            }
            throw err;
          }
        } catch (err) {
          return reply({ content: [{ type: "text", text: formatError(err) }], isError: true });
        }
      }
      default:
        return replyError(-32601, `method ${method} not found`);
    }
  }

  return { handle, close };
}

function isMain(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return realpathSync(fileURLToPath(import.meta.url)) === realpathSync(entry);
  } catch {
    return false;
  }
}

if (isMain()) {
  const server = createMcpHandler(parseArgs(process.argv.slice(2)));
  const send = (payload: unknown) => {
    process.stdout.write(`${JSON.stringify(payload)}\n`);
  };
  let buf = "";
  process.stdin.setEncoding("utf8");
  process.stdin.on("data", (chunk: string) => {
    buf += chunk;
    let nl = buf.indexOf("\n");
    while (nl >= 0) {
      const line = buf.slice(0, nl).trim();
      buf = buf.slice(nl + 1);
      nl = buf.indexOf("\n");
      if (!line) continue;
      try {
        void server.handle(JSON.parse(line), send);
      } catch {
        send({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } });
      }
    }
  });
  process.stdin.on("end", () => server.close());
}

export { createMcpHandler };
