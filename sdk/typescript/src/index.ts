/**
 * TypeScript client for the sandbox API. No dependencies: it uses the runtime's fetch and WebSocket (Node 22+,
 * Bun, Deno, browsers, Workers).
 *
 *   const client = new SandboxClient(); // SANDBOX_API_URL and SANDBOX_API_KEY from the environment
 *   const r = await client.run("npm test", { push: "." }); // create, copy the folder in, run, delete
 *   console.log(r.summary);
 *
 *   const sbx = await client.create({ size: "small" });
 *   await sbx.exec("python3 -c 'print(6*7)'");
 *   await sbx.delete();
 *
 * Inside the deployment's VPC the client talks to each sandbox's agent directly (`dataPlane`), skipping the
 * controller; elsewhere it goes through the controller's relay. Both serve the same API.
 *
 * When the deployment runs microVM hosts, `create` with a template goes straight to a host: the client asks the
 * controller once for a session (`POST /v1/sessions`: host addresses, their CA and a 5-minute host token), renews it
 * in the background, and falls back to the relay when no host answers. `sandbox.path` says which way it went.
 */

/** IPv4 addresses and CIDR blocks the sandbox may always reach, may not reach, and with strict nothing else. */
export interface IpRules {
  allowCidrs?: string[];
  denyCidrs?: string[];
  cidrStrict?: boolean;
}

export type NetworkPolicy =
  | ({ mode: "open"; allowVpc?: boolean } & IpRules)
  | { mode: "none" }
  | ({ mode: "allowlist"; allow: string[]; allowVpc?: boolean } & IpRules);

export type SecretRuleKind = "header" | "ai-provider";

/** Input for PUT /v1/sandboxes/:id/secret-rules/:name. `value` is write-only and never returned. */
export interface SecretRuleInput {
  value: string;
  /** Optional placeholder token visible inside the sandbox (auto-generated if omitted). */
  placeholder?: string;
  /** Allowed destination hostnames or `*.domain` patterns (non-empty; bare `*` is refused). */
  hosts: string[];
  /** HTTP header to inject (default "Authorization", or provider default in ai-provider mode). */
  header?: string;
  /** Optional prefix before the secret value (for example "Bearer "). */
  prefix?: string;
  /** "header" (default) for generic HTTPS APIs, or "ai-provider" for provider token tracking and kill switch. */
  kind?: SecretRuleKind;
  /** AI provider identifier when kind is "ai-provider" (for example "openai", "anthropic", "google"). */
  provider?: string;
}

/** Create-time secret rule entry passed in `CreateOptions.secretRules`. */
export interface CreateSecretRuleInput extends SecretRuleInput {
  name: string;
}

/** Non-secret metadata returned for an egress-proxy secret rule; never contains the secret value. */
export interface SecretRule {
  name: string;
  placeholder: string;
  hosts: string[];
  header: string;
  prefix: string;
  kind: SecretRuleKind;
  provider?: string;
  createdAt: string;
  updatedAt: string;
}

export interface AiAccessState {
  sandboxId: string;
  enabled: boolean;
  updatedAt: string;
}

export interface AiProviderUsage {
  provider: string;
  requests: number;
  blockedRequests?: number;
  inputTokens: number;
  outputTokens: number;
  totalTokens: number;
}

export interface AiModelUsage {
  provider: string;
  model: string;
  requests: number;
  inputTokens: number;
  outputTokens: number;
  totalTokens: number;
}

export interface AiUsageReport {
  sandboxId: string;
  aiEnabled: boolean;
  requests: number;
  blockedRequests: number;
  inputTokens: number;
  outputTokens: number;
  totalTokens: number;
  byProvider: Record<string, AiProviderUsage>;
  byModel?: Record<string, AiModelUsage>;
  updatedAt?: string;
}

const SECRET_RULE_NAME_RE = /^[A-Za-z_][A-Za-z0-9_-]{0,127}$/;

function assertSecretRuleName(name: string): void {
  if (typeof name !== "string" || !SECRET_RULE_NAME_RE.test(name)) {
    throw new SandboxError(
      400,
      "bad_request",
      "invalid secret rule name: must start with a letter or underscore and use letters, digits, underscores or hyphens (1-128 chars)",
    );
  }
}

function encodeUtf8Base64(value: string): string {
  const bytes = new TextEncoder().encode(value);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function redactClientSecrets(text: string, values: string[]): string {
  if (!text) return text;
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
    const b64 = encodeUtf8Base64(v);
    add(b64);
    add(b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""));
  }
  if (needles.size === 0) return text;
  let out = text;
  for (const needle of [...needles].sort((a, b) => b.length - a.length)) {
    if (out.includes(needle)) out = out.split(needle).join("[REDACTED]");
  }
  return out;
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

function rethrowRedacted(err: unknown, values: string[]): never {
  if (values.length === 0) throw err;
  const hasShort = values.some((v) => v.length >= 1 && v.length < 4);
  if (err instanceof SandboxError) {
    const baseMsg =
      err.fix && err.message.endsWith(` Fix: ${err.fix}`)
        ? err.message.slice(0, -` Fix: ${err.fix}`.length)
        : err.message;
    const message = hasShort ? `request failed (HTTP ${err.status})` : redactClientSecrets(baseMsg, values);
    const fix = hasShort || !err.fix ? undefined : redactClientSecrets(err.fix, values);
    throw apiErrorFor(err.status, err.code, message, {
      ...(fix ? { fix } : {}),
      retryable: err.retryable,
      ...(err.retryAfter !== undefined ? { retryAfter: err.retryAfter } : {}),
      ...(err.pid !== undefined ? { pid: err.pid } : {}),
      ...(err.seq !== undefined ? { seq: err.seq } : {}),
      ...(err.scope !== undefined ? { scope: err.scope } : {}),
    });
  }
  if (hasShort) throw new Error("request failed");
  const msg = err instanceof Error ? err.message : String(err);
  throw new Error(redactClientSecrets(msg, values));
}

export interface CreateOptions {
  size?: string;
  /**
   * The architecture of a sandbox created on a microVM host: arm64 where the deployment has it (the default), or
   * x64. With no host of that architecture, x64 goes through the relay and arm64 fails.
   */
  arch?: "x64" | "arm64";
  /** Registry image ("python:3.12") or "template:<name>". */
  image?: string;
  template?: string;
  /** Start from a named snapshot (sb.snapshot(name)): its image and files. Size defaults to the snapshot's. */
  snapshot?: string;
  env?: Record<string, string>;
  /** Set as environment variables in every command; never returned by the API. */
  secrets?: Record<string, string>;
  /** Write-only secret rules injected by the host egress proxy; only placeholders enter the sandbox environment. */
  secretRules?: CreateSecretRuleInput[] | Record<string, SecretRuleInput>;
  /** Whether AI-provider rules are enabled on this sandbox (default true). */
  aiEnabled?: boolean;
  labels?: Record<string, string>;
  metadata?: Record<string, string>;
  network?: NetworkPolicy;
  /** Lifetime in seconds; the sandbox is deleted (or paused, with onTimeout) at the end. */
  ttlSeconds?: number;
  onTimeout?: "delete" | "pause";
  /**
   * With `onTimeout: "pause"`: the next command, file call or port request to the paused sandbox resumes it, and is
   * served, with the longer of 5 minutes and `ttlSeconds` as its new lifetime (default false).
   */
  autoResume?: boolean;
  /** Started in the background once the sandbox runs. */
  startCmd?: string;
  workdir?: string;
  volumes?: Array<{ name: string; mountPath: string }>;
  /** Team models mounted read-only at /models/<name> (upload with client.models). */
  models?: string[];
  market?: "spot" | "on-demand";
  /** Interval in seconds between automatic incremental disk checkpoints (default 60; 0 disables; 10-86400). */
  checkpointSeconds?: number;
  /** Automatically recover the sandbox onto a healthy host from its newest checkpoint if its host is interrupted or lost. */
  autoRecover?: boolean;
  /** Wait until the sandbox runs (default true). */
  wait?: boolean;
  timeoutSeconds?: number;
  /** Return 503 `no_warm_capacity` immediately when no warm machine is ready instead of cold-starting (default false). */
  failFast?: boolean;
  /** Return 409 `not_ready` immediately when the caller's region has no ready clone for the template (default false). */
  requireReady?: boolean;
  /** Caller-supplied `Idempotency-Key` header value; defaults to a fresh UUID v4 reused across SDK retries. */
  idempotencyKey?: string;
  /** Aborts the call (the sandbox may still start; the same idempotencyKey finds it). */
  signal?: AbortSignal;
  /** Client-side limit of the whole call in ms (see CallOptions); timeoutSeconds is the server's. */
  requestTimeoutMs?: number;
}

export interface EdgeDataPlane {
  url: string;
  region: string;
  token: string;
  expiresAt: string;
  renewAfter: string;
  domain?: string;
}

/** Minimum remaining lifetime (ms) on an `edgeDataPlane` grant to use the regional edge GET path. */
const EDGE_READ_MIN_REMAINING_MS = 30_000;
/** Single-attempt timeout (ms) for an explicit caller-supplied edge GET before falling back to the controller. */
const EDGE_READ_TIMEOUT_MS = 2_000;
/** Single-attempt timeout (ms) for an implicit auto-cached edge GET before falling back and cooling down. */
const EDGE_READ_IMPLICIT_TIMEOUT_MS = 500;
/** Maximum age (ms) of controller-fetched metadata before an implicit cache hit must refresh from the controller. */
const EDGE_READ_CACHE_MAX_AGE_MS = 30_000;
/** Process-level LRU cap on cached regional edge read hints. */
const EDGE_READ_CACHE_MAX = 1_000;
/** Cooldown (ms) after edge-read refusal, clock-skew 401, 429, 5xx, timeout, or network error. */
const EDGE_READ_DISABLED_COOLDOWN_MS = 60_000;
const EDGE_READ_DROP_STATUSES = new Set([401, 403, 404, 409, 410]);
/** Evict cached edge-read hints only on the sandbox resource itself or lifecycle endpoints (never port proxies/sub-resources). */
const EDGE_READ_SANDBOX_PATH =
  /^\/v1\/sandboxes\/([^/?#]+)(?:\/(?:connect|pause|resume|recover|timeout|token|fork))?\/?$/;
const EDGE_READ_VALID_STATUSES = new Set<string>([
  "starting",
  "running",
  "pausing",
  "paused",
  "resuming",
  "interrupted",
  "stopping",
  "deleted",
  "failed",
  "ended",
]);

interface CachedEdgeReadEntry extends EdgeReadHint {
  /** Epoch ms when the full `SandboxInfo` was last fetched from the authoritative controller. */
  cachedAt: number;
}

/**
 * Process-level bounded LRU of controller-signed `edgeDataPlane` grants keyed by
 * `sha256(apiKey)\nbaseUrl\nsandboxId`. Lets repeated `Sandbox.connect()`, `Sandbox.connectQuiet()`, and opt-in
 * `client.get(id, { edgeRead: true })` calls verify live sandbox status through the in-region edge without a
 * cross-region controller round trip, while bounding non-live metadata staleness to `EDGE_READ_CACHE_MAX_AGE_MS`.
 */
const edgeReadCache = new Map<string, CachedEdgeReadEntry>();
/**
 * Process-level bounded negative cooldown keyed by `sha256(apiKey)\nedgeOrigin` (origin-wide: 401/403/5xx/timeout/network)
 * or `sha256(apiKey)\nedgeOrigin\nsandboxId` (per-sandbox: 429) → epoch ms.
 */
const edgeReadDisabledUntil = new Map<string, number>();

function edgeOriginOf(rawUrl: string): string | null {
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== "https:" && u.protocol !== "http:") return null;
    return u.origin;
  } catch {
    return null;
  }
}

function isUsableEdgeGrant(grant: EdgeDataPlane | null | undefined, apiKey: string): grant is EdgeDataPlane {
  if (!grant?.token || !grant.url || !grant.expiresAt) return false;
  if (grant.token === apiKey || grant.token.startsWith("odr_")) return false;
  if (edgeOriginOf(grant.url) === null) return false;
  return Number.isFinite(Date.parse(grant.expiresAt));
}

function setBoundedMap<V>(map: Map<string, V>, key: string, value: V, max: number): void {
  map.delete(key);
  map.set(key, value);
  while (map.size > max) {
    const oldest = map.keys().next().value;
    if (oldest === undefined) break;
    map.delete(oldest);
  }
}

/** Drops every cached edge-read hint for sandbox `id` under controller `baseUrl`, across all API keys. */
function forgetEdgeRead(baseUrl: string, id: string): void {
  const suffix = `\n${baseUrl}\n${id}`;
  for (const k of [...edgeReadCache.keys()]) {
    if (k.endsWith(suffix)) edgeReadCache.delete(k);
  }
}

/** @internal For tests: clears the process-level cached regional edge-read hints and negative cooldowns. */
export function _resetEdgeReadCache(): void {
  edgeReadCache.clear();
  edgeReadDisabledUntil.clear();
}

/**
 * Cached sandbox info and controller-signed `edgeDataPlane` grant from a previous answer, enabling fast
 * `GET /v1/sandboxes/{id}` status verification against the regional edge when >= 30 s remain on the grant.
 */
export interface EdgeReadHint {
  info: SandboxInfo;
  edgeDataPlane: EdgeDataPlane;
}

export interface SandboxInfo {
  id: string;
  status:
    | "starting"
    | "running"
    | "pausing"
    | "paused"
    | "resuming"
    | "interrupted"
    | "stopping"
    | "deleted"
    | "failed"
    /** Its lifetime is over; kept only for an operator's recovery of a refused checkpoint, never resumed. */
    | "ended";
  size: string;
  /** The vCPUs a microVM host sandbox runs with (a size's shape, or a team template's own size). */
  vcpus?: number;
  /** The memory in MiB a microVM host sandbox runs with. */
  memoryMB?: number;
  image: string;
  labels: Record<string, string>;
  metadata: Record<string, string>;
  network: NetworkPolicy;
  createdAt: string;
  readyAt?: string;
  expiresAt: string;
  envNames: string[];
  dataPlane: { url: string; token: string } | null;
  /** Short-lived regional AWS data-plane edge endpoint and Ed25519 grant when Option B is enabled for this sandbox. */
  edgeDataPlane?: EdgeDataPlane | null;
  memorySnapshots: boolean;
  usage: { seconds: number; costUsd: number };
  timings: Record<string, number>;
  error?: string;
  /** A machine-readable cause of `error`: `volume_in_use` when a volume was still held by its last sandbox. */
  errorCode?: string;
  /** With `errorCode` `volume_in_use`: the volume, and why it could not be attached yet (`detaching`, `creating`, ...). */
  volumeError?: { name: string; reason: string };
  /** Why the sandbox is in its state, in the owner's words (for example, its secrets could not be given back). */
  stateReason?: string;
  /** Names of write-only egress-proxy secret rules configured on this sandbox (never includes values). */
  secretRuleNames?: string[];
  /** Whether AI-provider egress access is enabled on this sandbox (omitted when default true). */
  aiEnabled?: boolean;
  /** Periodic incremental checkpoint interval in seconds (0 disables periodic checkpoints). */
  checkpointSeconds?: number;
  /** Whether automatic cross-host recovery is enabled on host interruption or loss. */
  autoRecover?: boolean;
  /** What happens when its lifetime ends: deleted (the default) or paused. */
  onTimeout?: "delete" | "pause";
  /** Paused at its timeout, it is resumed by its next command, file call or port request (true only when on). */
  autoResume?: boolean;
  /** ISO timestamp of the newest completed checkpoint. */
  lastCheckpointAt?: string;
  /** Monotonic revision counter of completed checkpoints. */
  checkpointRevision?: number;
  /** Whether a checkpoint is stored in object storage for cross-host recovery. */
  stored?: boolean;
  /** MicroVM host residency state (active, warm, local, paused, interrupted). */
  state?: string;
  /** Monotonic lifetime/state revision reported by the microVM host. */
  rev?: number;
  /** "microvm" for a sandbox that runs on a microVM host. */
  backend?: string;
  /** The microVM host it runs on. */
  host?: string;
  /** "host-via-controller" when the controller carries this sandbox's calls to its host. */
  path?: string;
  /** Parent sandbox ID when this sandbox was created via fork. */
  forkedFrom?: string;
  /**
   * Only in a relay create's answer: what the template's start hook did before the create answered (`ready`, `failed`,
   * `timeout`, or `skipped` when nothing of the template's ran). Host creates carry none (the host's boot runs it).
   */
  startHook?: StartHookState;
  /** With `startHook` `failed` or `timeout`, in the create's own answer: the end of the hook's output (secrets masked). */
  startHookOutput?: string;
  /** True in an Idempotency-Key replay whose first answer carried `startHookOutput` (the key never keeps it). */
  startHookOutputOmitted?: boolean;
}

/** What a template's start hook did before a create answered. */
export type StartHookState = "ready" | "failed" | "timeout" | "skipped";

/** One sandbox of a list. */
export type ListedSandbox = Pick<
  SandboxInfo,
  "id" | "status" | "size" | "image" | "labels" | "createdAt" | "aiEnabled"
> &
  Partial<Pick<SandboxInfo, "vcpus" | "memoryMB" | "expiresAt" | "metadata">>;

/** Labels the SDKs keep for themselves start with this; a metadata key a label cannot hold goes under `<prefix>k.`. */
const META_PREFIX = "e2b.";

/**
 * Metadata as labels, the way the `Sandbox` API stores it so list can filter on it: a key with a colon or the reserved
 * prefix is kept under `e2b.k.`, percent-encoded.
 */
export function metadataLabels(metadata?: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(metadata ?? {}))
    out[k.includes(":") || k.startsWith(META_PREFIX) ? `${META_PREFIX}k.${encodeURIComponent(k)}` : k] =
      String(v);
  return out;
}

export interface ExecOptions {
  cwd?: string;
  env?: Record<string, string>;
  user?: string;
  timeoutMs?: number;
  stdin?: string | Uint8Array;
  /** Called with output as it arrives (the command streams instead of waiting). */
  onStdout?: (data: string) => void;
  onStderr?: (data: string) => void;
  /** Aborting kills the command (when it runs through the controller with `reconnect`) and ends the call. */
  signal?: AbortSignal;
  /**
   * Re-attach to the command by pid and output offset when its stream through the controller is cut (a controller
   * deploy), with nothing lost or repeated. Default: the client's `reconnect` (true).
   */
  reconnect?: boolean;
}

export interface ExecResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  pid: number;
  durationMs?: number;
  signal?: string;
  truncated?: boolean;
}

/**
 * One event of a command's output. `seq` is the byte offset just past the event's data, counted across stdout and
 * stderr; pass the last `seq` you received as `from` to resume without gaps or repeats.
 */
export type ExecEvent =
  | { type: "start"; pid: number; offset?: number; dropped?: number }
  | { type: "stdout" | "stderr"; seq: number; data: string }
  | { type: "exit"; seq: number; exitCode: number; signal?: string };

export interface FileEntry {
  name: string;
  path: string;
  type: "file" | "dir" | "symlink" | "other";
  size: number;
  mode: string;
  modifiedAt: string;
}

export interface ProcessInfo {
  pid: number;
  cmd: string[];
  running: boolean;
  managed: boolean;
  exitCode?: number;
  tag?: string;
}

/** Scopes a child token can hold (issue 597). */
export type TokenScope = "create" | "read" | "exec" | "write" | "lifecycle" | "fork" | "secrets";

/** All valid token scopes, in canonical order. */
export const TOKEN_SCOPES: readonly TokenScope[] = [
  "create",
  "read",
  "exec",
  "write",
  "lifecycle",
  "fork",
  "secrets",
];

/** Which sandboxes a token may touch: every team sandbox ("*"), only those it created ("created"), or specific IDs. */
export type TokenSandboxes = "*" | "created" | string[];

export interface CreateTokenOptions {
  /** Which sandboxes the child token may touch: "*", "created", or a list of sandbox IDs. */
  sandboxes?: TokenSandboxes;
  /** Allowed scopes; defaults on the controller to ["read", "exec", "write"]. */
  scopes?: TokenScope[];
  /** Lifetime as a duration string (e.g. "1h", "8h", "7d") or seconds (number). At most 30 days. */
  expiresIn?: string | number;
  /** Optional label for the child token (max 80 characters). */
  name?: string;
}

export interface RotateTokenOptions {
  /** Optional narrowed subset of the source child token's scopes. */
  scopes?: TokenScope[];
  /** Lifetime as a duration string (e.g. "1h", "8h", "7d") or seconds (number). At most 30 days. */
  expiresIn?: string | number;
  /** Optional label override (max 80 characters). */
  name?: string;
  /** Revoke the previous child token immediately instead of letting it expire naturally (default false). */
  revokePrevious?: boolean;
}

/** Metadata for a team or scoped child token (never includes the secret token value). */
export interface TokenInfo {
  kid: string;
  /** Optional label for the token. */
  name?: string;
  /** Owning team name, when reported. */
  team?: string;
  /** Parent team token's kid, or null/undefined for a root team token. */
  parent?: string | null;
  scopes: TokenScope[];
  sandboxes: TokenSandboxes;
  /** Expiry as an ISO timestamp or Unix timestamp, or null when the token does not expire. */
  exp?: number | string | null;
  /** ISO expiry timestamp alias returned by newer controllers alongside `exp`. */
  expiresAt?: number | string | null;
  createdAt: number | string;
  lastUsedAt?: number | string | null;
  revokedAt?: number | string | null;
}

/** A newly minted or rotated child token; `token` is shown once. */
export interface CreatedToken extends TokenInfo {
  token: string;
  /** Present on rotated tokens: the kid of the source child token that was rotated. */
  rotatedFrom?: string;
  /** Present on rotated tokens: whether the source child token was immediately revoked. */
  previousRevoked?: boolean;
}

/** A saved sandbox state that new sandboxes can start from: `client.create({ snapshot: name })`. */
export interface SnapshotInfo {
  name: string;
  sandboxId: string;
  image: string;
  size: string;
  bytes: number;
  createdAt: string;
  ms?: number;
  /** "microvm": a host sandbox's snapshot (its memory and disk, kept on its host); absent for a relay sandbox's files. */
  kind?: "microvm";
}

export interface RunOptions {
  /** A local folder to copy into the sandbox before the command runs (Node, Bun and Deno only). */
  push?: string;
  /** Where the folder goes, and the command's working directory when pushing. Default "/work". */
  to?: string;
  size?: string;
  image?: string;
  template?: string;
  snapshot?: string;
  env?: Record<string, string>;
  /** Set as environment variables in every command; never returned by the API and masked in output and errors. */
  secrets?: Record<string, string>;
  labels?: Record<string, string>;
  /** Kill the command after this long. */
  timeoutMs?: number;
  /** Pause the sandbox afterwards and resume it on the next run from the same folder, instead of a fresh one. */
  warm?: boolean;
  /** When the command fails, keep the sandbox for this many seconds (to debug it) instead of cleaning up. */
  keepOnFail?: number;
  onStdout?: (data: string) => void;
  onStderr?: (data: string) => void;
  signal?: AbortSignal;
}

export interface RunResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  sandboxId: string;
  size: string;
  /** What happened to the sandbox afterwards. */
  outcome: "deleted" | "paused" | "kept";
  /** start: create or resume (client-measured); sync: the push (0 without one); run: the command. */
  timings: { startMs: number; syncMs: number; runMs: number; totalMs: number };
  usage: { seconds: number; costUsd: number };
  /** One line, e.g. `exit 0 · 12.4s (start 1.4s, sync 0.3s, run 10.6s) · small · $0.00003 · sbx_abc deleted`. */
  summary: string;
}

/**
 * Where a sandbox's calls go: straight to the host that runs it ("host", inside the network); to that host through
 * the controller, over the link the host keeps open to it ("host-via-controller", from anywhere; slower than "host"
 * by the trip to the controller); or through the controller's relay to an EC2 machine ("relay").
 */
export type SandboxPath = "host" | "host-via-controller" | "relay";

/** A session grant from `POST /v1/sessions`. */
interface Grant {
  session: string;
  token: string;
  expiresAt: string;
  renewAfter: string;
  ca: string | null;
  cells: Array<{
    id: string;
    zone?: string;
    /** `link`: the controller also carries this team's calls to the host over its host link (issue 483). */
    hosts: Array<{ url: string; id?: string; templates?: string[]; arch?: string; link?: boolean }>;
  }>;
}

interface HostSession {
  session: string;
  token: string;
  expiresAt: number;
  /** PEM of the pinned CA used to construct `fetch`; reused across renewals while unchanged. */
  ca: string;
  /** The first reachable host, in the grant's order. */
  url: string;
  /** Every reachable host, in the grant's order, with the templates it creates from (absent: any). */
  hosts: Array<{ url: string; id?: string; templates?: string[]; arch?: string }>;
  fetch: typeof fetch;
}

/**
 * The template a host can create from, when the options ask for nothing else; otherwise the relay serves it. A plain
 * `create()` is the default image, which hosts serve as the `default` template.
 */
function hostTemplate(o: CreateOptions): string | undefined {
  const rest = Object.entries(o).filter(
    ([k, v]) =>
      v !== undefined &&
      !(k === "failFast" && v === false) &&
      !(k === "requireReady" && v === false) &&
      ![
        "template",
        "image",
        "wait",
        "timeoutSeconds",
        "ttlSeconds",
        "arch",
        "idempotencyKey",
        "checkpointSeconds",
        "autoRecover",
      ].includes(k),
  );
  if (rest.length > 0) return undefined;
  if (o.template) return o.template;
  if (o.image) return o.image.startsWith("template:") ? o.image.slice(9) : undefined;
  return DEFAULT_TEMPLATE;
}

type ErrorFields = {
  code?: string;
  message?: string;
  fix?: string;
  retryable?: boolean;
  scope?: string;
  requiredScope?: string;
  required?: string;
};

/**
 * An API error body's fields, or null when the text is not one. The controller answers `{error: {code, ...}}`; a host
 * answers `{error: "host_stopping: ..."}`, whose code is the text before the colon.
 */
function parseError(text: string): ErrorFields | null {
  try {
    const e = (JSON.parse(text) as { error?: unknown }).error;
    if (typeof e === "string") {
      const code = /^([a-z][a-z0-9_]*): /.exec(e)?.[1];
      return code ? { code, message: e } : { message: e };
    }
    return e && typeof e === "object" ? (e as ErrorFields) : null;
  } catch {
    return null;
  }
}

const TOKEN_ERROR_CODES = new Set(["scope_required", "token_expired", "token_revoked"]);

function missingScopeOf(e: ErrorFields | null, message: string): string | undefined {
  const direct = e?.scope ?? e?.requiredScope ?? e?.required;
  if (typeof direct === "string" && direct) return direct;
  const m = /\bscope[:\s]+"?([a-z]+)"?|\bmissing[:\s]+"?([a-z]+)"?/i.exec(message);
  const found = (m?.[1] ?? m?.[2])?.toLowerCase();
  return found && (TOKEN_SCOPES as readonly string[]).includes(found) ? found : undefined;
}

function defaultTokenFix(code: string, scope?: string): string | undefined {
  switch (code) {
    case "scope_required":
      return scope
        ? `Mint a token that includes the "${scope}" scope with \`${CLI_CONFIG_DIR} token create --sandbox <id> --scope ${scope}\`, or use a parent team token.`
        : `Mint a token that includes the required scope with \`${CLI_CONFIG_DIR} token create --sandbox <id> --scope <scope>\`, or use a parent team token.`;
    case "token_expired":
      return `Mint a new scoped token with \`${CLI_CONFIG_DIR} token create --sandbox <id>\`, or pass a non-expired token.`;
    case "token_revoked":
      return `This token was revoked; mint a new one from a valid team token, or run \`${CLI_CONFIG_DIR} login\`.`;
    default:
      return undefined;
  }
}

function assertTokenKid(kid: string): void {
  if (typeof kid !== "string" || !kid.trim() || kid.trim() === "." || kid.trim() === "..") {
    throw new Error(`invalid token kid: ${JSON.stringify(kid)}`);
  }
}

function parseRetryableHeader(headers?: Headers): boolean | undefined {
  const raw = headers?.get("x-retryable")?.trim().toLowerCase();
  if (raw === "true") return true;
  if (raw === "false") return false;
  return undefined;
}

function parseRetryAfterHeader(headers?: Headers): number | undefined {
  const raw = headers?.get("retry-after")?.trim();
  if (!raw) return undefined;
  const secs = Number(raw);
  if (Number.isFinite(secs) && secs >= 0) return secs;
  const dateMs = Date.parse(raw);
  if (Number.isFinite(dateMs)) return Math.max(0, Math.ceil((dateMs - Date.now()) / 1000));
  return undefined;
}

function makeApiError(
  status: number,
  e: ErrorFields | null,
  fallbackCode: string,
  fallbackMessage: string,
  mask?: (s: string) => string,
  headers?: Headers,
): SandboxError {
  const code = e?.code ?? fallbackCode;
  const rawMessage = e?.message ?? fallbackMessage;
  const scope = code === "scope_required" ? missingScopeOf(e, rawMessage) : undefined;
  const rawFix = e?.fix ?? defaultTokenFix(code, scope);
  const headerRetryable = parseRetryableHeader(headers);
  const retryable = TOKEN_ERROR_CODES.has(code)
    ? false
    : e?.retryable === false || headerRetryable === false
      ? false
      : (e?.retryable ?? headerRetryable);
  const retryAfter = parseRetryAfterHeader(headers);
  const message = mask ? mask(rawMessage) : rawMessage;
  const fix = rawFix ? (mask ? mask(rawFix) : rawFix) : undefined;
  return apiErrorFor(status, code, message, {
    ...(fix ? { fix } : {}),
    ...(retryable !== undefined ? { retryable } : {}),
    ...(retryAfter !== undefined ? { retryAfter } : {}),
    ...(scope ? { scope } : {}),
  });
}

/**
 * How long an idempotent call waits out a planned stop of its host's daemon (503 `host_stopping`, from the host or
 * from the controller when the host's link closed for the stop). The daemon moves its sandboxes to local and is back
 * within about 130 s.
 */
export const HOST_STOP_WAIT_MS = 180_000;

const HOST_STOP_FIX =
  "Call again in a minute: a planned restart of the sandbox's host keeps the sandbox and serves it again within about two minutes. If it still answers host_stopping after five minutes, ask the operator whether the host came back.";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/**
 * A wait cut short when `signal` aborts (it then rejects with the reason, through `mask` so no secret in it leaves): a
 * retry's wait never outlives its caller.
 */
function pauseOrAbort(
  signal: AbortSignal | undefined,
  mask: (err: unknown) => unknown,
  ms: number,
): Promise<void> {
  if (!signal) return sleep(ms).then(() => {});
  return new Promise((resolve, reject) => {
    if (signal.aborted) return reject(mask(signal.reason));
    const onAbort = () => {
      clearTimeout(t);
      reject(mask(signal.reason));
    };
    const t = setTimeout(() => {
      signal.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal.addEventListener("abort", onAbort, { once: true });
  });
}

/** Waits ms, or less: an abort of `signal` ends the wait at once (the caller then sees the abort). */
function pause(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    if (signal?.aborted) return resolve();
    const done = () => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", done);
      resolve();
    };
    const timer = setTimeout(done, ms);
    signal?.addEventListener("abort", done, { once: true });
  });
}

/*
 * Re-attaching after a controller restart (issue 589). A stream the controller carries sends a blank NDJSON line
 * every 5 s and says so in its x-stream-heartbeat header; the controller ends a stream silent for 15 s with
 * `session_reset`. Older SDKs skip the blank lines. These two numbers are the client's half.
 */

/** How long a stream that carries the controller's heartbeat may be silent before the SDK treats it as cut. */
export const STREAM_SILENCE_MS = 20_000;
/** How long the SDK keeps re-attaching after a cut (to a command, process output or stdin write) before it gives up. */
export const REATTACH_BUDGET_MS = 60_000;
const HEARTBEAT_HEADER = "x-stream-heartbeat";
/** Most output exec gathers per stream, as the sandbox's own one-shot answer does; the rest is dropped (`truncated`). */
const MAX_COLLECTED = 16 << 20;
/** Codes of a call or stream that ended without saying anything about the command: re-attaching may continue it. */
const CUT_CODES = new Set([
  "session_reset",
  "agent_disconnected",
  "busy",
  "stream_cut",
  "host_link_closed",
  "relay_failed",
  "stream_silent",
  "stream_ended",
]);
/** The SDK's own final answers and terminal auth/policy denials: never re-attached again. */
const FINAL_CODES = new Set([
  "exec_interrupted",
  "reattach_failed",
  "process_lost",
  "token_revoked",
  "session_revoked",
  "team_suspended",
  "cap_reached",
  "egress_cap",
  "forbidden",
]);
/** Codes after which an idempotent call (a read) is repeated until REATTACH_BUDGET_MS, not just `retries` times. */
const RESET_CODES = new Set(["session_reset", "agent_disconnected"]);

/** 250 ms, 0.5, 1, 2, then 4 s, each ±20%. */
function reattachWait(attempt: number): number {
  return Math.min(4000, 250 * 2 ** attempt) * (0.8 + Math.random() * 0.4);
}

/** Whether an error cut a call or stream without an answer about the command (a network error, a gateway error, a cut). */
function isCut(err: unknown): boolean {
  if (err instanceof SandboxError)
    return (
      CUT_CODES.has(err.code) || ((err.status === 502 || err.status === 504) && !FINAL_CODES.has(err.code))
    );
  return err instanceof Error && err.name !== "AbortError";
}

/** An answer the controller gave before the call reached the sandbox: the command did not start. */
function refusedBeforeStart(err: unknown): boolean {
  return (
    err instanceof SandboxError &&
    err.status === 503 &&
    (err.code === "agent_disconnected" || err.code === "busy")
  );
}

const CONNECT_PHASE_CODES = new Set([
  "ECONNREFUSED",
  "ENOTFOUND",
  "EAI_AGAIN",
  "EHOSTUNREACH",
  "ENETUNREACH",
  "EHOSTDOWN",
  "ENETDOWN",
  "UND_ERR_CONNECT_TIMEOUT",
  "ERR_TLS_CERT_ALTNAME_INVALID",
  "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
  "CERT_HAS_EXPIRED",
  "DEPTH_ZERO_SELF_SIGNED_CERT",
]);

/** Whether a transport failure occurred strictly before any request bytes were sent to the peer. */
function isConnectPhaseError(err: unknown): boolean {
  let cur: unknown = err;
  for (let depth = 0; depth < 6 && cur && typeof cur === "object"; depth++) {
    const code = (cur as { code?: unknown }).code;
    if (typeof code === "string" && CONNECT_PHASE_CODES.has(code)) return true;
    const msg = (cur as { message?: unknown }).message;
    if (typeof msg === "string") {
      for (const c of CONNECT_PHASE_CODES) {
        if (msg.includes(c)) return true;
      }
    }
    cur = (cur as { cause?: unknown }).cause;
  }
  return false;
}

function isIdempotentRequest(opts: RequestOptions): boolean {
  if (opts.idempotent !== undefined) return opts.idempotent;
  const method = (opts.method ?? (opts.body !== undefined ? "POST" : "GET")).toUpperCase();
  return method === "GET" || method === "HEAD" || method === "PUT" || method === "DELETE";
}

function isTerminalEdgeAuthError(err: SandboxError): boolean {
  return (
    err.code === "token_revoked" ||
    err.code === "session_revoked" ||
    err.code === "forbidden" ||
    err.status === 402 ||
    err.status === 403
  );
}

function isEdgeRouteNotFound(err: SandboxError): boolean {
  if (err.status !== 404) return false;
  if (err.code === "sandbox_not_found") return true;
  const msg = err.message.toLowerCase();
  return msg.includes("sandbox not found in this region") || msg.includes("sandbox not found");
}

/** Edge 503 refused strictly BEFORE forwarding to a host (excludes post-forward `policy_interrupted`/`service_interrupted`). */
function isPreForwardEdge503(err: SandboxError): boolean {
  return err.status === 503 && (err.code === "policy_unavailable" || err.code === "service_paused");
}

/**
 * Abandons a re-attach try whose answer's head has not come when the re-attach budget ends (a deadline of 0 means no
 * re-attach is under way). The caller's own signal aborts it too. Only the head is bounded: a stream that answered is
 * read under the silence limit.
 */
class HeadDeadline {
  // Plain fields, not parameter properties: Node runs this file with type stripping only (the MCP server, the CLI).
  private readonly caller: AbortSignal | undefined;
  private readonly deadline: () => number;
  /** Unwires the previous try's controller from the caller's signal. */
  private unwire: (() => void) | undefined;
  constructor(caller: AbortSignal | undefined, deadline: () => number) {
    this.caller = caller;
    this.deadline = deadline;
  }

  /**
   * Runs one try with its own signal, which the caller's abort and the budget's end both fire. The signal stays wired
   * to the caller after the head arrives, so an abort still ends the body this try answered with; the next try unwires
   * it, since that body is no longer read.
   */
  /** Unwires the last try from the caller's signal: called once the command's events end, so none is left behind. */
  close(): void {
    this.unwire?.();
    this.unwire = undefined;
  }

  async run<T>(f: (signal: AbortSignal) => Promise<T>): Promise<T> {
    this.unwire?.();
    const ac = new AbortController();
    const caller = this.caller;
    const onCaller = () => ac.abort(caller?.reason);
    if (caller?.aborted) onCaller();
    else caller?.addEventListener("abort", onCaller, { once: true });
    this.unwire = () => caller?.removeEventListener("abort", onCaller);

    const end = this.deadline();
    const late = new SandboxError(
      502,
      "stream_cut",
      "the re-attach budget ended before the sandbox answered",
      {
        retryable: true,
      },
    );
    const timer = end ? setTimeout(() => ac.abort(late), Math.max(0, end - Date.now())) : undefined;
    try {
      return await f(ac.signal);
    } catch (err) {
      // Abandoned at the budget's end: a cut, which the loop turns into reattach_failed.
      if (ac.signal.aborted && ac.signal.reason === late) throw late;
      throw err;
    } finally {
      clearTimeout(timer);
    }
  }
}

function newCallId(): string {
  return crypto.randomUUID().replace(/-/g, "");
}

/** Reads one chunk, failing with `stream_silent` after `ms` without one. */
async function readWithin(
  reader: ReadableStreamDefaultReader<Uint8Array>,
  ms: number,
): Promise<ReadableStreamReadResult<Uint8Array>> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const silent = new Promise<never>((_, reject) => {
    timer = setTimeout(
      () =>
        reject(
          new SandboxError(502, "stream_silent", `the stream sent nothing for ${ms / 1000} s`, {
            retryable: true,
          }),
        ),
      ms,
    );
  });
  try {
    return await Promise.race([reader.read(), silent]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * The events of a command's NDJSON stream. A stream with the controller's heartbeat header that is silent for
 * `silenceMs` fails with `stream_silent`; an error event (the controller lost the stream) fails with its code.
 */
/** An output event as execLines yields it: with its raw bytes, decoded by the reader. */
type RawOutput = { bytes?: Uint8Array; base64?: string };

async function* execLines(
  res: Response,
  silenceMs: number,
  /** Set by the reader just before it passes the command's exit on: the stream ends right after it. */
  end: { exited: boolean } = { exited: false },
): AsyncGenerator<ExecEvent & RawOutput> {
  if (!res.body) return;
  const watch = silenceMs > 0 && res.headers.has(HEARTBEAT_HEADER);
  const reader = res.body.getReader();
  let buf = "";
  let ok = false;
  const decode = (line: string): ExecEvent & RawOutput => {
    const e = JSON.parse(line) as ExecEvent & {
      base64?: string;
      code?: string;
      message?: string;
      fix?: string;
    };
    if ((e as { type: string }).type === "error")
      throw new SandboxError(502, e.code ?? "stream_ended", e.message ?? "the stream was cut", {
        fix: e.fix,
        retryable: true,
      });
    // The bytes go on raw: a character split between two events is decoded whole by the reader (_events).
    if (e.type === "stdout" || e.type === "stderr")
      (e as RawOutput).bytes =
        e.base64 !== undefined
          ? Uint8Array.from(atob(e.base64), (c) => c.charCodeAt(0))
          : enc.encode(e.data ?? "");
    return e;
  };
  try {
    for (;;) {
      const { done, value } = watch ? await readWithin(reader, silenceMs) : await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      let nl = buf.indexOf("\n");
      while (nl >= 0) {
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        // A blank line is the controller's heartbeat: passed on so the reader knows the stream is healthy.
        if (line) yield decode(line);
        else yield { type: "beat" } as unknown as ExecEvent & RawOutput;
        nl = buf.indexOf("\n");
      }
    }
    if (buf.trim()) yield decode(buf);
    ok = true;
  } finally {
    if (ok) reader.releaseLock();
    // A caller that stops at the exit (exec does): the rest of the stream, its end, is read, so the connection goes
    // back to the pool for the next call instead of being cut. A cut connection makes the next call open a new one,
    // which the controller's network may serve from another, cold, Worker.
    else if (end.exited) await endAfterExit(reader);
    else reader.cancel().catch(() => {});
  }
}

/**
 * The runtime's own setImmediate (Node and Bun), taken when this module loads, so a test's fake timers installed later
 * do not hold it. Browsers and Workers have none.
 */
const realSetImmediate = (globalThis as { setImmediate?: (f: () => void) => unknown }).setImmediate?.bind(
  globalThis,
);
const realClearImmediate = (globalThis as { clearImmediate?: (id: unknown) => void }).clearImmediate?.bind(
  globalThis,
);

/**
 * How long the end of a stream past its command's exit is waited for before the call returns (it comes right after
 * the exit), and in all, in the background, before the stream is cut instead.
 */
const EXIT_WAIT_MS = 25;
const EXIT_DRAIN_MS = 250;

/**
 * Reads a stream past its command's exit to its end, and releases it, or cuts it when the end has not come within
 * EXIT_DRAIN_MS (or after 64 KiB more). Returns once it ended or after EXIT_WAIT_MS, whichever is first: the rest goes
 * on in the background.
 */
async function endAfterExit(reader: ReadableStreamDefaultReader<Uint8Array>): Promise<void> {
  const drained = (async () => {
    const until = Date.now() + EXIT_DRAIN_MS;
    let read = 0;
    try {
      while (read <= 64 * 1024) {
        const left = until - Date.now();
        if (left <= 0) break;
        let timer: ReturnType<typeof setTimeout> | undefined;
        const r = await Promise.race([
          reader.read(),
          new Promise<null>((resolve) => {
            timer = setTimeout(() => resolve(null), left);
            // A process that has nothing else to do does not wait for this timer.
            (timer as { unref?: () => void }).unref?.();
          }),
        ]).finally(() => clearTimeout(timer));
        if (r === null) break;
        if (r.done) {
          reader.releaseLock();
          return true;
        }
        read += r.value.byteLength;
      }
    } catch {
      // Cut below.
    }
    reader.cancel().catch(() => {});
    return false;
  })();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const ended = await Promise.race([
    drained,
    new Promise<false>((resolve) => {
      timer = setTimeout(() => resolve(false), EXIT_WAIT_MS);
    }),
  ]).finally(() => clearTimeout(timer));
  // Node's HTTP client puts the connection back in its pool a turn after the stream's end, after pending I/O: the next
  // call then finds it. (Elsewhere the runtime pools connections itself, and no timer is waited for.)
  if (ended && realSetImmediate) await new Promise<void>((r) => realSetImmediate(r));
}

/** The error a call ends with when its host is stopping: at once for a call that may already have run, else after the wait. */
function hostStopError(e: ErrorFields | null, waitedMs?: number): SandboxError {
  const message =
    waitedMs === undefined
      ? "the sandbox's host is stopping for a planned restart; this call is not retried, because it is not safe to repeat or retries are off"
      : `the sandbox's host is stopping for a planned restart and was not back after ${Math.round(waitedMs / 1000)} s`;
  return new SandboxError(503, "host_stopping", message, { fix: e?.fix ?? HOST_STOP_FIX, retryable: true });
}

/**
 * The wait before the next try while a host stops: its Retry-After (at most 30 s), else 1, 2, 4, 8, then 10 s, never
 * past the deadline.
 */
function stopWait(res: Response | null, tries: number, deadline: number): number {
  const ra = Number(res?.headers.get("retry-after"));
  const ms = ra > 0 ? Math.min(ra, 30) * 1000 : Math.min(10_000, 1000 * 2 ** tries);
  return Math.max(0, Math.min(ms, deadline - Date.now()));
}

/** The template hosts build from the default image: a plain create() goes to a host that lists it. */
const DEFAULT_TEMPLATE = "default";

/** A host keeps a sandbox created without a lifetime until it is deleted; the SDK sends the relay's default. */
const DEFAULT_TTL_SECONDS = 3600;

/**
 * How long (in ms) Node keeps idle HTTP/1.1 connections to the controller open for reuse across spaced calls.
 * Cloudflare's edge closes idle HTTP/1.1 connections at 400 s without sending a Keep-Alive header, while Node's
 * built-in fetch drops idle sockets after 4 s; 300 s (5 min) reuses sockets across spaced calls with 100 s margin.
 */
export const DEFAULT_KEEP_ALIVE_TIMEOUT_MS = 300_000;
export const DEFAULT_MAX_SOCKETS = 64;

/** Node.js HTTP keep-alive transport: built-in `node:https`/`node:http` (default) or opt-in `undici`. */
export type NodeTransport = "node-http" | "undici";

/** @internal Options for `createKeepAliveFetch`. */
export interface KeepAliveFetchOptions {
  /** Node keep-alive transport: `"node-http"` (default) or `"undici"` (opt-in). */
  transport?: NodeTransport;
  /** Maximum concurrent sockets per origin for `"node-http"` (default `DEFAULT_MAX_SOCKETS`). */
  maxSockets?: number;
  /** @deprecated Default is now `"node-http"`; kept for backwards compatibility. */
  forceNodeHttp?: boolean;
}

const WARM_DRAIN_LIMIT_BYTES = 64 * 1024;
const KEEP_WARM_PING_TIMEOUT_MS = 10_000;
const NATIVE_FETCH: typeof fetch | undefined =
  typeof globalThis.fetch === "function" ? globalThis.fetch : undefined;

/**
 * Whether `globalThis.fetch` is still the runtime's own, read at each call. Next.js patches it after this module may
 * have loaded (Next 16 runs `instrumentation.register()` first, and on Vercel patches on the first request), over a
 * dedupe wrapper that keeps no handle on the original: its patch, marked `__nextPatched`, counts as native, so SDK calls
 * take the pool and skip Next's fetch cache, as they do when the SDK loads after the patch. A test's stub or any other
 * wrapper does not, and is called as it is.
 */
function fetchIsNative(): boolean {
  const f = globalThis.fetch as (typeof fetch & { __nextPatched?: unknown }) | undefined;
  return NATIVE_FETCH === undefined || f === NATIVE_FETCH || f?.__nextPatched === true;
}

function isNodeRuntime(): boolean {
  const g = globalThis as {
    process?: { versions?: { node?: string; bun?: string; deno?: string } };
    Deno?: unknown;
    Bun?: unknown;
    navigator?: { userAgent?: string };
  };
  if (g.Bun || g.Deno || g.process?.versions?.bun || g.process?.versions?.deno) return false;
  if (g.navigator?.userAgent === "Cloudflare-Workers") return false;
  return typeof g.process?.versions?.node === "string" && g.process.versions.node.length > 0;
}

function hasNodeEnvProxy(): boolean {
  const p = (
    globalThis as {
      process?: {
        env?: Record<string, string | undefined>;
        execArgv?: string[];
      };
    }
  ).process;
  if (!p) return false;
  const e = p.env ?? {};
  const enabled =
    e.NODE_USE_ENV_PROXY === "1" ||
    (Array.isArray(p.execArgv) && p.execArgv.includes("--use-env-proxy")) ||
    /(?:^|\s)"?--use-env-proxy"?(?=\s|$)/.test(e.NODE_OPTIONS ?? "");
  if (!enabled) return false;
  return Boolean(
    e.HTTPS_PROXY || e.https_proxy || e.HTTP_PROXY || e.http_proxy || e.ALL_PROXY || e.all_proxy,
  );
}

interface NodeResponse {
  statusCode?: number;
  statusMessage?: string;
  readableEnded?: boolean;
  headers: Record<string, string | string[] | undefined>;
  socket?: NodeSocket;
  on(event: string, fn: (d: Uint8Array) => void): void;
  once(event: "close" | "end", fn: () => void): void;
  pause?: () => void;
  resume?: () => void;
  destroy?: () => void;
}
interface NodeClientRequest {
  socket?: NodeSocket;
  destroyed?: boolean;
  on(e: "error", fn: (e: Error) => void): void;
  on(e: "socket", fn: (s: NodeSocket) => void): void;
  once(e: "close" | "drain", fn: () => void): void;
  off?(e: string, fn: (...args: unknown[]) => void): void;
  removeListener?(e: string, fn: (...args: unknown[]) => void): void;
  write(chunk: Uint8Array): boolean;
  destroy(err?: Error): void;
  end(body?: string | Uint8Array): void;
}
interface NodeAgent {
  freeSockets?: Record<string, NodeSocket[] | undefined>;
  on?(event: "free", fn: (sock: NodeSocket) => void): void;
  destroy(): void;
}
interface NodeHttps {
  Agent: new (o: {
    ca?: string;
    keepAlive: boolean;
    keepAliveMsecs?: number;
    maxSockets?: number;
    maxFreeSockets?: number;
  }) => NodeAgent;
  request(url: URL, o: Record<string, unknown>, cb: (res: NodeResponse) => void): NodeClientRequest;
}

interface NodeSocket {
  connecting: boolean;
  once(e: "connect" | "close", fn: () => void): void;
  off?: (e: "close", fn: () => void) => void;
  removeListener?: (e: "close", fn: () => void) => void;
  destroy?: () => void;
}

interface UndiciAgentLike {
  close?: () => Promise<void>;
  destroy?: () => Promise<void> | void;
}

interface UndiciModuleLike {
  Agent: new (opts: {
    keepAliveTimeout: number;
    keepAliveMaxTimeout: number;
    allowH2?: boolean;
  }) => UndiciAgentLike;
  fetch: (input: RequestInfo | URL, init?: RequestInit & { dispatcher?: unknown }) => Promise<Response>;
}

const KEEP_ALIVE_META = Symbol("keepAliveMeta");

interface KeepAliveMeta {
  keepAliveTimeoutMs: number;
  opts?: KeepAliveFetchOptions;
  edgePools: Map<string, KeepAliveFetch>;
  destroyed: boolean;
}

/** @internal Keep-alive fetch wrapper with lifecycle cleanup and raw-request bypass for the node:http transport. */
export type KeepAliveFetch = typeof fetch & {
  /** Uses undici when active, or globalThis.fetch on the node:http transport so raw proxying keeps full Fetch behavior. */
  raw: typeof fetch;
  /** Destroys the underlying keep-alive agent and any idle sockets. */
  destroy: () => void;
  /**
   * @internal Resolves once the active keep-alive pool has returned a drained socket to its free list.
   * No-op on `node:http`/`node:https`; yields one `setImmediate` tick on opt-in `undici` so `client[kNeedDrain]` clears.
   */
  waitSocketFree?: (signal?: AbortSignal) => Promise<void>;
  /** @internal Metadata for attaching per-edge-origin keep-alive pools with the same lifecycle. */
  [KEEP_ALIVE_META]?: KeepAliveMeta;
};

function parseKeepAliveTimeoutHeader(value: string | string[] | undefined): number | undefined {
  const raw = Array.isArray(value) ? value.join(", ") : value;
  if (!raw) return undefined;
  const m = /\btimeout\s*=\s*(\d+)/i.exec(raw);
  if (!m) return undefined;
  const secs = Number(m[1]);
  if (!Number.isFinite(secs) || secs <= 0) return undefined;
  return Math.max(1000, secs * 1000);
}

function unrefTimer(t: ReturnType<typeof setTimeout>): void {
  (t as { unref?: () => void }).unref?.();
}

function headersToPlain(initHeaders?: HeadersInit): Record<string, string> {
  const out: Record<string, string> = {};
  if (!initHeaders) return out;
  new Headers(initHeaders).forEach((v, k) => {
    out[k] = v;
  });
  return out;
}

function abortError(signal: AbortSignal): unknown {
  return signal.reason ?? new DOMException("The operation was aborted.", "AbortError");
}

function yieldToImmediate(signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) return Promise.reject(abortError(signal));
  return new Promise<void>((resolve, reject) => {
    let cancel: () => void = () => {};
    const onAbort = () => {
      cancel();
      reject(abortError(signal as AbortSignal));
    };
    const finish = () => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    };
    if (realSetImmediate) {
      const handle = realSetImmediate(finish);
      cancel = () => realClearImmediate?.(handle);
    } else {
      const handle = setTimeout(finish, 0);
      cancel = () => clearTimeout(handle);
    }
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

async function loadNodeBuiltin<T>(modName: string): Promise<T> {
  const p = (globalThis as { process?: { getBuiltinModule?: (m: string) => unknown } }).process;
  const builtin = p?.getBuiltinModule?.(modName) as T | undefined;
  if (builtin) return builtin;
  return (await import(modName)) as T;
}

function normalizeSyncNodeBody(body: unknown): string | Uint8Array | undefined | null {
  if (body === undefined || body === null) return undefined;
  if (typeof body === "string") return body;
  if (body instanceof Uint8Array) return body;
  if (body instanceof ArrayBuffer) return new Uint8Array(body);
  if (ArrayBuffer.isView(body)) return new Uint8Array(body.buffer, body.byteOffset, body.byteLength);
  return null;
}

interface StreamPumpHandle {
  stop: () => void;
  isFinished: () => boolean;
}

function pumpReadableStreamToRequest(
  stream: ReadableStream<Uint8Array>,
  req: NodeClientRequest,
): StreamPumpHandle {
  const reader = stream.getReader();
  let stopped = false;
  let finished = false;
  let wakeDrain: (() => void) | undefined;
  const stop = () => {
    if (stopped) return;
    stopped = true;
    wakeDrain?.();
    reader.cancel().catch(() => {});
  };
  req.once("close", stop);
  const waitDrain = () =>
    new Promise<boolean>((resolve) => {
      if (stopped || req.destroyed) {
        resolve(false);
        return;
      }
      const onDrain = () => {
        cleanup();
        resolve(true);
      };
      const onDone = () => {
        cleanup();
        resolve(false);
      };
      const cleanup = () => {
        if (wakeDrain === onDone) wakeDrain = undefined;
        req.off?.("drain", onDrain);
        req.off?.("close", onDone);
        req.off?.("error", onDone);
        if (!req.off) {
          req.removeListener?.("drain", onDrain);
          req.removeListener?.("close", onDone);
          req.removeListener?.("error", onDone);
        }
      };
      wakeDrain = onDone;
      req.once("drain", onDrain);
      req.once("close", onDone);
      req.on("error", onDone);
    });

  (async () => {
    try {
      while (!stopped && !req.destroyed) {
        const { done, value } = await reader.read();
        if (stopped || req.destroyed) {
          await reader.cancel().catch(() => {});
          return;
        }
        if (done) {
          finished = true;
          req.end();
          return;
        }
        if (value && value.byteLength > 0) {
          const chunk =
            value instanceof Uint8Array
              ? value
              : ArrayBuffer.isView(value)
                ? new Uint8Array(
                    (value as ArrayBufferView).buffer,
                    (value as ArrayBufferView).byteOffset,
                    (value as ArrayBufferView).byteLength,
                  )
                : new Uint8Array(value as ArrayBuffer);
          if (!req.write(chunk)) {
            const ok = await waitDrain();
            if (!ok) {
              await reader.cancel().catch(() => {});
              return;
            }
          }
        }
      }
    } catch (err) {
      if (!stopped && !req.destroyed) {
        req.destroy(err instanceof Error ? err : new Error(String(err)));
      }
    } finally {
      req.off?.("close", stop);
      if (!req.off) req.removeListener?.("close", stop);
      reader.releaseLock();
    }
  })();

  return {
    stop,
    isFinished: () => finished,
  };
}

const MAX_REDIRECTS = 20;

/**
 * @internal Builds a Node keep-alive fetch for `baseUrl` with an idle timeout of `keepAliveTimeoutMs`.
 * Uses Node's built-in `node:https` / `node:http` `Agent({ keepAlive: true })` by default with idle-only socket
 * eviction and zero `undici` import. Pass `{ transport: "undici" }` to opt into `undici` when installed.
 */
export function createKeepAliveFetch(
  baseUrl: string,
  keepAliveTimeoutMs: number,
  opts?: KeepAliveFetchOptions,
): KeepAliveFetch {
  let baseOrigin = "";
  let baseProtocol = "https:";
  try {
    const parsed = new URL(baseUrl);
    baseOrigin = parsed.origin;
    baseProtocol = parsed.protocol;
  } catch {
    // Malformed baseUrl falls back to globalThis.fetch.
  }

  const useUndici = !opts?.forceNodeHttp && opts?.transport === "undici";
  const maxSockets =
    typeof opts?.maxSockets === "number" && Number.isFinite(opts.maxSockets) && opts.maxSockets >= 1
      ? Math.floor(opts.maxSockets)
      : DEFAULT_MAX_SOCKETS;

  let destroyed = false;
  type Transport = {
    kind: NodeTransport;
    call: typeof fetch;
    destroy: () => void;
    waitSocketFree?: (signal?: AbortSignal) => Promise<void>;
  };
  let transportPromise: Promise<Transport | null> | undefined;

  const initTransport = async (): Promise<Transport | null> => {
    if (destroyed || !baseOrigin || (baseProtocol !== "https:" && baseProtocol !== "http:")) return null;

    // Opt-in undici transport (only imported when explicitly requested via `transport: "undici"`).
    if (useUndici) {
      try {
        const modName = "undici";
        const u = (await import(modName)) as Partial<UndiciModuleLike>;
        if (typeof u.Agent === "function" && typeof u.fetch === "function") {
          const agent = new u.Agent({
            keepAliveTimeout: keepAliveTimeoutMs,
            keepAliveMaxTimeout: Math.max(keepAliveTimeoutMs, 600_000),
            // HTTP/1.1, as the timeouts above assume: undici 8 offers HTTP/2 by default, and one GOAWAY from the edge
            // then fails every call in flight on the connection (a POST is not sent again).
            allowH2: false,
          });
          const destroy = () => {
            try {
              const p = agent.destroy ? agent.destroy() : agent.close?.();
              if (p && typeof (p as Promise<void>).catch === "function") (p as Promise<void>).catch(() => {});
            } catch {
              // Ignore teardown errors on an already closed agent.
            }
          };
          if (destroyed) {
            destroy();
            return null;
          }
          const undiciFetch = u.fetch;
          return {
            kind: "undici",
            call: ((input: RequestInfo | URL, init: RequestInit = {}) =>
              undiciFetch(input, { ...init, dispatcher: agent })) as typeof fetch,
            destroy,
            // Undici clears `client[kNeedDrain]` on `setImmediate` (undici/lib/dispatcher/pool.js), so a request
            // issued in the same microtask as `warm()` resolving would otherwise miss the warm socket.
            waitSocketFree: yieldToImmediate,
          };
        }
      } catch {
        // undici is not installed in node_modules; fall through to built-in node:https / node:http.
      }
    }

    // Default: zero-dependency Node built-in http/https Agent with idle-only socket eviction.
    try {
      const modName = baseProtocol === "http:" ? "node:http" : "node:https";
      const mod = await loadNodeBuiltin<NodeHttps>(modName);
      const agent = new mod.Agent({
        keepAlive: true,
        keepAliveMsecs: 30_000,
        maxSockets,
        maxFreeSockets: maxSockets,
      });
      const idleTimers = new WeakMap<
        NodeSocket,
        { timer: ReturnType<typeof setTimeout>; onClose: () => void }
      >();
      const serverTimeouts = new WeakMap<NodeSocket, number>();
      const activeTimers = new Set<ReturnType<typeof setTimeout>>();

      const clearIdle = (sock: NodeSocket) => {
        const entry = idleTimers.get(sock);
        if (!entry) return;
        idleTimers.delete(sock);
        clearTimeout(entry.timer);
        activeTimers.delete(entry.timer);
        sock.off?.("close", entry.onClose);
        if (!sock.off) sock.removeListener?.("close", entry.onClose);
      };

      agent.on?.("free", (sock: NodeSocket) => {
        if (destroyed) {
          sock.destroy?.();
          return;
        }
        clearIdle(sock);
        const serverHint = serverTimeouts.get(sock);
        const ttl = serverHint !== undefined ? Math.min(keepAliveTimeoutMs, serverHint) : keepAliveTimeoutMs;
        const onClose = () => clearIdle(sock);
        const timer = setTimeout(() => {
          clearIdle(sock);
          sock.destroy?.();
        }, ttl);
        unrefTimer(timer);
        activeTimers.add(timer);
        idleTimers.set(sock, { timer, onClose });
        sock.once("close", onClose);
      });

      const destroy = () => {
        for (const t of activeTimers) clearTimeout(t);
        activeTimers.clear();
        agent.destroy();
      };
      if (destroyed) {
        destroy();
        return null;
      }

      const callWithRedirect = async (
        input: RequestInfo | URL,
        init: RequestInit = {},
        redirectCount = 0,
      ): Promise<Response> => {
        if (typeof Request !== "undefined" && input instanceof Request) {
          return globalThis.fetch(input, init);
        }
        let url: URL;
        try {
          url = input instanceof URL ? input : new URL(String(input));
        } catch {
          return globalThis.fetch(input, init);
        }
        if (url.origin !== baseOrigin || url.protocol !== baseProtocol) {
          return globalThis.fetch(input, init);
        }
        const plainHeaders = headersToPlain(init.headers);
        if ("accept-encoding" in plainHeaders) {
          return globalThis.fetch(input, init);
        }
        const method = (init.method ?? "GET").toUpperCase();
        if (init.signal?.aborted) {
          throw abortError(init.signal);
        }

        const rawBody = method === "GET" || method === "HEAD" ? undefined : init.body;
        let syncBody: string | Uint8Array | undefined;
        let streamBody: ReadableStream<Uint8Array> | undefined;
        const normalized = normalizeSyncNodeBody(rawBody);
        if (normalized !== null) {
          syncBody = normalized;
        } else if (typeof ReadableStream !== "undefined" && rawBody instanceof ReadableStream) {
          streamBody = rawBody as ReadableStream<Uint8Array>;
        } else if (typeof Blob !== "undefined" && rawBody instanceof Blob) {
          if (rawBody.type && !("content-type" in plainHeaders)) {
            plainHeaders["content-type"] = rawBody.type;
          }
          syncBody = new Uint8Array(await rawBody.arrayBuffer());
          if (init.signal?.aborted) {
            throw abortError(init.signal);
          }
        } else {
          return globalThis.fetch(input, init);
        }

        return new Promise<Response>((resolve, reject) => {
          let settled = false;
          let streamPump: StreamPumpHandle | undefined;
          const req = mod.request(
            url,
            {
              method,
              headers: plainHeaders,
              agent,
              ...(init.signal ? { signal: init.signal } : {}),
            },
            (res) => {
              const destroyUnfinishedReq = () => {
                if (streamPump && !streamPump.isFinished() && !req.destroyed) {
                  req.destroy();
                }
              };
              if (streamPump && !streamPump.isFinished()) {
                streamPump.stop();
              }
              const sock = res.socket ?? req.socket;
              if (sock) {
                const hint = parseKeepAliveTimeoutHeader(res.headers["keep-alive"]);
                if (hint !== undefined) serverTimeouts.set(sock, hint);
              }
              const status = res.statusCode ?? 502;
              const statusText = res.statusMessage ?? "";
              if (status === 301 || status === 302 || status === 303 || status === 307 || status === 308) {
                if (init.redirect === "error") {
                  settled = true;
                  res.resume?.();
                  destroyUnfinishedReq();
                  reject(new TypeError("unexpected redirect"));
                  return;
                }
                if (init.redirect !== "manual" && res.headers.location) {
                  const rawLoc = Array.isArray(res.headers.location)
                    ? res.headers.location[0]
                    : res.headers.location;
                  if (rawLoc) {
                    settled = true;
                    res.resume?.();
                    destroyUnfinishedReq();
                    if (redirectCount >= MAX_REDIRECTS) {
                      reject(new TypeError("redirect count exceeded"));
                      return;
                    }
                    let targetUrl: URL;
                    try {
                      targetUrl = new URL(rawLoc, url);
                    } catch (err) {
                      reject(err);
                      return;
                    }
                    const switchToGet =
                      (status === 303 && method !== "GET" && method !== "HEAD") ||
                      ((status === 301 || status === 302) && method === "POST");
                    if (!switchToGet && streamBody) {
                      reject(new TypeError("cannot follow redirect with a ReadableStream body"));
                      return;
                    }
                    const nextHeaders = new Headers(init.headers);
                    if (targetUrl.origin !== url.origin) {
                      nextHeaders.delete("authorization");
                      nextHeaders.delete("proxy-authorization");
                      nextHeaders.delete("cookie");
                    }
                    if (switchToGet) {
                      nextHeaders.delete("content-type");
                      nextHeaders.delete("content-length");
                    } else if (
                      typeof Blob !== "undefined" &&
                      rawBody instanceof Blob &&
                      rawBody.type &&
                      !nextHeaders.has("content-type")
                    ) {
                      nextHeaders.set("content-type", rawBody.type);
                    }
                    const nextInit: RequestInit = {
                      ...init,
                      method: switchToGet ? "GET" : method,
                      headers: nextHeaders,
                      body: switchToGet ? undefined : (syncBody as BodyInit | undefined),
                    };
                    if (targetUrl.origin === baseOrigin && targetUrl.protocol === baseProtocol) {
                      callWithRedirect(targetUrl, nextInit, redirectCount + 1).then(resolve, reject);
                    } else {
                      globalThis.fetch(targetUrl, nextInit).then(resolve, reject);
                    }
                    return;
                  }
                }
              }
              const headers = new Headers();
              for (const [k, v] of Object.entries(res.headers)) {
                if (Array.isArray(v)) {
                  for (const item of v) headers.append(k, item);
                } else if (v !== undefined) {
                  headers.set(k, v);
                }
              }
              settled = true;
              if (status === 204 || status === 205 || status === 304 || method === "HEAD") {
                res.resume?.();
                const finishNull = () => {
                  destroyUnfinishedReq();
                  resolve(new Response(null, { status, statusText, headers }));
                };
                if (res.readableEnded) {
                  finishNull();
                } else {
                  let done = false;
                  const onceDone = () => {
                    if (done) return;
                    done = true;
                    finishNull();
                  };
                  res.once("end", onceDone);
                  res.once("close", onceDone);
                }
                return;
              }
              let ended = false;
              let streamClosed = false;
              res.pause?.();
              const signal = init.signal;
              let onSignalAbort: (() => void) | undefined;
              const detachAbort = () => {
                if (signal && onSignalAbort) {
                  signal.removeEventListener("abort", onSignalAbort);
                  onSignalAbort = undefined;
                }
              };
              const body = new ReadableStream<Uint8Array>({
                start(c) {
                  if (signal) {
                    onSignalAbort = () => {
                      if (streamClosed) return;
                      ended = true;
                      streamClosed = true;
                      detachAbort();
                      c.error(abortError(signal));
                      res.destroy?.();
                      destroyUnfinishedReq();
                    };
                    if (signal.aborted) {
                      onSignalAbort();
                      return;
                    }
                    signal.addEventListener("abort", onSignalAbort, { once: true });
                  }
                  res.on("data", (d) => {
                    if (streamClosed) return;
                    c.enqueue(new Uint8Array(d));
                    if ((c.desiredSize ?? 0) <= 0) res.pause?.();
                  });
                  res.on("end", () => {
                    ended = true;
                    detachAbort();
                    destroyUnfinishedReq();
                    if (streamClosed) return;
                    streamClosed = true;
                    c.close();
                  });
                  res.on("error", (e) => {
                    ended = true;
                    detachAbort();
                    destroyUnfinishedReq();
                    if (streamClosed) return;
                    streamClosed = true;
                    c.error(signal?.aborted ? abortError(signal) : e);
                  });
                  res.once("close", () => {
                    detachAbort();
                    destroyUnfinishedReq();
                    if (ended || streamClosed) return;
                    ended = true;
                    streamClosed = true;
                    c.error(
                      signal?.aborted ? abortError(signal) : new Error("response stream closed before end"),
                    );
                  });
                },
                pull() {
                  if (!ended && !streamClosed) res.resume?.();
                },
                cancel() {
                  streamClosed = true;
                  detachAbort();
                  if (!ended) res.destroy?.();
                  destroyUnfinishedReq();
                },
              });
              resolve(new Response(body, { status, statusText, headers }));
            },
          );
          req.on("socket", (sock: NodeSocket) => {
            clearIdle(sock);
          });
          req.on("error", (err) => {
            if (!settled) {
              settled = true;
              reject(init.signal?.aborted ? abortError(init.signal) : err);
            }
          });
          if (streamBody) {
            streamPump = pumpReadableStreamToRequest(streamBody, req);
          } else {
            req.end(syncBody);
          }
        });
      };

      const call = ((input: RequestInfo | URL, init?: RequestInit) =>
        callWithRedirect(input, init, 0)) as typeof fetch;

      return { kind: "node-http", call, destroy };
    } catch {
      return null;
    }
  };

  const getTransport = (): Promise<Transport | null> => {
    if (destroyed) return Promise.resolve(null);
    transportPromise ??= initTransport();
    return transportPromise;
  };

  const invoke = async (raw: boolean, input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    // Respect globalThis.fetch mocks/stubs (e.g. vi.stubGlobal("fetch", ...)), Node env proxies, and closed clients.
    if (destroyed || !fetchIsNative() || hasNodeEnvProxy()) {
      return globalThis.fetch(input, init);
    }
    const t = await getTransport();
    if (!t || (raw && t.kind === "node-http")) {
      return globalThis.fetch(input, init);
    }
    return t.call(input, init);
  };

  const fn = ((input: RequestInfo | URL, init?: RequestInit) => invoke(false, input, init)) as KeepAliveFetch;
  fn.raw = ((input: RequestInfo | URL, init?: RequestInit) => invoke(true, input, init)) as typeof fetch;
  fn.waitSocketFree = async (signal?: AbortSignal) => {
    if (destroyed || !fetchIsNative() || hasNodeEnvProxy() || !transportPromise) return;
    const t = await transportPromise;
    if (t?.waitSocketFree) await t.waitSocketFree(signal);
  };
  const edgePools = new Map<string, KeepAliveFetch>();
  const meta: KeepAliveMeta = { keepAliveTimeoutMs, ...(opts ? { opts } : {}), edgePools, destroyed: false };
  fn[KEEP_ALIVE_META] = meta;
  fn.destroy = () => {
    if (destroyed) return;
    destroyed = true;
    meta.destroyed = true;
    const pending = transportPromise;
    transportPromise = undefined;
    if (pending) {
      pending.then((t) => t?.destroy()).catch(() => {});
    }
    for (const pool of edgePools.values()) pool.destroy();
    edgePools.clear();
  };
  return fn;
}

function wrapDefaultHeaders(base: typeof fetch, extra?: Record<string, string>): typeof fetch {
  if (!extra) return base;
  const entries = Object.entries(extra);
  if (entries.length === 0) return base;
  return ((input: RequestInfo | URL, init: RequestInit = {}) => {
    const headers = new Headers(init.headers);
    for (const [k, v] of entries) if (!headers.has(k)) headers.set(k, v);
    return base(input, { ...init, headers });
  }) as typeof fetch;
}

/**
 * Drains a response body up to `WARM_DRAIN_LIMIT_BYTES`. Returns `true` when the stream ended cleanly so the
 * underlying socket can return to the keep-alive pool, `false` when it had to be cancelled for size. Throws on
 * stream errors or aborts.
 */
async function drainResponseBody(res: Response, signal?: AbortSignal): Promise<boolean> {
  if (signal?.aborted) {
    res.body?.cancel().catch(() => {});
    throw abortError(signal);
  }
  const body = res.body;
  if (!body) return true;
  const reader = body.getReader();
  let total = 0;
  let aborted = false;
  const onAbort = () => {
    aborted = true;
    reader.cancel(abortError(signal as AbortSignal)).catch(() => {});
  };
  signal?.addEventListener("abort", onAbort, { once: true });
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (aborted || signal?.aborted) {
        throw abortError(signal as AbortSignal);
      }
      if (done) return true;
      total += value?.byteLength ?? 0;
      if (total > WARM_DRAIN_LIMIT_BYTES) {
        await reader.cancel().catch(() => {});
        return false;
      }
    }
  } catch (err) {
    if (signal?.aborted) throw abortError(signal);
    throw err;
  } finally {
    signal?.removeEventListener("abort", onAbort);
    reader.releaseLock();
  }
}

function waitSettledWithSignal(promise: Promise<void>, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) return Promise.reject(abortError(signal));
  return new Promise<void>((resolve, reject) => {
    const onAbort = () => reject(abortError(signal as AbortSignal));
    signal?.addEventListener("abort", onAbort, { once: true });
    promise.then(
      () => {
        signal?.removeEventListener("abort", onAbort);
        resolve();
      },
      () => {
        signal?.removeEventListener("abort", onAbort);
        resolve();
      },
    );
  });
}

function waitOutcomeWithSignal(promise: Promise<void>, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) return Promise.reject(abortError(signal));
  return new Promise<void>((resolve, reject) => {
    const onAbort = () => reject(abortError(signal as AbortSignal));
    signal?.addEventListener("abort", onAbort, { once: true });
    promise.then(
      () => {
        signal?.removeEventListener("abort", onAbort);
        resolve();
      },
      (err) => {
        signal?.removeEventListener("abort", onAbort);
        reject(err);
      },
    );
  });
}

/** A pinned host fetch with optional keep-alive agent lifecycle hooks (present on Node's `caFetch`). */
type PinnedFetch = typeof fetch & {
  /** Destroys idle keep-alive sockets (all, or only for `onlyHostUrls`) without aborting in-flight requests. */
  drainIdle?: (onlyHostUrls?: ReadonlySet<string>) => void;
  /** Retires this fetch on CA rotation: closes idle sockets now and destroys the agent once active requests settle. */
  retire?: (onDestroy?: () => void) => void;
  /** Immediately destroys the underlying HTTPS agent and all sockets (for `close()` / `endSession()`). */
  destroy?: () => void;
};

/** How long a host probe may take in all: a failed probe means the relay, so it waits the longest an answer takes. */
const HOST_PROBE_MS = 300;
/**
 * How long a host the controller carries to (`link` in the grant) may take to accept the TCP connection (issue 483).
 * Inside the network it takes about a millisecond; outside, a private address never answers, and the create goes to
 * the controller instead of waiting out HOST_PROBE_MS.
 */
const LINK_CONNECT_MS = 50;

/** A probe's request: `connectTimeoutMs` bounds only the TCP connect, in the pinned fetch (caFetch). */
type ProbeInit = RequestInit & { connectTimeoutMs?: number };

/** On Node, a fetch that trusts the hosts' CA (fetch itself cannot take one); elsewhere undefined. */
async function caFetch(ca: string): Promise<PinnedFetch | undefined> {
  const proc = (globalThis as { process?: { versions?: { node?: string } } }).process;
  if (!proc?.versions?.node) return undefined;
  const name = "node:https";
  const https = (await import(name)) as NodeHttps;
  const agent = new https.Agent({ ca, keepAlive: true });
  let active = 0;
  let retired = false;
  let destroyed = false;
  let onRetireDestroy: (() => void) | undefined;

  const hostPrefixes = (urls: ReadonlySet<string>): string[] => {
    const out: string[] = [];
    for (const raw of urls) {
      try {
        const u = new URL(raw);
        out.push(`${u.hostname.replace(/^\[|\]$/, "")}:${u.port || "443"}:`);
      } catch {
        // Ignore malformed host URLs when matching idle socket keys.
      }
    }
    return out;
  };

  const drainIdle = (onlyHostUrls?: ReadonlySet<string>): void => {
    if (destroyed) return;
    const prefixes = onlyHostUrls ? hostPrefixes(onlyHostUrls) : null;
    if (prefixes && prefixes.length === 0) return;
    const free = agent.freeSockets ?? {};
    for (const [key, sockets] of Object.entries(free)) {
      if (prefixes && !prefixes.some((p) => key.startsWith(p))) continue;
      for (const sock of [...(sockets ?? [])]) sock.destroy?.();
    }
  };

  const destroy = (): void => {
    if (destroyed) return;
    destroyed = true;
    retired = true;
    agent.destroy();
    const cb = onRetireDestroy;
    onRetireDestroy = undefined;
    cb?.();
  };

  const retire = (onDestroy?: () => void): void => {
    if (destroyed) {
      onDestroy?.();
      return;
    }
    retired = true;
    if (onDestroy) {
      const prev = onRetireDestroy;
      onRetireDestroy = prev
        ? () => {
            prev();
            onDestroy();
          }
        : onDestroy;
    }
    drainIdle();
    if (active === 0) destroy();
  };

  const fn = ((input: string | URL, init: RequestInit = {}) =>
    new Promise<Response>((resolve, reject) => {
      let settled = false;
      let hasRes = false;
      let counted = false;
      const done = () => {
        if (settled) return;
        settled = true;
        if (counted) active--;
        if (retired) {
          drainIdle();
          if (active === 0) destroy();
        }
      };
      try {
        const url = new URL(String(input));
        active++;
        counted = true;
        const req = https.request(
          url,
          { method: init.method ?? "GET", headers: init.headers, agent, signal: init.signal },
          (res) => {
            hasRes = true;
            res.once("close", done);
            const status = res.statusCode ?? 502;
            const headers = new Headers();
            for (const [k, v] of Object.entries(res.headers))
              if (v !== undefined) headers.set(k, Array.isArray(v) ? v.join(", ") : v);
            if (status === 204 || status === 304) {
              res.on("data", () => {});
              resolve(new Response(null, { status, headers }));
              return;
            }
            let ended = false;
            const body = new ReadableStream<Uint8Array>({
              start(c) {
                res.on("data", (d) => c.enqueue(new Uint8Array(d)));
                res.on("end", () => {
                  ended = true;
                  c.close();
                });
                res.on("error", (e) => c.error(e));
              },
              cancel() {
                if (!ended) res.destroy?.();
              },
            });
            resolve(new Response(body, { status, headers }));
          },
        );
        req.on("error", (err) => {
          if (!hasRes) done();
          reject(err);
        });
        req.once("close", () => {
          if (!hasRes) done();
        });
        // A probe's connect deadline: a reused keep-alive socket is already connected and needs none.
        const connectMs = (init as ProbeInit).connectTimeoutMs;
        if (connectMs)
          req.on("socket", (sock: NodeSocket) => {
            if (!sock.connecting) return;
            const t = setTimeout(
              () => req.destroy(new Error(`no TCP connect in ${connectMs} ms`)),
              connectMs,
            );
            sock.once("connect", () => clearTimeout(t));
            sock.once("close", () => clearTimeout(t));
          });
        const b = init.body;
        req.end(typeof b === "string" || b instanceof Uint8Array ? b : undefined);
      } catch (err) {
        done();
        reject(err);
      }
    })) as PinnedFetch;

  fn.drainIdle = drainIdle;
  fn.retire = retire;
  fn.destroy = destroy;
  return fn;
}

export const REDACTED = "[REDACTED]";

const BEARER_TOKEN_RE = /\b(Bearer\s+)([^\s"'<>]+)/gi;
const ACCESS_TOKEN_RE = /([?&]access_token=)([^&\s"'<>]+)/g;
/**
 * Every BlinkVM key wherever text holds one: a sandbox key (`odr_sk_...`), an API key (`odr_...`), a SCIM token
 * (`scim_...`) and a sandbox key's E2B form (`e2b_` and the key in hex, either letter case). KEY_IN_TEXT in
 * src/secret-keys.ts, which the service's own logs use.
 */
const KEY_IN_TEXT_RE = /(?:odr|scim)_[A-Za-z0-9_-]{32,}|[eE]2[bB]_[0-9A-Fa-f]{40,}/g;

/** `text` with every BlinkVM key in either form (KEY_IN_TEXT_RE) replaced by REDACTED; a non-string as it is. */
function scrubKeyForms(text: string): string {
  return typeof text === "string" ? text.replace(KEY_IN_TEXT_RE, REDACTED) : text;
}

function scrubAuthTokens(text: string): string {
  return text.replace(BEARER_TOKEN_RE, `$1${REDACTED}`).replace(ACCESS_TOKEN_RE, `$1${REDACTED}`);
}

function isProperPrefixOfAnyText(buf: string, offset: number, values: readonly string[]): boolean {
  const remLen = buf.length - offset;
  let tail: string | undefined;
  for (const s of values) {
    if (remLen < s.length) {
      tail ??= buf.slice(offset);
      if (s.startsWith(tail)) return true;
    }
  }
  return false;
}

function longestMatchAtText(buf: string, offset: number, values: readonly string[]): number {
  const remLen = buf.length - offset;
  for (const s of values) {
    if (remLen >= s.length && buf.startsWith(s, offset)) return s.length;
  }
  return 0;
}

function scanMaskText(
  buf: string,
  values: readonly string[],
  firstChars: ReadonlySet<string>,
  final: boolean,
): { out: string; rem: string } {
  const n = buf.length;
  let out = "";
  let i = 0;
  while (i < n) {
    const ch = buf[i] as string;
    if (!firstChars.has(ch)) {
      let j = i + 1;
      while (j < n && !firstChars.has(buf[j] as string)) j++;
      out += buf.slice(i, j);
      i = j;
      continue;
    }
    if (!final && isProperPrefixOfAnyText(buf, i, values)) {
      return { out, rem: buf.slice(i) };
    }
    const matched = longestMatchAtText(buf, i, values);
    if (matched === 0) {
      out += ch;
      i++;
      continue;
    }
    let spanEnd = i + matched;
    for (let k = i + 1; k < spanEnd; k++) {
      if (!firstChars.has(buf[k] as string)) continue;
      if (!final && isProperPrefixOfAnyText(buf, k, values)) {
        return { out, rem: buf.slice(i) };
      }
      const m2 = longestMatchAtText(buf, k, values);
      if (k + m2 > spanEnd) spanEnd = k + m2;
    }
    out += REDACTED;
    i = spanEnd;
  }
  return { out, rem: "" };
}

function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  if (a.length === 0) return b;
  if (b.length === 0) return a;
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

function bytesStartWith(buf: Uint8Array, offset: number, prefix: Uint8Array): boolean {
  if (buf.length - offset < prefix.length) return false;
  for (let i = 0; i < prefix.length; i++) if (buf[offset + i] !== prefix[i]) return false;
  return true;
}

function bytesPrefixOf(pattern: Uint8Array, buf: Uint8Array, offset: number): boolean {
  const len = buf.length - offset;
  if (len > pattern.length) return false;
  for (let i = 0; i < len; i++) if (pattern[i] !== buf[offset + i]) return false;
  return true;
}

const enc = new TextEncoder();
const dec = new TextDecoder();
const REDACTED_BYTES = enc.encode(REDACTED);

function isProperPrefixOfAnyBytes(buf: Uint8Array, offset: number, patterns: readonly Uint8Array[]): boolean {
  const remLen = buf.length - offset;
  for (const p of patterns) {
    if (remLen < p.length && bytesPrefixOf(p, buf, offset)) return true;
  }
  return false;
}

function longestMatchAtBytes(buf: Uint8Array, offset: number, patterns: readonly Uint8Array[]): number {
  const remLen = buf.length - offset;
  for (const p of patterns) {
    if (remLen >= p.length && bytesStartWith(buf, offset, p)) return p.length;
  }
  return 0;
}

function scanMaskBytes(
  buf: Uint8Array,
  patterns: readonly Uint8Array[],
  firstBytes: Uint8Array,
  final: boolean,
): { out: Uint8Array; rem: Uint8Array } {
  const n = buf.length;
  const chunks: Uint8Array[] = [];
  let total = 0;
  let i = 0;
  const push = (slice: Uint8Array) => {
    if (slice.length === 0) return;
    chunks.push(slice);
    total += slice.length;
  };
  const join = (): Uint8Array => {
    if (chunks.length === 0) return new Uint8Array(0);
    if (chunks.length === 1) return chunks[0] as Uint8Array;
    const merged = new Uint8Array(total);
    let off = 0;
    for (const c of chunks) {
      merged.set(c, off);
      off += c.length;
    }
    return merged;
  };
  while (i < n) {
    const b = buf[i] as number;
    if (!firstBytes[b]) {
      let j = i + 1;
      while (j < n && !firstBytes[buf[j] as number]) j++;
      push(buf.subarray(i, j));
      i = j;
      continue;
    }
    if (!final && isProperPrefixOfAnyBytes(buf, i, patterns)) {
      return { out: join(), rem: buf.slice(i) };
    }
    const matched = longestMatchAtBytes(buf, i, patterns);
    if (matched === 0) {
      push(buf.subarray(i, i + 1));
      i++;
      continue;
    }
    let spanEnd = i + matched;
    for (let k = i + 1; k < spanEnd; k++) {
      if (!firstBytes[buf[k] as number]) continue;
      if (!final && isProperPrefixOfAnyBytes(buf, k, patterns)) {
        return { out: join(), rem: buf.slice(i) };
      }
      const m2 = longestMatchAtBytes(buf, k, patterns);
      if (k + m2 > spanEnd) spanEnd = k + m2;
    }
    push(REDACTED_BYTES);
    i = spanEnd;
  }
  return { out: join(), rem: new Uint8Array(0) };
}

/**
 * Stateful streaming masker that holds back only the shortest suffix matching a prefix of a known secret so chunks
 * split across secret boundaries are redacted cleanly. Call `flush()` when the stream ends.
 */
export class StreamMasker {
  #pending = "";
  readonly #snapshot: () => { values: readonly string[]; firstChars: ReadonlySet<string> };

  constructor(snapshot: () => { values: readonly string[]; firstChars: ReadonlySet<string> }) {
    this.#snapshot = snapshot;
  }

  feed(chunk: string): string {
    if (!chunk) return "";
    const { values, firstChars } = this.#snapshot();
    if (values.length === 0) {
      const prev = this.#pending;
      this.#pending = "";
      return prev + chunk;
    }
    const { out, rem } = scanMaskText(this.#pending + chunk, values, firstChars, false);
    this.#pending = rem;
    return out;
  }

  flush(): string {
    if (!this.#pending) return "";
    const pending = this.#pending;
    this.#pending = "";
    const { values, firstChars } = this.#snapshot();
    if (values.length === 0) return pending;
    return scanMaskText(pending, values, firstChars, true).out;
  }

  /** @internal */
  _hasPending(): boolean {
    return this.#pending.length > 0;
  }

  /** @internal Fail closed on a dropped-output gap: redact any held-back partial prefix instead of flushing plaintext. */
  _flushGap(): string {
    if (!this.#pending) return "";
    this.#pending = "";
    return REDACTED;
  }
}

class ByteStreamMasker {
  #pending: Uint8Array = new Uint8Array(0);
  readonly #snapshot: () => { patterns: readonly Uint8Array[]; firstBytes: Uint8Array };

  constructor(snapshot: () => { patterns: readonly Uint8Array[]; firstBytes: Uint8Array }) {
    this.#snapshot = snapshot;
  }

  feed(chunk: Uint8Array): Uint8Array {
    if (chunk.length === 0) return chunk;
    const { patterns, firstBytes } = this.#snapshot();
    if (patterns.length === 0) {
      const prev = this.#pending;
      this.#pending = new Uint8Array(0);
      return concatBytes(prev, chunk);
    }
    const { out, rem } = scanMaskBytes(concatBytes(this.#pending, chunk), patterns, firstBytes, false);
    this.#pending = rem;
    return out;
  }

  flush(): Uint8Array {
    if (this.#pending.length === 0) return this.#pending;
    const pending = this.#pending;
    this.#pending = new Uint8Array(0);
    const { patterns, firstBytes } = this.#snapshot();
    if (patterns.length === 0) return pending;
    return scanMaskBytes(pending, patterns, firstBytes, true).out;
  }

  /** @internal Fail closed on a dropped-output gap: redact any held-back partial prefix instead of flushing plaintext. */
  _flushGap(): Uint8Array {
    if (this.#pending.length === 0) return this.#pending;
    this.#pending = new Uint8Array(0);
    return REDACTED_BYTES;
  }
}

/** Masks known secret values with `[REDACTED]` in outputs, streams, logs and error messages. */
export class SecretMasker {
  #values: string[] = [];
  readonly #valSet = new Set<string>();
  readonly #firstChars = new Set<string>();
  #bytePatterns: Uint8Array[] = [];
  #firstBytes = new Uint8Array(256);
  #creds: string[] = [];
  readonly #credSet = new Set<string>();

  constructor(values?: Iterable<string>) {
    if (values) for (const v of values) this.add(v);
  }

  add(...values: Array<string | undefined>): void {
    let changed = false;
    const insert = (s: string) => {
      if (!s || this.#valSet.has(s)) return;
      this.#valSet.add(s);
      changed = true;
    };
    for (const v of values) {
      if (typeof v !== "string" || !v) continue;
      insert(v);
      const variants = [v];
      if (v.includes("\n")) {
        const lf = v.replace(/\r\n/g, "\n");
        const crlf = lf.replace(/\n/g, "\r\n");
        if (lf !== v) {
          insert(lf);
          variants.push(lf);
        }
        if (crlf !== v) {
          insert(crlf);
          variants.push(crlf);
        }
      }
      // Each value as it reads once any BlinkVM key inside it is taken out: another masker (the client's), or the
      // error's own construction, may scrub that key first, and the rest of the value must still be masked whole.
      for (const cand of [...variants]) {
        const scrubbed = scrubKeyForms(cand);
        if (scrubbed !== cand && scrubbed !== REDACTED) {
          insert(scrubbed);
          variants.push(scrubbed);
        }
      }
      for (const cand of variants) {
        if (cand.length >= 4) {
          const escaped = JSON.stringify(cand).slice(1, -1);
          if (escaped && escaped !== cand) insert(escaped);
        }
      }
    }
    if (!changed) return;
    this.#values = [...this.#valSet].sort((a, b) => b.length - a.length || (a < b ? -1 : 1));
    this.#firstChars.clear();
    this.#bytePatterns = [];
    this.#firstBytes = new Uint8Array(256);
    for (const s of this.#values) {
      this.#firstChars.add(s[0] as string);
      const bytes = enc.encode(s);
      if (bytes.length > 0) {
        this.#bytePatterns.push(bytes);
        this.#firstBytes[bytes[0] as number] = 1;
      }
    }
    this.#bytePatterns.sort((a, b) => b.length - a.length);
  }

  addRecord(secrets?: Record<string, string>): void {
    if (!secrets || typeof secrets !== "object") return;
    for (const v of Object.values(secrets)) this.add(v);
  }

  /** Registers an auth token (at least 8 characters) to mask in error messages. */
  addCredential(token?: string): void {
    if (typeof token !== "string" || token.length < 8 || this.#credSet.has(token)) return;
    this.#credSet.add(token);
    this.#creds = [...this.#credSet].sort((a, b) => b.length - a.length || (a < b ? -1 : 1));
  }

  /** @internal */
  _removeCredential(token?: string): void {
    if (typeof token !== "string" || !this.#credSet.has(token)) return;
    this.#credSet.delete(token);
    this.#creds = [...this.#credSet].sort((a, b) => b.length - a.length || (a < b ? -1 : 1));
  }

  get empty(): boolean {
    return this.#values.length === 0;
  }

  clone(): SecretMasker {
    const copy = new SecretMasker();
    for (const s of this.#valSet) copy.#valSet.add(s);
    copy.#values = [...this.#values];
    for (const c of this.#firstChars) copy.#firstChars.add(c);
    copy.#bytePatterns = [...this.#bytePatterns];
    copy.#firstBytes = new Uint8Array(this.#firstBytes);
    for (const c of this.#credSet) copy.#credSet.add(c);
    copy.#creds = [...this.#creds];
    return copy;
  }

  mask(text: string): string {
    if (!text || this.#values.length === 0) return text;
    return scanMaskText(text, this.#values, this.#firstChars, true).out;
  }

  /**
   * Masks sandbox secrets, auth tokens and bearer/access_token credentials in an error or log string, then any BlinkVM
   * key left in either form: known values first, so a registered secret that holds a key is still masked whole.
   */
  maskError(text: string): string {
    if (!text) return text;
    return scrubKeyForms(this.#maskKnown(scrubAuthTokens(text)));
  }

  #maskKnown(out: string): string {
    if (this.#values.length > 0 && this.#creds.length === 0) {
      return scanMaskText(out, this.#values, this.#firstChars, true).out;
    }
    if (this.#values.length > 0 || this.#creds.length > 0) {
      const combined = [...new Set([...this.#values, ...this.#creds])].sort(
        (a, b) => b.length - a.length || (a < b ? -1 : 1),
      );
      const first = new Set<string>();
      for (const s of combined) if (s.length > 0) first.add(s[0] as string);
      return scanMaskText(out, combined, first, true).out;
    }
    return out;
  }

  maskSandboxError(err: SandboxError): SandboxError {
    const rawMsg =
      err.fix && err.message.endsWith(` Fix: ${err.fix}`)
        ? err.message.slice(0, -(err.fix.length + 6))
        : err.message;
    const maskedMsg = this.maskError(rawMsg);
    const maskedFix = err.fix ? this.maskError(err.fix) : undefined;
    if (maskedMsg === rawMsg && maskedFix === err.fix) return err;
    return apiErrorFor(err.status, err.code, maskedMsg, {
      ...(maskedFix ? { fix: maskedFix } : {}),
      retryable: err.retryable,
      ...(err.retryAfter !== undefined ? { retryAfter: err.retryAfter } : {}),
      ...(err.pid !== undefined ? { pid: err.pid } : {}),
      ...(err.seq !== undefined ? { seq: err.seq } : {}),
      ...(err.scope !== undefined ? { scope: err.scope } : {}),
    });
  }

  maskThrown<T>(err: T, seen = new Set<unknown>()): T {
    if (typeof err === "string") return this.maskError(err) as unknown as T;
    if (!err || typeof err !== "object") return err;
    if (seen.has(err)) return err;
    seen.add(err);
    if (err instanceof SandboxError) {
      const hasCause = "cause" in err && err.cause !== undefined;
      const maskedCause = hasCause ? this.maskThrown(err.cause, seen) : undefined;
      const out = this.maskSandboxError(err);
      if (typeof out.stack === "string") {
        const maskedStack = this.maskError(out.stack);
        if (maskedStack !== out.stack) {
          try {
            out.stack = maskedStack;
          } catch {}
        }
      }
      if (hasCause) {
        try {
          (out as Error & { cause?: unknown }).cause = maskedCause;
        } catch {}
      }
      return out as unknown as T;
    }
    if (err instanceof Error) {
      const maskedMsg = this.maskError(err.message);
      const maskedStack = typeof err.stack === "string" ? this.maskError(err.stack) : undefined;
      const hasCause = "cause" in err && err.cause !== undefined;
      const maskedCause = hasCause ? this.maskThrown(err.cause, seen) : undefined;
      let needRebuild = false;
      if (maskedMsg !== err.message) {
        try {
          err.message = maskedMsg;
        } catch {
          needRebuild = true;
        }
      }
      if (!needRebuild && maskedStack !== undefined && maskedStack !== err.stack) {
        try {
          err.stack = maskedStack;
        } catch {
          needRebuild = true;
        }
      }
      if (!needRebuild && hasCause && maskedCause !== err.cause) {
        try {
          (err as Error & { cause?: unknown }).cause = maskedCause;
        } catch {
          needRebuild = true;
        }
      }
      if (needRebuild) {
        const replacement = new Error(maskedMsg, hasCause ? { cause: maskedCause } : undefined);
        replacement.name = err.name;
        if (maskedStack !== undefined) {
          try {
            replacement.stack = maskedStack;
          } catch {}
        }
        return replacement as unknown as T;
      }
    }
    return err;
  }

  stream(): StreamMasker {
    return new StreamMasker(() => ({ values: this.#values, firstChars: this.#firstChars }));
  }

  /** @internal */
  _byteStream(): ByteStreamMasker {
    return new ByteStreamMasker(() => ({ patterns: this.#bytePatterns, firstBytes: this.#firstBytes }));
  }

  toJSON(): string {
    return REDACTED;
  }

  [Symbol.for("nodejs.util.inspect.custom")](): string {
    return "SecretMasker([REDACTED])";
  }
}

export class SandboxError extends Error {
  readonly status: number;
  readonly code: string;
  /** One sentence naming the call or setting that fixes the error, when the API gives one. */
  readonly fix?: string;
  /** Whether the same call may succeed later (capacity, rate limits, 5xx). */
  readonly retryable: boolean;
  /** Suggested delay in seconds from the response's `Retry-After` header, when provided. */
  readonly retryAfter?: number;
  /** On `reattach_failed`: the command's pid and the output offset the caller has, to resume by hand. */
  readonly pid?: number;
  readonly seq?: number;
  /** On `scope_required`: the missing scope name, when reported. */
  readonly scope?: string;
  constructor(
    status: number,
    code: string,
    message: string,
    extra: {
      fix?: string;
      retryable?: boolean;
      retryAfter?: number;
      pid?: number;
      seq?: number;
      scope?: string;
    } = {},
  ) {
    // Whatever made the error (an answer's fields, a name a caller passed), it carries no BlinkVM key in either form.
    const fix = extra.fix ? scrubKeyForms(extra.fix) : extra.fix;
    super(fix ? `${scrubKeyForms(message)} Fix: ${fix}` : scrubKeyForms(message));
    this.name = "SandboxError";
    this.status = status;
    this.code = scrubKeyForms(code);
    if (fix) this.fix = fix;
    if (extra.retryAfter !== undefined) this.retryAfter = extra.retryAfter;
    if (extra.pid !== undefined) this.pid = extra.pid;
    if (extra.seq !== undefined) this.seq = extra.seq;
    if (extra.scope) this.scope = scrubKeyForms(extra.scope);
    this.retryable = extra.retryable ?? (status === 429 || status >= 500);
  }
}

/** The command that prints a trial's claim link, as an agent runs it. */
export const TRIAL_CLAIM_COMMAND = "npx -y @blinkdotnew/blinkvm claim";

/**
 * A free trial's key was refused: its sandbox-minutes are used up (402 `trial_compute_exhausted`), it ended (410
 * `trial_expired`), it was claimed (409 `trial_claimed`), it asked for something trials do not run (403
 * `trial_feature_unavailable`), trials are full (503 `trial_capacity`), or no new trial can start (`trials_paused`,
 * `trials_daily_limit`). `fix` says what to do; `claimCommand`
 * prints the link that keeps the team and lifts the limits.
 */
export class TrialError extends SandboxError {
  readonly claimCommand = TRIAL_CLAIM_COMMAND;
  constructor(
    status: number,
    code: string,
    message: string,
    extra: ConstructorParameters<typeof SandboxError>[3] = {},
  ) {
    super(status, code, message, extra);
    this.name = "TrialError";
  }
}

/** True for a free trial's refusal codes: `trial_*` (one trial) and `trials_*` (new trials, such as `trials_paused`). */
export function isTrialCode(code: string | undefined): boolean {
  return code !== undefined && (code.startsWith("trial_") || code.startsWith("trials_"));
}

/** The error class for an API error code: TrialError for `trial_*` and `trials_*` codes, else SandboxError. */
export function apiErrorFor(
  status: number,
  code: string,
  message: string,
  extra: ConstructorParameters<typeof SandboxError>[3] = {},
): SandboxError {
  return isTrialCode(code)
    ? new TrialError(status, code, message, extra)
    : new SandboxError(status, code, message, extra);
}

export interface ClientOptions {
  /** Controller URL. Default: SANDBOX_API_URL. */
  baseUrl?: string;
  /** Team token. Default: SANDBOX_API_KEY. */
  apiKey?: string;
  /**
   * "auto" (default) creates on a host and uses a sandbox's direct address when they answer, else the relay;
   * "always" fails instead of relaying; "never" always relays.
   */
  directDataPlane?: "auto" | "always" | "never";
  /** Retries for idempotent calls and transient errors (429, 502, 503, 504, network). Default 4. */
  retries?: number;
  fetch?: typeof fetch;
  /**
   * Re-attach commands, process output and terminals' callers after a cut connection (a controller deploy): by pid and
   * output offset, with nothing lost or repeated. Default true. See STREAM_SILENCE_MS and REATTACH_BUDGET_MS.
   */
  reconnect?: boolean;
  /** How long a stream that carries the controller's heartbeat may be silent before it counts as cut. Default 20 s. */
  streamSilenceMs?: number;
  /** How long the SDK keeps trying to re-attach after a cut before it gives up. Default 60 s. */
  reattachBudgetMs?: number;
  /** Extra headers added to every request unless already set on the call. */
  headers?: Record<string, string>;
  /**
   * How long (in ms) Node keeps idle HTTP/1.1 connections to the controller open across spaced calls.
   * Default 300 000 ms (5 min); 0 disables the custom keep-alive pool and uses globalThis.fetch.
   * Ignored when a custom `fetch` is supplied or outside Node.
   */
  keepAliveTimeoutMs?: number;
  /**
   * Optional interval in ms between lightweight `GET /` keep-warm pings during idle periods so both the TCP+TLS
   * socket and edge Worker stay warm across gaps longer than `keepAliveTimeoutMs`. Default off; stopped by `close()`.
   */
  keepWarmIntervalMs?: number;
  /**
   * Node.js HTTP keep-alive transport: `"node-http"` (default, uses built-in `node:https` / `node:http` with no
   * extra imports) or `"undici"` (opt-in; dynamically imports `undici` from the host application's `node_modules`
   * and falls back to `"node-http"` if absent). Ignored when `fetch` is supplied, `keepAliveTimeoutMs` is 0, or
   * outside Node.
   */
  transport?: NodeTransport;
  /**
   * Default timeout in ms of each control call (create, get, list, pause, resume, setTimeout, delete, ...): past it the
   * call fails with a 408 `timeout` SandboxError. A call's own `timeoutMs` wins. Default: none.
   */
  requestTimeoutMs?: number;
}

const env = (k: string): string | undefined =>
  (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env?.[k] || undefined;

/**
 * The CLI's command name, which is also its folder under the user config directory (its `login` saves `config.json`
 * there). `node scripts/release/sdk.mjs stamp` writes it from "binary" in sdk/release.json.
 */
export const CLI_CONFIG_DIR = "blinkvm";
/** The hosted API, used when a hosted key (BLINK_SANDBOX_API_KEY or `apiKey`) comes with no URL. */
export const HOSTED_API_URL = "https://api.blinkvm.dev";
/** The error a client with no key anywhere throws: where a key comes from, hosted first. */
const NO_KEY_MESSAGE =
  "No BlinkVM API key. Fix: create a key at https://app.blinkvm.dev/app/keys and set BLINK_SANDBOX_API_KEY (or pass apiKey), " +
  `or run \`npx -y @blinkdotnew/blinkvm login\` (one Approve click in the browser). A self-hosted controller also needs BLINK_SANDBOX_URL.`;
/** Folders the CLI saved its login in under earlier names (sdk-v0.1.0 shipped as blink-sandbox), read as a fallback. */
const OLD_CLI_CONFIG_DIRS = ["blink-sandbox"];

/**
 * The login the CLI saved (`{url, token}`), read synchronously where the runtime has a file system (Node 22.3+, Bun,
 * Deno); undefined in browsers and Workers or when there is none. Same folder as Go's os.UserConfigDir.
 */
export function savedLogin(): { url?: string; token?: string } | undefined {
  try {
    const p = (globalThis as { process?: { platform?: string; getBuiltinModule?: (m: string) => unknown } })
      .process;
    const fs = p?.getBuiltinModule?.("node:fs") as { readFileSync(f: string, e: string): string } | undefined;
    if (!fs) return undefined;
    const home = env("HOME") ?? env("USERPROFILE") ?? "";
    const dir =
      p?.platform === "win32"
        ? env("APPDATA")
        : p?.platform === "darwin"
          ? `${home}/Library/Application Support`
          : (env("XDG_CONFIG_HOME") ?? `${home}/.config`);
    if (!dir) return undefined;
    let text: string | undefined;
    for (const name of [CLI_CONFIG_DIR, ...OLD_CLI_CONFIG_DIRS]) {
      try {
        text = fs.readFileSync(`${dir}/${name}/config.json`, "utf8");
        break;
      } catch {}
    }
    if (text === undefined) return undefined;
    const c = JSON.parse(text) as Record<string, unknown>;
    return {
      ...(typeof c.url === "string" ? { url: c.url } : {}),
      ...(typeof c.token === "string" ? { token: c.token } : {}),
    };
  } catch {
    return undefined;
  }
}

/** @internal */
export function qs(params: Record<string, string | number | boolean | undefined>): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined) q.set(k, String(v));
  const s = q.toString();
  return s ? `?${s}` : "";
}

/** @internal */
export async function* ndjson<T>(body: ReadableStream<Uint8Array>): AsyncGenerator<T> {
  const reader = body.getReader();
  let buf = "";
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      let nl = buf.indexOf("\n");
      while (nl >= 0) {
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (line) yield JSON.parse(line) as T;
        nl = buf.indexOf("\n");
      }
    }
    if (buf.trim()) yield JSON.parse(buf) as T;
  } finally {
    reader.releaseLock();
  }
}

type Body = string | Uint8Array | ReadableStream<Uint8Array> | Record<string, unknown> | undefined;

interface RequestOptions {
  method?: string;
  body?: Body;
  headers?: Record<string, string>;
  /** Retry this request on transient failures. */
  idempotent?: boolean;
  signal?: AbortSignal;
  raw?: boolean;
  /** @internal Opt in to the node:http keep-alive pool on raw calls to BlinkVM's own services (code-interpreter). */
  keepAlive?: boolean;
  /** Retries for this request instead of the client's (0: never repeated, the controller's restarts included). */
  retries?: number;
}

/** How a template's service is known to be ready: a port that accepts connections, a URL that answers, or a command. */
export type ReadyCheck = { port: number } | { url: string } | { cmd: string };

export interface TemplateBuildOptions {
  name: string;
  /** The Dockerfile's text. */
  dockerfile?: string;
  /** A build context (tar.gz bytes); its Dockerfile is used unless `dockerfile` is given. */
  context?: Uint8Array;
  dockerfilePath?: string;
  /** Started once at the template's boot (and on a resume if it stopped); its sandboxes start with it running. */
  startCmd?: string;
  /** Waited for after startCmd; the build fails when it does not pass within 120 s. */
  ready?: ReadyCheck;
  /** The user the start command runs as (default root). */
  startUser?: string;
  /** Tags a create may pin a build by, as `<name>:<tag>`. */
  tags?: string[];
  /** Another template to build on (the Dockerfile may start FROM its tag). */
  fromTemplate?: string;
  arch?: "x64" | "arm64";
  /** The size the build runs on. */
  buildSize?: string;
  /**
   * Free space on the template's disk for its sandboxes' own writes, in MiB (256 to 65536): `20480` gives about 20 GiB
   * free, as `df` shows it. Absent, a third more than the image's files and 512 MiB. Hosts keep the disk sparse, so
   * unused space costs nothing; a disk is never larger than 64 GiB.
   */
  diskFreeMiB?: number;
  /** What the template's sandboxes ask for: vCPUs and memory (MiB); a create picks the smallest size with both. */
  cpuCount?: number;
  memoryMB?: number;
  wait?: boolean;
  timeoutMs?: number;
}

export interface TemplateBuild {
  version: number | string;
  status: string;
  tags?: string[];
  createdAt?: string;
  current?: boolean;
  error?: string;
}

export interface TemplateBuilds {
  current?: number | string;
  builds: TemplateBuild[];
}

/** Where the start hook goes: the template boot runs it once, before its snapshot is taken. */
export const START_HOOK_PATH = "/etc/e2b/start";

const shq = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;

/** The shell check of a ReadyCheck. */
export function readyCommand(r: ReadyCheck | undefined): string {
  if (!r) return "true";
  if ("port" in r) {
    const p = Number(r.port);
    if (!Number.isInteger(p) || p < 1 || p > 65535)
      throw new SandboxError(400, "bad_request", "ready.port must be 1-65535");
    return `(command -v bash >/dev/null && bash -c 'echo > /dev/tcp/127.0.0.1/${p}') 2>/dev/null || (command -v nc >/dev/null && nc -z 127.0.0.1 ${p}) || (command -v ss >/dev/null && ss -ltn | grep -q ':${p} ')`;
  }
  if ("url" in r)
    return `(command -v curl >/dev/null && curl -fsS -o /dev/null --max-time 2 ${shq(r.url)}) || (command -v wget >/dev/null && wget -q -O /dev/null -T 2 ${shq(r.url)})`;
  return r.cmd;
}

/** The start hook script for a start command and ready check. */
export function startHookScript(
  startCmd: string | undefined,
  ready: ReadyCheck | undefined,
  user = "root",
): string {
  const run = (c: string) =>
    user === "root" ? `sh -c ${shq(c)}` : `su -s /bin/sh ${shq(user)} -c ${shq(c)}`;
  return `#!/bin/sh
# BlinkVM start hook: starts the template's service once per boot, then returns when its ready check passes.
pidf=/run/e2b-start.pid
__odr_boot=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)
running() { if [ -n "$__odr_boot" ] && [ "$(cat /run/e2b-start.boot 2>/dev/null)" != "$__odr_boot" ]; then return 1; fi; p=$(cat "$pidf" 2>/dev/null) || return 1; kill -0 "$p" 2>/dev/null || return 1; st=$(cat "/proc/$p/stat" 2>/dev/null) || return 0; st=\${st##*) }; [ "\${st%% *}" != Z ]; }
cd "$(cat /etc/e2b/workdir 2>/dev/null || echo /)" 2>/dev/null || cd /
${startCmd ? `if ! running; then rm -f /run/e2b-golden-started; __odr_dfl=; [ ! -e /run/odr-default-signals ] || __odr_dfl='/usr/local/bin/blink-guest default-signals'; setsid $__odr_dfl ${run(startCmd)} >/var/log/blinkvm-start.log 2>&1 </dev/null & echo $! > "$pidf"; cat /proc/sys/kernel/random/boot_id > /run/e2b-start.boot 2>/dev/null || true; fi` : ":"}
if [ -e /run/e2b-golden-started ] && [ -n "$__odr_boot" ] && [ "$(cat /run/e2b-start.boot 2>/dev/null)" = "$__odr_boot" ]; then exit 0; fi
i=0
until ${run(readyCommand(ready))} >/dev/null 2>&1; do
  i=$((i+1))
  if [ "$i" -ge 600 ]; then echo "the ready check did not pass in 120 s" >&2; tail -n 20 /var/log/blinkvm-start.log >&2 2>/dev/null; exit 1; fi
  sleep 0.2
done
`;
}

/**
 * The user the final stage runs as, where the Dockerfile says: its own last USER, else the user of the stage it starts
 * FROM (`FROM build AS app` after a stage named build). Undefined when it is the base image's.
 */
export function finalStageUser(dockerfile: string): string | undefined {
  const stages: Array<{ from: string; name?: string; user?: string }> = [];
  for (const line of dockerfile.split("\n")) {
    const from = /^\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?/i.exec(line);
    if (from) {
      stages.push({
        from: (from[1] as string).toLowerCase(),
        ...(from[2] ? { name: from[2].toLowerCase() } : {}),
      });
      continue;
    }
    const user = /^\s*USER\s+(\S+)/i.exec(line);
    const cur = stages[stages.length - 1];
    if (user && cur) cur.user = user[1];
  }
  const userOf = (i: number, depth = 0): string | undefined => {
    const st = stages[i];
    if (!st || depth > stages.length) return undefined;
    if (st.user) return st.user;
    const parent = stages.findIndex((x, j) => j < i && x.name === st.from);
    return parent >= 0 ? userOf(parent, depth + 1) : undefined;
  };
  return userOf(stages.length - 1);
}

/** A Dockerfile with the start hook written into its image at the end. */
export function withStartHook(
  dockerfile: string,
  o: { startCmd?: string; ready?: ReadyCheck; startUser?: string },
): string {
  // A microVM template's image ends as root (its builder refuses another final user): the image's last USER, unless
  // startUser names one, is the user the start command runs as instead.
  const last = finalStageUser(dockerfile);
  const startUser = o.startUser ?? (last && last !== "0" ? last : undefined);
  const b64 = btoa(unescape(encodeURIComponent(startHookScript(o.startCmd, o.ready, startUser))));
  return `${dockerfile.replace(/\s+$/, "")}
USER root
RUN mkdir -p /etc/e2b && printf '%s' '${b64}' | base64 -d > ${START_HOOK_PATH} && chmod 755 ${START_HOOK_PATH} && (pwd > /etc/e2b/workdir || true)
`;
}

/**
 * Bounds one control call: `signal` aborts it, `timeoutMs` (default: the client's requestTimeoutMs) ends it with a
 * 408 `timeout` SandboxError. The caller is answered at once; the request in flight is aborted where it can be.
 */
export interface CallOptions {
  signal?: AbortSignal;
  timeoutMs?: number;
}

function callTimeoutError(ms: number): SandboxError {
  return new SandboxError(
    408,
    "request_timeout",
    `the request timed out: no answer within ${ms} ms (requestTimeoutMs)`,
    { retryable: true },
  );
}

/** @internal Runs `work` with one signal for the call's signal and its timeout; see CallOptions. */
export async function bounded<T>(
  o: CallOptions | undefined,
  defaultMs: number | undefined,
  work: (signal: AbortSignal | undefined) => Promise<T>,
): Promise<T> {
  const ms = o?.timeoutMs ?? defaultMs;
  if (!o?.signal && !ms) return work(undefined);
  o?.signal?.throwIfAborted();
  const ctl = new AbortController();
  const timer = ms ? setTimeout(() => ctl.abort(callTimeoutError(ms)), ms) : undefined;
  const signal = o?.signal ? AbortSignal.any([o.signal, ctl.signal]) : ctl.signal;
  try {
    return await new Promise<T>((resolve, reject) => {
      const onAbort = () => reject(signal.reason ?? callTimeoutError(ms ?? 0));
      signal.addEventListener("abort", onAbort, { once: true });
      work(signal).then(resolve, (err) => reject(signal.aborted ? (signal.reason ?? err) : err));
    });
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Signed preview URLs this process already holds (`ports.previewUrl`), so a Sandbox object made by a resume or a
 * connect does not mint one again: a preview URL names the sandbox and port, whatever host serves it. Keyed by a SHA-256
 * fingerprint of the API key that minted it (never the key), the API base, the sandbox, the port and the lifetime asked
 * for, so a URL never reaches another key's Sandbox and a short request never gets a longer-lived URL. A URL is handed
 * out again only while at least `max(ttlSeconds / 2, 600)` seconds of its life are left, and is never extended. At
 * most PREVIEW_URL_CACHE_MAX entries, the least recently used out first. A sandbox's entries go when it is deleted
 * through this SDK and when an API call for it (not its ports' own answers) answers 401, 403, 404, 409 or 410;
 * `{ fresh: true }` always mints.
 */
const PREVIEW_URL_CACHE_MAX = 1000;
const previewUrlCache = new Map<string, { url: string; expiresAtMs: number }>();
/** A sandbox's own API path, not its ports' (an app's own 401 there says nothing about its preview URLs). */
const PREVIEW_SANDBOX_PATH = /^\/v1\/sandboxes\/([A-Za-z0-9._-]{1,80})(?:\/(?!ports\/)[^?#]*)?$/;
/** API answers that say a sandbox's held preview URLs may no longer open it. */
const PREVIEW_DROP_STATUSES = new Set([401, 403, 404, 409, 410]);

/** The preview lifetime the controller grants for a requested ttlSeconds (60 s to 7 days), in ms. */
function previewTtlMs(ttlSeconds: number): number {
  return Math.min(Math.max(Number(ttlSeconds) || 3600, 60), 7 * 86400) * 1000;
}

/**
 * Whether a held URL with `leftMs` of life may answer a request for `ttlMs`: while half that lifetime, and at least 10
 * minutes, is left.
 */
function previewReusable(leftMs: number, ttlMs: number): boolean {
  return leftMs >= Math.max(ttlMs / 2, 600_000);
}

/** Drops every held preview URL of sandbox `id` under API base `base`, for any key. */
function forgetPreviewUrls(base: string, id: string): void {
  const mid = `\n${base}\n${id}\n`;
  for (const k of [...previewUrlCache.keys()]) if (k.includes(mid)) previewUrlCache.delete(k);
}

/** @internal For tests: empties the process's held preview URLs. */
export function _resetPreviewUrlCache(): void {
  previewUrlCache.clear();
}

export class SandboxClient {
  readonly baseUrl: string;
  /** Default timeout of each control call in ms (ClientOptions.requestTimeoutMs); undefined: none. */
  readonly requestTimeoutMs: number | undefined;
  private apiKey: string;
  readonly direct: "auto" | "always" | "never";
  /** Whether Option B regional edge data-plane grants may be used; true by default even on `api.blinkvm.dev` (where `direct` defaults to `"never"` to skip `/v1/sessions`), and false only when the caller explicitly passes `directDataPlane: "never"`. */
  readonly edgeEnabled: boolean;
  private readonly retries: number;
  private readonly baseOrigin: string;
  private readonly keepAliveFetch: KeepAliveFetch | undefined;
  /** Active keep-alive pool (either owned by this client or passed in via `opts.fetch`), used to share regional edge pools. */
  private readonly activeKeepAlive: KeepAliveFetch | undefined;
  private readonly defaultHeaders: Record<string, string> | undefined;
  private readonly fetchImpl: typeof fetch;
  private readonly rawFetchImpl: typeof fetch;
  private keepWarmIntervalMs: number | undefined;
  private keepWarmTimer: ReturnType<typeof setTimeout> | undefined;
  private keepWarmAbort: AbortController | undefined;
  private lastControllerActivityAt = 0;
  private warmInFlight: { promise: Promise<void>; abortedByCaller: () => boolean } | undefined;
  /** Re-attach after a cut connection (ClientOptions.reconnect). */
  readonly reconnect: boolean;
  readonly streamSilenceMs: number;
  readonly reattachBudgetMs: number;
  private hostSession: HostSession | undefined;
  /** Last known host session ID; preserved across _setApiKey so direct-host sandboxes stay reachable after rotation. */
  private hostSessionId: string | undefined;
  /** Monotonic generation bumped on _setApiKey, close and endSession so in-flight grants/probes are discarded. */
  private hostSessionGen = 0;
  private hostPending: Promise<HostSession | null> | undefined;
  private hostOffUntil = 0;
  private renewTimer: ReturnType<typeof setTimeout> | undefined;
  private closed = false;
  private readonly retiredFetches = new Set<PinnedFetch>();
  /**
   * Whether the last grant says the controller carries every listed host's calls (issue 483). A host that does not
   * connect within LINK_CONNECT_MS then means a carried create, and a background probe follows it.
   */
  private carried = false;
  /** The grant whose short probe found no host, kept for the background probe so it needs no second grant. */
  private carriedGrant: Grant | undefined;
  /** The background probe after a carried create; creates meanwhile go on without waiting for it. */
  private probePending: Promise<HostSession | null> | undefined;
  /** @internal Builds a fetch that pins a grant's CA, or undefined where the runtime cannot (tests replace it). */
  _pinFetch: (ca: string) => Promise<typeof fetch | undefined> = caFetch;
  readonly #errorMasker = new SecretMasker();
  readonly #sandboxSecrets = new Map<string, SecretMasker>();
  readonly #sandboxTokens = new Map<string, string>();
  #activeHostToken: string | undefined;

  constructor(opts: ClientOptions = {}) {
    // Same order as the CLI: options, then BLINK_SANDBOX_URL / BLINK_SANDBOX_API_KEY (or the older SANDBOX_API_URL /
    // SANDBOX_API_KEY), then the CLI's saved login, so one `login` serves the CLI, the SDKs and the MCP server.
    const saved = opts.baseUrl && opts.apiKey ? undefined : savedLogin();
    // A key passed in code or in BLINK_SANDBOX_API_KEY with no URL anywhere is a hosted key: use the hosted API, as
    // `Sandbox` does. The older SANDBOX_API_KEY belongs to a self-hosted deployment and still needs its URL.
    const base =
      opts.baseUrl ??
      env("BLINK_SANDBOX_URL") ??
      env("SANDBOX_API_URL") ??
      saved?.url ??
      (opts.apiKey || env("BLINK_SANDBOX_API_KEY") ? HOSTED_API_URL : undefined);
    const key = opts.apiKey ?? env("BLINK_SANDBOX_API_KEY") ?? env("SANDBOX_API_KEY") ?? saved?.token;
    // No key at all is a new user of the hosted service: say how to get a key, not how to point at a controller.
    if (!key) throw new Error(NO_KEY_MESSAGE);
    if (!base)
      throw new Error(
        "No controller URL for this key. Fix: set BLINK_SANDBOX_URL to your self-hosted controller (or pass baseUrl); a hosted key goes in BLINK_SANDBOX_API_KEY.",
      );
    this.baseUrl = base.replace(/\/+$/, "");
    let baseOrigin = "";
    try {
      baseOrigin = new URL(this.baseUrl).origin;
    } catch {
      baseOrigin = "";
    }
    this.baseOrigin = baseOrigin;
    this.apiKey = key;
    // Hosted `api.blinkvm.dev` carries all microVM traffic via controller/edge (never direct-host `/v1/sessions`,
    // which returns 501); default to `"never"` there so bare `Sandbox.create()` skips the wasted 501 RTT.
    this.direct = opts.directDataPlane ?? (baseOrigin === "https://api.blinkvm.dev" ? "never" : "auto");
    this.edgeEnabled = opts.directDataPlane !== "never";
    this.retries = opts.retries ?? 4;
    const keepAliveTimeoutMs =
      opts.keepAliveTimeoutMs === undefined
        ? DEFAULT_KEEP_ALIVE_TIMEOUT_MS
        : Number.isFinite(opts.keepAliveTimeoutMs) && opts.keepAliveTimeoutMs > 0
          ? opts.keepAliveTimeoutMs
          : 0;
    if (!opts.fetch && keepAliveTimeoutMs > 0 && isNodeRuntime()) {
      this.keepAliveFetch = createKeepAliveFetch(
        this.baseUrl,
        keepAliveTimeoutMs,
        opts.transport ? { transport: opts.transport } : undefined,
      );
    }
    const passedKeepAlive =
      opts.fetch && KEEP_ALIVE_META in (opts.fetch as KeepAliveFetch)
        ? (opts.fetch as KeepAliveFetch)
        : undefined;
    this.activeKeepAlive = this.keepAliveFetch ?? passedKeepAlive;
    this.defaultHeaders = opts.headers;
    const baseFetch = opts.fetch ?? this.keepAliveFetch ?? fetch.bind(globalThis);
    const rawBaseFetch = opts.fetch ?? this.keepAliveFetch?.raw ?? fetch.bind(globalThis);
    this.fetchImpl = wrapDefaultHeaders(baseFetch, opts.headers);
    this.rawFetchImpl = wrapDefaultHeaders(rawBaseFetch, opts.headers);
    this.keepWarmIntervalMs =
      typeof opts.keepWarmIntervalMs === "number" &&
      Number.isFinite(opts.keepWarmIntervalMs) &&
      opts.keepWarmIntervalMs > 0
        ? opts.keepWarmIntervalMs
        : undefined;
    this.reconnect = opts.reconnect ?? true;
    this.streamSilenceMs = opts.streamSilenceMs ?? STREAM_SILENCE_MS;
    this.reattachBudgetMs = opts.reattachBudgetMs ?? REATTACH_BUDGET_MS;
    this.requestTimeoutMs = opts.requestTimeoutMs || undefined;
    this.#errorMasker.addCredential(key);
    if (this.keepWarmIntervalMs) this.scheduleKeepWarm(this.keepWarmIntervalMs);
  }

  /**
   * Opens (or refreshes) the HTTP/1.1 keep-alive connection to the controller with a lightweight `GET /`
   * (`redirect: "manual"`, no auth or database call), draining the small response body so the socket returns
   * cleanly to the pool before resolving.
   */
  async warm(signal?: AbortSignal): Promise<void> {
    if (this.closed) return;
    if (signal?.aborted) throw this._maskThrown(abortError(signal));
    while (this.warmInFlight) {
      const current = this.warmInFlight;
      try {
        await waitOutcomeWithSignal(current.promise, signal);
        if (signal?.aborted) throw this._maskThrown(abortError(signal));
        return;
      } catch (err) {
        if (signal?.aborted) throw this._maskThrown(abortError(signal));
        if (current.abortedByCaller()) continue;
        throw this._maskThrown(err);
      }
    }
    const promise = this.runWarmOnce(signal);
    const entry = {
      promise,
      abortedByCaller: () => Boolean(signal?.aborted),
    };
    this.warmInFlight = entry;
    try {
      await promise;
    } finally {
      if (this.warmInFlight === entry) this.warmInFlight = undefined;
    }
  }

  private async runWarmOnce(signal?: AbortSignal): Promise<void> {
    if (this.closed) return;
    if (signal?.aborted) throw this._maskThrown(abortError(signal));
    let res: Response;
    try {
      res = await this.fetchImpl(`${this.baseUrl}/`, {
        method: "GET",
        redirect: "manual",
        ...(signal ? { signal } : {}),
      });
    } catch (err) {
      throw this._maskThrown(err);
    }
    if (signal?.aborted) {
      res.body?.cancel().catch(() => {});
      throw this._maskThrown(abortError(signal));
    }
    if (res.status >= 500) {
      await drainResponseBody(res, signal).catch(() => {});
      if (signal?.aborted) throw this._maskThrown(abortError(signal));
      throw new SandboxError(res.status, "warm_failed", `warm request failed (HTTP ${res.status})`, {
        retryable: true,
      });
    }
    let drainedCleanly: boolean;
    try {
      drainedCleanly = await drainResponseBody(res, signal);
      if (signal?.aborted) throw abortError(signal);
      if (this.keepAliveFetch?.waitSocketFree) {
        await this.keepAliveFetch.waitSocketFree(signal);
      }
      if (signal?.aborted) throw abortError(signal);
    } catch (err) {
      throw this._maskThrown(err);
    }
    const connClose =
      res.headers
        .get("connection")
        ?.toLowerCase()
        .split(",")
        .some((token) => token.trim() === "close") ?? false;
    if (!this.closed && drainedCleanly && !connClose) {
      this.lastControllerActivityAt = Date.now();
    }
    // Best-effort keep-warm of any regional edge origins already learned on this keep-alive pool.
    const meta = this.activeKeepAlive?.[KEEP_ALIVE_META];
    if (!this.closed && meta && meta.edgePools.size > 0 && !signal?.aborted) {
      await Promise.all(
        [...meta.edgePools.entries()].map(async ([origin, edgePool]) => {
          try {
            const er = await edgePool(`${origin}/healthz`, {
              method: "GET",
              redirect: "manual",
              ...(signal ? { signal } : {}),
            });
            await drainResponseBody(er, signal).catch(() => {});
            if (edgePool.waitSocketFree) await edgePool.waitSocketFree(signal).catch(() => {});
          } catch {
            // Warming a regional edge socket is best-effort and never fails warm().
          }
        }),
      );
    }
  }

  /** @internal Returns a persistent keep-alive fetch bound to `edgeUrl`'s origin when this client uses keep-alive. */
  _edgeFetch(edgeUrl: string, raw = false): typeof fetch | undefined {
    const meta = this.activeKeepAlive?.[KEEP_ALIVE_META];
    if (this.closed || !meta || meta.destroyed || !isNodeRuntime()) return undefined;
    let origin = "";
    try {
      origin = new URL(edgeUrl).origin;
    } catch {
      return undefined;
    }
    if (!origin || origin === this.baseOrigin) return undefined;
    let pool = meta.edgePools.get(origin);
    if (!pool) {
      if (meta.edgePools.size >= 16) {
        const oldest = meta.edgePools.keys().next().value;
        if (oldest !== undefined) {
          meta.edgePools.get(oldest)?.destroy();
          meta.edgePools.delete(oldest);
        }
      }
      pool = createKeepAliveFetch(origin, meta.keepAliveTimeoutMs, meta.opts);
      meta.edgePools.set(origin, pool);
    }
    return wrapDefaultHeaders(raw ? pool.raw : pool, this.defaultHeaders);
  }

  private scheduleKeepWarm(delayMs: number): void {
    clearTimeout(this.keepWarmTimer);
    this.keepWarmTimer = undefined;
    if (this.closed || !this.keepWarmIntervalMs) return;
    const interval = this.keepWarmIntervalMs;
    const t = setTimeout(
      () => {
        this.keepWarmTimer = undefined;
        if (this.closed || !this.keepWarmIntervalMs) return;
        const elapsed =
          this.lastControllerActivityAt > 0 ? Date.now() - this.lastControllerActivityAt : interval;
        if (elapsed < interval) {
          this.scheduleKeepWarm(interval - elapsed);
          return;
        }
        const ac = new AbortController();
        this.keepWarmAbort = ac;
        const pingTimeout = setTimeout(() => ac.abort(), Math.min(KEEP_WARM_PING_TIMEOUT_MS, interval));
        unrefTimer(pingTimeout);
        this.runWarmOnce(ac.signal)
          .catch(() => {})
          .finally(() => {
            clearTimeout(pingTimeout);
            if (this.keepWarmAbort === ac) this.keepWarmAbort = undefined;
            if (!this.closed && this.keepWarmIntervalMs) this.scheduleKeepWarm(this.keepWarmIntervalMs);
          });
      },
      Math.max(1, Math.ceil(delayMs)),
    );
    unrefTimer(t);
    this.keepWarmTimer = t;
  }

  private isControllerUrl(full: string): boolean {
    if (!this.baseOrigin) return false;
    try {
      return new URL(full).origin === this.baseOrigin;
    } catch {
      return false;
    }
  }

  /** @internal */
  _maskErrorText(text: string): string {
    let out = this.#errorMasker.maskError(text);
    for (const m of this.#sandboxSecrets.values()) out = m.mask(out);
    return out;
  }

  /** @internal */
  _maskThrown<T>(err: T): T {
    let out = this.#errorMasker.maskThrown(err);
    for (const m of this.#sandboxSecrets.values()) out = m.maskThrown(out);
    return out;
  }

  /** @internal */
  _registerSandboxSecrets(id: string, masker: SecretMasker): void {
    if (!masker.empty) this.#sandboxSecrets.set(id, masker);
  }

  private registerSandboxToken(id: string, token?: string): void {
    if (typeof token !== "string" || token.length < 8) return;
    const prev = this.#sandboxTokens.get(id);
    if (prev === token) return;
    this.#sandboxTokens.set(id, token);
    this.#errorMasker.addCredential(token);
    if (prev) this.pruneCredentialIfUnused(prev);
  }

  private pruneCredentialIfUnused(token: string): void {
    if (!token || token === this.apiKey || token === this.#activeHostToken) return;
    for (const t of this.#sandboxTokens.values()) {
      if (t === token) return;
    }
    this.#errorMasker._removeCredential(token);
  }

  /** @internal */
  _registerEdgeToken(id: string, token?: string): void {
    this.registerSandboxToken(`edge:${id}`, token);
  }

  /** @internal */
  _forgetSandbox(id: string): void {
    this.#sandboxSecrets.delete(id);
    forgetPreviewUrls(this.baseUrl, id);
    forgetEdgeRead(this.baseUrl, id);
    for (const k of [id, `edge:${id}`]) {
      const tok = this.#sandboxTokens.get(k);
      if (tok !== undefined) {
        this.#sandboxTokens.delete(k);
        this.pruneCredentialIfUnused(tok);
      }
    }
  }

  /** @internal Drops any cached regional edge-read hint for `id` (e.g. on pause) without clearing secret rules. */
  _forgetEdgeRead(id: string): void {
    forgetEdgeRead(this.baseUrl, id);
  }

  /** @internal Returns the client's current API key so instance methods capture one key across request + cache write. */
  _apiKey(): string {
    return this.apiKey;
  }

  #keyFingerprint: { key: string; fp: Promise<string> } | undefined;

  private _keyFingerprint(key = this.apiKey): Promise<string> {
    if (this.#keyFingerprint?.key !== key) {
      const fp = crypto.subtle.digest("SHA-256", new TextEncoder().encode(key)).then((b) =>
        [...new Uint8Array(b)]
          .map((x) => x.toString(16).padStart(2, "0"))
          .join("")
          .slice(0, 32),
      );
      this.#keyFingerprint = { key, fp };
    }
    return this.#keyFingerprint.fp;
  }

  /**
   * @internal A signed preview URL for a sandbox's port: one this process holds under the same API key, base and
   * lifetime while it has enough life left, else a new one (`fresh` always mints). The key is read once, for both the
   * cache key and the request, so a key rotated meanwhile never files one key's URL under another's.
   */
  async _previewUrl(id: string, port: number, ttlSeconds: number, fresh = false): Promise<string> {
    const key = this.apiKey;
    const ttlMs = previewTtlMs(ttlSeconds);
    const cacheKey = `${await this._keyFingerprint(key)}\n${this.baseUrl}\n${id}\n${port}\n${ttlMs}`;
    const held = previewUrlCache.get(cacheKey);
    if (held && !fresh && previewReusable(held.expiresAtMs - Date.now(), ttlMs)) {
      previewUrlCache.delete(cacheKey);
      previewUrlCache.set(cacheKey, held);
      return held.url;
    }
    const startedAt = Date.now();
    const r = await this.json<{ url: string; expiresAt?: string }>(
      `/v1/sandboxes/${id}/preview-urls`,
      { body: { port, ttlSeconds } },
      key,
    );
    // Its life as this clock sees it: from before the request (the controller signed it later), cut to the
    // controller's own expiry when that is sooner (a key expiring first shortens it).
    const serverExp = r.expiresAt ? Date.parse(r.expiresAt) : Number.NaN;
    const expiresAtMs = Math.min(
      startedAt + ttlMs,
      Number.isFinite(serverExp) ? serverExp : Number.POSITIVE_INFINITY,
    );
    previewUrlCache.delete(cacheKey);
    previewUrlCache.set(cacheKey, { url: r.url, expiresAtMs });
    while (previewUrlCache.size > PREVIEW_URL_CACHE_MAX) {
      const oldest = previewUrlCache.keys().next().value;
      if (oldest === undefined) break;
      previewUrlCache.delete(oldest);
    }
    return r.url;
  }

  /**
   * @internal Updates or evicts the process-level regional edge-read hint for `info.id` under the given API key
   * using an authoritative controller answer (stamps `cachedAt = Date.now()`).
   * Only running sandboxes with a valid controller-signed `edgeDataPlane` grant are cached; non-running states or an
   * explicit `edgeDataPlane: null` evict the entry. Responses that omit `edgeDataPlane` (e.g. `POST /timeout`,
   * `PATCH /v1/sandboxes/{id}`) refresh the cached `info` and `cachedAt` while keeping its existing grant.
   */
  async _rememberEdgeRead(info: SandboxInfo, key = this.apiKey): Promise<void> {
    if (!info?.id) return;
    if (info.status !== "running" || info.edgeDataPlane === null) {
      forgetEdgeRead(this.baseUrl, info.id);
      return;
    }
    const now = Date.now();
    const fp = await this._keyFingerprint(key);
    const cacheKey = `${fp}\n${this.baseUrl}\n${info.id}`;
    if (isUsableEdgeGrant(info.edgeDataPlane, key)) {
      const expMs = Date.parse(info.edgeDataPlane.expiresAt);
      if (expMs - now >= EDGE_READ_MIN_REMAINING_MS) {
        const clonedInfo = structuredClone(info);
        const clonedGrant = structuredClone(info.edgeDataPlane);
        clonedInfo.edgeDataPlane = clonedGrant;
        setBoundedMap(
          edgeReadCache,
          cacheKey,
          { info: clonedInfo, edgeDataPlane: clonedGrant, cachedAt: now },
          EDGE_READ_CACHE_MAX,
        );
      } else {
        edgeReadCache.delete(cacheKey);
      }
      return;
    }
    if (info.edgeDataPlane === undefined) {
      const existing = edgeReadCache.get(cacheKey);
      if (existing) {
        const expMs = Date.parse(existing.edgeDataPlane.expiresAt);
        if (Number.isFinite(expMs) && expMs - now >= EDGE_READ_MIN_REMAINING_MS) {
          const clonedGrant = structuredClone(existing.edgeDataPlane);
          const clonedInfo: SandboxInfo = { ...structuredClone(info), edgeDataPlane: clonedGrant };
          setBoundedMap(
            edgeReadCache,
            cacheKey,
            { info: clonedInfo, edgeDataPlane: clonedGrant, cachedAt: now },
            EDGE_READ_CACHE_MAX,
          );
        } else {
          edgeReadCache.delete(cacheKey);
        }
      }
    }
  }

  /**
   * @internal Updates only the `edgeDataPlane` grant on an existing cache entry after `POST /token` renewal without
   * refreshing `cachedAt` or overwriting controller metadata (so non-live metadata staleness stays bounded).
   */
  async _updateEdgeReadGrant(id: string, grant: EdgeDataPlane, key = this.apiKey): Promise<void> {
    if (!id || !isUsableEdgeGrant(grant, key)) return;
    const now = Date.now();
    const fp = await this._keyFingerprint(key);
    const cacheKey = `${fp}\n${this.baseUrl}\n${id}`;
    const existing = edgeReadCache.get(cacheKey);
    if (!existing) return;
    if (now - existing.cachedAt > EDGE_READ_CACHE_MAX_AGE_MS) {
      edgeReadCache.delete(cacheKey);
      return;
    }
    const expMs = Date.parse(grant.expiresAt);
    if (!Number.isFinite(expMs) || expMs - now < EDGE_READ_MIN_REMAINING_MS) {
      edgeReadCache.delete(cacheKey);
      return;
    }
    const clonedGrant = structuredClone(grant);
    const updatedInfo: SandboxInfo = { ...structuredClone(existing.info), edgeDataPlane: clonedGrant };
    setBoundedMap(
      edgeReadCache,
      cacheKey,
      { info: updatedInfo, edgeDataPlane: clonedGrant, cachedAt: existing.cachedAt },
      EDGE_READ_CACHE_MAX,
    );
  }

  /** Updates only the live fields returned by edge GET without advancing `cachedAt`. */
  private _updateEdgeReadLive(cacheKey: string, liveInfo: SandboxInfo): void {
    const existing = edgeReadCache.get(cacheKey);
    if (!existing) return;
    const now = Date.now();
    if (now - existing.cachedAt > EDGE_READ_CACHE_MAX_AGE_MS) {
      edgeReadCache.delete(cacheKey);
      return;
    }
    const updatedInfo: SandboxInfo = {
      ...structuredClone(existing.info),
      status: liveInfo.status,
      ...(liveInfo.state !== undefined ? { state: liveInfo.state } : {}),
      expiresAt: liveInfo.expiresAt,
      ...(liveInfo.rev !== undefined ? { rev: liveInfo.rev } : {}),
      edgeDataPlane: structuredClone(existing.edgeDataPlane),
    };
    setBoundedMap(
      edgeReadCache,
      cacheKey,
      {
        info: updatedInfo,
        edgeDataPlane: structuredClone(existing.edgeDataPlane),
        cachedAt: existing.cachedAt,
      },
      EDGE_READ_CACHE_MAX,
    );
  }

  private async _lookupCachedEdgeRead(
    id: string,
    key: string,
  ): Promise<{ hint: EdgeReadHint; keyFp: string; cacheKey: string } | null> {
    const now = Date.now();
    const keyFp = await this._keyFingerprint(key);
    const cacheKey = `${keyFp}\n${this.baseUrl}\n${id}`;
    const entry = edgeReadCache.get(cacheKey);
    if (!entry) return null;
    if (now - entry.cachedAt > EDGE_READ_CACHE_MAX_AGE_MS) {
      edgeReadCache.delete(cacheKey);
      return null;
    }
    const expMs = Date.parse(entry.edgeDataPlane.expiresAt);
    if (!Number.isFinite(expMs) || expMs - now < EDGE_READ_MIN_REMAINING_MS) {
      edgeReadCache.delete(cacheKey);
      return null;
    }
    const origin = edgeOriginOf(entry.edgeDataPlane.url);
    if (!origin) {
      edgeReadCache.delete(cacheKey);
      return null;
    }
    for (const cooldownKey of [`${keyFp}\n${origin}`, `${keyFp}\n${origin}\n${id}`]) {
      const until = edgeReadDisabledUntil.get(cooldownKey);
      if (until !== undefined) {
        if (now < until) return null;
        edgeReadDisabledUntil.delete(cooldownKey);
      }
    }
    // Bump LRU position on hit and return defensive clones so caller mutations cannot corrupt the cache.
    edgeReadCache.delete(cacheKey);
    edgeReadCache.set(cacheKey, entry);
    return {
      hint: {
        info: structuredClone(entry.info),
        edgeDataPlane: structuredClone(entry.edgeDataPlane),
      },
      keyFp,
      cacheKey,
    };
  }

  /** @internal */
  _maskInfo(info: SandboxInfo, masker?: SecretMasker): SandboxInfo {
    if (info.dataPlane?.token) {
      this.registerSandboxToken(info.id, info.dataPlane.token);
      masker?.addCredential(info.dataPlane.token);
    }
    if (info.edgeDataPlane?.token) {
      this._registerEdgeToken(info.id, info.edgeDataPlane.token);
      masker?.addCredential(info.edgeDataPlane.token);
    }
    const maskField = (s: string | undefined): string | undefined => {
      if (s === undefined) return undefined;
      const a = masker && !masker.empty ? masker.mask(s) : s;
      return this._maskErrorText(a);
    };
    const error = maskField(info.error);
    const stateReason = maskField(info.stateReason);
    const startHookOutput = maskField(info.startHookOutput);
    if (error === info.error && stateReason === info.stateReason && startHookOutput === info.startHookOutput)
      return info;
    return {
      ...info,
      ...(error !== undefined ? { error } : {}),
      ...(stateReason !== undefined ? { stateReason } : {}),
      ...(startHookOutput !== undefined ? { startHookOutput } : {}),
    };
  }

  /** One HTTP call with retries. `url` is absolute or a path on the controller. */
  async request(
    url: string,
    opts: RequestOptions = {},
    token = this.apiKey,
    fetchImpl: typeof fetch = this.fetchImpl,
  ): Promise<Response> {
    const full = url.startsWith("http") ? url : `${this.baseUrl}${url}`;
    const headers: Record<string, string> = { authorization: `Bearer ${token}`, ...opts.headers };
    let body: BodyInit | undefined;
    const b = opts.body;
    if (b instanceof Uint8Array || typeof b === "string" || b instanceof ReadableStream) body = b as BodyInit;
    else if (b !== undefined) {
      body = JSON.stringify(b);
      headers["content-type"] = "application/json";
    }
    const retries = opts.retries ?? (opts.idempotent || body === undefined ? this.retries : 0);
    let lastErr: unknown;
    // A planned stop of the sandbox's host (503 host_stopping) is waited out apart from the retries: until stopUntil,
    // HOST_STOP_WAIT_MS after the first such answer, and only for a call that may be sent again.
    let stopUntil = 0;
    let stopTries = 0;
    let stopFields: ErrorFields | null = null;
    // A controller restart (session_reset, agent_disconnected) is waited out for a call that may be sent again, until
    // resetUntil (REATTACH_BUDGET_MS after the first such answer), apart from the retries.
    let resetUntil = 0;
    let resetTries = 0;
    let sleptRetryAfter = false;
    let retryImmediately = false;
    const isStaleSocketError = (err: unknown): boolean => {
      const check = (e: unknown): boolean => {
        if (!e || typeof e !== "object") return false;
        const code = (e as { code?: unknown }).code;
        if (
          code === "ECONNRESET" ||
          code === "EPIPE" ||
          code === "UND_ERR_SOCKET" ||
          code === "ERR_SOCKET_CLOSED" ||
          code === "ECONNABORTED"
        ) {
          return true;
        }
        const msg =
          typeof (e as { message?: unknown }).message === "string" ? (e as { message: string }).message : "";
        return /socket hang up|other side closed|ECONNRESET|EPIPE/i.test(msg);
      };
      return check(err) || check((err as { cause?: unknown } | null)?.cause);
    };
    const effectiveFetch =
      opts.raw && !opts.keepAlive && fetchImpl === this.fetchImpl ? this.rawFetchImpl : fetchImpl;
    const tracksController = this.isControllerUrl(full);
    if (tracksController && this.warmInFlight) {
      await waitSettledWithSignal(this.warmInFlight.promise, opts.signal);
    }
    const hasIdemKey = Object.keys(headers).some((k) => k.toLowerCase() === "idempotency-key");
    const hasExplicitAttempt = Object.keys(headers).some((k) => k.toLowerCase() === "idempotency-attempt");
    let wireAttempt = 0;
    for (let attempt = 0; attempt <= retries; attempt++) {
      wireAttempt++;
      if (attempt > 0 && !sleptRetryAfter && !retryImmediately)
        await pauseOrAbort(
          opts.signal,
          (e) => this._maskThrown(e),
          Math.min(8000, 250 * 2 ** attempt) * (0.5 + Math.random()),
        );
      sleptRetryAfter = false;
      retryImmediately = false;
      const attemptHeaders =
        hasIdemKey && !hasExplicitAttempt && wireAttempt >= 2
          ? { ...headers, "Idempotency-Attempt": String(wireAttempt) }
          : headers;
      let res: Response;
      // Never sent once its caller gave up (an abort, a run's deadline), whatever wait came before.
      if (opts.signal?.aborted) throw this._maskThrown(opts.signal.reason);
      try {
        res = await effectiveFetch(full, {
          method: opts.method ?? (body === undefined ? "GET" : "POST"),
          headers: attemptHeaders,
          body,
          signal: opts.signal,
          ...(body instanceof ReadableStream ? { duplex: "half" } : {}),
        } as RequestInit);
      } catch (err) {
        lastErr = err;
        if (opts.signal?.aborted) throw this._maskThrown(err);
        // A host whose daemon is between its stop and its restart refuses connections: still the same stop.
        if (stopUntil) {
          if (Date.now() >= stopUntil) throw this._maskThrown(hostStopError(stopFields, HOST_STOP_WAIT_MS));
          await pauseOrAbort(opts.signal, (e) => this._maskThrown(e), stopWait(null, stopTries++, stopUntil));
          attempt--;
        } else if (attempt === 0 && retries > 0 && isStaleSocketError(err)) {
          // Stale pooled keep-alive socket dropped by peer/NAT: reconnect immediately without 250-750 ms backoff.
          retryImmediately = true;
        }
        continue;
      }
      if (tracksController) this.lastControllerActivityAt = Date.now();
      // A controller refusal on a sandbox path (revoked key, deleted/gone sandbox) invalidates cached edge-read hints.
      if (EDGE_READ_DROP_STATUSES.has(res.status) && tracksController) {
        try {
          const sid = EDGE_READ_SANDBOX_PATH.exec(new URL(full).pathname)?.[1];
          if (sid) forgetEdgeRead(this.baseUrl, sid);
        } catch {
          // Malformed URL; ignore.
        }
      }
      // A raw request that is never repeated (ports.fetch) hands back every response untouched, body unread: a 503
      // from the sandbox's own server is the caller's to read, never mistaken for BlinkVM's own error.
      // A sandbox's call refused or gone: its held preview URLs may be too (a revoked session, a deleted sandbox).
      if (PREVIEW_DROP_STATUSES.has(res.status) && full.startsWith(this.baseUrl)) {
        const sid = PREVIEW_SANDBOX_PATH.exec(new URL(full).pathname)?.[1];
        if (sid) forgetPreviewUrls(this.baseUrl, sid);
      }
      if (res.ok || (opts.raw && (retries === 0 || ![429, 502, 503, 504].includes(res.status)))) return res;
      // Read as bytes: a raw response handed back below keeps its body exactly (it may not be text).
      const bytes = new Uint8Array(await res.arrayBuffer());
      const text = new TextDecoder().decode(bytes);
      const e = parseError(text);
      if (res.status === 503 && e?.code === "host_stopping") {
        if (retries === 0) throw this._maskThrown(hostStopError(e));
        stopFields = e;
        stopUntil ||= Date.now() + HOST_STOP_WAIT_MS;
        if (Date.now() >= stopUntil) throw this._maskThrown(hostStopError(e, HOST_STOP_WAIT_MS));
        await pauseOrAbort(opts.signal, (e) => this._maskThrown(e), stopWait(res, stopTries++, stopUntil));
        attempt--;
        continue;
      }
      if ((res.status === 502 || res.status === 503) && retries > 0 && RESET_CODES.has(e?.code ?? "")) {
        resetUntil ||= Date.now() + this.reattachBudgetMs;
        if (Date.now() < resetUntil) {
          await pauseOrAbort(
            opts.signal,
            (e) => this._maskThrown(e),
            Math.min(reattachWait(resetTries++), resetUntil - Date.now()),
          );
          attempt--;
          lastErr = new SandboxError(
            res.status,
            e?.code ?? "error",
            this._maskErrorText(e?.message ?? text),
            {
              retryable: true,
            },
          );
          continue;
        }
      }
      const retryStatus =
        [429, 502, 503, 504].includes(res.status) ||
        (res.status === 409 && e?.code === "idempotency_in_progress");
      if (retryStatus && attempt < retries) {
        // The controller says resending cannot help (an upload that timed out, a refused size, failFast miss): never resent.
        // Likewise, 503 policy_unavailable from odr-edge must hand back immediately so dp() falls back to the controller.
        const headerRetryable = parseRetryableHeader(res.headers);
        if (
          e?.retryable === false ||
          headerRetryable === false ||
          e?.code === "no_warm_capacity" ||
          e?.code === "policy_unavailable"
        ) {
          if (opts.raw)
            return new Response(bytes, {
              status: res.status,
              statusText: res.statusText,
              headers: res.headers,
            });
          throw makeApiError(res.status, e, "error", text, (s) => this._maskErrorText(s), res.headers);
        }
        const ra = parseRetryAfterHeader(res.headers);
        if (ra !== undefined && ra > 0) {
          await pauseOrAbort(opts.signal, (e) => this._maskThrown(e), Math.min(ra, 30) * 1000);
          sleptRetryAfter = true;
        }
        lastErr = makeApiError(res.status, e, "retry", text, (s) => this._maskErrorText(s), res.headers);
        continue;
      }
      if (opts.raw)
        return new Response(bytes, { status: res.status, statusText: res.statusText, headers: res.headers });
      throw makeApiError(res.status, e, "error", text, (s) => this._maskErrorText(s), res.headers);
    }
    throw this._maskThrown(
      lastErr instanceof Error ? lastErr : new Error(this._maskErrorText(String(lastErr))),
    );
  }

  async json<T>(url: string, opts: RequestOptions = {}, token?: string): Promise<T> {
    const res = await this.request(url, opts, token);
    if (res.status === 204) return undefined as T;
    try {
      return (await res.json()) as T;
    } catch (err) {
      throw this._maskThrown(err);
    }
  }

  /**
   * Creates a sandbox and (by default) waits until it runs. A template sandbox with no other options is created on a
   * host directly when one answers (`sandbox.path === "host"`); everything else goes through the relay.
   */
  async create(opts: CreateOptions = {}): Promise<Sandbox> {
    const { signal, requestTimeoutMs, ...rest } = opts;
    return bounded({ signal, timeoutMs: requestTimeoutMs }, this.requestTimeoutMs, (sig) =>
      this.createNow(rest, sig),
    );
  }

  private async createNow(
    opts: Omit<CreateOptions, "signal" | "requestTimeoutMs">,
    signal?: AbortSignal,
  ): Promise<Sandbox> {
    const { idempotencyKey: explicitKey, ...bodyOpts } = opts;
    const idempotencyKey = explicitKey ?? crypto.randomUUID();
    const masker = bodyOpts.secrets ? new SecretMasker() : undefined;
    if (masker && bodyOpts.secrets) {
      masker.addRecord(bodyOpts.secrets);
    }
    const maskCreateErr = <T>(err: T): T => this._maskThrown(masker ? masker.maskThrown(err) : err);
    const template = hostTemplate(bodyOpts);
    if (template && this.direct !== "never") {
      const s = this.probePending ? this.liveHostSession() : await this._hostSession();
      // A call aborted while the host session was found sends no create.
      signal?.throwIfAborted();
      if (s) {
        try {
          return await this.createOnHost(
            s,
            template,
            bodyOpts.ttlSeconds,
            bodyOpts.arch,
            idempotencyKey,
            bodyOpts.checkpointSeconds,
            bodyOpts.autoRecover,
            signal,
          );
        } catch (err) {
          const status = err instanceof SandboxError ? err.status : 0;
          if (this.direct === "always" || [400, 401, 403].includes(status)) throw maskCreateErr(err);
          signal?.throwIfAborted();
          // A host that is full (503), gone or unknown to this template: the relay serves it.
        }
      } else if (this.direct === "always")
        throw new SandboxError(503, "host_unavailable", "no host answered for a direct create");
    }
    // The controller places it: on a host through its link when the deployment carries this team's calls there,
    // else on the relay, whose arch picks a size of that architecture.
    const secretValues = extractSecretRuleValues(bodyOpts.secretRules);
    try {
      const key = this.apiKey;
      const rawInfo = await this.json<SandboxInfo>(
        "/v1/sandboxes",
        {
          body: bodyOpts as Record<string, unknown>,
          headers: { "Idempotency-Key": idempotencyKey },
          idempotent: true,
          ...(bodyOpts.failFast || bodyOpts.requireReady ? { retries: 0 } : {}),
          ...(signal ? { signal } : {}),
        },
        key,
      );
      const info = this._maskInfo(rawInfo, masker);
      if (masker && !masker.empty) this.#sandboxSecrets.set(info.id, masker);
      await this._rememberEdgeRead(info, key);
      if (this.carried) this.probeLater();
      return new Sandbox(this, info, undefined, masker);
    } catch (err) {
      rethrowRedacted(maskCreateErr(err), secretValues);
    }
  }

  /** The direct host session when it is live, without waiting on a grant or a probe. */
  private liveHostSession(): HostSession | null {
    const s = this.hostSession;
    return s && s.expiresAt - 15_000 > Date.now() ? s : null;
  }

  /**
   * After a create the controller carried: probes the hosts again in the background with the full budget, so a host
   * that was slow to connect the first time takes this client's next create. The carried sandbox keeps its path.
   */
  private probeLater(): void {
    if (
      this.closed ||
      this.probePending ||
      this.hostPending ||
      this.liveHostSession() ||
      Date.now() < this.hostOffUntil
    )
      return;
    const p = this.openHostSession(true)
      .catch(() => null)
      .finally(() => {
        if (this.probePending === p) this.probePending = undefined;
      });
    this.probePending = p;
  }

  /** @internal Settles the background probe after a carried create, if one runs (for tests). */
  async _probeSettled(): Promise<void> {
    await this.probePending;
  }

  private async createOnHost(
    s: HostSession,
    template: string,
    ttlSeconds?: number,
    arch?: string,
    idempotencyKey?: string,
    checkpointSeconds?: number,
    autoRecover?: boolean,
    signal?: AbortSignal,
  ): Promise<Sandbox> {
    // A host that lists its templates serves only those; the default template must be listed, so a plain create()
    // never lands on an older host whose sizes are runner images.
    const host = s.hosts.find(
      (h) =>
        (h.templates ? h.templates.includes(template) : template !== DEFAULT_TEMPLATE) &&
        (!arch || h.arch === arch),
    );
    if (!host)
      throw new SandboxError(404, "no_host_template", `no reachable host creates from template ${template}`);
    const t0 = Date.now();
    const createBody: Record<string, unknown> = {
      template,
      ttlSeconds: ttlSeconds || DEFAULT_TTL_SECONDS,
    };
    if (checkpointSeconds !== undefined) createBody.checkpointSeconds = checkpointSeconds;
    if (autoRecover !== undefined) createBody.autoRecover = autoRecover;
    const r = await this._host<{
      id: string;
      readyMs: number;
      serverMs: number;
      expiresAt?: string;
      checkpointSeconds?: number;
      autoRecover?: boolean;
      lastCheckpointAt?: string;
      checkpointRevision?: number;
      state?: string;
    }>(s, host.url, "/v1/sandboxes", {
      method: "POST",
      // The host ends the sandbox when its lifetime is over, as the relay does (default an hour).
      body: createBody,
      ...(idempotencyKey ? { headers: { "Idempotency-Key": idempotencyKey } } : {}),
      ...(signal ? { signal } : {}),
    });
    const now = new Date().toISOString();
    const info: SandboxInfo = {
      id: r.id,
      status: "running",
      size: "",
      image: `template:${template}`,
      labels: {},
      metadata: {},
      network: { mode: "open" },
      createdAt: now,
      readyAt: now,
      expiresAt: r.expiresAt ?? "",
      envNames: [],
      dataPlane: null,
      memorySnapshots: true,
      usage: { seconds: 0, costUsd: 0 },
      timings: { readyMs: r.readyMs, serverMs: r.serverMs, clientMs: Date.now() - t0 },
      ...(r.checkpointSeconds !== undefined ? { checkpointSeconds: r.checkpointSeconds } : {}),
      ...(r.autoRecover !== undefined ? { autoRecover: r.autoRecover } : {}),
      ...(r.lastCheckpointAt !== undefined ? { lastCheckpointAt: r.lastCheckpointAt } : {}),
      ...(r.checkpointRevision !== undefined ? { checkpointRevision: r.checkpointRevision } : {}),
      ...(r.state !== undefined ? { state: r.state } : {}),
    };
    return new Sandbox(this, info, host.url);
  }

  /**
   * @internal The host session: fetched on first use, renewed in the background before it expires, and null when
   * this deployment has no hosts for direct access or none answers (then the relay serves everything).
   */
  async _hostSession(): Promise<HostSession | null> {
    if (this.closed || this.direct === "never") return null;
    const now = Date.now();
    if (this.hostSession && this.hostSession.expiresAt - 15_000 > now) return this.hostSession;
    if (now < this.hostOffUntil) return null;
    if (!this.hostPending) {
      const p = this.openHostSession().finally(() => {
        if (this.hostPending === p) this.hostPending = undefined;
      });
      this.hostPending = p;
    }
    return this.hostPending;
  }

  private async openHostSession(background = false): Promise<HostSession | null> {
    if (this.closed) return null;
    const gen = this.hostSessionGen;
    const prevSession = this.hostSession?.session ?? this.hostSessionId;
    const known = new Set(this.hostSession?.hosts.map((h) => h.url) ?? []);
    let g: Grant;
    const kept = this.carriedGrant;
    this.carriedGrant = undefined;
    try {
      // A renewal names the same session: a host serves a sandbox only to the session that created it.
      g =
        kept && Date.parse(kept.renewAfter) > Date.now()
          ? kept
          : await this.json<Grant>("/v1/sessions", {
              body: prevSession ? { session: prevSession } : {},
            });
    } catch (err) {
      if (this.closed || this.hostSessionGen !== gen) return null;
      if (
        this.direct === "always" ||
        (err instanceof SandboxError && (err.code === "token_expired" || err.code === "token_revoked"))
      )
        throw err;
      const status = err instanceof SandboxError ? err.status : 0;
      // 501 (a relay-only deployment) and 404 (a controller without the route) hold for this client's life; a client
      // made after the deployment turns hosts on asks again. Other errors wait a minute.
      this.hostOffUntil = status === 501 || status === 404 ? Infinity : Date.now() + 60_000;
      await this.keepAliveFetch?.waitSocketFree?.().catch(() => {});
      return null;
    }
    if (this.closed || this.hostSessionGen !== gen) return null;
    let f: PinnedFetch = this.fetchImpl;
    let listed = g.cells.flatMap((c) => c.hosts);
    // The token goes only to https hosts, through a fetch that pins the grant's CA. A grant without a CA, an http
    // host or a runtime that cannot pin gets nothing sent to a host, and the relay serves every call. Reuse the
    // pinned fetch across token renewals while the CA is unchanged so warm keep-alive TLS sockets are not discarded.
    const reusePinned = Boolean(g.ca && this.hostSession?.ca === g.ca);
    const pinned: PinnedFetch | undefined = g.ca
      ? reusePinned
        ? this.hostSession?.fetch
        : await this._pinFetch(g.ca).catch(() => undefined)
      : undefined;
    const ownedPinned = !reusePinned ? pinned : undefined;
    if (this.closed || this.hostSessionGen !== gen) {
      ownedPinned?.destroy?.();
      return null;
    }
    listed = pinned ? listed.filter((h) => h.url.startsWith("https://")) : [];
    if (pinned) f = pinned;
    // A renewal keeps the hosts already found reachable; otherwise every host is probed at once for 300 ms (a linked
    // host's connect for LINK_CONNECT_MS), and the ones that accept the token are kept in the grant's order.
    let hosts = listed.filter((h) => known.has(h.url));
    // Issue 483: a host the controller also carries to gets LINK_CONNECT_MS to connect, not the whole 300 ms: a client
    // outside the network then stops waiting on a private address it can never reach, and a failed probe means a
    // carried create instead of the relay. Inside the network the connect takes about a millisecond, so the first
    // create still goes direct. "always" asks for the direct path, so it keeps the full budget.
    if (this.direct === "auto") this.carried = listed.length > 0 && listed.every((h) => h.link);
    if (hosts.length === 0) {
      const ok = await Promise.all(
        listed.map((h) =>
          // The session's own list: answered only to a valid token, and it shows nothing of other teams.
          f(`${h.url}/v1/sandboxes`, {
            method: "GET",
            headers: { authorization: `Bearer ${g.token}` },
            signal: AbortSignal.timeout(HOST_PROBE_MS),
            ...(h.link && !background && this.direct === "auto" ? { connectTimeoutMs: LINK_CONNECT_MS } : {}),
          } as ProbeInit)
            .then((r) => r.ok)
            .catch(() => false),
        ),
      );
      hosts = listed.filter((_, i) => ok[i]);
    }
    if (this.closed || this.hostSessionGen !== gen) {
      ownedPinned?.destroy?.();
      return null;
    }
    const url = hosts[0]?.url;
    if (!url || !g.ca) {
      ownedPinned?.destroy?.();
      (this.hostSession?.fetch as PinnedFetch | undefined)?.drainIdle?.();
      if (listed.length === 0) {
        await this.keepAliveFetch?.waitSocketFree?.().catch(() => {});
      }
      // No host connected in time on a grant the controller carries: this create goes to the controller, and a
      // background probe with the full budget follows it (probeLater), on this same grant.
      if (this.carried && !background) {
        this.carriedGrant = g;
        return null;
      }
      this.hostOffUntil = Date.now() + 60_000;
      return null;
    }
    const prevHostToken = this.#activeHostToken;
    this.#activeHostToken = g.token;
    this.#errorMasker.addCredential(g.token);
    if (prevHostToken && prevHostToken !== g.token) {
      this.pruneCredentialIfUnused(prevHostToken);
    }
    const prev = this.hostSession;
    const nextHosts = hosts.map((h) => ({
      url: h.url,
      ...(h.id ? { id: h.id } : {}),
      ...(h.templates ? { templates: h.templates } : {}),
      ...(h.arch ? { arch: h.arch } : {}),
    }));
    this.hostSessionId = g.session;
    this.hostSession = {
      session: g.session,
      token: g.token,
      expiresAt: Date.parse(g.expiresAt),
      ca: g.ca,
      url,
      hosts: nextHosts,
      fetch: f,
    };
    if (prev) {
      if (prev.fetch !== f) {
        const prevFetch = prev.fetch as PinnedFetch;
        if (prevFetch.retire) {
          this.retiredFetches.add(prevFetch);
          prevFetch.retire(() => {
            this.retiredFetches.delete(prevFetch);
          });
        } else {
          prevFetch.drainIdle?.();
        }
      } else {
        const nextUrls = new Set(nextHosts.map((h) => h.url));
        const departed = new Set(prev.hosts.map((h) => h.url).filter((u) => !nextUrls.has(u)));
        if (departed.size > 0) (f as PinnedFetch).drainIdle?.(departed);
      }
    }
    clearTimeout(this.renewTimer);
    this.renewTimer = setTimeout(
      () => {
        if (this.closed || this.hostSessionGen !== gen || this.hostPending) return;
        const p = this.openHostSession()
          .catch(() => null)
          .finally(() => {
            if (this.hostPending === p) this.hostPending = undefined;
          });
        this.hostPending = p;
      },
      Math.max(1000, Date.parse(g.renewAfter) - Date.now()),
    );
    (this.renewTimer as { unref?: () => void }).unref?.();
    return this.hostSession;
  }

  /**
   * @internal One call to a host's API with the session's token; a 401 renews the token once and retries. An
   * idempotent call waits out a planned stop of the host's daemon (503 host_stopping) for up to HOST_STOP_WAIT_MS.
   */
  async _host<T>(
    s: HostSession,
    base: string,
    path: string,
    init: {
      method?: string;
      body?: Record<string, unknown>;
      headers?: Record<string, string>;
      signal?: AbortSignal;
      idempotent?: boolean;
    } = {},
    renewed = false,
  ): Promise<T> {
    let stopUntil = 0;
    let stopTries = 0;
    let stopFields: ErrorFields | null = null;
    for (;;) {
      // An aborted call sends nothing more (a retry, or a resend after a renewed session).
      init.signal?.throwIfAborted();
      let res: Response;
      try {
        res = await s.fetch(`${base}${path}`, {
          method: init.method ?? "GET",
          headers: {
            ...init.headers,
            authorization: `Bearer ${s.token}`,
            ...(init.body ? { "content-type": "application/json" } : {}),
          },
          ...(init.body ? { body: JSON.stringify(init.body) } : {}),
          ...(init.signal ? { signal: init.signal } : {}),
        });
      } catch (err) {
        // A daemon between its stop and its restart refuses connections: still the same stop.
        if (!stopUntil || init.signal?.aborted)
          throw new SandboxError(502, "host_unreachable", this._maskErrorText(String(err)));
        if (Date.now() >= stopUntil) throw this._maskThrown(hostStopError(stopFields, HOST_STOP_WAIT_MS));
        await sleep(stopWait(null, stopTries++, stopUntil));
        continue;
      }
      if (res.status === 204) return undefined as T;
      const text = await res.text();
      if (res.ok) {
        try {
          return JSON.parse(text) as T;
        } catch (err) {
          throw this._maskThrown(err);
        }
      }
      const e = parseError(text);
      if (res.status === 401 && !renewed && e?.code !== "token_revoked") {
        if (this.hostSession === s) this.hostSession = { ...s, expiresAt: 0 };
        const fresh = await this._hostSession();
        init.signal?.throwIfAborted();
        if (fresh) return this._host<T>(fresh, base, path, init, true);
      }
      if (res.status === 503 && e?.code === "host_stopping") {
        if (!init.idempotent || this.retries === 0) throw this._maskThrown(hostStopError(e));
        stopFields = e;
        stopUntil ||= Date.now() + HOST_STOP_WAIT_MS;
        if (Date.now() >= stopUntil) throw this._maskThrown(hostStopError(e, HOST_STOP_WAIT_MS));
        await sleep(stopWait(res, stopTries++, stopUntil));
        continue;
      }
      // A host names its refusal before a colon (host_full: ...); an older host's 503 is a full host.
      const fallback =
        { 401: "unauthorized", 403: "forbidden", 404: "not_found", 409: "conflict", 503: "host_full" }[
          res.status
        ] ?? "host_error";
      throw makeApiError(res.status, e, fallback, text, (s) => this._maskErrorText(s), res.headers);
    }
  }

  /** @internal Resolves the direct URL for `hostId`, renewing and re-probing the host grant if not cached. */
  async _resolveHostUrl(hostId: string): Promise<string | undefined> {
    const cached = this.hostSession?.hosts.find((h) => h.id === hostId)?.url;
    if (cached) return cached;
    if (this.hostSession) {
      this.hostSession = { ...this.hostSession, expiresAt: 0, hosts: [] };
    }
    const fresh = await this._hostSession();
    return fresh?.hosts.find((h) => h.id === hostId)?.url;
  }

  /** @internal Drops the current host token (if it still matches `staleToken`, when given) and fetches a new one. */
  async _renewHostSession(staleToken?: string): Promise<void> {
    if (this.hostSession && (staleToken === undefined || this.hostSession.token === staleToken)) {
      this.hostSession = { ...this.hostSession, expiresAt: 0 };
    }
    await this._hostSession();
  }

  /**
   * @internal Replaces the bearer token used by this client and invalidates any cached or in-flight host grant so
   * subsequent calls re-authenticate with the new token while preserving the prior host session ID (`ses_...`) so
   * existing direct-host sandboxes stay reachable across child-token rotation.
   */
  _setApiKey(token: string): void {
    if (typeof token !== "string" || token.trim().length === 0) {
      throw new Error("apiKey must be a non-empty string");
    }
    const prevKey = this.apiKey;
    this.apiKey = token;
    this.#errorMasker.addCredential(token);
    if (prevKey && prevKey !== token) this.pruneCredentialIfUnused(prevKey);
    this.hostSessionGen++;
    const prev = this.hostSession;
    if (prev) this.hostSessionId = prev.session;
    clearTimeout(this.renewTimer);
    this.renewTimer = undefined;
    this.hostSession = undefined;
    this.hostPending = undefined;
    this.probePending = undefined;
    this.carriedGrant = undefined;
    this.hostOffUntil = 0;
    if (prev) {
      const prevFetch = prev.fetch as PinnedFetch;
      if (prevFetch.retire) {
        this.retiredFetches.add(prevFetch);
        prevFetch.retire(() => {
          this.retiredFetches.delete(prevFetch);
        });
      } else {
        prevFetch.drainIdle?.();
      }
    }
  }

  /**
   * @internal Stops keep-warm pings for good and nothing else: calls in flight, host sessions and pooled sockets carry
   * on, so whoever still holds this client keeps working. For a client whose API key was rotated away.
   */
  stopKeepWarm(): void {
    this.keepWarmIntervalMs = undefined;
    clearTimeout(this.keepWarmTimer);
    this.keepWarmTimer = undefined;
    this.keepWarmAbort?.abort();
    this.keepWarmAbort = undefined;
  }

  /** Stops renewing the host session, stops keep-warm pings, and closes any keep-alive sockets. */
  close(): void {
    this.closed = true;
    this.hostSessionGen++;
    clearTimeout(this.renewTimer);
    this.renewTimer = undefined;
    clearTimeout(this.keepWarmTimer);
    this.keepWarmTimer = undefined;
    this.keepWarmAbort?.abort();
    this.keepWarmAbort = undefined;
    this.keepAliveFetch?.destroy();
    const s = this.hostSession;
    this.hostSession = undefined;
    this.hostPending = undefined;
    this.probePending = undefined;
    this.carriedGrant = undefined;
    (s?.fetch as PinnedFetch | undefined)?.destroy?.();
    for (const f of this.retiredFetches) f.destroy?.();
    this.retiredFetches.clear();
  }

  /**
   * Ends this client's host session now: every host refuses its tokens from the next message, and sandboxes it
   * created on hosts can no longer be reached. The next create starts a new session.
   */
  async endSession(): Promise<void> {
    const session = this.hostSession?.session ?? this.hostSessionId;
    this.hostSessionGen++;
    clearTimeout(this.renewTimer);
    this.renewTimer = undefined;
    const s = this.hostSession;
    this.hostSession = undefined;
    this.hostSessionId = undefined;
    this.hostPending = undefined;
    this.probePending = undefined;
    this.carriedGrant = undefined;
    (s?.fetch as PinnedFetch | undefined)?.destroy?.();
    for (const f of this.retiredFetches) f.destroy?.();
    this.retiredFetches.clear();
    try {
      if (!session) return;
      await this.json(`/v1/sessions/${session}`, { method: "DELETE", idempotent: true });
    } finally {
      const active = this.#activeHostToken;
      if (active && (!s || active === s.token)) {
        this.#activeHostToken = undefined;
        this.pruneCredentialIfUnused(active);
      }
    }
  }

  /**
   * Runs one command in a fresh sandbox: creates it, copies `push` in, streams the command, then deletes the
   * sandbox (pauses it with `warm`; keeps it for `keepOnFail` seconds when the command fails). Never throws for a
   * non-zero exit; check `exitCode`.
   */
  async run(cmd: string | string[], opts: RunOptions = {}): Promise<RunResult> {
    const t0 = Date.now();
    const to = opts.to ?? WORKDIR;
    const ttlSeconds = opts.timeoutMs ? Math.ceil(opts.timeoutMs / 1000) + 600 : undefined;
    const key = opts.warm ? await runKey(opts.push) : undefined;
    const runMasker = opts.secrets ? new SecretMasker() : undefined;
    if (runMasker && opts.secrets) runMasker.addRecord(opts.secrets);
    let sb: Sandbox | undefined;
    try {
      sb = key ? await this.resumeWarm(key, ttlSeconds) : undefined;
      if (sb && opts.secrets) sb._addSecrets(opts.secrets);
      sb ??= await this.create({
        ...(opts.size ? { size: opts.size } : {}),
        ...(opts.image ? { image: opts.image } : {}),
        ...(opts.template ? { template: opts.template } : {}),
        ...(opts.snapshot ? { snapshot: opts.snapshot } : {}),
        ...(opts.env ? { env: opts.env } : {}),
        ...(opts.secrets ? { secrets: opts.secrets } : {}),
        ...(opts.labels || key ? { labels: { ...opts.labels, ...(key ? { run: key } : {}) } } : {}),
        ...(ttlSeconds ? { ttlSeconds } : {}),
      });
    } catch (err) {
      throw this._maskThrown(runMasker ? runMasker.maskThrown(err) : err);
    }
    const startMs = Date.now() - t0;
    let syncMs = 0;
    let runMs = 0;
    let res: ExecResult | undefined;
    let failure: { err: unknown } | undefined;
    try {
      if (opts.push) {
        const t = Date.now();
        await sb.push(opts.push, { to });
        syncMs = Date.now() - t;
      }
      const t = Date.now();
      res = await sb.exec(cmd, {
        ...(opts.push ? { cwd: to } : {}),
        ...(opts.timeoutMs ? { timeoutMs: opts.timeoutMs } : {}),
        onStdout: opts.onStdout ?? (() => {}),
        ...(opts.onStderr ? { onStderr: opts.onStderr } : {}),
        ...(opts.signal ? { signal: opts.signal } : {}),
      });
      runMs = Date.now() - t;
    } catch (err) {
      failure = { err };
    }
    let outcome: RunResult["outcome"] = "deleted";
    try {
      if (opts.keepOnFail && (failure || res?.exitCode !== 0)) {
        await sb.setTimeout(opts.keepOnFail);
        outcome = "kept";
      } else if (opts.warm) {
        await sb.pause();
        outcome = "paused";
      } else await sb.delete();
    } catch (err) {
      if (!failure) throw this._maskThrown(sb._maskThrown(runMasker ? runMasker.maskThrown(err) : err));
    }
    if (failure || !res) {
      throw this._maskThrown(sb._maskThrown(runMasker ? runMasker.maskThrown(failure?.err) : failure?.err));
    }
    const r = {
      exitCode: res.exitCode,
      stdout: res.stdout,
      stderr: res.stderr,
      sandboxId: sb.id,
      size: sb.info.size,
      outcome,
      timings: { startMs, syncMs, runMs, totalMs: Date.now() - t0 },
      usage: { seconds: sb.info.usage?.seconds ?? 0, costUsd: sb.info.usage?.costUsd ?? 0 },
    };
    return { ...r, summary: sb._mask(runSummary(r)) };
  }

  /** The newest paused sandbox labelled run=<key>, resumed; undefined when there is none or it will not resume. */
  private async resumeWarm(key: string, ttlSeconds?: number): Promise<Sandbox | undefined> {
    const paused = await this.list({ labels: { run: key }, status: "paused" });
    const newest = paused.sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)))[0];
    if (!newest) return undefined;
    try {
      const sb = new Sandbox(this, newest as SandboxInfo, undefined, this.#sandboxSecrets.get(newest.id));
      await sb.resume(ttlSeconds ? { ttlSeconds } : {});
      return sb.status === "running" ? sb : undefined;
    } catch {
      return undefined;
    }
  }

  /** Named snapshots: save one with sb.snapshot(name), start from it with create({ snapshot: name }). */
  readonly snapshots = {
    list: async (): Promise<SnapshotInfo[]> =>
      (await this.json<{ snapshots: SnapshotInfo[] }>("/v1/snapshots", { idempotent: true })).snapshots,
    get: (name: string) =>
      this.json<SnapshotInfo>(`/v1/snapshots/${encodeURIComponent(name)}`, { idempotent: true }),
    delete: async (name: string): Promise<void> => {
      await this.json(`/v1/snapshots/${encodeURIComponent(name)}`, { method: "DELETE", idempotent: true });
    },
  };

  /**
   * Attaches to a running or paused sandbox in one request (`POST /v1/sandboxes/{id}/connect`), resuming a paused
   * sandbox and optionally extending (never shortening) its remaining lifetime.
   */
  async connect(
    id: string,
    opts: { ttlSeconds?: number; wait?: boolean; timeoutSeconds?: number } & CallOptions = {},
  ): Promise<Sandbox> {
    const { signal: s, timeoutMs, ttlSeconds, wait, timeoutSeconds } = opts;
    const body: Record<string, unknown> = {
      ...(ttlSeconds !== undefined ? { ttlSeconds } : {}),
      ...(wait !== undefined ? { wait } : {}),
      ...(timeoutSeconds !== undefined ? { timeoutSeconds } : {}),
    };
    const masker = this.#sandboxSecrets.get(id);
    const key = this.apiKey;
    const rawInfo = await bounded({ signal: s, timeoutMs }, this.requestTimeoutMs, (signal) =>
      this.json<SandboxInfo>(
        `/v1/sandboxes/${id}/connect`,
        {
          method: "POST",
          body,
          idempotent: true,
          ...(signal ? { signal } : {}),
        },
        key,
      ),
    );
    const masked = this._maskInfo(rawInfo, masker);
    await this._rememberEdgeRead(masked, key);
    return new Sandbox(this, masked, undefined, masker);
  }

  /**
   * @internal Fast regional-edge status check using a cached in-process `edgeDataPlane` grant for `Sandbox.connect()`.
   * Returns a live `Sandbox` only when the sandbox is confirmed `running` and (if `minRemainingTtlMs` is set) its live
   * `expiresAt` already covers `minRemainingTtlMs`; otherwise returns `null` so the caller falls through to `POST /connect`.
   */
  async _tryCachedEdgeRead(
    id: string,
    opts: CallOptions & { minRemainingTtlMs?: number; edgeRead?: EdgeReadHint } = {},
  ): Promise<Sandbox | null> {
    if (!this.edgeEnabled || opts.signal?.aborted) return null;
    const key = this.apiKey;
    const masker = this.#sandboxSecrets.get(id);
    let hint: EdgeReadHint;
    let meta: { implicit: boolean; keyFp: string; cacheKey: string } | undefined;
    if (opts.edgeRead) {
      hint = opts.edgeRead;
    } else {
      const found = await this._lookupCachedEdgeRead(id, key);
      if (!found) return null;
      hint = found.hint;
      meta = { implicit: true, keyFp: found.keyFp, cacheKey: found.cacheKey };
    }
    // Skip even the fast edge RTT when the caller wants a TTL extension that the cached deadline does not already cover.
    if (opts.minRemainingTtlMs !== undefined) {
      const cachedExp = Date.parse(hint.info.expiresAt);
      if (!Number.isFinite(cachedExp) || cachedExp - Date.now() < opts.minRemainingTtlMs) {
        return null;
      }
    }
    const edgeInfo = await this.tryEdgeRead(id, hint, opts, meta, key);
    if (!edgeInfo) return null;
    const masked = this._maskInfo(edgeInfo, masker);
    if (masked.status !== "running") {
      if (meta?.implicit) forgetEdgeRead(this.baseUrl, id);
      return null;
    }
    if (meta?.implicit) this._updateEdgeReadLive(meta.cacheKey, masked);
    if (opts.minRemainingTtlMs !== undefined) {
      const liveExp = Date.parse(masked.expiresAt);
      if (!Number.isFinite(liveExp) || liveExp - Date.now() < opts.minRemainingTtlMs) {
        return null;
      }
    }
    const sb = new Sandbox(this, masked, undefined, masker);
    if (meta?.implicit) sb._fromEdgeReadCache = true;
    return sb;
  }

  /**
   * Attaches to an existing sandbox. Always reads from the controller by default so non-live metadata (`labels`,
   * `metadata`, `usage`, `network`) is authoritative; pass `edgeRead: true` to use a fresh (<= 30 s) cached regional
   * `edgeDataPlane` grant or pass an explicit `EdgeReadHint`.
   */
  async get(
    id: string,
    opts: { waitSeconds?: number; edgeRead?: EdgeReadHint | boolean; fresh?: boolean } & CallOptions = {},
  ): Promise<Sandbox> {
    const masker = this.#sandboxSecrets.get(id);
    const key = this.apiKey;
    return bounded(opts, this.requestTimeoutMs, async (signal) => {
      const edgeOpts: CallOptions = {
        ...(signal ? { signal } : {}),
        ...(opts.timeoutMs !== undefined ? { timeoutMs: opts.timeoutMs } : {}),
      };
      if (
        opts.edgeRead &&
        !opts.fresh &&
        opts.waitSeconds === undefined &&
        this.edgeEnabled &&
        !signal?.aborted
      ) {
        if (opts.edgeRead !== true) {
          const edgeInfo = await this.tryEdgeRead(id, opts.edgeRead, edgeOpts, undefined, key);
          if (edgeInfo) {
            const masked = this._maskInfo(edgeInfo, masker);
            return new Sandbox(this, masked, undefined, masker);
          }
        } else {
          const found = await this._lookupCachedEdgeRead(id, key);
          if (found) {
            const edgeInfo = await this.tryEdgeRead(
              id,
              found.hint,
              edgeOpts,
              { implicit: true, keyFp: found.keyFp, cacheKey: found.cacheKey },
              key,
            );
            if (edgeInfo) {
              const masked = this._maskInfo(edgeInfo, masker);
              if (masked.status === "running") {
                this._updateEdgeReadLive(found.cacheKey, masked);
                const sb = new Sandbox(this, masked, undefined, masker);
                sb._fromEdgeReadCache = true;
                return sb;
              }
              forgetEdgeRead(this.baseUrl, id);
            }
          }
        }
      }
      signal?.throwIfAborted();
      const rawInfo = await this.json<SandboxInfo>(
        `/v1/sandboxes/${id}${qs({ wait: opts.waitSeconds })}`,
        {
          idempotent: true,
          ...(signal ? { signal } : {}),
        },
        key,
      );
      const masked = this._maskInfo(rawInfo, masker);
      await this._rememberEdgeRead(masked, key);
      return new Sandbox(this, masked, undefined, masker);
    });
  }

  private async tryEdgeRead(
    id: string,
    edgeRead: EdgeReadHint,
    opts: CallOptions,
    meta?: { implicit: boolean; keyFp: string; cacheKey: string },
    apiKey = this.apiKey,
  ): Promise<SandboxInfo | null> {
    const cached = edgeRead?.info;
    const grant = edgeRead?.edgeDataPlane;
    if (!cached || !grant || cached.id !== id) return null;
    const token = grant.token;
    if (!token || token === apiKey || token.startsWith("odr_")) return null;
    const expMs = Date.parse(grant.expiresAt);
    if (!Number.isFinite(expMs) || expMs - Date.now() < EDGE_READ_MIN_REMAINING_MS) return null;
    let baseUrl: URL;
    try {
      baseUrl = new URL(grant.url);
    } catch {
      return null;
    }
    if (baseUrl.protocol !== "https:" && baseUrl.protocol !== "http:") return null;
    const target = `${grant.url.replace(/\/+$/, "")}/v1/sandboxes/${encodeURIComponent(id)}`;
    const fetchImpl = this._edgeFetch(grant.url) ?? this.fetchImpl;
    const maxEdgeMs = meta?.implicit ? EDGE_READ_IMPLICIT_TIMEOUT_MS : EDGE_READ_TIMEOUT_MS;
    const capMs =
      opts.timeoutMs !== undefined && opts.timeoutMs > 0
        ? Math.min(opts.timeoutMs, maxEdgeMs)
        : this.requestTimeoutMs !== undefined && this.requestTimeoutMs > 0
          ? Math.min(this.requestTimeoutMs, maxEdgeMs)
          : maxEdgeMs;
    const ac = new AbortController();
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      ac.abort();
    }, capMs);
    unrefTimer(timer);
    const onOuterAbort = () => ac.abort();
    opts.signal?.addEventListener("abort", onOuterAbort, { once: true });
    const coolDownOrigin = () => {
      if (!meta?.implicit) return;
      setBoundedMap(
        edgeReadDisabledUntil,
        `${meta.keyFp}\n${baseUrl.origin}`,
        Date.now() + EDGE_READ_DISABLED_COOLDOWN_MS,
        EDGE_READ_CACHE_MAX,
      );
    };
    const coolDownSandbox = () => {
      if (!meta?.implicit) return;
      setBoundedMap(
        edgeReadDisabledUntil,
        `${meta.keyFp}\n${baseUrl.origin}\n${id}`,
        Date.now() + EDGE_READ_DISABLED_COOLDOWN_MS,
        EDGE_READ_CACHE_MAX,
      );
    };
    try {
      const res = await fetchImpl(target, {
        method: "GET",
        headers: {
          authorization: `Bearer ${token}`,
          accept: "application/json",
        },
        signal: ac.signal,
      });
      if (res.status !== 200) {
        if (meta?.implicit) {
          const text = await res.text().catch(() => "");
          const errCode = parseError(text)?.code;
          if (res.status === 429) {
            coolDownSandbox();
          } else if (
            res.status === 401 ||
            (res.status >= 500 && res.status <= 599) ||
            (res.status === 403 &&
              (errCode === "edge_read_disabled" || errCode === "edge_read_scope_required"))
          ) {
            coolDownOrigin();
          }
          if (
            EDGE_READ_DROP_STATUSES.has(res.status) &&
            !(
              res.status === 403 &&
              (errCode === "edge_read_disabled" || errCode === "edge_read_scope_required")
            )
          ) {
            edgeReadCache.delete(meta.cacheKey);
          }
        } else {
          await drainResponseBody(res, ac.signal).catch(() => {});
        }
        return null;
      }
      const live = (await res.json()) as {
        id?: unknown;
        status?: unknown;
        state?: unknown;
        expiresAt?: unknown;
        rev?: unknown;
      };
      if (!live || typeof live !== "object") return null;
      if (live.id !== undefined && live.id !== id) return null;
      if (typeof live.status !== "string" || !EDGE_READ_VALID_STATUSES.has(live.status)) return null;
      const liveRev =
        typeof live.rev === "number" && Number.isSafeInteger(live.rev) && live.rev > 0 ? live.rev : undefined;
      const cachedRev =
        typeof cached.rev === "number" && Number.isSafeInteger(cached.rev) && cached.rev > 0
          ? cached.rev
          : undefined;
      const keepCachedDeadline = cachedRev !== undefined && liveRev !== undefined && cachedRev > liveRev;
      const expiresAt = keepCachedDeadline
        ? cached.expiresAt
        : typeof live.expiresAt === "string" && live.expiresAt.length > 0
          ? live.expiresAt
          : "";
      const rev = keepCachedDeadline ? cachedRev : (liveRev ?? cachedRev);
      return {
        ...cached,
        id,
        status: live.status as SandboxInfo["status"],
        ...(typeof live.state === "string" && live.state ? { state: live.state } : {}),
        expiresAt,
        ...(rev !== undefined ? { rev } : {}),
        edgeDataPlane: grant,
      };
    } catch {
      // Cool down unreachable/blackholed edge origins on timeout or network error (not caller-initiated abort).
      if (meta?.implicit && (timedOut || !opts.signal?.aborted)) {
        coolDownOrigin();
      }
      return null;
    } finally {
      clearTimeout(timer);
      opts.signal?.removeEventListener("abort", onOuterAbort);
    }
  }

  /**
   * A handle on a sandbox by id, without a request: its calls go through the controller, which finds the sandbox
   * wherever it runs. `sandbox.refresh()` reads its state when needed.
   */
  sandbox(id: string, initialInfo?: SandboxInfo): Sandbox {
    const masker = this.#sandboxSecrets.get(id);
    const now = new Date().toISOString();
    const info: SandboxInfo = initialInfo
      ? this._maskInfo(initialInfo, masker)
      : {
          id,
          status: "running",
          size: "",
          image: "",
          labels: {},
          metadata: {},
          network: { mode: "open" },
          createdAt: now,
          expiresAt: "",
          envNames: [],
          dataPlane: null,
          memorySnapshots: false,
          usage: { seconds: 0, costUsd: 0 },
          timings: {},
          path: "host-via-controller",
        };
    return new Sandbox(this, info, undefined, masker);
  }

  /** The sandbox's state, in one request. */
  async info(id: string, opts: CallOptions = {}): Promise<SandboxInfo> {
    const key = this.apiKey;
    const raw = await bounded(opts, this.requestTimeoutMs, (signal) =>
      this.json<SandboxInfo>(`/v1/sandboxes/${id}`, { idempotent: true, ...(signal ? { signal } : {}) }, key),
    );
    const masked = this._maskInfo(raw, this.#sandboxSecrets.get(id));
    await this._rememberEdgeRead(masked, key);
    return masked;
  }

  /** Deletes a sandbox by id, in one request; false when it did not exist. */
  async delete(id: string, opts: CallOptions = {}): Promise<boolean> {
    try {
      await bounded(opts, this.requestTimeoutMs, (signal) =>
        this.json(`/v1/sandboxes/${id}`, {
          method: "DELETE",
          idempotent: true,
          ...(signal ? { signal } : {}),
        }),
      );
      this._forgetSandbox(id);
      return true;
    } catch (err) {
      if (err instanceof SandboxError && err.status === 404) {
        this._forgetSandbox(id);
        return false;
      }
      throw err;
    }
  }

  /** Pauses a sandbox by id, in one request. */
  async pause(id: string, opts: CallOptions = {}): Promise<SandboxInfo> {
    const masked = this._maskInfo(
      await bounded(opts, this.requestTimeoutMs, (signal) =>
        this.json<SandboxInfo>(`/v1/sandboxes/${id}/pause`, {
          method: "POST",
          body: {},
          ...(signal ? { signal } : {}),
        }),
      ),
      this.#sandboxSecrets.get(id),
    );
    this._forgetEdgeRead(id);
    return masked;
  }

  /** Resumes a paused sandbox by id, in one request. */
  async resume(
    id: string,
    opts: {
      ttlSeconds?: number;
      extendOnly?: boolean;
      wait?: boolean;
      idempotencyKey?: string;
    } & CallOptions = {},
  ): Promise<SandboxInfo> {
    const { signal: s, timeoutMs, idempotencyKey = crypto.randomUUID(), ...body } = opts;
    const key = this.apiKey;
    const masked = this._maskInfo(
      await bounded({ signal: s, timeoutMs }, this.requestTimeoutMs, (signal) =>
        this.json<SandboxInfo>(
          `/v1/sandboxes/${id}/resume`,
          {
            method: "POST",
            body,
            headers: { "Idempotency-Key": idempotencyKey },
            idempotent: true,
            ...(signal ? { signal } : {}),
          },
          key,
        ),
      ),
      this.#sandboxSecrets.get(id),
    );
    await this._rememberEdgeRead(masked, key);
    return masked;
  }

  /** Sets a sandbox's remaining lifetime by id, in one request. */
  async setTimeout(
    id: string,
    ttlSeconds: number,
    opts: CallOptions & { extendOnly?: boolean } = {},
  ): Promise<SandboxInfo> {
    const { extendOnly, ...callOpts } = opts;
    const key = this.apiKey;
    const masked = this._maskInfo(
      await bounded(callOpts, this.requestTimeoutMs, (signal) =>
        this.json<SandboxInfo>(
          `/v1/sandboxes/${id}/timeout`,
          {
            body: { ttlSeconds, ...(extendOnly ? { extendOnly: true } : {}) },
            ...(signal ? { signal } : {}),
          },
          key,
        ),
      ),
      this.#sandboxSecrets.get(id),
    );
    await this._rememberEdgeRead(masked, key);
    return masked;
  }

  /**
   * Lists sandboxes, newest first. `metadata` and `labels` filter by key and value (all must match); `status` takes one
   * status or several; `limit` is the page size (default 100) and `cursor` the `nextCursor` of the page before.
   */
  async list(
    filter: {
      labels?: Record<string, string>;
      metadata?: Record<string, string>;
      status?: string | string[];
      limit?: number;
      cursor?: string;
    } & CallOptions = {},
  ): Promise<ListedSandbox[] & { nextCursor?: string }> {
    const page = await bounded(filter, this.requestTimeoutMs, (signal) => this.listPage(filter, signal));
    return Object.assign(page.sandboxes, page.nextCursor ? { nextCursor: page.nextCursor } : {});
  }

  /** The same as list, as `{ sandboxes, nextCursor }`. */
  async listPage(
    filter: {
      labels?: Record<string, string>;
      metadata?: Record<string, string>;
      status?: string | string[];
      limit?: number;
      cursor?: string;
    } & CallOptions = {},
    signal?: AbortSignal,
  ): Promise<{ sandboxes: ListedSandbox[]; nextCursor?: string }> {
    if (!signal && (filter.signal || filter.timeoutMs || this.requestTimeoutMs))
      return bounded(filter, this.requestTimeoutMs, (sig) =>
        this.listPage({ ...filter, signal: undefined, timeoutMs: undefined }, sig),
      );
    const statuses =
      filter.status === undefined ? [] : Array.isArray(filter.status) ? filter.status : [filter.status];
    const limit = filter.limit ?? 100;
    const labels = { ...filter.labels, ...metadataLabels(filter.metadata) };
    const out: ListedSandbox[] = [];
    let cursor = filter.cursor;
    // Several statuses are matched here: the API filters by one. Pages are read until `limit` match or none is left.
    for (;;) {
      const q = new URLSearchParams();
      for (const [k, v] of Object.entries(labels)) q.append("label", `${k}:${v}`);
      if (statuses.length === 1) q.set("status", statuses[0] as string);
      // live=true leaves out deleted, failed and ended sandboxes: only when none of those is asked for.
      else if (
        statuses.length > 1 &&
        !statuses.some((st) => st === "deleted" || st === "failed" || st === "ended")
      )
        q.set("live", "true");
      q.set("limit", String(statuses.length > 1 ? Math.max(limit, 100) : limit));
      if (cursor) q.set("after", cursor);
      const res = await this.json<{ sandboxes: ListedSandbox[]; next?: string }>(`/v1/sandboxes?${q}`, {
        idempotent: true,
        ...(signal ? { signal } : {}),
      });
      for (const s of res.sandboxes) {
        if (statuses.length > 1 && !statuses.includes(s.status)) continue;
        out.push(s);
        if (out.length >= limit) {
          // Stopped inside a page: the next page starts just after this sandbox, in the API's cursor form
          // (`<createdAt ms>:<id>`). At the page's end, the API's own `next` is handed on.
          const last = res.sandboxes[res.sandboxes.length - 1];
          const cursorOf = (x: ListedSandbox) => `${Date.parse(x.createdAt)}:${x.id}`;
          const more = s === last ? res.next : cursorOf(s);
          return { sandboxes: out, ...(more ? { nextCursor: more } : {}) };
        }
      }
      cursor = res.next;
      if (!cursor) return { sandboxes: out };
    }
  }

  /**
   * The sizes the team may use (memory in GiB). `pricePerHour` is the machine's estimated cost; a hosted deployment adds
   * what the team is billed, `billedPerHour` and `billedPerSecond`, and the sheet's rates under `prices`.
   */
  sizes() {
    return this.json<{
      default: string;
      sizes: Array<{
        name: string;
        vcpus: number;
        memoryGb: number;
        arch: "x64" | "arm64";
        pricePerHour: number;
        billedPerHour?: number;
        billedPerSecond?: number;
        gpu?: string;
        warm?: number;
      }>;
      prices?: { vcpuSecond: number; gibSecond: number };
      defaultImage?: string;
      backend?: string;
    }>("/v1/sizes", { idempotent: true });
  }

  usage(month?: string) {
    return this.json<{ month: string; totalUsd: number; budgetUsd: number | null; rows: unknown[] }>(
      `/v1/usage${qs({ month })}`,
      { idempotent: true },
    );
  }

  readonly templates = {
    /** Builds a template from a Dockerfile (text), or from a build context (tar.gz bytes) with its Dockerfile inside. */
    build: async (opts: TemplateBuildOptions) => {
      let contextUploadId: string | undefined;
      if (opts.context) {
        const up = await this.json<{ uploadId: string; url: string }>("/v1/templates/uploads", {
          method: "POST",
          body: {},
        });
        let put: Response;
        try {
          put = await this.fetchImpl(up.url, { method: "PUT", body: opts.context as BodyInit });
        } catch (err) {
          throw this._maskThrown(err);
        }
        if (!put.ok)
          throw new SandboxError(put.status, "upload_failed", this._maskErrorText(await put.text()));
        contextUploadId = up.uploadId;
      }
      let dockerfile = opts.dockerfile;
      if (opts.startCmd || opts.ready) {
        if (!dockerfile || opts.context)
          throw new SandboxError(
            400,
            "bad_request",
            "a start command or ready check needs the Dockerfile as text, without a context",
            {
              fix: "Pass dockerfile alone, or build with the Template builder (Template().copy(...).startCommand(...)), which packs the context itself.",
              retryable: false,
            },
          );
        dockerfile = withStartHook(dockerfile, opts);
      }
      let t = await this.json<{ name: string; status: string; error?: string }>("/v1/templates", {
        body: {
          name: opts.name,
          ...(dockerfile ? { dockerfile } : {}),
          ...(contextUploadId ? { contextUploadId } : {}),
          ...(opts.dockerfilePath ? { dockerfilePath: opts.dockerfilePath } : {}),
          ...(opts.tags?.length ? { tags: opts.tags } : {}),
          ...(opts.fromTemplate ? { fromTemplate: opts.fromTemplate } : {}),
          ...(opts.arch ? { arch: opts.arch } : {}),
          ...(opts.buildSize ? { buildSize: opts.buildSize } : {}),
          ...(opts.diskFreeMiB !== undefined ? { diskFreeMiB: opts.diskFreeMiB } : {}),
          ...(opts.cpuCount ? { cpuCount: opts.cpuCount } : {}),
          ...(opts.memoryMB ? { memoryMB: opts.memoryMB } : {}),
        },
      });
      if (opts.wait === false) return t;
      const deadline = Date.now() + (opts.timeoutMs ?? 30 * 60_000);
      while (t.status === "building" && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 3000));
        t = await this.json(`/v1/templates/${opts.name}`, { idempotent: true });
      }
      if (t.status !== "ready")
        throw new SandboxError(
          500,
          "build_failed",
          this._maskErrorText(t.error ?? `template ${opts.name} is ${t.status}`),
        );
      return t;
    },
    get: (name: string) => this.json(`/v1/templates/${name}`, { idempotent: true }),
    list: () => this.json("/v1/templates", { idempotent: true }),
    logs: (name: string) =>
      this.json<{ status: string; logs: string[] }>(`/v1/templates/${name}/logs`, { idempotent: true }),
    delete: (name: string) => this.json(`/v1/templates/${name}`, { method: "DELETE", idempotent: true }),
    /** Publishes the template (every team may create from it as `<team>/<name>`), or unpublishes it with false. */
    publish: (name: string, isPublic = true) =>
      this.json<{ name: string; public?: boolean; publicName?: string }>(`/v1/templates/${name}`, {
        method: "PATCH",
        body: { public: isPublic },
        idempotent: true,
      }),
    /** The template's builds, newest first, and which one new sandboxes start from. */
    builds: (name: string) => this.json<TemplateBuilds>(`/v1/templates/${name}/builds`, { idempotent: true }),
    /** One build. */
    getBuild: (name: string, version: string | number) =>
      this.json<TemplateBuild>(`/v1/templates/${name}/builds/${version}`, { idempotent: true }),
    /** One build's log. */
    buildLogs: (name: string, version: string | number) =>
      this.json<{ status: string; logs: string[] }>(`/v1/templates/${name}/builds/${version}/logs`, {
        idempotent: true,
      }),
    /** Makes a kept build the one new sandboxes start from (a rollback, or a promotion). */
    setCurrent: (name: string, version: string | number) =>
      this.json(`/v1/templates/${name}/builds/${version}/current`, { method: "POST", body: {} }),
  };

  readonly models = {
    /** Uploads one file of a model (up to 5 GB) through a presigned URL straight to the bucket. */
    upload: async (name: string, path: string, data: Uint8Array | ReadableStream<Uint8Array>) => {
      const { url } = await this.json<{ url: string }>(`/v1/models/${name}/files${qs({ path })}`, {
        method: "POST",
        body: {},
      });
      let res: Response;
      try {
        res = await this.fetchImpl(url, {
          method: "PUT",
          body: data as BodyInit,
          ...(data instanceof ReadableStream ? { duplex: "half" } : {}),
        } as RequestInit);
      } catch (err) {
        throw this._maskThrown(err);
      }
      if (!res.ok) throw new SandboxError(res.status, "upload_failed", this._maskErrorText(await res.text()));
    },
    list: () =>
      this.json<{ models: Array<{ name: string; files: number; bytes: number }> }>("/v1/models", {
        idempotent: true,
      }),
    get: (name: string) => this.json(`/v1/models/${name}`, { idempotent: true }),
    delete: (name: string) => this.json(`/v1/models/${name}`, { method: "DELETE", idempotent: true }),
  };

  /** Scoped, expiring child tokens (issue 597). */
  readonly tokens = {
    create: (opts: CreateTokenOptions = {}): Promise<CreatedToken> => {
      const body: Record<string, unknown> = {};
      if (opts.sandboxes !== undefined) body.sandboxes = opts.sandboxes;
      if (opts.scopes !== undefined) body.scopes = opts.scopes;
      if (opts.expiresIn !== undefined) body.expiresIn = opts.expiresIn;
      if (opts.name !== undefined) body.name = opts.name;
      return this.json<CreatedToken>("/v1/tokens", { method: "POST", body });
    },
    rotate: async (kid: string, opts: RotateTokenOptions = {}): Promise<CreatedToken> => {
      assertTokenKid(kid);
      const body: Record<string, unknown> = {};
      if (opts.scopes !== undefined) body.scopes = opts.scopes;
      if (opts.expiresIn !== undefined) body.expiresIn = opts.expiresIn;
      if (opts.name !== undefined) body.name = opts.name;
      if (opts.revokePrevious !== undefined) body.revokePrevious = opts.revokePrevious;
      return this.json<CreatedToken>(`/v1/tokens/${encodeURIComponent(kid)}/rotate`, {
        method: "POST",
        body,
      });
    },
    self: (): Promise<TokenInfo> => this.json<TokenInfo>("/v1/tokens/self", { idempotent: true }),
    list: async (): Promise<TokenInfo[]> => {
      const res = await this.json<TokenInfo[] | { tokens?: TokenInfo[] }>("/v1/tokens", { idempotent: true });
      return Array.isArray(res) ? res : (res.tokens ?? []);
    },
    revoke: async (kid: string): Promise<void> => {
      assertTokenKid(kid);
      await this.json(`/v1/tokens/${encodeURIComponent(kid)}`, { method: "DELETE", idempotent: true });
    },
  };

  readonly volumes = {
    create: (opts: { name: string; sizeGb?: number; availabilityZone?: string }) =>
      this.json("/v1/volumes", { body: opts as Record<string, unknown> }),
    get: (name: string) => this.json(`/v1/volumes/${name}`, { idempotent: true }),
    list: () => this.json("/v1/volumes", { idempotent: true }),
    delete: (name: string) => this.json(`/v1/volumes/${name}`, { method: "DELETE", idempotent: true }),
  };
}

function forkSize(child: { size?: unknown; template?: unknown; image?: unknown }, fallback: string): string {
  const image = child.image;
  const template =
    typeof image === "string" && image.startsWith("template:") ? image.slice("template:".length) : "";
  for (const value of [child.size, child.template, template, fallback]) {
    if (typeof value === "string" && value.trim()) return value;
  }
  return "";
}

/** One sandbox. Data-plane calls go direct inside the VPC, through the controller otherwise. */
export class Sandbox {
  private directOk: boolean | undefined;
  private readonly client: SandboxClient;
  info: SandboxInfo;
  /**
   * "host" when created on a host directly (calls skip the controller); "host-via-controller" when it runs on a host
   * the controller carries calls to; else "relay".
   */
  path: SandboxPath;
  private hostUrl: string | undefined;
  private edgeDp: EdgeDataPlane | null;
  private edgeRenewing: Promise<EdgeDataPlane | null> | undefined;
  private edgeGen = 0;
  private edgeNotFoundStreak = 0;
  /** @internal True when this handle came from the in-process edge-read cache (non-live labels/metadata may be up to 30 s old). */
  _fromEdgeReadCache = false;
  readonly #masker: SecretMasker;

  constructor(client: SandboxClient, info: SandboxInfo, hostUrl?: string, masker?: SecretMasker) {
    this.client = client;
    this.#masker = masker ?? new SecretMasker();
    this.info = client._maskInfo(info, this.#masker);
    this.hostUrl = hostUrl;
    this.path = hostUrl ? "host" : info.backend === "microvm" ? "host-via-controller" : "relay";
    this.edgeDp = this.info.edgeDataPlane ?? null;
  }

  /** @internal */
  _mask(text: string): string {
    return this.#masker.mask(text);
  }

  /** @internal */
  _maskBytes(bytes: Uint8Array): Uint8Array {
    if (this.#masker.empty || bytes.length === 0) return bytes;
    const s = this.#masker._byteStream();
    return concatBytes(s.feed(bytes), s.flush());
  }

  /** @internal */
  _maskThrown<T>(err: T): T {
    return this.#masker.maskThrown(err);
  }

  /** @internal */
  _addSecrets(secrets?: Record<string, string>): void {
    if (!secrets) return;
    this.#masker.addRecord(secrets);
    this.client._registerSandboxSecrets(this.id, this.#masker);
  }

  /** @internal */
  _streamMasker(): StreamMasker {
    return this.#masker.stream();
  }

  /** @internal Fetches authoritative controller info without resetting `directOk` or `edgeGen`. */
  async _fetchFreshInfo(): Promise<SandboxInfo> {
    const fresh = this.client._maskInfo(await this.client.info(this.id), this.#masker);
    this._fromEdgeReadCache = false;
    return fresh;
  }

  private async refreshDirectHost(): Promise<string | null> {
    if (this.hostUrl) return this.hostUrl;
    const fresh = this.client._maskInfo(
      await this.client.json<SandboxInfo>(`/v1/sandboxes/${this.id}`, { idempotent: true }),
      this.#masker,
    );
    this.info = fresh;
    if (fresh.path === "host-via-controller") {
      this.path = "host-via-controller";
      return null;
    }
    if (fresh.backend && fresh.backend !== "microvm") {
      this.path = "relay";
      return null;
    }
    if (fresh.status === "running" && fresh.host) {
      const resolved = await this.client._resolveHostUrl(fresh.host);
      if (resolved) {
        this.hostUrl = resolved;
        return resolved;
      }
    }
    throw new SandboxError(
      503,
      "host_unavailable",
      fresh.status !== "running"
        ? `sandbox ${this.id} is ${fresh.status}; wait for recovery to finish before calling the host directly`
        : fresh.host
          ? `recovered sandbox host ${fresh.host} is not available in the direct host session`
          : "sandbox host URL is not available in the direct host session",
    );
  }

  private async requireHostUrl(): Promise<string> {
    const hostUrl = await this.refreshDirectHost();
    if (!hostUrl) {
      throw new SandboxError(
        503,
        "host_unavailable",
        `sandbox ${this.id} moved to ${this.path} routing; retry the call`,
      );
    }
    return hostUrl;
  }

  private async onHost<T>(
    path: string,
    init: {
      method?: string;
      body?: Record<string, unknown>;
      headers?: Record<string, string>;
      idempotent?: boolean;
      signal?: AbortSignal;
    } = {},
  ) {
    // A call its caller gave up on sends nothing: no session renewal, no host call.
    init.signal?.throwIfAborted();
    const hostUrl = await this.requireHostUrl();
    init.signal?.throwIfAborted();
    const s = await this.client._hostSession();
    if (!s) throw new SandboxError(503, "host_unavailable", "the host session could not be renewed");
    init.signal?.throwIfAborted();
    return this.client._host<T>(s, hostUrl, `/v1/sandboxes/${this.id}${path}`, init);
  }

  private notOnHost(what: string, viaController = false): void {
    if (this.path === "host")
      throw new SandboxError(
        501,
        "not_on_host",
        `${what} is not served for sandboxes created on a host yet; create with directDataPlane: "never" to use it`,
      );
    if (viaController && this.path === "host-via-controller")
      throw new SandboxError(
        501,
        "not_via_controller",
        `${what} of host sandboxes does not pass through the controller yet; call the host directly from inside the network`,
      );
  }

  get id(): string {
    return this.info.id;
  }

  get status(): SandboxInfo["status"] {
    return this.info.status;
  }

  private relayBase(): string {
    return `${this.client.baseUrl}/v1/sandboxes/${this.id}`;
  }

  private async renewEdgeDataPlane(expiredToken?: string): Promise<EdgeDataPlane | null> {
    if (expiredToken && this.edgeDp && this.edgeDp.token !== expiredToken) return this.edgeDp;
    if (this.edgeRenewing) return this.edgeRenewing;
    const gen = this.edgeGen;
    const key = this.client._apiKey();
    const run = (async (): Promise<EdgeDataPlane | null> => {
      try {
        const fresh = await this.client.json<EdgeDataPlane>(
          `/v1/sandboxes/${this.id}/token`,
          {
            method: "POST",
            body: {},
            idempotent: true,
          },
          key,
        );
        if (this.edgeGen !== gen) return null;
        if (!fresh?.url || !fresh?.token) {
          this.edgeDp = null;
          return null;
        }
        this.#masker.addCredential(fresh.token);
        this.client._registerEdgeToken(this.id, fresh.token);
        this.edgeDp = fresh;
        this.edgeNotFoundStreak = 0;
        this.info = { ...this.info, edgeDataPlane: fresh };
        await this.client._updateEdgeReadGrant(this.id, fresh, key);
        return fresh;
      } catch (err) {
        if (this.edgeGen !== gen) return null;
        if (err instanceof SandboxError) {
          if (err.status === 501 || err.status === 404 || err.status === 409) {
            this.edgeDp = null;
            return null;
          }
          if (err.status === 401 || isTerminalEdgeAuthError(err)) {
            throw err;
          }
        }
        // Only drop edgeDp when an expired/rejected token failed renewal; a transient blip during background
        // proactive renewal leaves the still-valid grant active so later calls can renew cleanly.
        if (expiredToken && this.edgeDp?.token === expiredToken) this.edgeDp = null;
        return null;
      }
    })();
    this.edgeRenewing = run;
    try {
      return await run;
    } finally {
      if (this.edgeRenewing === run) this.edgeRenewing = undefined;
    }
  }

  /**
   * Picks the data-plane base URL and token: the host for a sandbox created on one, else the regional AWS data-plane
   * edge when Option B issued a short-lived `edgeDataPlane` grant, else direct when reachable (checked once), else
   * the controller relay.
   */
  private async dataPlane(rawNoKeepAlive = false): Promise<{
    base: string;
    token?: string;
    fetch?: typeof fetch;
    isEdge?: boolean;
  }> {
    if (this.path === "host") {
      const hostUrl = await this.refreshDirectHost();
      if (hostUrl) {
        const s = await this.client._hostSession();
        if (!s) throw new SandboxError(503, "host_unavailable", "the host session could not be renewed");
        return { base: `${hostUrl}/v1/sandboxes/${this.id}`, token: s.token, fetch: s.fetch };
      }
    }
    if (this.path === "host-via-controller" && this.client.edgeEnabled && this.edgeDp) {
      let edge: EdgeDataPlane | null = this.edgeDp;
      const now = Date.now();
      const expAt = Date.parse(edge.expiresAt);
      const renewAt = Date.parse(edge.renewAfter);
      if (Number.isFinite(expAt) && now >= expAt - 5_000) {
        try {
          edge = await this.renewEdgeDataPlane(edge.token);
        } catch (err) {
          throw this.client._maskThrown(this.#masker.maskThrown(err));
        }
      } else if (Number.isFinite(renewAt) && now >= renewAt && !this.edgeRenewing) {
        void this.renewEdgeDataPlane().catch(() => {});
      }
      if (edge) {
        this.#masker.addCredential(edge.token);
        return {
          base: `${edge.url.replace(/\/+$/, "")}/v1/sandboxes/${this.id}`,
          token: edge.token,
          fetch: this.client._edgeFetch(edge.url, rawNoKeepAlive),
          isEdge: true,
        };
      }
    }
    const dp = this.info.dataPlane;
    if (dp?.token) this.#masker.addCredential(dp.token);
    // A host sandbox reached through the controller: its calls go to the controller, which carries them over the link.
    if (this.path === "host-via-controller" || !dp || this.client.direct === "never")
      return { base: this.relayBase() };
    if (this.client.direct === "always") return { base: dp.url, token: dp.token };
    if (this.directOk === undefined) {
      try {
        const res = await fetch(`${new URL(dp.url).origin}/health`, { signal: AbortSignal.timeout(800) });
        this.directOk = res.ok;
      } catch {
        this.directOk = false;
      }
    }
    return this.directOk ? { base: dp.url, token: dp.token } : { base: this.relayBase() };
  }

  /**
   * Where a terminal connects. A runtime WebSocket cannot pin a TLS host's private CA, so a terminal on a TLS host goes
   * to the controller with the team token, and the controller carries it to the host over its pinned, CA-verified link.
   */
  private async ptyPlane(): Promise<{ base: string; token?: string }> {
    if (this.path === "host" && (await this.refreshDirectHost())?.startsWith("https:"))
      return { base: this.relayBase() };
    if (this.path === "host-via-controller") return { base: this.relayBase() };
    return this.dataPlane();
  }

  private async dp(path: string, opts: RequestOptions = {}): Promise<Response> {
    const rawNoKeepAlive = Boolean(opts.raw && !opts.keepAlive);
    const { base, token, fetch: f, isEdge } = await this.dataPlane(rawNoKeepAlive);
    const canReplayBody = !(opts.body instanceof ReadableStream);
    const idempotent = isIdempotentRequest(opts) && canReplayBody;
    let res: Response;
    try {
      // On regional edge, try once (retries: 0) so edge outages fail over to the controller immediately.
      const reqOpts = isEdge ? { ...opts, retries: 0 } : opts;
      res = await this.client.request(`${base}${path}`, reqOpts, token, f);
      if (isEdge) this.edgeNotFoundStreak = 0;
    } catch (err) {
      if (isEdge) {
        if (err instanceof SandboxError) {
          if (isTerminalEdgeAuthError(err)) {
            throw this.client._maskThrown(this.#masker.maskThrown(err));
          }
          if (err.status === 401) {
            let renewed: EdgeDataPlane | null;
            try {
              renewed = await this.renewEdgeDataPlane(token);
            } catch (renewErr) {
              throw this.client._maskThrown(this.#masker.maskThrown(renewErr));
            }
            // Never blindly re-send a non-idempotent request (such as unary POST /exec without a callId) or a
            // non-replayable stream after a 401; callers with a callId (_events) reattach via findCall/output.
            if (!idempotent) {
              throw this.client._maskThrown(this.#masker.maskThrown(err));
            }
            try {
              if (renewed) {
                return await this.client.request(
                  `${renewed.url.replace(/\/+$/, "")}/v1/sandboxes/${this.id}${path}`,
                  opts,
                  renewed.token,
                  this.client._edgeFetch(renewed.url, rawNoKeepAlive),
                );
              }
              return await this.client.request(`${this.relayBase()}${path}`, opts);
            } catch (retryErr) {
              throw this.client._maskThrown(this.#masker.maskThrown(retryErr));
            }
          }
          if (isEdgeRouteNotFound(err)) {
            // Edge rejected before forwarding to any host (e.g. transient RefreshOnMiss cooldown or cross-region move).
            this.edgeNotFoundStreak++;
            if (this.edgeNotFoundStreak >= 2) {
              this.edgeGen++;
              this.edgeDp = null;
            }
            if (!canReplayBody) throw this.client._maskThrown(this.#masker.maskThrown(err));
            try {
              return await this.client.request(`${this.relayBase()}${path}`, opts);
            } catch (fallbackErr) {
              throw this.client._maskThrown(this.#masker.maskThrown(fallbackErr));
            }
          }
          if (err.status >= 500 && err.status <= 599) {
            this.edgeGen++;
            this.edgeDp = null;
            // Re-send on idempotent calls or pre-forward edge 503 (`policy_unavailable`/`service_paused`);
            // NEVER blindly re-send non-idempotent POSTs on post-forward cancels (`policy_interrupted`/`service_interrupted`)
            // or 502/504/500, or when the request body is a non-replayable stream.
            if (canReplayBody && (idempotent || isPreForwardEdge503(err))) {
              try {
                return await this.client.request(`${this.relayBase()}${path}`, opts);
              } catch (fallbackErr) {
                throw this.client._maskThrown(this.#masker.maskThrown(fallbackErr));
              }
            }
            throw this.client._maskThrown(this.#masker.maskThrown(err));
          }
          throw this.client._maskThrown(this.#masker.maskThrown(err));
        }
        if (opts.signal?.aborted || (err instanceof Error && err.name === "AbortError")) {
          throw this.client._maskThrown(this.#masker.maskThrown(err));
        }
        // Regional edge transport failure: disable edge for this handle until next refresh/resume.
        // Only fall back automatically when the body is replayable AND the call is idempotent or failed before connect.
        this.edgeGen++;
        this.edgeDp = null;
        if (canReplayBody && (idempotent || isConnectPhaseError(err))) {
          try {
            return await this.client.request(`${this.relayBase()}${path}`, opts);
          } catch (fallbackErr) {
            throw this.client._maskThrown(this.#masker.maskThrown(fallbackErr));
          }
        }
        throw this.client._maskThrown(this.#masker.maskThrown(err));
      }
      // A host token that expired between renewals: renew once and retry. A revoked token is never retried.
      if (
        this.path !== "host" ||
        !(err instanceof SandboxError) ||
        err.status !== 401 ||
        err.code === "token_revoked"
      )
        throw this.client._maskThrown(this.#masker.maskThrown(err));
      await this.client._renewHostSession(token);
      const again = await this.dataPlane();
      try {
        return await this.client.request(`${again.base}${path}`, opts, again.token, again.fetch);
      } catch (retryErr) {
        throw this.client._maskThrown(this.#masker.maskThrown(retryErr));
      }
    }
    // On raw calls (e.g. ports.fetch / runCode), client.request returns 401/503 responses without throwing.
    // Only renew/retry on exact BlinkVM auth-layer admission expiry (`token_expired`) or pre-forward
    // `503 policy_unavailable`/`service_paused` so a sandbox user app's own HTTP 401 or a post-forward cancel is NEVER replayed.
    if (isEdge && canReplayBody && (res.status === 401 || res.status === 503)) {
      const bytes = new Uint8Array(await res.arrayBuffer());
      const text = new TextDecoder().decode(bytes);
      const e = parseError(text);
      if (res.status === 401 && e?.code === "token_expired") {
        try {
          const renewed = await this.renewEdgeDataPlane(token);
          if (renewed) {
            return await this.client.request(
              `${renewed.url.replace(/\/+$/, "")}/v1/sandboxes/${this.id}${path}`,
              opts,
              renewed.token,
              this.client._edgeFetch(renewed.url, rawNoKeepAlive),
            );
          }
          return await this.client.request(`${this.relayBase()}${path}`, opts);
        } catch (retryErr) {
          throw this.client._maskThrown(this.#masker.maskThrown(retryErr));
        }
      }
      if (res.status === 503 && (e?.code === "policy_unavailable" || e?.code === "service_paused")) {
        this.edgeGen++;
        this.edgeDp = null;
        try {
          return await this.client.request(`${this.relayBase()}${path}`, opts);
        } catch (fallbackErr) {
          throw this.client._maskThrown(this.#masker.maskThrown(fallbackErr));
        }
      }
      return new Response(bytes, { status: res.status, statusText: res.statusText, headers: res.headers });
    }
    return res;
  }

  private async dpJson<T>(path: string, opts: RequestOptions = {}): Promise<T> {
    const res = await this.dp(path, opts);
    if (res.status === 204) return undefined as T;
    try {
      return (await res.json()) as T;
    } catch (err) {
      throw this.client._maskThrown(this.#masker.maskThrown(err));
    }
  }

  /** Re-reads the sandbox's state. */
  async refresh(opts: CallOptions = {}): Promise<SandboxInfo> {
    const prevHost = this.info.host;
    const key = this.client._apiKey();
    this.info = this.client._maskInfo(
      await bounded(opts, this.client.requestTimeoutMs, (signal) =>
        this.client.json<SandboxInfo>(
          `/v1/sandboxes/${this.id}`,
          {
            idempotent: true,
            ...(signal ? { signal } : {}),
          },
          key,
        ),
      ),
      this.#masker,
    );
    this.directOk = undefined;
    this.edgeGen++;
    this.edgeNotFoundStreak = 0;
    this._fromEdgeReadCache = false;
    if (this.info.edgeDataPlane !== undefined) {
      this.edgeDp = this.info.edgeDataPlane ?? null;
    } else if (this.info.status !== "running" || this.info.host !== prevHost) {
      this.edgeDp = null;
    }
    await this.client._rememberEdgeRead(this.info, key);
    return this.info;
  }

  /** Waits until the sandbox runs. */
  async waitReady(timeoutSeconds = 600): Promise<SandboxInfo> {
    if (this.path !== "relay") return this.info;
    this.info = this.client._maskInfo(
      await this.client.json<SandboxInfo>(`/v1/sandboxes/${this.id}?wait=${timeoutSeconds}`, {
        idempotent: true,
      }),
      this.#masker,
    );
    if (this.info.status !== "running")
      throw new SandboxError(
        409,
        "not_running",
        this.client._maskErrorText(
          this.#masker.mask(`sandbox is ${this.info.status}${this.info.error ? `: ${this.info.error}` : ""}`),
        ),
      );
    return this.info;
  }

  private execBody(cmd: string | string[], o: ExecOptions, extra: Record<string, unknown> = {}) {
    const stdin =
      o.stdin === undefined
        ? {}
        : typeof o.stdin === "string"
          ? { stdin: o.stdin }
          : { stdinBase64: btoa(String.fromCharCode(...o.stdin)) };
    return { cmd, cwd: o.cwd, env: o.env, user: o.user, timeoutMs: o.timeoutMs, ...stdin, ...extra };
  }

  /**
   * Runs a command and returns its output and exit code. A string runs in bash (sh if absent); an array runs as is.
   * With onStdout/onStderr, output streams to the callbacks as it arrives. Through the controller or regional edge
   * with reconnect enabled, the command streams with a callId and re-attaches after a cut (see ClientOptions.reconnect).
   */
  async exec(cmd: string | string[], opts: ExecOptions = {}): Promise<ExecResult> {
    const reconnect = opts.reconnect ?? this.client.reconnect;
    const plane = await this.dataPlane();
    const throughController = this.path !== "host" && plane.base === this.relayBase();
    const streams =
      Boolean(opts.onStdout) ||
      Boolean(opts.onStderr) ||
      (throughController && (this.path === "host-via-controller" || reconnect)) ||
      (Boolean(plane.isEdge) && reconnect);
    if (!streams) {
      const r = await this.dpJson<ExecResult>("/exec", {
        body: this.execBody(cmd, opts),
        signal: opts.signal,
      });
      if (this.#masker.empty) return r;
      return { ...r, stdout: this.#masker.mask(r.stdout), stderr: this.#masker.mask(r.stderr) };
    }
    const t0 = Date.now();
    let stdout = "";
    let stderr = "";
    let pid = 0;
    let truncated = false;
    for await (const e of this.execStream(cmd, opts)) {
      if (e.type === "start") {
        pid ||= e.pid;
        if (e.dropped) truncated = true;
      } else if (e.type === "stdout" || e.type === "stderr") {
        if (e.type === "stdout") opts.onStdout?.(e.data);
        else opts.onStderr?.(e.data);
        const have = e.type === "stdout" ? stdout : stderr;
        if (have.length + e.data.length > MAX_COLLECTED) truncated = true;
        else if (e.type === "stdout") stdout += e.data;
        else stderr += e.data;
      } else if (e.type === "exit") {
        return {
          exitCode: e.exitCode,
          stdout,
          stderr,
          pid,
          durationMs: Date.now() - t0,
          ...(e.signal ? { signal: e.signal } : {}),
          ...(truncated ? { truncated } : {}),
        };
      }
    }
    throw new SandboxError(502, "stream_ended", "the command's stream ended without an exit code");
  }

  /**
   * Runs a command and yields its events as they happen: start, stdout, stderr, exit. A cut stream re-attaches by pid
   * and offset (nothing lost or repeated); if output was dropped meanwhile, a second `start` event says how much.
   */
  async *execStream(cmd: string | string[], opts: ExecOptions = {}): AsyncGenerator<ExecEvent> {
    const reconnect = opts.reconnect ?? this.client.reconnect;
    // The call id lets the sandbox start the command at most once, so a call cut before its start is safe to resend.
    const callId = reconnect ? newCallId() : undefined;
    // Each send also says whether it is the first, or how long ago the first was (on this machine's monotonic clock),
    // so a sandbox that forgot the call refuses a late repeat (410 call_expired) instead of running it again.
    const body = this.execBody(cmd, opts, callId ? { callId } : {});
    let pid = 0;
    let exited = false;
    try {
      for await (const e of this._events({ body, callId, reconnect, signal: opts.signal })) {
        if (e.type === "start") pid ||= e.pid;
        if (e.type === "exit") exited = true;
        yield e;
      }
    } finally {
      // An abort ends the command too, unless it already ended (an abort while the stream's end is read, say);
      // leaving the loop early leaves it running, as before.
      if (reconnect && pid && !exited && opts.signal?.aborted) void this.processes.kill(pid).catch(() => {});
    }
  }

  /**
   * @internal A command's events: the exec (`body`) or a process already started (`pid`, from `from`). With
   * `reconnect`, a cut (an error, an early end, or silence on a stream that carries the heartbeat) re-attaches with
   * /processes/{pid}/output?from=<last seq> for up to REATTACH_BUDGET_MS. A cut before the pid is known asks the
   * sandbox for the call id first, and sends the exec again only to a sandbox that starts a command once per call id.
   */
  async *_events(o: {
    body?: Record<string, unknown>;
    callId?: string;
    pid?: number;
    from?: number;
    follow?: boolean;
    reconnect?: boolean;
    signal?: AbortSignal;
  }): AsyncGenerator<ExecEvent> {
    const reconnect = o.reconnect ?? this.client.reconnect;
    let pid = o.pid ?? 0;
    let seq = o.from ?? 0;
    let started = false;
    // Set once an exec may have reached the sandbox without its start being seen: ask before sending it again.
    let ask = false;
    let deadline = 0;
    let attempt = 0;
    let cut: unknown;
    // One decoder and one streaming masker per stream, across re-attaches: characters and secrets split between
    // chunks are decoded and masked whole.
    const decoders = { stdout: new TextDecoder(), stderr: new TextDecoder() };
    const maskers = { stdout: this.#masker.stream(), stderr: this.#masker.stream() };
    const maskErr = <T>(err: T): T => this.client._maskThrown(this.#masker.maskThrown(err));
    const headBy = new HeadDeadline(o.signal, () => deadline);
    // When the exec was first sent, on the monotonic clock (0: not yet). A send the controller refused before it
    // reached the sandbox (503 agent_disconnected or busy) delivered nothing, so while every send so far was refused,
    // the next one is a first send again: its age would only make a restarted agent refuse a call it never saw.
    let firstSent = 0;
    let sending = false;
    let delivered = false;
    try {
      for (;;) {
        const hadActiveEdge =
          this.path === "host-via-controller" && this.client.edgeEnabled && Boolean(this.edgeDp);
        try {
          let res: Response;
          // Each try is one request: this loop owns the waits and the budget, so no try waits inside the request layer,
          // and a try under way when the budget ends is abandoned before its answer's head (headBy).
          const one = { retries: 0 };
          if (pid) {
            const follow = o.follow === false ? 0 : undefined;
            res = await headBy.run((signal) =>
              this.dp(`/processes/${pid}/output${qs({ from: seq || undefined, follow })}`, {
                ...one,
                signal,
              }),
            );
          } else if (ask) {
            const found = await headBy.run((signal) => this.findCall(o.callId as string, { ...one, signal }));
            if (found.pid) pid = found.pid;
            else if (!found.callOnce) throw interrupted(cut);
            ask = false;
            continue;
          } else {
            let body = o.body;
            if (o.callId) {
              if (!firstSent) {
                firstSent = performance.now();
                body = { ...o.body, callFirst: true };
              } else body = { ...o.body, callAgeMs: Math.max(1, Math.round(performance.now() - firstSent)) };
            }
            sending = true;
            res = await headBy.run((signal) => this.dp("/exec?stream=1", { ...one, body, signal }));
            sending = false;
            delivered = true;
            // Backwards compatibility with older hosts that answer POST /exec?stream=1 with background:true
            // as JSON { pid, startedAt } instead of an NDJSON stream: emit start and fall back to /processes/{pid}/output.
            if (
              o.body?.background === true &&
              (res.headers.get("content-type") ?? "").toLowerCase().includes("application/json")
            ) {
              const j = (await res.json()) as { pid?: number };
              if (typeof j.pid !== "number" || j.pid <= 0) {
                throw new SandboxError(
                  502,
                  "bad_response",
                  "background exec returned JSON without a valid pid",
                );
              }
              pid = j.pid;
              started = true;
              yield { type: "start", pid, offset: 0, dropped: 0 };
              continue;
            }
          }
          const end = { exited: false };
          for await (const e of execLines(res, this.client.streamSilenceMs, end)) {
            // Only output, the controller's heartbeat or the exit is progress: a stream cut right after each start must
            // not keep the budget open, and a quiet one that beats is healthy, so its next cut gets a whole budget.
            if (e.type !== "start") {
              deadline = 0;
              attempt = 0;
            }
            if ((e as { type: string }).type === "beat") continue;
            if (e.type === "start") {
              pid ||= e.pid;
              const offset = e.offset ?? seq;
              if (!started) {
                started = true;
                if (offset > seq) seq = offset;
                yield e;
              } else if (offset > seq) {
                // On a dropped output gap, bytes after any buffered secret prefix were lost: fail closed by
                // emitting [REDACTED] for any held-back prefix and resetting incremental UTF-8 decoders.
                for (const t of ["stdout", "stderr"] as const) {
                  const tail = decoders[t].decode();
                  if (this.#masker.empty) {
                    if (tail) yield { type: t, seq, data: tail };
                    continue;
                  }
                  const out = maskers[t]._hasPending()
                    ? maskers[t]._flushGap()
                    : tail
                      ? maskers[t].feed(tail) + maskers[t]._flushGap()
                      : "";
                  if (out) yield { type: t, seq, data: out };
                }
                // Output left the sandbox's buffer while the stream was cut: say how much, never hide a gap.
                yield { type: "start", pid, offset, dropped: offset - seq };
                seq = offset;
              }
              continue;
            }
            if (e.type === "stdout" || e.type === "stderr") {
              seq = e.seq;
              const decoded = decoders[e.type].decode(e.bytes, { stream: true });
              const data = this.#masker.empty ? decoded : maskers[e.type].feed(decoded);
              if (data || this.#masker.empty) yield { type: e.type, seq: e.seq, data };
              continue;
            }
            if (e.type === "exit") {
              // A character left incomplete at the end is flushed (as a replacement character) before the exit,
              // followed by any buffered secret-prefix bytes.
              for (const t of ["stdout", "stderr"] as const) {
                const rest = decoders[t].decode();
                const flushed = this.#masker.empty ? rest : maskers[t].feed(rest) + maskers[t].flush();
                if (flushed) yield { type: t, seq, data: flushed };
              }
              // Passed on now: a caller that stops here leaves the stream's end to be read (execLines).
              end.exited = true;
              yield e;
              return;
            }
            yield e;
          }
          if (o.follow === false && pid) {
            for (const t of ["stdout", "stderr"] as const) {
              const rest = decoders[t].decode();
              const flushed = this.#masker.empty ? rest : maskers[t].feed(rest) + maskers[t].flush();
              if (flushed) yield { type: t, seq, data: flushed };
            }
            return;
          }
          throw new SandboxError(502, "stream_ended", "the command's stream ended without an exit code", {
            retryable: true,
          });
        } catch (err) {
          const safeErr = maskErr(err);
          if (
            pid &&
            safeErr instanceof SandboxError &&
            safeErr.status === 404 &&
            safeErr.code !== "process_lost"
          )
            throw maskErr(
              new SandboxError(
                404,
                "process_lost",
                `process ${pid} is gone from the sandbox: ${safeErr.message}`,
                {
                  retryable: false,
                },
              ),
            );
          // The sandbox could not say whether a resent call already ran (410 call_expired), or it ran under another
          // stream (409 call_exists): never sent again; it may or may not have run.
          if (
            !pid &&
            safeErr instanceof SandboxError &&
            (safeErr.code === "call_expired" || safeErr.code === "call_exists")
          )
            throw maskErr(interrupted(safeErr));
          if (sending) {
            sending = false;
            if (refusedBeforeStart(safeErr) && !delivered) firstSent = 0;
            else delivered = true;
          }
          const edgeTokenExpired =
            hadActiveEdge &&
            safeErr instanceof SandboxError &&
            safeErr.code === "token_expired" &&
            (pid > 0 || Boolean(o.callId));
          if (edgeTokenExpired && reconnect && !o.signal?.aborted) {
            if (safeErr.status !== 401) {
              // Mid-stream token_expired (e.g. older host before admission-only roll): renew grant before reattaching.
              try {
                await this.renewEdgeDataPlane();
              } catch (renewErr) {
                throw maskErr(renewErr);
              }
            }
          } else if (!reconnect || o.signal?.aborted || !isCut(safeErr)) {
            throw safeErr;
          }
          cut = safeErr;
          deadline ||= Date.now() + this.client.reattachBudgetMs;
          if (Date.now() >= deadline)
            throw maskErr(reattachFailed(safeErr, pid, seq, this.client.reattachBudgetMs));
          // An exec that may have reached the sandbox is sent again only after asking for its call id.
          if (!pid && o.callId && !refusedBeforeStart(safeErr)) ask = true;
          else if (!pid && !o.callId && !refusedBeforeStart(safeErr)) throw maskErr(interrupted(safeErr));
          // The pause between tries ends at once on the caller's abort, which the next try then reports.
          await pause(Math.min(reattachWait(attempt++), Math.max(0, deadline - Date.now())), o.signal);
          if (o.signal?.aborted) throw maskErr(o.signal.reason ?? new DOMException("aborted", "AbortError"));
        }
      }
    } finally {
      // The last try's controller no longer listens to the caller's signal: a reused signal keeps no listener.
      headBy.close();
    }
  }

  /**
   * The process a call id started, and whether this sandbox starts a command at most once per call id. A sandbox
   * that cannot say (an older agent, or a path that does not carry process calls) answers callOnce false.
   */
  private async findCall(
    callId: string,
    opts: RequestOptions = {},
  ): Promise<{ callOnce: boolean; pid?: number }> {
    try {
      const r = await this.dpJson<{
        processes?: Array<{ pid: number; callId?: string }>;
        callOnce?: boolean;
      }>(`/processes${qs({ callId })}`, { idempotent: true, ...opts });
      const p = r.processes?.find((x) => x.callId === callId);
      return { callOnce: r.callOnce === true, ...(p ? { pid: p.pid } : {}) };
    } catch (err) {
      if (err instanceof SandboxError && err.status < 500) return { callOnce: false };
      throw err;
    }
  }

  /** @internal Whether calls re-attach after a cut, and for how long (the client's settings). */
  _reattach(): { reconnect: boolean; budgetMs: number } {
    return { reconnect: this.client.reconnect, budgetMs: this.client.reattachBudgetMs };
  }

  /**
   * Starts a background process; read its output, write its stdin, or kill it through the handle. `keepStdin: false`
   * gives it /dev/null for stdin, so a read ends at once (E2B's default); by default stdin stays open for writeStdin.
   */
  async spawn(
    cmd: string | string[],
    opts: Omit<ExecOptions, "onStdout" | "onStderr"> & { tag?: string; keepStdin?: boolean } = {},
  ): Promise<Process> {
    const r = await this.dpJson<{ pid: number }>("/exec", {
      body: this.execBody(cmd, opts, {
        background: true,
        tag: opts.tag,
        ...(opts.keepStdin !== undefined ? { keepStdin: opts.keepStdin } : {}),
      }),
    });
    return new Process(this, r.pid);
  }

  /**
   * @internal Starts a background process on a single streaming `/exec?stream=1` call so `CommandHandle` reads
   * stdout/stderr/exit on the same HTTP response without a second `/processes/{pid}/output` round trip. Falls back
   * cleanly to `/processes/{pid}/output` when talking to an older host that answers JSON `{ pid }`.
   */
  async _spawnStream(
    cmd: string | string[],
    opts: Omit<ExecOptions, "onStdout" | "onStderr"> & {
      tag?: string;
      reconnect?: boolean;
      keepStdin?: boolean;
    } = {},
  ): Promise<{ process: Process; events: AsyncGenerator<ExecEvent> }> {
    const reconnect = opts.reconnect ?? this.client.reconnect;
    const callId = reconnect ? newCallId() : undefined;
    const body = this.execBody(cmd, opts, {
      background: true,
      ...(opts.tag ? { tag: opts.tag } : {}),
      ...(opts.keepStdin !== undefined ? { keepStdin: opts.keepStdin } : {}),
      ...(callId ? { callId } : {}),
    });
    const events = this._events({ body, callId, reconnect, signal: opts.signal });
    const first = await events.next();
    if (first.done || first.value.type !== "start") {
      await events.return(undefined).catch(() => {});
      throw new SandboxError(502, "stream_ended", "background command stream ended before start event");
    }
    return { process: new Process(this, first.value.pid), events };
  }

  /** @internal */
  _dp(path: string, opts: RequestOptions = {}) {
    return this.dp(path, opts);
  }

  /** @internal */
  _dpJson<T>(path: string, opts: RequestOptions = {}) {
    return this.dpJson<T>(path, opts);
  }

  readonly files = {
    read: async (path: string, opts: { signal?: AbortSignal } = {}): Promise<Uint8Array> =>
      new Uint8Array(
        await (
          await this.dp(`/files${qs({ path })}`, {
            idempotent: true,
            ...(opts.signal ? { signal: opts.signal } : {}),
          })
        ).arrayBuffer(),
      ),
    readText: async (path: string): Promise<string> => dec.decode(await this.files.read(path)),
    write: (
      path: string,
      data: string | Uint8Array | ReadableStream<Uint8Array>,
      opts: { mode?: string; user?: string; signal?: AbortSignal } = {},
    ) =>
      this.dpJson<{ path: string; size: number }>(`/files${qs({ path, mode: opts.mode, user: opts.user })}`, {
        method: "PUT",
        body: typeof data === "string" ? enc.encode(data) : data,
        headers: { "content-type": "application/octet-stream" },
        idempotent: !(data instanceof ReadableStream),
        ...(opts.signal ? { signal: opts.signal } : {}),
      }),
    list: async (path: string, opts: { recursive?: boolean; depth?: number } = {}): Promise<FileEntry[]> =>
      (
        await this.dpJson<{ entries: FileEntry[] }>(
          `/files/list${qs({ path, recursive: opts.recursive, depth: opts.depth })}`,
          { idempotent: true },
        )
      ).entries,
    stat: (path: string, opts: { signal?: AbortSignal } = {}) =>
      this.dpJson<FileEntry>(`/files/stat${qs({ path })}`, {
        idempotent: true,
        ...(opts.signal ? { signal: opts.signal } : {}),
      }),
    exists: async (path: string): Promise<boolean> => {
      try {
        await this.files.stat(path);
        return true;
      } catch (err) {
        if (err instanceof SandboxError && err.status === 404) return false;
        throw err;
      }
    },
    mkdir: (
      path: string,
      opts: { parents?: boolean; mode?: string; user?: string; signal?: AbortSignal } = {},
    ) => {
      const { signal, ...rest } = opts;
      return this.dpJson<{ path: string; created?: boolean }>("/files/mkdir", {
        body: { path, ...rest },
        idempotent: true,
        ...(signal ? { signal } : {}),
      });
    },
    move: (from: string, to: string) => this.dpJson("/files/move", { body: { from, to } }),
    remove: (path: string, opts: { recursive?: boolean } = {}) =>
      this.dpJson(`/files${qs({ path, recursive: opts.recursive })}`, { method: "DELETE", idempotent: true }),
    /** Yields file changes under a path until the signal aborts. */
    watch: async function* (
      this: Sandbox,
      path: string,
      opts: { recursive?: boolean; signal?: AbortSignal } = {},
    ) {
      const res = await this.dp(`/files/watch${qs({ path, recursive: opts.recursive })}`, {
        signal: opts.signal,
      });
      if (!res.body) return;
      try {
        for await (const e of ndjson<{ type: string; path?: string }>(res.body)) {
          if (e.type !== "ping" && e.type !== "ready")
            yield e as { type: "create" | "write" | "remove" | "rename" | "chmod"; path: string };
        }
      } catch (err) {
        throw this.client._maskThrown(this.#masker.maskThrown(err));
      }
    }.bind(this) as (
      path: string,
      opts?: { recursive?: boolean; signal?: AbortSignal },
    ) => AsyncGenerator<{ type: string; path: string }>,
    /** Uploads a tar.gz and extracts it into a directory. */
    uploadArchive: (dir: string, tarGz: Uint8Array) =>
      this.dpJson(`/files/archive${qs({ path: dir })}`, {
        method: "PUT",
        body: tarGz,
        headers: { "content-type": "application/gzip" },
      }),
    /** Downloads a directory as tar.gz. */
    downloadArchive: async (dir: string): Promise<Uint8Array> =>
      new Uint8Array(
        await (await this.dp(`/files/archive${qs({ path: dir })}`, { idempotent: true })).arrayBuffer(),
      ),
  };

  readonly processes = {
    list: async (): Promise<ProcessInfo[]> =>
      (await this.dpJson<{ processes: ProcessInfo[] }>("/processes", { idempotent: true })).processes,
    kill: (pid: number, signal = "SIGKILL") =>
      this.dpJson(`/processes/${pid}${qs({ signal })}`, { method: "DELETE" }),
    signal: (pid: number, signal: string) => this.dpJson(`/processes/${pid}/signal`, { body: { signal } }),
  };

  readonly ports = {
    /**
     * Base URL of a port through the controller's authenticated proxy (send the team token, or use previewUrl for
     * browsers): the same URL for a sandbox on a machine or a microVM host, which the controller reaches over its link.
     */
    url: (port: number): string => `${this.relayBase()}/ports/${port}/`,
    /**
     * The host name that serves a port (`<port>-<id>.<domain>`), as the preview ingress names it. Its requests need the
     * port's token (`ports.token`) as the `odr_preview` cookie or query parameter. `domain` defaults to the API's host
     * without its `api.` (blinkvm.dev).
     */
    host: (port: number, domain = new URL(this.client.baseUrl).hostname.replace(/^api\./, "")): string =>
      `${port}-${this.id.replace("_", "-").toLowerCase()}.${domain}`,
    /**
     * The port's private token, valid for ttlSeconds (default 3600): send it as `Cookie: odr_preview=<token>` (or
     * `?odr_preview=<token>` once) to `ports.host(port)`. `url` is the signed URL a browser opens.
     */
    token: async (port: number, opts: { ttlSeconds?: number } & CallOptions = {}) => {
      const r = await bounded(opts, this.client.requestTimeoutMs, (signal) =>
        this.client.json<{ url: string; expiresAt?: string }>(`/v1/sandboxes/${this.id}/preview-urls`, {
          body: { port, ttlSeconds: opts.ttlSeconds ?? 3600 },
          ...(signal ? { signal } : {}),
        }),
      );
      const u = new URL(r.url);
      const fromQuery = u.searchParams.get("odr_preview");
      const fromPath = /\/preview\/([^/]+)\//.exec(u.pathname)?.[1];
      const token = fromQuery ?? (fromPath ? decodeURIComponent(fromPath) : "");
      return { token, host: u.host, url: r.url, ...(r.expiresAt ? { expiresAt: r.expiresAt } : {}) };
    },
    /**
     * A signed URL a browser can open without a token, valid for ttlSeconds. One this process already holds for the
     * sandbox's port under the same API key is handed out again while at least max(ttlSeconds / 2, 600) seconds of its
     * life are left (a resumed or reconnected Sandbox needs no new one); `fresh` always mints.
     */
    previewUrl: async (port: number, ttlSeconds = 3600, opts: { fresh?: boolean } = {}): Promise<string> =>
      this.client._previewUrl(this.id, port, ttlSeconds, opts.fresh === true),
    /** Fetches a path from a server inside the sandbox. */
    fetch: (port: number, path = "/", init: RequestOptions = {}) =>
      // A request to the sandbox's own server is never repeated: it is the caller's to repeat.
      this.dp(`/ports/${port}${path.startsWith("/") ? path : `/${path}`}`, {
        retries: 0,
        ...init,
        raw: true,
      }),
  };

  /**
   * Copies a local folder into the sandbox (Node, Bun and Deno). Inside a git work tree it sends the files git would
   * (`git ls-files -co --exclude-standard`); otherwise everything but `.git` and `node_modules`. Executable bits are
   * kept. `to` defaults to "/work".
   */
  async push(dir = ".", opts: { to?: string } = {}): Promise<{ path: string; files: number; bytes: number }> {
    const n = await nodeMods();
    const root = n.path.resolve(dir);
    const entries = await collectFiles(n, root);
    const gz = n.zlib.gzipSync(await tarFrom(n, root, entries));
    const to = opts.to ?? WORKDIR;
    const r = (await this.files.uploadArchive(to, gz)) as { path?: string } | undefined;
    return { path: r?.path ?? to, files: entries.length, bytes: gz.length };
  }

  /** Copies a folder out of the sandbox into a local folder (Node, Bun and Deno), refusing paths that leave it. */
  async pull(path: string, dir = "."): Promise<{ dir: string; files: number; bytes: number }> {
    const n = await nodeMods();
    const gz = await this.files.downloadArchive(path);
    const root = n.path.resolve(dir);
    const files = await extractTar(n, n.zlib.gunzipSync(gz), root);
    return { dir: root, files, bytes: gz.length };
  }

  /** A signed URL a browser can open for a server on `port`, valid for ttlSeconds (default 3600). */
  preview(port: number, opts: { ttlSeconds?: number; fresh?: boolean } = {}): Promise<string> {
    return this.ports.previewUrl(port, opts.ttlSeconds ?? 3600, opts.fresh ? { fresh: true } : {});
  }

  /**
   * Saves the sandbox's files as a named snapshot while it keeps running; `client.create({ snapshot: name })` starts
   * new sandboxes from it. Saving an existing name replaces it.
   */
  async snapshot(name: string, opts: CallOptions = {}): Promise<SnapshotInfo> {
    // The controller saves a host sandbox's snapshot (a stored chain of its memory and disk): a relay sandbox, or a host
    // sandbox its answer says it carries (path). A direct host sandbox, or one known only by its backend (reattached with
    // get() where the controller does not carry the team's calls), is refused before sending.
    this.notOnHost("snapshot");
    if (this.path === "host-via-controller" && this.info.path !== "host-via-controller")
      this.notOnHost("snapshot", true);
    return bounded(opts, this.client.requestTimeoutMs, (signal) =>
      this.client.json<SnapshotInfo>(`/v1/sandboxes/${this.id}/snapshot`, {
        body: { name },
        ...(signal ? { signal } : {}),
      }),
    );
  }

  /** Opens an interactive terminal. */
  async pty(
    opts: {
      cmd?: string;
      cols?: number;
      rows?: number;
      cwd?: string;
      /** Environment variables of the terminal's shell. */
      env?: Record<string, string>;
      /** The user the shell runs as. */
      user?: string;
      reconnect?: boolean;
    } = {},
  ): Promise<Pty> {
    const { base, token } = await this.ptyPlane();
    const key = (this.client as unknown as { apiKey: string }).apiKey;
    const env = opts.env && Object.keys(opts.env).length > 0 ? JSON.stringify(opts.env) : undefined;
    // The credential travels beside the URL (openSocket), never in it where the runtime allows.
    const url = `${base.replace(/^http/, "ws")}/pty${qs({ cmd: opts.cmd, cols: opts.cols, rows: opts.rows, cwd: opts.cwd, env, user: opts.user })}`;
    // A cut connection reconnects to the same shell when the agent keeps it (issue 589): by session and bytes received.
    const again =
      (opts.reconnect ?? this.client.reconnect)
        ? async (session: string, from: number): Promise<PtyTarget> => {
            const dp = await this.ptyPlane();
            return {
              url: `${dp.base.replace(/^http/, "ws")}/pty${qs({ session, from })}`,
              token: dp.token ?? (this.client as unknown as { apiKey: string }).apiKey,
            };
          }
        : undefined;
    return Pty.open(
      { url, token: token ?? key },
      again,
      {
        budgetMs: this.client.reattachBudgetMs,
        silenceMs: this.client.streamSilenceMs,
      },
      this.#masker,
    );
  }

  /** Lifecycle */

  async pause(opts: CallOptions = {}): Promise<SandboxInfo> {
    return bounded(opts, this.client.requestTimeoutMs, (signal) => this.pauseNow(signal));
  }

  private async pauseNow(signal?: AbortSignal): Promise<SandboxInfo> {
    if (this.path === "host") {
      await this.onHost("/pause", { method: "POST" });
      this.info = { ...this.info, status: "paused" };
      this.client._forgetEdgeRead(this.id);
      return this.info;
    }
    this.info = this.client._maskInfo(
      await this.client.json(`/v1/sandboxes/${this.id}/pause`, {
        method: "POST",
        body: {},
        ...(signal ? { signal } : {}),
      }),
      this.#masker,
    );
    this.edgeGen++;
    this.edgeDp = null;
    this.client._forgetEdgeRead(this.id);
    return this.info;
  }

  async resume(
    opts: {
      ttlSeconds?: number;
      extendOnly?: boolean;
      wait?: boolean;
      idempotencyKey?: string;
    } & CallOptions = {},
  ): Promise<SandboxInfo> {
    const { signal, timeoutMs, ...rest } = opts;
    return bounded({ signal, timeoutMs }, this.client.requestTimeoutMs, (sig) => this.resumeNow(rest, sig));
  }

  private async resumeNow(
    opts: { ttlSeconds?: number; extendOnly?: boolean; wait?: boolean; idempotencyKey?: string },
    signal?: AbortSignal,
  ): Promise<SandboxInfo> {
    const { idempotencyKey = crypto.randomUUID(), ...bodyOpts } = opts;
    if (this.path === "host") {
      await this.onHost("/resume", { method: "POST", headers: { "Idempotency-Key": idempotencyKey } });
      this.info = { ...this.info, status: "running" };
      return this.info;
    }
    const prevHost = this.info.host;
    const key = this.client._apiKey();
    this.info = this.client._maskInfo(
      await this.client.json(
        `/v1/sandboxes/${this.id}/resume`,
        {
          method: "POST",
          body: bodyOpts,
          headers: { "Idempotency-Key": idempotencyKey },
          idempotent: true,
          ...(signal ? { signal } : {}),
        },
        key,
      ),
      this.#masker,
    );
    this.directOk = undefined;
    this.edgeGen++;
    this.edgeNotFoundStreak = 0;
    this._fromEdgeReadCache = false;
    if (this.info.edgeDataPlane !== undefined) {
      this.edgeDp = this.info.edgeDataPlane ?? null;
    } else if (!opts.extendOnly || this.info.status !== "running" || this.info.host !== prevHost) {
      this.edgeDp = null;
    }
    await this.client._rememberEdgeRead(this.info, key);
    return this.info;
  }

  /**
   * Recovers an interrupted (or host-lost) sandbox onto a healthy host from its newest checkpoint.
   * Always calls the controller because the previous host may be unavailable.
   */
  async recover(
    opts: { ttlSeconds?: number; wait?: boolean; timeoutSeconds?: number; targetHost?: string } = {},
  ): Promise<SandboxInfo> {
    const key = this.client._apiKey();
    this.info = this.client._maskInfo(
      await this.client.json<SandboxInfo>(
        `/v1/sandboxes/${this.id}/recover`,
        {
          method: "POST",
          body: opts,
          idempotent: true,
        },
        key,
      ),
      this.#masker,
    );
    this.directOk = undefined;
    this.edgeGen++;
    this.edgeDp = this.info.edgeDataPlane ?? null;
    await this.client._rememberEdgeRead(this.info, key);
    if (this.path === "host") {
      this.hostUrl = undefined;
      if (this.info.path === "host-via-controller") {
        this.path = "host-via-controller";
      } else if (this.info.backend && this.info.backend !== "microvm") {
        this.path = "relay";
      } else {
        this.path = "host";
        if (this.info.status === "running" && this.info.host) {
          this.hostUrl = await this.client._resolveHostUrl(this.info.host);
        }
      }
    }
    return this.info;
  }

  /**
   * A new sandbox starting from this one's current filesystem and memory state. It starts without this sandbox's
   * secrets unless `copySecrets` is true (direct host forks do not copy controller-managed secret rules).
   */
  async fork(
    opts: {
      labels?: Record<string, string>;
      ttlSeconds?: number;
      idleSeconds?: number;
      env?: Record<string, string>;
      wait?: boolean;
      copySecrets?: boolean;
      idempotencyKey?: string;
      /** Ends the call (through the controller) when it aborts. */
      signal?: AbortSignal;
    } = {},
  ): Promise<Sandbox> {
    if (this.path === "host") {
      const t0 = Date.now();
      const body: Record<string, unknown> = {
        ttlSeconds: opts.ttlSeconds ?? DEFAULT_TTL_SECONDS,
      };
      if (opts.idleSeconds !== undefined) body.idleSeconds = opts.idleSeconds;
      if (opts.env !== undefined) body.env = opts.env;
      if (opts.copySecrets) body.copySecrets = true;
      const r = await this.onHost<{
        id: string;
        template?: string;
        size?: string;
        forkedFrom?: string;
        readyMs?: number;
        serverMs?: number;
        expiresAt?: string;
        timings?: Record<string, number>;
      }>("/fork", {
        method: "POST",
        body,
        idempotent: false,
        ...(opts.signal ? { signal: opts.signal } : {}),
      });
      const now = new Date().toISOString();
      const template = r.template || this.info.image.replace(/^template:/, "");
      const info: SandboxInfo = {
        id: r.id,
        status: "running",
        size: forkSize(r, template || this.info.size),
        image: template ? `template:${template}` : this.info.image,
        labels: {},
        metadata: {},
        network: { mode: "open" },
        createdAt: now,
        readyAt: now,
        expiresAt: r.expiresAt ?? "",
        envNames: [],
        dataPlane: null,
        memorySnapshots: true,
        usage: { seconds: 0, costUsd: 0 },
        timings: {
          ...(r.timings ?? {}),
          ...(typeof r.readyMs === "number" ? { readyMs: r.readyMs } : {}),
          ...(typeof r.serverMs === "number" ? { serverMs: r.serverMs } : {}),
          clientMs: Date.now() - t0,
        },
        backend: "microvm",
        ...(this.info.host ? { host: this.info.host } : {}),
        forkedFrom: r.forkedFrom ?? this.id,
      };
      return new Sandbox(this.client, info, this.hostUrl);
    }
    const { idempotencyKey = crypto.randomUUID(), signal, ...bodyOpts } = opts;
    const childMasker = bodyOpts.copySecrets && !this.#masker.empty ? this.#masker.clone() : undefined;
    const key = this.client._apiKey();
    const rawInfo = await this.client.json<SandboxInfo>(
      `/v1/sandboxes/${this.id}/fork`,
      {
        method: "POST",
        body: bodyOpts,
        headers: { "Idempotency-Key": idempotencyKey },
        idempotent: true,
        ...(signal ? { signal } : {}),
      },
      key,
    );
    rawInfo.size = forkSize(rawInfo, this.info.size);
    const info = this.client._maskInfo(rawInfo, childMasker);
    if (childMasker) this.client._registerSandboxSecrets(info.id, childMasker);
    await this.client._rememberEdgeRead(info, key);
    return new Sandbox(this.client, info, undefined, childMasker);
  }

  /** Sets the remaining lifetime, from now. Pass `extendOnly: true` to never shorten an existing later deadline. */
  async setTimeout(
    ttlSeconds: number,
    opts: CallOptions & { extendOnly?: boolean } = {},
  ): Promise<SandboxInfo> {
    const { extendOnly, ...callOpts } = opts;
    return bounded(callOpts, this.client.requestTimeoutMs, (signal) =>
      this.setTimeoutNow(ttlSeconds, signal, extendOnly),
    );
  }

  private async setTimeoutNow(
    ttlSeconds: number,
    signal?: AbortSignal,
    extendOnly?: boolean,
  ): Promise<SandboxInfo> {
    const body = { ttlSeconds, ...(extendOnly ? { extendOnly: true } : {}) };
    if (this.path === "host") {
      const r = await this.onHost<{ expiresAt?: string }>("/timeout", {
        method: "POST",
        body,
      });
      this.info = { ...this.info, expiresAt: r.expiresAt ?? "" };
      return this.info;
    }
    const key = this.client._apiKey();
    this.info = this.client._maskInfo(
      await this.client.json(
        `/v1/sandboxes/${this.id}/timeout`,
        {
          method: "POST",
          body,
          ...(signal ? { signal } : {}),
        },
        key,
      ),
      this.#masker,
    );
    this._fromEdgeReadCache = false;
    await this.client._rememberEdgeRead(this.info, key);
    return this.info;
  }

  async update(
    patch: {
      labels?: Record<string, string>;
      metadata?: Record<string, string>;
      network?: NetworkPolicy;
      /** Environment of the commands and terminals started from now on; null removes a variable (host sandboxes). */
      env?: Record<string, string | null>;
      ttlSeconds?: number;
    },
    opts: CallOptions = {},
  ): Promise<SandboxInfo> {
    const key = this.client._apiKey();
    this.info = this.client._maskInfo(
      await bounded(opts, this.client.requestTimeoutMs, (signal) =>
        this.client.json<SandboxInfo>(
          `/v1/sandboxes/${this.id}`,
          {
            method: "PATCH",
            body: patch,
            idempotent: true,
            ...(signal ? { signal } : {}),
          },
          key,
        ),
      ),
      this.#masker,
    );
    this._fromEdgeReadCache = false;
    await this.client._rememberEdgeRead(this.info, key);
    return this.info;
  }

  /**
   * Creates or updates a write-only egress-proxy secret rule and pushes it live to the host.
   * Only the placeholder enters the sandbox; the real value is never returned.
   */
  async setSecretRule(name: string, rule: SecretRuleInput): Promise<SecretRule> {
    assertSecretRuleName(name);
    try {
      return await this.client.json<SecretRule>(
        `/v1/sandboxes/${this.id}/secret-rules/${encodeURIComponent(name)}`,
        {
          method: "PUT",
          body: { ...rule },
          idempotent: true,
        },
      );
    } catch (err) {
      rethrowRedacted(
        this.client._maskThrown(this._maskThrown(err)),
        typeof rule?.value === "string" ? [rule.value] : [],
      );
    }
  }

  /** Lists metadata for all egress-proxy secret rules on this sandbox (never returns secret values). */
  async listSecretRules(): Promise<SecretRule[]> {
    const r = await this.client.json<{ rules: SecretRule[]; aiEnabled: boolean }>(
      `/v1/sandboxes/${this.id}/secret-rules`,
      { idempotent: true },
    );
    return r.rules;
  }

  /** Deletes an egress-proxy secret rule and pushes the live removal to the host. */
  async deleteSecretRule(name: string): Promise<void> {
    assertSecretRuleName(name);
    await this.client.json(`/v1/sandboxes/${this.id}/secret-rules/${encodeURIComponent(name)}`, {
      method: "DELETE",
      idempotent: true,
    });
  }

  /** Enables or disables AI-provider requests through the host egress proxy live. */
  async setAiAccess(enabled: boolean): Promise<AiAccessState> {
    return this.client.json<AiAccessState>(`/v1/sandboxes/${this.id}/ai-access`, {
      method: "PATCH",
      body: { enabled },
      idempotent: true,
    });
  }

  /** Returns per-sandbox AI-provider token usage recorded by the host egress proxy. */
  async aiUsage(): Promise<AiUsageReport> {
    return this.client.json<AiUsageReport>(`/v1/sandboxes/${this.id}/ai-usage`, {
      idempotent: true,
    });
  }

  async metrics() {
    return this.dpJson<Record<string, number>>("/metrics/live", { idempotent: true });
  }

  async logs() {
    const res = await this.client.json<{ events: Array<{ at: number; type: string; message?: string }> }>(
      `/v1/sandboxes/${this.id}/logs`,
      { idempotent: true },
    );
    return {
      events: res.events.map((e) =>
        e.message === undefined
          ? e
          : { ...e, message: this.client._maskErrorText(this.#masker.mask(e.message)) },
      ),
    };
  }

  async delete(opts: CallOptions = {}): Promise<void> {
    return bounded(opts, this.client.requestTimeoutMs, (signal) => this.deleteNow(signal));
  }

  private async deleteNow(signal?: AbortSignal): Promise<void> {
    try {
      if (this.path === "host") {
        await this.onHost("", { method: "DELETE", idempotent: true });
        this.info = { ...this.info, status: "deleted" };
      } else {
        const raw = await this.client.json<SandboxInfo | undefined>(`/v1/sandboxes/${this.id}`, {
          method: "DELETE",
          idempotent: true,
          ...(signal ? { signal } : {}),
        });
        this.info = raw ? this.client._maskInfo(raw, this.#masker) : { ...this.info, status: "deleted" };
      }
      this.edgeGen++;
      this.edgeDp = null;
      this.client._forgetSandbox(this.id);
    } catch (err) {
      if (err instanceof SandboxError && err.status === 404) this.client._forgetSandbox(this.id);
      throw this.client._maskThrown(this.#masker.maskThrown(err));
    }
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.delete();
  }
}

/** A background process started with Sandbox.spawn. */
export class Process {
  private readonly sandbox: Sandbox;
  readonly pid: number;
  /** The stdin writes in flight, so they go one at a time, in order. */
  private writes: Promise<unknown> = Promise.resolve();
  /** Set once a stdin write gave up: every later write fails with it, so the input never has a hole. */
  private stdinFailed: unknown;

  constructor(sandbox: Sandbox, pid: number) {
    this.sandbox = sandbox;
    this.pid = pid;
  }

  /**
   * Yields the process's events from the start (or `from`), following until it exits. A cut stream re-attaches from
   * the last offset received (unless `reconnect: false`).
   */
  async *output(
    opts: { from?: number; follow?: boolean; signal?: AbortSignal; reconnect?: boolean } = {},
  ): AsyncGenerator<ExecEvent> {
    yield* this.sandbox._events({
      pid: this.pid,
      from: opts.from,
      follow: opts.follow,
      signal: opts.signal,
      reconnect: opts.reconnect,
    });
  }

  /** Waits for exit and returns everything the process printed. */
  async wait(): Promise<ExecResult> {
    let stdout = "";
    let stderr = "";
    for await (const e of this.output()) {
      if (e.type === "stdout") stdout += e.data;
      else if (e.type === "stderr") stderr += e.data;
      else if (e.type === "exit") return { exitCode: e.exitCode, stdout, stderr, pid: this.pid };
    }
    throw new SandboxError(502, "stream_ended", "output ended without an exit code");
  }

  /**
   * Writes to the process's stdin. Writes go one at a time, in order. A write cut by a lost connection is sent again
   * until it is answered (for up to REATTACH_BUDGET_MS), so input arrives at least once and in order: a write whose
   * answer was lost may arrive twice, right after its first copy.
   */
  writeStdin(data: string | Uint8Array, opts: { close?: boolean; signal?: AbortSignal } = {}): Promise<void> {
    const body = typeof data === "string" ? enc.encode(data) : data;
    const send = async () => {
      // A bare close still goes after a failed write (EOF carries no data, so it leaves no gap); data writes do not.
      if (this.stdinFailed !== undefined && !(opts.close && body.length === 0)) throw this.stdinFailed;
      // A write whose signal fired while it waited its turn is never sent.
      opts.signal?.throwIfAborted();
      const { reconnect, budgetMs } = this.sandbox._reattach();
      let deadline = 0;
      let attempt = 0;
      for (;;) {
        try {
          await this.sandbox._dp(`/processes/${this.pid}/stdin${qs({ close: opts.close })}`, {
            method: "POST",
            body,
            headers: { "content-type": "application/octet-stream" },
            ...(opts.signal ? { signal: opts.signal } : {}),
          });
          return;
        } catch (err) {
          // The caller's own cancel fails only this write: later writes go on.
          if (opts.signal?.aborted) throw opts.signal.reason;
          const safeErr = this.sandbox._maskThrown(err);
          if (!reconnect || !isCut(safeErr) || (deadline && Date.now() >= deadline)) {
            // A failed write that carried data stops every later one (input never arrives with a gap); a bare close
            // carries none, so a later close may try again.
            if (body.length > 0) this.stdinFailed = safeErr;
            throw safeErr;
          }
          deadline ||= Date.now() + budgetMs;
          await pause(Math.min(reattachWait(attempt++), deadline - Date.now()), opts.signal);
          opts.signal?.throwIfAborted();
        }
      }
    };
    const done = this.writes.then(send, send);
    this.writes = done.catch(() => {});
    const signal = opts.signal;
    if (!signal) return done;
    // The caller hears its cancel at once; the write keeps its place in the queue and is skipped when its turn comes.
    return new Promise<void>((resolve, reject) => {
      const onAbort = () => reject(signal.reason);
      done.then(
        () => {
          signal.removeEventListener("abort", onAbort);
          resolve();
        },
        (e) => {
          signal.removeEventListener("abort", onAbort);
          reject(e);
        },
      );
      if (signal.aborted) onAbort();
      else signal.addEventListener("abort", onAbort, { once: true });
    });
  }

  async kill(signal = "SIGKILL"): Promise<void> {
    await this.sandbox._dp(`/processes/${this.pid}${qs({ signal })}`, { method: "DELETE" });
  }

  info() {
    return this.sandbox._dpJson<ProcessInfo>(`/processes/${this.pid}`, { idempotent: true });
  }
}

/** Where a terminal connects: a URL as it is, or a URL and the token it opens with (openSocket). */
export type PtyTarget = string | URL | { url: string; token: string };

type SocketCtor = new (url: string, init?: unknown) => WebSocket;

/** Whether each WebSocket constructor seen takes a `headers` option (probed once per constructor). */
const socketHeaders = new WeakMap<object, boolean>();

/**
 * Whether this runtime's WebSocket takes a `headers` option, asked of the constructor itself rather than guessed from
 * the runtime: Node's (undici) and Bun's read an options object's `headers`, and newer Deno's do too; a page's, a
 * Worker's and older Deno's read the object as a subprotocol name and never touch it. The probe gives an address no
 * WebSocket accepts, so every constructor throws before it connects anywhere, and its options hold no credential.
 */
function socketTakesHeaders(Ctor: SocketCtor): boolean {
  const known = socketHeaders.get(Ctor);
  if (known !== undefined) return known;
  let read = false;
  const probe = {
    get headers() {
      read = true;
      return {};
    },
  };
  try {
    (new Ctor("odr-probe://header-probe.invalid/", probe) as { close?: () => void }).close?.();
  } catch {
    // Expected: the address has no WebSocket scheme.
  }
  socketHeaders.set(Ctor, read);
  return read;
}

/**
 * Opens a terminal's WebSocket. Where the runtime's WebSocket takes headers its token goes in `Authorization`, never in
 * the URL: a URL is what proxies, access logs and the service's own request logs keep, and a team key there is a leaked
 * key. Such a WebSocket that still refuses it fails the open, with a message of its own (the runtime's may hold the
 * token, as an invalid header value's does) and never by falling back to the URL. Only a WebSocket that takes no
 * header at all (a page's, a Worker's, older Deno's) gets the token in the query as `access_token`, as before; give a
 * page a short-lived child token, never a team key.
 */
export function openSocket(target: PtyTarget): WebSocket {
  const Ctor = globalThis.WebSocket as unknown as SocketCtor;
  const withToken = typeof target === "object" && target !== null && "token" in target;
  if (!withToken) return new Ctor(String(target));
  const { url, token } = target as { url: string; token: string };
  if (socketTakesHeaders(Ctor)) {
    try {
      return new Ctor(url, { headers: { authorization: `Bearer ${token}` } });
    } catch {
      throw new SandboxError(502, "pty_failed", "could not open the terminal");
    }
  }
  // Appended as text, so a relative address stays relative; encoded as the query always was.
  return new Ctor(`${url}${url.includes("?") ? "&" : "?"}${new URLSearchParams({ access_token: token })}`);
}

/** An interactive terminal over a WebSocket. */
export class Pty {
  private dataHandlers: Array<(d: Uint8Array) => void> = [];
  private closeHandlers: Array<(err?: SandboxError) => void> = [];
  private reconnectHandlers: Array<(info: { dropped: number; droppedInput: number }) => void> = [];
  readonly exited: Promise<number>;
  private resolveExit!: (code: number) => void;
  private ws: WebSocket;
  /** Set when the terminal ended: the error when its shell was lost, else null. */
  private ended: SandboxError | null | undefined;
  private exitSeen = false;
  private closing = false;
  readonly #stream: ByteStreamMasker | undefined;
  private closeAbort = new AbortController();
  /** The agent's terminal session (agents that keep a shell across a cut name it), and the output bytes received. */
  private session: string | undefined;
  private received = 0;
  private gone = false;
  private reconnecting = false;
  /** Input typed while reconnecting, sent once the same shell is back (at most PTY_INPUT_HOLD bytes). */
  private held: Array<string | Uint8Array> = [];
  private heldBytes = 0;
  private heldLost = 0;
  private size: { cols: number; rows: number } | undefined;
  private silence: ReturnType<typeof setTimeout> | undefined;

  // Plain fields, not parameter properties: Node runs this file with type stripping only (the MCP server, the CLI).
  private readonly again: ((session: string, from: number) => Promise<PtyTarget>) | undefined;
  private readonly limits: { budgetMs: number; silenceMs: number };

  private constructor(
    ws: WebSocket,
    again: ((session: string, from: number) => Promise<PtyTarget>) | undefined,
    limits: { budgetMs: number; silenceMs: number },
    masker?: SecretMasker,
  ) {
    this.again = again;
    this.limits = limits;
    this.ws = ws;
    this.#stream = masker && !masker.empty ? masker._byteStream() : undefined;
    this.exited = new Promise((r) => {
      this.resolveExit = r;
    });
    this.attach(ws);
  }

  /** Wires one connection; a stale one (replaced by a reconnect) is ignored. */
  private attach(ws: WebSocket): void {
    ws.binaryType = "arraybuffer";
    ws.addEventListener("message", (ev) => {
      if (this.ws !== ws) return;
      if (typeof ev.data === "string") {
        try {
          const m = JSON.parse(ev.data) as {
            type: string;
            exitCode?: number;
            id?: string;
            offset?: number;
            code?: string;
          };
          if (m.type === "exit") {
            const flushed = this.#stream?.flush();
            if (flushed && flushed.length > 0) for (const h of this.dataHandlers) h(flushed);
            this.exitSeen = true;
            clearTimeout(this.silence);
            this.resolveExit(m.exitCode ?? 0);
          } else if (m.type === "session" && m.id) {
            this.session = m.id;
            if (typeof m.offset === "number") this.received = m.offset;
          } else if (m.type === "error" && m.code === "terminal_gone") this.gone = true;
        } catch {}
      } else {
        const raw = new Uint8Array(ev.data as ArrayBuffer);
        this.received += raw.byteLength;
        const d = this.#stream ? this.#stream.feed(raw) : raw;
        if (d.length > 0) for (const h of this.dataHandlers) h(d);
      }
      // Any message, a heartbeat included, shows the connection is alive (after a session message names one).
      queueMicrotask(() => {
        if (
          this.ws === ws &&
          this.ended === undefined &&
          !this.exitSeen &&
          !this.closing &&
          !this.reconnecting
        ) {
          this.alive();
        }
      });
    });
    ws.addEventListener("close", (ev) => {
      if (this.ws !== ws) return;
      clearTimeout(this.silence);
      if (this.exitSeen || this.closing) return this.end(null);
      if (ev.code === 4401) {
        this.gone = true;
        return this.end(ptyAuthError(ev.reason));
      }
      // A cut before the command's exit, that the caller did not ask for: reconnect to the same shell when the agent
      // keeps it (it named a session), else the shell ended with the connection.
      if (this.session && this.again && !this.gone) {
        if (!this.reconnecting) void this.reconnect();
        return;
      }
      this.end(
        new SandboxError(502, "terminal_lost", this.session ? TERMINAL_GONE : TERMINAL_LOST, {
          fix: TERMINAL_LOST_FIX,
          retryable: true,
        }),
      );
    });
  }

  /** Restarts the silence limit; a terminal that named a session beats every 5 s, so silence means a dead connection. */
  private alive(): void {
    clearTimeout(this.silence);
    if (
      !this.session ||
      this.limits.silenceMs <= 0 ||
      this.ended !== undefined ||
      this.exitSeen ||
      this.closing ||
      this.reconnecting
    ) {
      return;
    }
    const ws = this.ws;
    this.silence = setTimeout(() => {
      if (this.ws === ws) ws.close();
    }, this.limits.silenceMs);
  }

  private end(err: SandboxError | null): void {
    if (this.ended !== undefined) return;
    clearTimeout(this.silence);
    const flushed = this.#stream?.flush();
    if (flushed && flushed.length > 0) for (const h of this.dataHandlers) h(flushed);
    this.ended = err;
    for (const h of this.closeHandlers) h(err ?? undefined);
    this.resolveExit(-1);
  }

  /** Reconnects to the same shell from the bytes received, for up to the re-attach budget. */
  private async reconnect(): Promise<void> {
    this.reconnecting = true;
    const deadline = Date.now() + this.limits.budgetMs;
    let attempt = 0;
    let authErr: SandboxError | undefined;
    while (!this.closing && !this.gone && Date.now() < deadline) {
      await pause(
        Math.min(reattachWait(attempt++), Math.max(0, deadline - Date.now())),
        this.closeAbort.signal,
      );
      if (this.closing || this.gone || Date.now() >= deadline) break;
      let ws: WebSocket;
      try {
        const target = await (this.again as (s: string, f: number) => Promise<PtyTarget>)(
          this.session as string,
          this.received,
        );
        if (this.closing || this.gone || Date.now() >= deadline) break;
        ws = openSocket(target);
        ws.binaryType = "arraybuffer";
      } catch (err) {
        if (err instanceof SandboxError && (err.status === 401 || TOKEN_ERROR_CODES.has(err.code))) {
          this.gone = true;
          authErr = err;
          break;
        }
        continue;
      }
      const before = this.received;
      let closeAuthErr: SandboxError | undefined;
      const answer = await new Promise<"session" | "gone" | "auth" | "failed" | "timeout">((resolve) => {
        let settled = false;
        const cleanup = () => {
          clearTimeout(timer);
          ws.removeEventListener("message", onMessage);
          ws.removeEventListener("close", onClose);
          ws.removeEventListener("error", onError);
          this.closeAbort.signal.removeEventListener("abort", onAbort);
        };
        const done = (v: "session" | "gone" | "auth" | "failed" | "timeout") => {
          if (settled) return;
          settled = true;
          cleanup();
          resolve(v);
        };
        const closeAndDone = (v: "gone" | "auth" | "failed" | "timeout") => {
          done(v);
          try {
            ws.close();
          } catch {}
        };
        const onClose = (ev: CloseEvent) => {
          if (ev.code === 4401) {
            closeAuthErr = ptyAuthError(ev.reason);
            done("auth");
            return;
          }
          done("failed");
        };
        const onError = () => closeAndDone("failed");
        const onAbort = () => closeAndDone("failed");
        const onMessage = (ev: MessageEvent) => {
          if (typeof ev.data !== "string") return;
          let m: { type?: string; id?: string; code?: string; offset?: number } | null;
          try {
            m = JSON.parse(ev.data) as {
              type?: string;
              id?: string;
              code?: string;
              offset?: number;
            } | null;
          } catch {
            return;
          }
          if (!m || typeof m !== "object") return;
          if (m.type === "session") {
            if (this.closing) {
              closeAndDone("failed");
              return;
            }
            // Flush resize and held input before committing this socket: if ws.send throws (or the socket closes
            // mid-flush), keep unsent chunks queued and fail this attempt without firing onReconnect.
            let sent = 0;
            let sentBytes = 0;
            let flushFailed = false;
            try {
              if (this.size) ws.send(JSON.stringify({ type: "resize", ...this.size }));
              for (; sent < this.held.length && !settled && !this.closing; sent++) {
                const d = this.held[sent] as string | Uint8Array;
                const bytes = typeof d === "string" ? enc.encode(d) : d;
                ws.send(bytes);
                sentBytes += bytes.byteLength;
              }
            } catch {
              flushFailed = true;
            }
            if (flushFailed || settled || this.closing) {
              if (sent > 0) {
                this.held = this.held.slice(sent);
                this.heldBytes = Math.max(0, this.heldBytes - sentBytes);
              }
              closeAndDone("failed");
              return;
            }
            // Wire the permanent handler synchronously before yielding to a microtask so back-to-back replay bytes,
            // exit, and close frames arriving right after the session frame are never dropped.
            const offset = typeof m.offset === "number" ? m.offset : before;
            const dropped = Math.max(0, offset - before);
            const droppedInput = this.heldLost;
            this.held = [];
            this.heldBytes = 0;
            this.heldLost = 0;
            if (m.id) this.session = m.id;
            this.received = Math.max(before, offset);
            if (dropped > 0) {
              const gap = this.#stream?._flushGap();
              if (gap && gap.length > 0) for (const h of this.dataHandlers) h(gap);
            }
            this.ws = ws;
            this.reconnecting = false;
            done("session");
            this.attach(ws);
            this.alive();
            for (const h of this.reconnectHandlers) {
              try {
                h({ dropped, droppedInput });
              } catch {}
            }
          } else if (m.type === "error" && m.code === "terminal_gone") {
            closeAndDone("gone");
          }
        };
        const timer = setTimeout(() => closeAndDone("timeout"), Math.max(0, deadline - Date.now()));
        ws.addEventListener("message", onMessage);
        ws.addEventListener("close", onClose);
        ws.addEventListener("error", onError);
        this.closeAbort.signal.addEventListener("abort", onAbort, { once: true });
        if (this.closing) closeAndDone("failed");
      });
      if (answer === "session") {
        if (this.closing) {
          try {
            ws.close();
          } catch {}
          break;
        }
        return;
      }
      if (answer === "auth") {
        this.gone = true;
        authErr = closeAuthErr ?? ptyAuthError("");
        break;
      }
      if (answer === "gone") {
        this.gone = true;
        break;
      }
      if (answer === "timeout") break;
    }
    this.reconnecting = false;
    if (this.closing) return this.end(null);
    if (authErr) return this.end(authErr);
    const lostInput = this.heldLost + this.heldBytes;
    this.end(
      new SandboxError(
        502,
        "terminal_lost",
        `${TERMINAL_GONE}${lostInput ? ` ${lostInput} bytes of input typed meanwhile were not sent.` : ""}`,
        { fix: TERMINAL_LOST_FIX, retryable: true },
      ),
    );
  }

  /**
   * Called once when the terminal ends: with no argument after its command exited or close(), with a
   * `terminal_lost` error when its shell was lost: an agent that does not keep a shell across a cut connection (it
   * ended with it), or one not reconnected within the re-attach budget (60 s).
   */
  onClose(handler: (err?: SandboxError) => void): void {
    if (this.ended !== undefined) handler(this.ended ?? undefined);
    else this.closeHandlers.push(handler);
  }

  /**
   * Called after each reconnect to the same shell, with the output bytes the agent could no longer replay (`dropped`)
   * and any input bytes dropped because the hold buffer was full (`droppedInput`).
   */
  onReconnect(handler: (info: { dropped: number; droppedInput: number }) => void): void {
    this.reconnectHandlers.push(handler);
  }

  static open(
    target: PtyTarget,
    again?: (session: string, from: number) => Promise<PtyTarget>,
    limits: { budgetMs: number; silenceMs: number } = {
      budgetMs: REATTACH_BUDGET_MS,
      silenceMs: STREAM_SILENCE_MS,
    },
    masker?: SecretMasker,
  ): Promise<Pty> {
    return new Promise((resolve, reject) => {
      const ws = openSocket(target);
      const pty = new Pty(ws, again, limits, masker);
      ws.addEventListener("open", () => resolve(pty), { once: true });
      ws.addEventListener(
        "error",
        () => reject(new SandboxError(502, "pty_failed", "could not open the terminal")),
        { once: true },
      );
    });
  }

  onData(handler: (data: Uint8Array) => void): void {
    this.dataHandlers.push(handler);
  }

  /** Types into the terminal. While it reconnects, input is held (up to 64 KiB) and sent once the shell is back. */
  write(data: string | Uint8Array): void {
    if (!this.reconnecting) {
      this.ws.send(typeof data === "string" ? enc.encode(data) : data);
      return;
    }
    const n = typeof data === "string" ? enc.encode(data).byteLength : data.byteLength;
    if (this.heldBytes + n > PTY_INPUT_HOLD) {
      this.heldLost += n;
      return;
    }
    this.held.push(data);
    this.heldBytes += n;
  }

  resize(cols: number, rows: number): void {
    this.size = { cols, rows };
    if (!this.reconnecting) this.ws.send(JSON.stringify({ type: "resize", cols, rows }));
  }

  /** Ends the terminal: the agent hangs up the shell at once instead of keeping it for a reconnect. */
  close(): void {
    this.closing = true;
    clearTimeout(this.silence);
    this.closeAbort.abort();
    try {
      this.ws.send(JSON.stringify({ type: "close" }));
    } catch {}
    try {
      this.ws.close();
    } catch {}
    if (this.reconnecting) this.end(null);
  }
}

/** Input held while a terminal reconnects. */
const PTY_INPUT_HOLD = 64 << 10;
const TERMINAL_GONE =
  "The terminal's connection was cut and its shell is gone: the sandbox keeps a shell 60 s after a cut, and it could not be reached again in that time.";
const TERMINAL_LOST =
  "The terminal's connection was cut (the controller restarted or the network dropped) and its shell ended.";
const TERMINAL_LOST_FIX =
  "Open a new one with sandbox.pty(); processes started with spawn() are still running.";

function ptyAuthError(reason?: string): SandboxError {
  const trimmed = (reason ?? "").trim();
  const code = trimmed === "token_revoked" || trimmed === "token_expired" ? trimmed : "unauthorized";
  const message =
    code === "token_revoked"
      ? "token has been revoked"
      : code === "token_expired"
        ? "token has expired"
        : trimmed || "unauthorized";
  return makeApiError(401, { code, message, retryable: false }, code, message);
}

/** The error when a command's stream was cut before its start was confirmed and the sandbox cannot say whether it ran. */
function interrupted(cause: unknown): SandboxError {
  const why = cause instanceof Error ? `: ${cause.message}` : "";
  return new SandboxError(
    502,
    "exec_interrupted",
    `the connection broke before the command's start was confirmed, and this sandbox cannot say whether it started, so it was not sent again; it may or may not have run${why}`,
    {
      retryable: true,
      fix: "Check sandbox.processes.list() before running it again; sandboxes on the current agent version answer this themselves.",
    },
  );
}

function reattachFailed(cause: unknown, pid: number, seq: number, budgetMs: number): SandboxError {
  if (!pid) return interrupted(cause);
  const why = cause instanceof Error ? cause.message : String(cause);
  return new SandboxError(
    502,
    "reattach_failed",
    `the command's stream was cut and re-attaching to process ${pid} did not succeed within ${budgetMs / 1000} s: ${why}`,
    {
      retryable: true,
      pid,
      seq,
      fix: `Read the rest with GET /v1/sandboxes/<id>/processes/${pid}/output?from=${seq} once the sandbox answers.`,
    },
  );
}

/** Where push copies a folder, and where run runs a pushed command, unless told otherwise. */
const WORKDIR = "/work";

/** Dollars: 4 decimals from $0.01 up; below that two significant digits, trailing zeros trimmed ($0.0000042). */
export function formatCost(usd: number): string {
  if (usd >= 0.01) return usd.toFixed(4);
  if (!(usd > 0)) return "0";
  const d = Math.max(5, Math.ceil(-Math.log10(usd)) + 1);
  return usd.toFixed(d).replace(/0+$/, "").replace(/\.$/, "");
}

const sec = (ms: number) => `${(ms / 1000).toFixed(1)}s`;

/** The one line `run` prints: `exit 0 · 12.4s (start 1.4s, sync 0.3s, run 10.6s) · small · $0.00003 · sbx_abc deleted`. */
export function runSummary(r: Omit<RunResult, "stdout" | "stderr" | "summary">): string {
  const t = r.timings;
  const parts = [
    `start ${sec(t.startMs)}`,
    ...(t.syncMs ? [`sync ${sec(t.syncMs)}`] : []),
    `run ${sec(t.runMs)}`,
  ];
  const cost = formatCost(r.usage.costUsd);
  return `exit ${r.exitCode} · ${sec(t.totalMs)} (${parts.join(", ")}) · ${r.size} · $${cost} · ${r.sandboxId} ${r.outcome}`;
}

/** The warm-run label value: the first 12 hex digits of sha256(absolute push folder, or the working directory). */
async function runKey(push?: string): Promise<string> {
  const proc = (globalThis as { process?: { cwd?: () => string } }).process;
  const abs = push !== undefined ? (await nodeMods()).path.resolve(push) : (proc?.cwd?.() ?? "/");
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array(enc.encode(abs))));
  return [...digest.slice(0, 6)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// Local files (push and pull). The Node modules load on first use, so browsers and Workers still load the SDK.

interface Stat {
  mode: number;
  mtimeMs: number;
  isFile(): boolean;
  isDirectory(): boolean;
  isSymbolicLink(): boolean;
}

/** @internal */
export interface NodeMods {
  fs: {
    readFile(p: string): Promise<Uint8Array>;
    writeFile(p: string, d: Uint8Array, o?: { mode?: number }): Promise<void>;
    lstat(p: string): Promise<Stat>;
    readdir(
      p: string,
      o: { withFileTypes: true },
    ): Promise<Array<{ name: string } & Omit<Stat, "mode" | "mtimeMs">>>;
    readlink(p: string): Promise<string>;
    mkdir(p: string, o: { recursive: true }): Promise<unknown>;
    symlink(target: string, p: string): Promise<void>;
    chmod(p: string, mode: number): Promise<void>;
    rm(p: string, o: { force: true }): Promise<void>;
  };
  path: {
    resolve(...p: string[]): string;
    join(...p: string[]): string;
    dirname(p: string): string;
    relative(from: string, to: string): string;
    isAbsolute(p: string): boolean;
    sep: string;
  };
  zlib: { gzipSync(d: Uint8Array): Uint8Array; gunzipSync(d: Uint8Array): Uint8Array };
  git(dir: string, args: string[]): Promise<string | null>;
}

let mods: Promise<NodeMods> | undefined;

/** @internal */
export function nodeMods(): Promise<NodeMods> {
  const load = (m: string) => import(/* @vite-ignore */ `node:${m}`);
  mods ??= Promise.all([load("fs/promises"), load("path"), load("zlib"), load("child_process")]).then(
    ([fs, path, zlib, cp]) => ({
      fs,
      path,
      zlib,
      git: (dir, args) =>
        new Promise((resolve) =>
          cp.execFile(
            "git",
            ["-C", dir, ...args],
            { encoding: "utf8", maxBuffer: 1 << 28 },
            (err: unknown, out: string) => resolve(err ? null : out),
          ),
        ),
    }),
    (err) => {
      mods = undefined;
      throw new Error(`push and pull need local files (Node, Bun or Deno): ${err}`);
    },
  );
  return mods;
}

/** Paths under root to send, relative and with forward slashes: git's list inside a work tree, else a walk. */
async function collectFiles(n: NodeMods, root: string): Promise<string[]> {
  const listed = await n.git(root, ["ls-files", "-co", "--exclude-standard", "-z"]);
  if (listed !== null) return [...new Set(listed.split("\0").filter(Boolean))].sort();
  const out: string[] = [];
  const walk = async (rel: string): Promise<void> => {
    for (const e of await n.fs.readdir(rel ? n.path.join(root, rel) : root, { withFileTypes: true })) {
      if (e.name === ".git" || e.name === "node_modules") continue;
      const p = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) await walk(p);
      else out.push(p);
    }
  };
  await walk("");
  return out.sort();
}

function octal(buf: Uint8Array, off: number, len: number, v: number): void {
  buf.set(enc.encode(`${v.toString(8).padStart(len - 1, "0")}\0`), off);
}

function tarHeader(
  name: string,
  size: number,
  mode: number,
  mtime: number,
  type: string,
  link = "",
): Uint8Array {
  const h = new Uint8Array(512);
  h.set(enc.encode(name).subarray(0, 100), 0);
  octal(h, 100, 8, mode & 0o7777);
  octal(h, 108, 8, 0);
  octal(h, 116, 8, 0);
  octal(h, 124, 12, size);
  octal(h, 136, 12, Math.floor(mtime));
  h.fill(0x20, 148, 156);
  h[156] = type.charCodeAt(0);
  h.set(enc.encode(link).subarray(0, 100), 157);
  h.set(enc.encode("ustar\x0000"), 257);
  let sum = 0;
  for (const b of h) sum += b;
  h.set(enc.encode(`${sum.toString(8).padStart(6, "0")}\0 `), 148);
  return h;
}

/** A PAX record, "<len> <key>=<value>\n", where len counts the whole record including its own digits. */
function paxRecord(key: string, value: string): string {
  const body = ` ${key}=${value}\n`;
  let len = enc.encode(body).length;
  while (String(len).length + enc.encode(body).length !== len)
    len = String(len).length + enc.encode(body).length;
  return `${len}${body}`;
}

const pad512 = (n: number) => (512 - (n % 512)) % 512;

/** A ustar archive of the listed files (PAX headers for names or links over 100 bytes). */
/** @internal */
export async function tarFrom(n: NodeMods, root: string, paths: string[]): Promise<Uint8Array> {
  const chunks: Uint8Array[] = [];
  for (const rel of paths) {
    const abs = n.path.join(root, rel);
    let st: Stat;
    try {
      st = await n.fs.lstat(abs);
    } catch {
      continue; // tracked by git but deleted from the work tree
    }
    const type = st.isSymbolicLink() ? "2" : st.isFile() ? "0" : "";
    if (!type) continue; // directories (submodules) and special files
    const link = type === "2" ? await n.fs.readlink(abs) : "";
    const data = type === "0" ? await n.fs.readFile(abs) : new Uint8Array(0);
    const mtime = st.mtimeMs / 1000;
    if (enc.encode(rel).length > 100 || enc.encode(link).length > 100) {
      const pax = enc.encode(paxRecord("path", rel) + (link ? paxRecord("linkpath", link) : ""));
      chunks.push(
        tarHeader("././@PaxHeader", pax.length, 0o644, mtime, "x"),
        pax,
        new Uint8Array(pad512(pax.length)),
      );
    }
    chunks.push(
      tarHeader(rel, data.length, st.mode, mtime, type, link),
      data,
      new Uint8Array(pad512(data.length)),
    );
  }
  chunks.push(new Uint8Array(1024));
  const out = new Uint8Array(chunks.reduce((a, c) => a + c.length, 0));
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

function cstr(b: Uint8Array): string {
  const end = b.indexOf(0);
  return dec.decode(end < 0 ? b : b.subarray(0, end));
}

function readNum(b: Uint8Array): number {
  if ((b[0] ?? 0) & 0x80) {
    let v = (b[0] ?? 0) & 0x7f; // base-256, for sizes over 8 GiB
    for (const x of b.subarray(1)) v = v * 256 + x;
    return v;
  }
  return Number.parseInt(cstr(b).trim() || "0", 8);
}

/** Extracts a tar under root after checking every entry stays inside it; links are made last. Returns the file count. */
async function extractTar(n: NodeMods, tar: Uint8Array, root: string): Promise<number> {
  type Entry = { name: string; type: string; mode: number; data: Uint8Array; link: string };
  const entries: Entry[] = [];
  let next: { path?: string; linkpath?: string } = {};
  for (let off = 0; off + 512 <= tar.length; ) {
    const h = tar.subarray(off, off + 512);
    if (h.every((b) => b === 0)) break;
    const size = readNum(h.subarray(124, 136));
    const type = String.fromCharCode(h[156] ?? 0x30);
    const data = tar.subarray(off + 512, off + 512 + size);
    off += 512 + size + pad512(size);
    if (type === "x") {
      for (const rec of dec.decode(data).split("\n")) {
        const m = /^\d+ (path|linkpath)=(.*)$/s.exec(rec);
        if (m) next[m[1] as "path" | "linkpath"] = m[2];
      }
      continue;
    }
    if (type === "L" || type === "K") {
      next[type === "L" ? "path" : "linkpath"] = cstr(data);
      continue;
    }
    if (type === "g") continue;
    const prefix = dec.decode(h.subarray(257, 262)) === "ustar" ? cstr(h.subarray(345, 500)) : "";
    const name = next.path ?? (prefix ? `${prefix}/${cstr(h.subarray(0, 100))}` : cstr(h.subarray(0, 100)));
    const link = next.linkpath ?? cstr(h.subarray(157, 257));
    next = {};
    entries.push({ name, type, mode: readNum(h.subarray(100, 108)), data, link });
  }
  const inside = (name: string) => {
    const clean = name.replace(/^(\.\/)+/, "").replace(/\/+$/, "");
    if (!clean || clean === ".") return null;
    if (n.path.isAbsolute(clean) || clean.startsWith("/") || clean.split(/[\\/]/).includes(".."))
      throw new Error(`refusing to extract ${JSON.stringify(name)}: it would land outside ${root}`);
    return n.path.join(root, clean);
  };
  const planned = entries.map((e) => ({ ...e, target: inside(e.name) }));
  await n.fs.mkdir(root, { recursive: true });
  let files = 0;
  for (const e of planned) {
    if (!e.target) continue;
    if (e.type === "5") await n.fs.mkdir(e.target, { recursive: true });
    else if (e.type === "0" || e.type === "\0" || e.type === "7") {
      await n.fs.mkdir(n.path.dirname(e.target), { recursive: true });
      await n.fs.rm(e.target, { force: true });
      await n.fs.writeFile(e.target, e.data, { mode: e.mode & 0o777 });
      await n.fs.chmod(e.target, e.mode & 0o777);
      files++;
    }
  }
  for (const e of planned) {
    if (!e.target || e.type !== "2") continue;
    const dest = n.path.resolve(n.path.dirname(e.target), e.link);
    const rel = n.path.relative(root, dest);
    if (n.path.isAbsolute(e.link) || rel.startsWith("..") || n.path.isAbsolute(rel)) continue; // would point outside
    await n.fs.mkdir(n.path.dirname(e.target), { recursive: true });
    await n.fs.rm(e.target, { force: true });
    await n.fs.symlink(e.link, e.target);
    files++;
  }
  return files;
}
