/**
 * The `Sandbox` API: `Sandbox.create()`, then `sandbox.commands`, `sandbox.files` and `sandbox.pty`, on BlinkVM's
 * native API. Method names follow the ones agent developers already know from other sandbox SDKs, so moving code over
 * is mostly a change of the import line; see the table in docs/sandbox/migrate-from-e2b.md for every method and how it maps.
 *
 *     import { Sandbox } from "@blinkdotnew/blinkvm";
 *     const sbx = await Sandbox.create();              // BLINK_SANDBOX_API_KEY from the environment
 *     const r = await sbx.commands.run("node -v");
 *     await sbx.files.write("/tmp/a.txt", "hi");
 *     await sbx.kill();
 *
 * `sandbox.native` is the lower-level sandbox of the same id (SandboxClient's), with every native extra.
 */

import {
  AuthenticationError,
  CommandExitError,
  type CommandResult,
  FileNotFoundError,
  InvalidArgumentError,
  mapError,
  mapped,
  SandboxNotFoundError,
  TemplateError,
  TimeoutError,
} from "./errors.js";
import {
  bounded,
  type CreateOptions,
  type EdgeReadHint,
  type ExecEvent,
  type FileEntry,
  type SandboxInfo as NativeInfo,
  type Pty as NativePty,
  type Sandbox as NativeSandbox,
  type NetworkPolicy,
  type NodeTransport,
  ndjson,
  Process,
  qs,
  SandboxClient,
  SandboxError,
  type SecretRule,
  type SecretRuleInput,
  type StartHookState,
  savedLogin,
} from "./index.js";
import {
  E2B_DEFAULT_USER,
  ENSURE_E2B_USER,
  FS_PRELUDE,
  MKDIRS_AS_OWNER,
  PASSWD_FILE,
  probeAccountOf,
  probedUser,
  USER_FILE,
} from "./users.js";

/** The hosted BlinkVM API; BLINKVM_API_URL or `apiUrl` points the SDK at another deployment. */
export const DEFAULT_API_URL = "https://api.blinkvm.dev";
/** How long a command may run before it is killed, unless `timeoutMs` says otherwise (0: no limit). */
export const DEFAULT_COMMAND_TIMEOUT_MS = 60_000;
/** How long a new sandbox lives, unless `timeoutMs` says otherwise. */
export const DEFAULT_SANDBOX_TIMEOUT_MS = 300_000;
/** The longest a sandbox may live in one stretch (setTimeout and create accept up to this). */
export const MAX_SANDBOX_TIMEOUT_MS = 24 * 3600_000;
/** E2B-style "every address" selector, for `network.denyOut: [ALL_TRAFFIC]`. */
export const ALL_TRAFFIC = "0.0.0.0/0";

const enc = new TextEncoder();

function readEnv(name: string): string | undefined {
  const v = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env?.[name];
  return v ? v : undefined;
}

/** How the SDK reaches the API. Every option falls back to the environment, then the `blinkvm login` of the CLI. */
export interface ConnectionOpts {
  /** API key (starts with `odr_`). Default: BLINK_SANDBOX_API_KEY, then BLINKVM_API_KEY, then the CLI's login. */
  apiKey?: string;
  /** API URL. Default: BLINK_SANDBOX_URL (or BLINKVM_API_URL beside BLINKVM_API_KEY), then https://api.blinkvm.dev. */
  apiUrl?: string;
  /**
   * The domain sandbox ports are served under (`ports.host`). Default: BLINKVM_DOMAIN, else the API's host without its
   * `api.` (blinkvm.dev).
   */
  domain?: string;
  /** Timeout of each API request in ms (default 60 000; 0: none). */
  requestTimeoutMs?: number;
  /** Retries of idempotent requests and transient failures (429, 502, 503, 504, network). Default 4. */
  retries?: number;
  /** Aborts the call. */
  signal?: AbortSignal;
  /** Extra headers on every request. */
  headers?: Record<string, string>;
  /** A fetch to use instead of the global one. */
  fetch?: typeof fetch;
  /**
   * How long (in ms) Node keeps idle HTTP/1.1 connections to the API open across spaced calls.
   * Default 300 000 ms (5 min); 0 disables the custom keep-alive pool. Ignored when `fetch` is passed or outside Node.
   */
  keepAliveTimeoutMs?: number;
  /**
   * Optional interval in ms between lightweight `GET /` keep-warm pings during idle periods so the API socket and
   * edge Worker stay warm across long gaps. Default off.
   */
  keepWarmIntervalMs?: number;
  /**
   * Node.js HTTP keep-alive transport: `"node-http"` (default, built-in `node:https` / `node:http` with no extra
   * imports) or `"undici"` (opt-in; dynamically imports `undici` from the host application's `node_modules` and falls
   * back to `"node-http"` if absent). Ignored when `fetch` is passed, `keepAliveTimeoutMs` is 0, or outside Node.
   */
  transport?: NodeTransport;
  /** Accepted for compatibility; requests are not logged. */
  debug?: boolean;
}

interface Resolved {
  client: SandboxClient;
  apiUrl: string;
  domain: string;
  explicitDomain: boolean;
  conn: ConnectionOpts;
}

const clients = new Map<string, SandboxClient>();
/** For a key read from the environment or the saved login: its connection settings, without the key, to its client. */
const ambientClients = new Map<string, string>();

function resolve(opts: ConnectionOpts = {}): Resolved {
  // Each key goes only with the URL named beside it: BLINK_SANDBOX_API_KEY with BLINK_SANDBOX_URL, BLINKVM_API_KEY
  // with BLINKVM_API_URL, an apiKey with apiUrl, the CLI's saved login with its own URL; with none, the hosted API.
  const envKey = readEnv("BLINK_SANDBOX_API_KEY");
  const altKey = readEnv("BLINKVM_API_KEY");
  const saved = opts.apiKey || envKey || altKey ? undefined : savedLogin();
  const apiKey = opts.apiKey ?? envKey ?? altKey ?? saved?.token ?? "";
  if (!apiKey)
    throw new AuthenticationError("No BlinkVM API key.", 401, "unauthorized", {
      fix: "Pass apiKey, set BLINK_SANDBOX_API_KEY to a key from https://blinkvm.dev (it starts with odr_), or run `blinkvm login`.",
      retryable: false,
    });
  const pairedUrl = opts.apiKey
    ? (readEnv("BLINK_SANDBOX_URL") ?? readEnv("BLINKVM_API_URL"))
    : envKey
      ? readEnv("BLINK_SANDBOX_URL")
      : altKey
        ? readEnv("BLINKVM_API_URL")
        : saved?.url;
  const apiUrl = (opts.apiUrl ?? pairedUrl ?? DEFAULT_API_URL).replace(/\/+$/, "").replace(/\/v1$/, "");
  const explicitDomain = Boolean(opts.domain ?? readEnv("BLINKVM_DOMAIN"));
  const domain = (opts.domain ?? readEnv("BLINKVM_DOMAIN") ?? new URL(apiUrl).hostname.replace(/^api\./, ""))
    .replace(/^\.+|\.+$/g, "")
    .toLowerCase();
  // One client (and its host session) per connection's settings; a call's own timeout and signal never need a new one.
  const settings = [
    opts.retries ?? null,
    opts.requestTimeoutMs ?? null,
    opts.headers ?? null,
    opts.keepAliveTimeoutMs ?? null,
    opts.keepWarmIntervalMs ?? null,
    opts.transport ?? "node-http",
  ];
  const key = JSON.stringify([apiUrl, apiKey, ...settings]);
  let client = opts.fetch ? undefined : clients.get(key);
  if (!client) {
    client = new SandboxClient({
      baseUrl: apiUrl,
      apiKey,
      ...(opts.retries !== undefined ? { retries: opts.retries } : {}),
      // Bounds each control call whole, its retries included.
      ...(opts.requestTimeoutMs ? { requestTimeoutMs: opts.requestTimeoutMs } : {}),
      ...(opts.headers ? { headers: opts.headers } : {}),
      ...(opts.fetch ? { fetch: opts.fetch } : {}),
      ...(opts.keepAliveTimeoutMs !== undefined ? { keepAliveTimeoutMs: opts.keepAliveTimeoutMs } : {}),
      ...(opts.keepWarmIntervalMs !== undefined ? { keepWarmIntervalMs: opts.keepWarmIntervalMs } : {}),
      ...(opts.transport ? { transport: opts.transport } : {}),
    });
    if (!opts.fetch) clients.set(key, client);
  }
  if (!opts.fetch && !opts.apiKey) {
    // A rotated key (its environment variable or saved login changed), on a new client or a cached one: the old key's
    // client stops its keep-warm pings and leaves the cache. It is not closed: a call in flight on it, a caller that
    // passed that key, or a sandbox holding it keeps working.
    const slot = JSON.stringify([apiUrl, ...settings]);
    const old = ambientClients.get(slot);
    if (old && old !== key) {
      clients.get(old)?.stopKeepWarm();
      clients.delete(old);
    }
    ambientClients.set(slot, key);
  }
  return { client, apiUrl, domain, explicitDomain, conn: opts };
}

/**
 * Each sandbox's default user (users.ts; undefined: the native default), read once per client: a handle
 * `Sandbox.connect` opens again for the same sandbox reads nothing. A read that failed is forgotten, so the next call
 * reads again.
 */
const defaultUsers = new WeakMap<SandboxClient, Map<string, Promise<string | undefined>>>();

/** A call's own limits: `requestTimeoutMs` bounds the whole call (retries included), `signal` aborts it. */
export interface CallLimits {
  requestTimeoutMs?: number;
  signal?: AbortSignal;
}

// ------------------------------------------------------------------------------------------------------------------
// Types
// ------------------------------------------------------------------------------------------------------------------

export type SandboxState = "running" | "paused";

/** Who may reach what from the sandbox. Hosts (`api.example.com`, `*.example.com`) or IPv4 CIDRs. */
export interface SandboxNetworkOpts {
  /** Addresses the sandbox may reach. With `denyOut: [ALL_TRAFFIC]`, nothing else. */
  allowOut?: string[];
  /** IPv4 addresses or CIDRs the sandbox may not reach; `ALL_TRAFFIC` blocks everything not in allowOut. */
  denyOut?: string[];
}

export interface SandboxLifecycle {
  /** What happens when the timeout ends: "kill" (default) deletes the sandbox, "pause" keeps it paused. */
  onTimeout: "kill" | "pause";
  /**
   * With `onTimeout: "pause"`: the next call or request to the paused sandbox (commands, files, a port's URL, from any
   * program) resumes it, with the longer of 5 minutes and the create's timeout as its new lifetime. Default false.
   */
  autoResume?: boolean;
}

export interface SandboxOpts extends ConnectionOpts {
  /** Template name (`name` or `name:tag`), a public template, or a snapshot id from createSnapshot. Default "default". */
  template?: string;
  /**
   * An OCI image to start from instead of a template (`"ubuntu:24.04"`, any registry reference). The first create of
   * an image's digest runs on a machine of its own; later ones run from the image's template on a host once it is
   * built. Takes no `template` or `snapshot`.
   */
  image?: string;
  /** A named snapshot to start from (snapshots keep files and memory). */
  snapshot?: string;
  /** Key-value pairs kept with the sandbox; `Sandbox.list({ query: { metadata } })` filters on them. */
  metadata?: Record<string, string>;
  /** Environment variables of every command and terminal. */
  envs?: Record<string, string>;
  /** Environment variables that are never returned by the API and are masked as [REDACTED] in output and errors. */
  secrets?: Record<string, string>;
  /**
   * Credentials the sandbox never sees: the egress proxy adds `value` to requests to `hosts`, and the sandbox only
   * holds a placeholder. Keyed by name.
   */
  secretRules?: Record<string, SecretRuleInput>;
  /** Lifetime in ms from now (default 300 000). */
  timeoutMs?: number;
  /** vCPUs; with memoryMB, picks the smallest size that has both. */
  cpuCount?: number;
  /** Memory in MiB. */
  memoryMB?: number;
  /** A BlinkVM size name ("small", "medium", ...); wins over cpuCount and memoryMB. */
  size?: string;
  /** false: no network at all. Default true. */
  allowInternetAccess?: boolean;
  network?: SandboxNetworkOpts;
  lifecycle?: SandboxLifecycle;
  /** Pass the same key to repeat a create safely: the second call returns the first sandbox. */
  idempotencyKey?: string;
  /** Kept for compatibility: BlinkVM sandboxes are always isolated microVMs with private ports. */
  secure?: boolean;
  /** Mounted team volumes: mount path → volume name. */
  volumeMounts?: Record<string, string>;
  /** Started in the background once the sandbox runs. */
  startCmd?: string;
  /** Wait for the template's start command to be ready before returning (default true). */
  waitForStart?: boolean;
  /** Return 409 `not_ready` immediately when the caller's region has no ready clone for the template (default false). */
  requireReady?: boolean;
  /**
   * Kill the sandbox and throw a TemplateError (code `start_hook_failed`, with the hook's output) when the template's
   * start hook fails. Default false: the sandbox is returned, with `startHook` `"failed"` and `startHookOutput`.
   */
  killOnStartHookFailure?: boolean;
}

/** Runs a template's start hook, if it has one; it returns once the template's ready check passes. */
const START_HOOK_CMD = "[ -x /etc/e2b/start ] || exit 0; exec /etc/e2b/start";
/** How long the SDK's own run of a start hook may take (the hook gives up on its ready check after 120 s). */
const START_HOOK_TIMEOUT_MS = 130_000;
/** The end of a failed hook's output kept on the sandbox, as the API keeps it. */
const START_HOOK_OUTPUT_MAX = 4096;

export interface SandboxConnectOpts extends ConnectionOpts {
  /** Also sets the sandbox's remaining lifetime, in ms. */
  timeoutMs?: number;
  /**
   * Optional cached controller info and `edgeDataPlane` grant (>= 30 s remaining) for fast status checks via the
   * regional edge (`GET /v1/sandboxes/{id}`). Pass `false` to bypass automatic in-process caching.
   */
  edgeRead?: EdgeReadHint | false;
  /** Bypass automatic in-process edge-read hints and always call the controller. */
  fresh?: boolean;
}

export interface ConnectQuietOpts extends ConnectionOpts {
  /**
   * Optional cached controller info and `edgeDataPlane` grant (>= 30 s remaining) for fast status checks via the
   * regional edge (`GET /v1/sandboxes/{id}`). Pass `false` to bypass automatic in-process caching. Falls back silently
   * to the controller on any non-200, error or timeout.
   */
  edgeRead?: EdgeReadHint | false;
  /** Bypass automatic in-process edge-read hints and always call the controller. */
  fresh?: boolean;
}

/** What `getInfo` and `Sandbox.list` say about a sandbox. */
export interface SandboxInfo {
  sandboxId: string;
  templateId: string;
  name?: string;
  metadata: Record<string, string>;
  startedAt: Date;
  endAt: Date;
  state: SandboxState;
  cpuCount: number;
  memoryMB: number;
  envdVersion: string;
  /** BlinkVM's own status (starting, running, paused, ...). */
  status: NativeInfo["status"];
  lifecycle?: { onTimeout: "pause" | "kill"; autoResume: boolean };
  network?: NetworkPolicy;
  sandboxDomain?: string;
}

export interface SandboxListOpts extends ConnectionOpts {
  query?: {
    metadata?: Record<string, string>;
    state?: SandboxState[];
    template?: string;
    startedAfter?: Date;
  };
  /** Page size (default 100). */
  limit?: number;
  nextToken?: string;
}

export interface SandboxMetrics {
  timestamp: Date;
  cpuUsedPct: number;
  cpuCount: number;
  memUsed: number;
  memTotal: number;
  diskUsed: number;
  diskTotal: number;
}

export interface SnapshotInfo {
  snapshotId: string;
  names: string[];
  sandboxId?: string;
  createdAt?: Date;
  bytes?: number;
}

export interface CreateSnapshotOpts extends ConnectionOpts {
  /** A name for the snapshot (lowercase letters, digits and dashes); default a fresh `snap-…` id. */
  name?: string;
}

// ------------------------------------------------------------------------------------------------------------------
// Helpers
// ------------------------------------------------------------------------------------------------------------------

/** Labels the SDK keeps for itself never show as metadata; keys a label cannot hold go under this prefix, encoded. */
const INTERNAL_PREFIX = "e2b.";
const ESCAPED_KEY = `${INTERNAL_PREFIX}k.`;

function labelKeyOf(key: string): string {
  return key.includes(":") || key.startsWith(INTERNAL_PREFIX)
    ? `${ESCAPED_KEY}${encodeURIComponent(key)}`
    : key;
}

function metadataKeyOf(label: string): string | null {
  if (label.startsWith(ESCAPED_KEY)) {
    try {
      return decodeURIComponent(label.slice(ESCAPED_KEY.length));
    } catch {
      return null;
    }
  }
  return label.startsWith(INTERNAL_PREFIX) ? null : label;
}

function metadataOf(labels: Record<string, string> | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(labels ?? {})) {
    const key = metadataKeyOf(k);
    if (key !== null) out[key] = v;
  }
  return out;
}

function labelsOf(metadata: Record<string, string> | undefined): Record<string, string> | undefined {
  if (!metadata) return undefined;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(metadata)) out[labelKeyOf(k)] = String(v);
  return out;
}

const IPV4_CIDR = /^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/;

/** The network options as BlinkVM's policy. */
export function networkPolicyOf(
  allowInternet: boolean | undefined,
  n: SandboxNetworkOpts | undefined,
): NetworkPolicy | undefined {
  if (allowInternet === false) return { mode: "none" };
  if (!n || (!n.allowOut?.length && !n.denyOut?.length)) return undefined;
  const allow = n.allowOut ?? [];
  const deny = n.denyOut ?? [];
  const denyHosts = deny.filter((d) => !IPV4_CIDR.test(d));
  if (denyHosts.length)
    throw new InvalidArgumentError(
      `network.denyOut takes IPv4 addresses or CIDR blocks, not host names (${denyHosts.join(", ")})`,
      400,
      "bad_request",
      {
        fix: "Deny everything with denyOut: [ALL_TRAFFIC] and list the hosts the sandbox may reach in allowOut.",
      },
    );
  const allowCidrs = allow.filter((a) => IPV4_CIDR.test(a));
  const allowHosts = allow.filter((a) => !IPV4_CIDR.test(a));
  const denyAll = deny.includes(ALL_TRAFFIC);
  const denyCidrs = deny.filter((d) => d !== ALL_TRAFFIC);
  const ip = {
    ...(allowCidrs.length ? { allowCidrs } : {}),
    ...(denyCidrs.length ? { denyCidrs } : {}),
  };
  if (denyAll) {
    if (!allowHosts.length && !allowCidrs.length) return { mode: "none" };
    return {
      mode: "allowlist",
      allow: allowHosts,
      ...ip,
      ...(allowCidrs.length ? { cidrStrict: true } : {}),
    };
  }
  if (allowHosts.length) return { mode: "allowlist", allow: allowHosts, ...ip };
  return { mode: "open", ...ip };
}

function stateOf(status: NativeInfo["status"]): SandboxState {
  return status === "paused" || status === "pausing" ? "paused" : "running";
}

function templateOf(image: string | undefined): string {
  if (!image) return "default";
  return image.startsWith("template:") ? image.slice("template:".length) : image;
}

function infoOf(i: Partial<NativeInfo> & Pick<NativeInfo, "id" | "status">, domain: string): SandboxInfo {
  return {
    sandboxId: i.id,
    templateId: templateOf(i.image),
    metadata: metadataOf(i.labels),
    startedAt: new Date(i.createdAt ?? Date.now()),
    endAt: new Date(i.expiresAt || Date.now()),
    state: stateOf(i.status),
    status: i.status,
    cpuCount: i.vcpus ?? 0,
    memoryMB: i.memoryMB ?? 0,
    envdVersion: "blinkvm",
    ...(i.network ? { network: i.network } : {}),
    sandboxDomain: domain,
    // A sandbox the server resumes on traffic says so (any other answers as before, with no lifecycle).
    ...(i.autoResume === true ? { lifecycle: { onTimeout: "pause" as const, autoResume: true } } : {}),
  };
}

/**
 * Statuses a sandbox never comes back from. `ended`: its lifetime is over and it is kept only for an operator's
 * recovery of a refused checkpoint; a resume answers 409 sandbox_ended.
 */
function isGoneStatus(status: string): boolean {
  return status === "deleted" || status === "failed" || status === "stopping" || status === "ended";
}

/** A deleted, failed, stopping or ended sandbox is gone: SandboxNotFoundError with code `sandbox_gone`. */
function goneCheck(i: Pick<NativeInfo, "id" | "status">): void {
  if (isGoneStatus(i.status))
    throw new SandboxNotFoundError(`sandbox ${i.id} is ${i.status}`, 404, "sandbox_gone");
}

/**
 * Resumes a paused sandbox before a call goes again (autoResume), until its host runs it. A resume already under way
 * (the server's own automatic resume, or another caller's) or a pause still finishing is asked again after a short
 * wait, never taken from the shown status (it can lag the host); a sandbox already running again needs none. At most
 * 60 seconds.
 */
async function resumeForCall(native: NativeSandbox): Promise<void> {
  const deadline = Date.now() + 60_000;
  for (let delayMs = 100; ; delayMs = Math.min(delayMs * 2, 1000)) {
    try {
      // Each ask is bounded by what is left of the 60 seconds.
      await native.resume({ timeoutMs: Math.max(1, deadline - Date.now()) });
      return;
    } catch (e) {
      if (!(e instanceof SandboxError)) throw e;
      const underWay = e.code === "resume_in_progress" || e.code === "pausing";
      if (!underWay && (e.code === "already_running" || /not paused/.test(e.message))) return;
      if (!underWay || Date.now() + delayMs > deadline) throw e;
    }
    await new Promise((r) => setTimeout(r, delayMs));
  }
}

/** Polls `GET /v1/sandboxes/{id}` until transient `pausing`/`resuming` statuses settle (works on both microVM and relay). */
async function waitForStatusSettle(
  native: NativeSandbox,
  opts: { signal?: AbortSignal; maxWaitMs?: number } = {},
): Promise<NativeInfo> {
  const deadline = Date.now() + (opts.maxWaitMs ?? 120_000);
  let delayMs = 100;
  let info = native.info;
  while ((info.status === "pausing" || info.status === "resuming") && Date.now() < deadline) {
    if (opts.signal?.aborted) throw opts.signal.reason ?? new Error("aborted");
    const remainingMs = Math.max(1, deadline - Date.now());
    info = await native.refresh({
      ...(opts.signal ? { signal: opts.signal } : {}),
      timeoutMs: remainingMs,
    });
    if (info.status !== "pausing" && info.status !== "resuming") break;
    const sleepMs = Math.min(delayMs, Math.max(0, deadline - Date.now()));
    if (sleepMs > 0) {
      await new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => {
          opts.signal?.removeEventListener("abort", onAbort);
          resolve();
        }, sleepMs);
        const onAbort = () => {
          clearTimeout(timer);
          reject(opts.signal?.reason ?? new Error("aborted"));
        };
        opts.signal?.addEventListener("abort", onAbort, { once: true });
      });
    }
    delayMs = Math.min(delayMs * 2, 1000);
  }
  return info;
}

/**
 * True when `Sandbox.connect()` should fall back to legacy `GET /v1/sandboxes/{id}` + `sbx.connect()`:
 * - older controller lacking `POST /v1/sandboxes/{id}/connect` (`404 no route ...`, `405`, `501` except `not_configured`), or
 * - `403 scope_required` so default child tokens (`["read","exec","write"]`) and read-only tokens can still attach to a
 *   running sandbox without `timeoutMs` (paused or `timeoutMs` calls still fail accurately with `403 scope_required`).
 */
function shouldFallbackFromConnect(err: unknown): boolean {
  if (!(err instanceof SandboxError)) return false;
  if (err.status === 403 && err.code === "scope_required") return true;
  if (err.status === 405 || (err.status === 501 && err.code !== "not_configured")) return true;
  if (err.status !== 404 || err.code !== "not_found") return false;
  const raw = err.fix ? err.message.replace(` Fix: ${err.fix}`, "") : err.message;
  return /^no route\b/i.test(raw);
}

/**
 * A sandbox id as one DNS-safe word (`[a-z0-9]`), the form preview-host aliases (`X-Blink-Preview-Host`) and the
 * E2B-compatible endpoint name sandboxes by: a relay `sbx_<b32>` is `sbx<b32>`; a host `h-<hex>-<16 hex>` is `1`, the
 * host part's length in base 36, then both hex parts as one base-36 number; any other id is `0` and the id with `y`
 * escapes (`y`→`yy`, `-`→`yz`, `.`→`yd`, `_`→`yb`, an uppercase letter→`yu`+letter).
 */
export function previewHostIdOf(id: string): string {
  const relay = /^sbx_([a-z2-7]+)$/.exec(id);
  if (relay) return `sbx${relay[1]}`;
  const c = /^h-([0-9a-f]{1,14})-([0-9a-f]{16})$/.exec(id);
  if (c) {
    const host = c[1] as string;
    const width = Math.ceil(((host.length + 16) * 4) / Math.log2(36));
    return `1${host.length.toString(36)}${BigInt(`0x${host}${c[2]}`).toString(36).padStart(width, "0")}`;
  }
  const esc: Record<string, string> = { y: "yy", "-": "yz", ".": "yd", _: "yb" };
  let out = "0";
  for (const ch of id) out += esc[ch] ?? (ch >= "A" && ch <= "Z" ? `yu${ch.toLowerCase()}` : ch);
  return out;
}

/** One DNS label for a sandbox's port: `<port>-<id>`, as BlinkVM's preview hosts name it. */
function hostLabel(port: number, id: string): string {
  return `${port}-${id.replace("_", "-").toLowerCase()}`;
}

function toBytes(data: string | ArrayBuffer | ArrayBufferView): Uint8Array {
  if (typeof data === "string") return enc.encode(data);
  if (data instanceof Uint8Array) return data;
  if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  return new Uint8Array(data);
}

async function toBody(data: UploadData): Promise<Uint8Array | ReadableStream<Uint8Array>> {
  if (typeof data === "string" || data instanceof ArrayBuffer || ArrayBuffer.isView(data))
    return toBytes(data);
  if (typeof Blob !== "undefined" && data instanceof Blob) return new Uint8Array(await data.arrayBuffer());
  return data as ReadableStream<Uint8Array>;
}

/** The shortest lifetime BlinkVM takes: a shorter timeout is raised to it. */
export const MIN_SANDBOX_TIMEOUT_MS = 30_000;
const timeoutSecs = (ms: number) =>
  Math.ceil(Math.min(Math.max(ms, MIN_SANDBOX_TIMEOUT_MS), MAX_SANDBOX_TIMEOUT_MS) / 1000);

/** Picks the smallest size with at least `cpu` vCPUs and `mem` MiB. */
async function sizeFor(client: SandboxClient, cpu?: number, mem?: number): Promise<string | undefined> {
  if (!cpu && !mem) return undefined;
  const { sizes } = await client.sizes();
  const fit = sizes
    .filter((s) => !s.gpu && (!cpu || s.vcpus >= cpu) && (!mem || s.memoryGb * 1024 >= mem))
    .sort((a, b) => a.vcpus - b.vcpus || a.memoryGb - b.memoryGb)[0];
  if (!fit)
    throw new InvalidArgumentError(
      `no size has ${cpu ?? "any"} vCPUs and ${mem ?? "any"} MiB`,
      400,
      "bad_request",
      {
        fix: "List the sizes with `blinkvm sizes` and pass size, or ask for fewer vCPUs or less memory.",
      },
    );
  return fit.name;
}

// ------------------------------------------------------------------------------------------------------------------
// Sandbox
// ------------------------------------------------------------------------------------------------------------------

/**
 * Waits (ms) before each new ask of one fork: about 7.5 seconds in all. A fork refused because a network change of its
 * parent holds the parent's network lock (409 network_change_in_progress, refused before anything is made) is asked
 * again as a new fork (a new Idempotency-Key). One whose outcome is unknown (409 idempotency_in_progress, a timeout, 429,
 * 5xx, a lost answer) is asked again with the same key, so the controller answers what that fork made and never makes a
 * second. A key's answer is kept 24 h (far past these asks) and among the controller's newest 50,000: a key evicted by
 * that cap meanwhile could make a second child.
 */
export const FORK_RETRY_DELAYS_MS: readonly number[] = [250, 500, 1000, 2000, 4000];

/** How a failed ask of one fork goes on: as a new fork, again with the same key, or not at all. */
export function forkRetry(err: unknown): "new" | "same" | "final" {
  if (!(err instanceof SandboxError)) return "same";
  if (err.status === 409)
    return err.code === "network_change_in_progress"
      ? "new"
      : err.code === "idempotency_in_progress"
        ? "same"
        : "final";
  return err.status === 408 || err.status === 429 || err.status >= 500 || err.status === 0 ? "same" : "final";
}

/**
 * What a fork run that a timeout or an abort cut short carries: `forks`, the sandboxes it made, and `pendingKey`, the
 * Idempotency-Key of the fork it was waiting on when it stopped. That fork may have been made: ask
 * `Sandbox.fork(parentId, { count: 1, idempotencyKey: pendingKey })` to get it (the controller answers what that key
 * made, or makes it once).
 */
export interface ForkInterrupted {
  forks: Sandbox[];
  pendingKey?: string;
}

/** `count` for fork: a whole number from 1 (1 with an `idempotencyKey`), checked before anything is sent. */
function forkCount(count: unknown, idempotencyKey?: unknown): number {
  const n = count === undefined ? 1 : count;
  if (typeof n !== "number" || !Number.isSafeInteger(n) || n < 1)
    throw new InvalidArgumentError(`count must be a whole number from 1, got ${String(count)}`);
  if (idempotencyKey !== undefined && (typeof idempotencyKey !== "string" || !idempotencyKey || n !== 1))
    throw new InvalidArgumentError("idempotencyKey names one fork: send it with count 1 (or no count)");
  return n;
}

/** A wait that ends early, rejecting, when `signal` aborts. */
function waitOrAbort(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal.aborted) return reject(signal.reason);
    const onAbort = () => {
      clearTimeout(t);
      reject(signal.reason);
    };
    const t = setTimeout(() => {
      signal.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal.addEventListener("abort", onAbort, { once: true });
  });
}

export class Sandbox {
  /** The sandbox's id. */
  readonly sandboxId: string;
  /** The domain its ports are served under (`ports.host`). Uses the regional edge domain when active unless overridden. */
  get sandboxDomain(): string {
    return !this._r.explicitDomain && this.native.info.edgeDataPlane?.domain
      ? this.native.info.edgeDataPlane.domain
      : this._r.domain;
  }
  /**
   * What the template's start hook did before create returned: `ready`, `failed`, `timeout`, or `skipped` (nothing of
   * the template's ran). Undefined for a sandbox not made by `Sandbox.create` from a template.
   */
  startHook?: StartHookState;
  /** With `startHook` `failed` or `timeout`: the end of the hook's output (at most 4 KiB, secrets masked). */
  startHookOutput?: string;
  /** True when the create was an Idempotency-Key replay, which never keeps the hook's output. */
  startHookOutputOmitted?: boolean;
  /** The id as one DNS-safe word, for preview-host aliases (`<port>-<previewHostId>-<token>.<domain>`). */
  get previewHostId(): string {
    return previewHostIdOf(this.sandboxId);
  }
  /** Files: read, write, list, watch, upload and download. */
  readonly files: Filesystem;
  /** Commands: run, run in the background, stream, stdin, kill. */
  readonly commands: Commands;
  /** Interactive terminals. */
  readonly pty: Pty;
  /** Ports: the host that serves one, a signed preview URL, its private token, and fetches with the API key. */
  readonly ports: Ports;
  /** The lower-level sandbox of this id, with BlinkVM's native extras (fork, push, pull, logs, AI usage...). */
  readonly native: NativeSandbox;
  /** @internal */
  readonly _r: Resolved;
  /** @internal */
  readonly _autoResume: boolean;
  /** @internal The create's envs, handed to each runCode (the code server's kernels do not read them otherwise). */
  _envs: Record<string, string> = {};

  /** @internal Use Sandbox.create or Sandbox.connect. */
  constructor(native: NativeSandbox, r: Resolved, opts: { autoResume?: boolean } = {}) {
    this.native = native;
    this._r = r;
    this._autoResume = opts.autoResume ?? false;
    this.sandboxId = native.id;
    this.files = new Filesystem(this);
    this.commands = new Commands(this);
    this.pty = new Pty(this);
    this.ports = new Ports(this);
  }

  // ---------------------------------------------------------------- statics

  /**
   * Opens (or refreshes) the HTTP/1.1 keep-alive connection to the API before the first create.
   * Safe to call on server startup with the same connection options passed to `Sandbox.create`.
   */
  static async warm(opts: ConnectionOpts = {}): Promise<void> {
    const r = resolve(opts);
    await mapped("other", () => r.client.warm(opts.signal));
  }

  /**
   * Creates a sandbox and waits until it runs. `Sandbox.create()`, `Sandbox.create("my-template")` or
   * `Sandbox.create({ template, envs, metadata, timeoutMs, ... })`.
   */
  static async create<S extends typeof Sandbox>(this: S, opts?: SandboxOpts): Promise<InstanceType<S>>;
  static async create<S extends typeof Sandbox>(
    this: S,
    template: string,
    opts?: SandboxOpts,
  ): Promise<InstanceType<S>>;
  static async create<S extends typeof Sandbox>(
    this: S,
    a?: string | SandboxOpts,
    b?: SandboxOpts,
  ): Promise<InstanceType<S>> {
    const opts: SandboxOpts = typeof a === "string" ? { ...b, template: a } : { ...a };
    // An image is checked before any call: never with a template or a snapshot (a template is named with `template`).
    if (opts.image !== undefined) {
      const named = opts.template && opts.template !== "default" && opts.template !== "base";
      if (typeof opts.image !== "string" || !opts.image || named || opts.snapshot)
        throw new InvalidArgumentError(
          'image takes a registry reference ("ubuntu:24.04"), and no template or snapshot with it',
          400,
          "bad_request",
        );
    }
    const r = resolve(opts);
    const size = opts.size ?? (await mapped("other", () => sizeFor(r.client, opts.cpuCount, opts.memoryMB)));
    const network = networkPolicyOf(opts.allowInternetAccess, opts.network);
    const base: CreateOptions = {
      ...(size ? { size } : {}),
      ...(opts.envs ? { env: opts.envs } : {}),
      ...(opts.secrets ? { secrets: opts.secrets } : {}),
      ...(opts.secretRules ? { secretRules: opts.secretRules } : {}),
      ...(opts.metadata ? { labels: labelsOf(opts.metadata), metadata: opts.metadata } : {}),
      ...(network ? { network } : {}),
      ttlSeconds: timeoutSecs(opts.timeoutMs ?? DEFAULT_SANDBOX_TIMEOUT_MS),
      ...(opts.lifecycle?.onTimeout === "pause" ? { onTimeout: "pause" as const } : {}),
      // With a pause at the timeout the server resumes it on traffic (any program's, a port's URL too); without one, the
      // SDK's own resume of a sandbox paused by hand stays the only one, as before.
      ...(opts.lifecycle?.onTimeout === "pause" && opts.lifecycle.autoResume ? { autoResume: true } : {}),
      ...(opts.idempotencyKey ? { idempotencyKey: opts.idempotencyKey } : {}),
      ...(opts.requireReady !== undefined ? { requireReady: opts.requireReady } : {}),
      ...(opts.signal ? { signal: opts.signal } : {}),
      ...(opts.startCmd ? { startCmd: opts.startCmd } : {}),
      ...(opts.volumeMounts
        ? { volumes: Object.entries(opts.volumeMounts).map(([mountPath, name]) => ({ name, mountPath })) }
        : {}),
    };
    const template =
      opts.template && opts.template !== "default" && opts.template !== "base" ? opts.template : undefined;
    if (opts.image !== undefined) base.image = opts.image;
    let native: NativeSandbox;
    // A sandbox from a snapshot keeps the snapshot's metadata at create: the caller's is set right after.
    let snapshotted = false;
    const fromSnapshot = async (snapshot: string) => {
      snapshotted = true;
      const { labels, metadata, ...rest } = base;
      const n = await r.client.create({ ...rest, snapshot });
      if (labels || metadata) {
        try {
          // The metadata update's answer replaces the create's: the create's startHook outcome is kept.
          const { startHook, startHookOutput, startHookOutputOmitted } = n.info;
          await n.update({ ...(labels ? { labels } : {}), ...(metadata ? { metadata } : {}) });
          n.info = {
            ...n.info,
            ...(startHook ? { startHook } : {}),
            ...(startHookOutput !== undefined ? { startHookOutput } : {}),
            ...(startHookOutputOmitted ? { startHookOutputOmitted } : {}),
          };
        } catch (err) {
          await n.delete().catch(() => {});
          throw err;
        }
      }
      return n;
    };
    if (opts.snapshot || template?.startsWith("snap-")) {
      native = await mapped("template", () => fromSnapshot((opts.snapshot ?? template) as string));
    } else {
      try {
        native = await r.client.create({ ...base, ...(template ? { template } : {}) });
      } catch (err) {
        // A name that is no template may be a named snapshot (createSnapshot({ name })).
        if (
          template &&
          err instanceof SandboxError &&
          (err.status === 404 || err.code === "unknown_template")
        ) {
          native = await mapped("template", () => fromSnapshot(template)).catch(() => {
            throw mapError(err, "template");
          });
        } else throw mapError(err, "template");
      }
    }
    // A template's start command (Template.startCommand) is running and ready before create returns. A relay create runs
    // the start hook itself and says how it went (startHook); a host create (or an older controller) says nothing, and
    // then the SDK runs the hook, which returns at once when the template has none or its service already runs.
    let hook: { state?: StartHookState; output?: string; omitted?: boolean } = {
      ...(native.info.startHook ? { state: native.info.startHook } : {}),
      ...(native.info.startHookOutput !== undefined ? { output: native.info.startHookOutput } : {}),
      ...(native.info.startHookOutputOmitted ? { omitted: true } : {}),
    };
    if (template && !snapshotted && opts.waitForStart !== false && !hook.state) {
      const t0 = Date.now();
      let res: Awaited<ReturnType<NativeSandbox["exec"]>>;
      try {
        res = await native.exec(START_HOOK_CMD, { timeoutMs: START_HOOK_TIMEOUT_MS });
      } catch (err) {
        // The hook's run itself could not be answered: the sandbox's state is unknown, so it is not handed back.
        await native.delete().catch(() => {});
        throw mapError(err, "template");
      }
      // The streams are masked one by one, so the joined output is masked again: a secret split across stdout and
      // stderr never comes back whole.
      const tail = r.client
        ._maskErrorText(native._mask(`${res.stdout}${res.stderr}`))
        .slice(-START_HOOK_OUTPUT_MAX);
      // Killed at its limit: by a signal, or exit -1 where the signal is not reported (as command timeouts are told).
      const killed = Boolean(res.signal) || res.exitCode < 0 || res.exitCode === 137;
      hook =
        res.exitCode === 0
          ? { state: "ready" }
          : {
              state: killed && Date.now() - t0 >= START_HOOK_TIMEOUT_MS - 250 ? "timeout" : "failed",
              output: tail,
            };
    }
    // The API key and the create's secrets never reach the sandbox's fields or an error, whatever the hook printed.
    if (hook.output !== undefined) hook.output = r.client._maskErrorText(native._mask(hook.output));
    if (hook.state === "failed" && opts.killOnStartHookFailure) {
      await native.delete().catch(() => {});
      throw new TemplateError(
        `the template's start hook failed${hook.output ? `: ${hook.output.slice(-1000)}` : ""}`,
        500,
        "start_hook_failed",
      );
    }
    const made = new this(native, r, { autoResume: opts.lifecycle?.autoResume ?? false }) as InstanceType<S>;
    if (hook.state) made.startHook = hook.state;
    if (hook.output !== undefined) made.startHookOutput = hook.output;
    if (hook.omitted) made.startHookOutputOmitted = true;
    if (opts.envs) made._envs = { ...opts.envs };
    return made;
  }

  /** Attaches to a running or paused sandbox by id in one request; a paused one is resumed. */
  static async connect<S extends typeof Sandbox>(
    this: S,
    sandboxId: string,
    opts: SandboxConnectOpts = {},
  ): Promise<InstanceType<S>> {
    const r = resolve(opts);
    const outerTimeoutMs = opts.requestTimeoutMs ?? r.client.requestTimeoutMs;
    return await mapped("sandbox", () =>
      bounded(
        { signal: opts.signal, timeoutMs: opts.requestTimeoutMs },
        r.client.requestTimeoutMs,
        async (signal) => {
          if (!opts.fresh && opts.edgeRead !== false) {
            const fast = await r.client._tryCachedEdgeRead(sandboxId, {
              ...(opts.edgeRead ? { edgeRead: opts.edgeRead } : {}),
              ...(opts.timeoutMs ? { minRemainingTtlMs: timeoutSecs(opts.timeoutMs) * 1000 + 5_000 } : {}),
              ...(signal ? { signal } : {}),
              ...(outerTimeoutMs !== undefined ? { timeoutMs: outerTimeoutMs } : {}),
            });
            if (fast) return new this(fast, r) as InstanceType<S>;
          }
          signal?.throwIfAborted();
          let native: NativeSandbox;
          try {
            native = await r.client.connect(sandboxId, {
              ...(opts.timeoutMs ? { ttlSeconds: timeoutSecs(opts.timeoutMs) } : {}),
              wait: true,
              ...(signal ? { signal } : {}),
            });
          } catch (err) {
            if (!shouldFallbackFromConnect(err)) throw mapError(err, "sandbox");
            // Rolling-deploy fallback for older controllers lacking POST /connect, and scope fallback for read-only /
            // default child tokens (`["read","exec","write"]`) attaching to an already-running sandbox without timeoutMs.
            const legacy = await mapped("sandbox", () =>
              r.client.get(sandboxId, {
                fresh: true,
                ...(signal ? { signal } : {}),
              }),
            );
            const sbx = new this(legacy, r) as InstanceType<S>;
            await sbx.connect({ ...opts, ...(signal ? { signal } : {}) });
            return sbx;
          }
          const sbx = new this(native, r) as InstanceType<S>;
          const st = native.info.status;
          if (st === "pausing" || st === "resuming") {
            await mapped("sandbox", async () => {
              const settled = await waitForStatusSettle(native, {
                ...(signal ? { signal } : {}),
                ...(opts.requestTimeoutMs ? { maxWaitMs: opts.requestTimeoutMs } : {}),
              });
              goneCheck(settled);
              const callOpts = {
                ...(signal ? { signal } : {}),
              };
              if (settled.status === "paused") {
                await native.resume({
                  ...(opts.timeoutMs ? { ttlSeconds: timeoutSecs(opts.timeoutMs), extendOnly: true } : {}),
                  wait: true,
                  ...callOpts,
                });
              } else if (opts.timeoutMs) {
                await native.setTimeout(timeoutSecs(opts.timeoutMs), { extendOnly: true, ...callOpts });
              }
            });
          } else {
            goneCheck(native.info);
          }
          return sbx;
        },
      ),
    );
  }

  /** Lists the team's sandboxes, a page at a time: `for await (const s of Sandbox.list())` or `nextItems()`. */
  static list(opts: SandboxListOpts = {}): SandboxPaginator {
    return new SandboxPaginator(opts);
  }

  /** Deletes a sandbox. Returns false when it did not exist. */
  static async kill(sandboxId: string, opts: ConnectionOpts = {}): Promise<boolean> {
    const r = resolve(opts);
    try {
      await r.client.json(`/v1/sandboxes/${sandboxId}`, { method: "DELETE", idempotent: true });
      r.client._forgetSandbox(sandboxId);
      return true;
    } catch (err) {
      if (err instanceof SandboxError && err.status === 404) {
        r.client._forgetSandbox(sandboxId);
        return false;
      }
      throw mapError(err, "sandbox");
    }
  }

  static async getInfo(sandboxId: string, opts: ConnectionOpts = {}): Promise<SandboxInfo> {
    const r = resolve(opts);
    const key = r.client._apiKey();
    const i = await mapped("sandbox", () =>
      bounded({ signal: opts.signal, timeoutMs: opts.requestTimeoutMs }, undefined, (signal) =>
        r.client.json<NativeInfo>(
          `/v1/sandboxes/${sandboxId}`,
          {
            idempotent: true,
            ...(signal ? { signal } : {}),
          },
          key,
        ),
      ),
    );
    await r.client._rememberEdgeRead(i, key);
    goneCheck(i);
    return infoOf(i, !r.explicitDomain && i.edgeDataPlane?.domain ? i.edgeDataPlane.domain : r.domain);
  }

  static async getMetrics(sandboxId: string, opts: ConnectionOpts = {}): Promise<SandboxMetrics[]> {
    return (await Sandbox.connectQuiet(sandboxId, opts)).getMetrics();
  }

  static async setTimeout(sandboxId: string, timeoutMs: number, opts: ConnectionOpts = {}): Promise<void> {
    const r = resolve(opts);
    const key = r.client._apiKey();
    const i = await mapped("sandbox", () =>
      r.client.json<NativeInfo | undefined>(
        `/v1/sandboxes/${sandboxId}/timeout`,
        {
          body: { ttlSeconds: timeoutSecs(timeoutMs) },
        },
        key,
      ),
    );
    if (i?.id) await r.client._rememberEdgeRead(i, key);
  }

  static async pause(sandboxId: string, opts: ConnectionOpts = {}): Promise<boolean> {
    return (await Sandbox.connectQuiet(sandboxId, opts)).pause();
  }

  /** @deprecated Use `Sandbox.pause(id)`; this name goes in the next major release. */
  static betaPause(sandboxId: string, opts: ConnectionOpts = {}): Promise<boolean> {
    return Sandbox.pause(sandboxId, opts);
  }

  /** Resumes a paused sandbox in 1 RTT (`POST /resume`), falling back to `connect()` if pausing or already running. */
  static async resume<S extends typeof Sandbox>(
    this: S,
    sandboxId: string,
    opts: SandboxConnectOpts = {},
  ): Promise<InstanceType<S>> {
    const r = resolve(opts);
    try {
      const info = await mapped("sandbox", () =>
        r.client.resume(sandboxId, {
          ...(opts.timeoutMs ? { ttlSeconds: timeoutSecs(opts.timeoutMs), extendOnly: true } : {}),
          wait: true,
          ...(opts.signal ? { signal: opts.signal } : {}),
          ...(opts.requestTimeoutMs ? { timeoutMs: opts.requestTimeoutMs } : {}),
        }),
      );
      if (info.status === "pausing") {
        return await this.connect(sandboxId, opts);
      }
      goneCheck(info);
      const native = r.client.sandbox(info.id, info);
      return new this(native, r) as InstanceType<S>;
    } catch (err) {
      if (
        err instanceof SandboxError &&
        (err.code === "already_running" || err.code === "pausing" || err.code === "resume_in_progress")
      ) {
        return await this.connect(sandboxId, opts);
      }
      throw err;
    }
  }

  static async updateNetwork(
    sandboxId: string,
    network: SandboxNetworkOpts & { allowInternetAccess?: boolean },
    opts: ConnectionOpts = {},
  ) {
    return (await Sandbox.connectQuiet(sandboxId, opts)).updateNetwork(network);
  }

  static async createSnapshot(sandboxId: string, opts: CreateSnapshotOpts = {}): Promise<SnapshotInfo> {
    return (await Sandbox.connectQuiet(sandboxId, opts)).createSnapshot(opts);
  }

  static listSnapshots(opts: ConnectionOpts & { sandboxId?: string } = {}): SnapshotPaginator {
    return new SnapshotPaginator(opts);
  }

  static async deleteSnapshot(snapshotId: string, opts: ConnectionOpts = {}): Promise<boolean> {
    const r = resolve(opts);
    try {
      await r.client.json(`/v1/snapshots/${encodeURIComponent(snapshotId)}`, {
        method: "DELETE",
        idempotent: true,
      });
      return true;
    } catch (err) {
      if (err instanceof SandboxError && err.status === 404) return false;
      throw mapError(err);
    }
  }

  /** New sandboxes from this one's current files and memory; each entry is a sandbox, or the error that stopped it. */
  static async fork<S extends typeof Sandbox>(
    this: S,
    sandboxId: string,
    opts: ConnectionOpts & {
      count?: number;
      timeoutMs?: number;
      metadata?: Record<string, string>;
      idempotencyKey?: string;
    } = {},
  ): Promise<Array<InstanceType<S> | Error>> {
    // Checked before anything is sent, the parent's read included.
    forkCount(opts.count, opts.idempotencyKey);
    opts.signal?.throwIfAborted();
    const sbx = await (this as typeof Sandbox).connectQuiet(sandboxId, opts);
    return sbx.fork(opts) as Promise<Array<InstanceType<S> | Error>>;
  }

  /** @internal A handle without resuming. */
  static async connectQuiet(sandboxId: string, opts: ConnectQuietOpts = {}): Promise<Sandbox> {
    const r = resolve(opts);
    return new Sandbox(
      await mapped("sandbox", () =>
        r.client.get(sandboxId, {
          edgeRead: opts.edgeRead === undefined ? true : opts.edgeRead,
          ...(opts.fresh ? { fresh: true } : {}),
          ...(opts.signal ? { signal: opts.signal } : {}),
          ...(opts.requestTimeoutMs !== undefined ? { timeoutMs: opts.requestTimeoutMs } : {}),
        }),
      ),
      r,
    );
  }

  // ---------------------------------------------------------------- instance

  /** Resumes the sandbox if it is paused, and optionally extends (never shortens) its remaining lifetime. */
  async connect(opts: SandboxConnectOpts = {}): Promise<this> {
    await mapped("sandbox", async () => {
      let st = this.native.info.status;
      if (st === "pausing") {
        st = (await this.native.waitReady(120).catch(() => this.native.refresh())).status;
      }
      if (st === "paused") {
        await this.native.resume(
          opts.timeoutMs ? { ttlSeconds: timeoutSecs(opts.timeoutMs), extendOnly: true } : {},
        );
      } else if (isGoneStatus(st)) {
        throw new SandboxNotFoundError(`sandbox ${this.sandboxId} is ${st}`, 404, "sandbox_gone");
      } else if (opts.timeoutMs) {
        await this.native.setTimeout(timeoutSecs(opts.timeoutMs), { extendOnly: true });
      }
    });
    return this;
  }

  /** @deprecated Use `sandbox.ports.host(port)`; this name goes in the next major release. */
  getHost(port: number): string {
    return this.ports.host(port);
  }

  /** @deprecated Use `sandbox.ports.previewUrl(port)`; this name goes in the next major release. */
  getPreviewUrl(port: number, opts: { ttlSeconds?: number; fresh?: boolean } = {}): Promise<string> {
    return this.ports.previewUrl(port, opts);
  }

  /** @deprecated Use `sandbox.ports.fetch(port, path)`; this name goes in the next major release. */
  fetchPort(
    port: number,
    path = "/",
    init: { method?: string; headers?: Record<string, string>; body?: string | Uint8Array } = {},
  ) {
    return this.ports.fetch(port, path, init);
  }

  /** Whether the sandbox is running (false when paused or gone). */
  async isRunning(_opts: { requestTimeoutMs?: number; signal?: AbortSignal } = {}): Promise<boolean> {
    try {
      const i = await this.native.refresh();
      return i.status === "running";
    } catch (err) {
      if (err instanceof SandboxError && err.status === 404) return false;
      throw mapError(err, "sandbox");
    }
  }

  /** Sets the remaining lifetime, from now, in ms. */
  async setTimeout(timeoutMs: number): Promise<void> {
    await this.call(() => this.native.setTimeout(timeoutSecs(timeoutMs)));
  }

  /** Changes who the sandbox may reach, live. */
  async updateNetwork(network: SandboxNetworkOpts & { allowInternetAccess?: boolean }): Promise<void> {
    const policy = networkPolicyOf(network.allowInternetAccess, network) ?? { mode: "open" as const };
    await this.call(() => this.native.update({ network: policy }));
  }

  /** Replaces the sandbox's metadata. Re-reads authoritative labels from the controller when this handle came from the edge-read cache. */
  async setMetadata(metadata: Record<string, string>): Promise<void> {
    const labels = this.native._fromEdgeReadCache
      ? (await this.call(() => this.native._fetchFreshInfo())).labels
      : this.native.info.labels;
    const keep = Object.fromEntries(Object.entries(labels ?? {}).filter(([k]) => metadataKeyOf(k) === null));
    await this.call(() => this.native.update({ labels: { ...keep, ...labelsOf(metadata) }, metadata }));
  }

  /** Sets environment variables for commands and terminals started from now on (null removes one). */
  async setEnvs(envs: Record<string, string | null>): Promise<void> {
    await this.call(() => this.native.update({ env: envs }));
    for (const [k, v] of Object.entries(envs)) {
      if (v === null) delete this._envs[k];
      else this._envs[k] = v;
    }
  }

  /** Deletes the sandbox. Returns false when it was already gone. */
  async kill(_opts: { requestTimeoutMs?: number; signal?: AbortSignal } = {}): Promise<boolean> {
    try {
      await this.native.delete();
      return true;
    } catch (err) {
      if (err instanceof SandboxError && err.status === 404) return false;
      throw mapError(err, "sandbox");
    }
  }

  /** Pauses the sandbox with its memory; `Sandbox.connect(id)` resumes it where it was. */
  async pause(): Promise<boolean> {
    try {
      const st = this.native.info.status;
      if (st === "paused") return false;
      await this.native.pause();
      return true;
    } catch (err) {
      throw mapError(err, "sandbox");
    }
  }

  /** @deprecated Use `sandbox.pause()`; this name goes in the next major release. */
  betaPause(): Promise<boolean> {
    return this.pause();
  }

  /** Resumes a paused sandbox. */
  async resume(opts: { timeoutMs?: number } = {}): Promise<this> {
    return this.connect(opts);
  }

  /** Saves the sandbox's files and memory as a snapshot; `Sandbox.create(snapshotId)` starts new sandboxes from it. */
  async createSnapshot(opts: CreateSnapshotOpts = {}): Promise<SnapshotInfo> {
    const name = opts.name ?? `snap-${crypto.randomUUID().replace(/-/g, "").slice(0, 20)}`;
    const s = await this.call(() => this.native.snapshot(name));
    return {
      snapshotId: s.name,
      names: [s.name],
      sandboxId: s.sandboxId,
      ...(s.createdAt ? { createdAt: new Date(s.createdAt) } : {}),
      ...(typeof s.bytes === "number" ? { bytes: s.bytes } : {}),
    };
  }

  listSnapshots(opts: ConnectionOpts = {}): SnapshotPaginator {
    return new SnapshotPaginator({ ...this._r.conn, ...opts, sandboxId: this.sandboxId });
  }

  /**
   * New sandboxes from this one's current files and memory, one after another (a fork holds its parent's network lock
   * while it copies the parent, so forks sent together would refuse each other). Each entry is a sandbox, or the error
   * that stopped it: the first fork that fails for good ends the run, and the ones after it get the same error, unsent.
   * `requestTimeoutMs` bounds the whole run and `signal` ends it: either rejects at once, its error a ForkInterrupted
   * (`forks` made, and `pendingKey` for a fork that may have been made). `idempotencyKey` (count 1) asks for the fork that
   * key made, such as a `pendingKey`. FORK_RETRY_DELAYS_MS says how one fork is asked again.
   */
  async fork(
    opts: {
      count?: number;
      timeoutMs?: number;
      metadata?: Record<string, string>;
      idempotencyKey?: string;
    } & CallLimits = {},
  ): Promise<Array<this | Error>> {
    const n = forkCount(opts.count, opts.idempotencyKey);
    const ctor = this.constructor as new (n: NativeSandbox, r: Resolved, o: { autoResume?: boolean }) => this;
    const ms = opts.requestTimeoutMs;
    const ctl = new AbortController();
    const timer = ms
      ? setTimeout(
          () =>
            ctl.abort(
              new SandboxError(
                408,
                "request_timeout",
                `fork did not finish within ${ms} ms (requestTimeoutMs)`,
                {
                  retryable: true,
                },
              ),
            ),
          ms,
        )
      : undefined;
    const signal = opts.signal ? AbortSignal.any([opts.signal, ctl.signal]) : ctl.signal;
    // Through a host directly there is no Idempotency-Key: only a refusal made before the fork is asked again.
    const keyed = this.native.path !== "host";
    // The key of a fork whose outcome is not known yet (sent, no final answer): what a cut-short run hands back.
    let pending: string | undefined;
    const one = async (first: string | undefined): Promise<this | Error> => {
      let key = first ?? crypto.randomUUID();
      for (let i = 0; ; i++) {
        signal.throwIfAborted();
        pending = keyed ? key : undefined;
        try {
          const child = await this.native.fork({
            ...(opts.timeoutMs ? { ttlSeconds: timeoutSecs(opts.timeoutMs) } : {}),
            ...(opts.metadata ? { labels: labelsOf(opts.metadata) } : {}),
            idempotencyKey: key,
            signal,
          });
          pending = undefined;
          return new ctor(child, this._r, { autoResume: this._autoResume });
        } catch (err) {
          if (signal.aborted) throw signal.reason;
          const how = forkRetry(err);
          // A refusal for good, or one made before anything (the lock): nothing of this key is left to find.
          if (how !== "same") pending = undefined;
          const wait = FORK_RETRY_DELAYS_MS[i];
          if (wait === undefined || how === "final" || (how === "same" && !keyed))
            return mapError(err, "sandbox") as Error;
          if (how === "new") key = crypto.randomUUID();
          await waitOrAbort(wait, signal);
        }
      }
    };
    const out: Array<this | Error> = [];
    try {
      while (out.length < n) {
        const r = await one(out.length === 0 ? opts.idempotencyKey : undefined);
        if (r instanceof Error) {
          while (out.length < n) out.push(r);
          break;
        }
        out.push(r);
      }
      return out;
    } catch (err) {
      const e = mapError(err, "sandbox") as Error & ForkInterrupted;
      e.forks = out.filter((x) => !(x instanceof Error)) as Sandbox[];
      if (pending) e.pendingKey = pending;
      throw e;
    } finally {
      clearTimeout(timer);
    }
  }

  async getInfo(limits: CallLimits = {}): Promise<SandboxInfo> {
    const i = await this.call(() => this.native.refresh(), "sandbox", limits);
    goneCheck(i);
    return {
      ...infoOf(i, this.sandboxDomain),
      ...(i.status
        ? {
            lifecycle: {
              // The server's automatic resume (onTimeout "pause" with it), or this object's own resume on its next
              // call; any other sandbox answers as before.
              onTimeout: i.autoResume === true ? ("pause" as const) : ("kill" as const),
              autoResume: i.autoResume === true || this._autoResume,
            },
          }
        : {}),
    };
  }

  /** CPU, memory and disk use now (one sample). */
  async getMetrics(): Promise<SandboxMetrics[]> {
    const m = await this.call(() => this.native.metrics());
    const num = (...keys: string[]) => {
      for (const k of keys) if (typeof m[k] === "number") return m[k] as number;
      return 0;
    };
    return [
      {
        timestamp: new Date(),
        cpuUsedPct: num("cpuUsedPct", "cpuPct", "cpu"),
        cpuCount: num("cpuCount", "vcpus") || this.native.info.vcpus || 0,
        memUsed: num("memUsed", "memUsedBytes", "memoryUsedBytes"),
        memTotal: num("memTotal", "memTotalBytes", "memoryTotalBytes"),
        diskUsed: num("diskUsed", "diskUsedBytes"),
        diskTotal: num("diskTotal", "diskTotalBytes"),
      },
    ];
  }

  // ------------------------------------------------- code interpreter

  /**
   * Runs code in a persistent kernel (state carries between calls) on a template that runs BlinkVM's code server
   * (`code-interpreter-v1`), and returns its output and rich results (charts as png, tables as html, ...).
   */
  async runCode(code: string, opts: RunCodeOpts = {}): Promise<Execution> {
    const body = {
      code,
      ...(opts.context ? { context_id: opts.context.id } : {}),
      ...(opts.language && !opts.context ? { language: opts.language } : {}),
      ...(opts.envs || Object.keys(this._envs).length ? { env_vars: { ...this._envs, ...opts.envs } } : {}),
      ...(opts.timeoutMs ? { timeout_ms: opts.timeoutMs } : {}),
    };
    const ctl = new AbortController();
    // The server interrupts the kernel at timeoutMs; this only backstops a server that never answers.
    const timer = opts.timeoutMs ? setTimeout(() => ctl.abort(), opts.timeoutMs + 15_000) : undefined;
    const signal = opts.signal ? AbortSignal.any([ctl.signal, opts.signal]) : ctl.signal;
    const exec = newExecution();
    try {
      const res = await this.call(() =>
        this.native.ports.fetch(CODE_PORT, "/execute", {
          method: "POST",
          body: JSON.stringify(body),
          headers: { "content-type": "application/json" },
          signal,
          keepAlive: true,
        }),
      );
      if (!res.ok) throw await codeServerError(res);
      if (!res.body) return exec;
      let sawEnd = false;
      for await (const e of ndjson<Record<string, unknown>>(res.body)) {
        if (sawEnd) continue;
        const type = e.type as string;
        if (type === "stdout" || type === "stderr") {
          const text = String(e.text ?? "");
          exec.logs[type].push(text);
          await (type === "stdout" ? opts.onStdout : opts.onStderr)?.({
            line: text,
            timestamp: Number(e.timestamp ?? Date.now()),
            error: type === "stderr",
          });
        } else if (type === "result") {
          const { type: _t, ...rest } = e;
          const r = new Result(rest);
          exec.results.push(r);
          await opts.onResult?.(r);
        } else if (type === "error") {
          exec.error = {
            name: String(e.name ?? "Error"),
            value: String(e.value ?? ""),
            traceback: Array.isArray(e.traceback) ? e.traceback.join("\n") : String(e.traceback ?? ""),
          };
          await opts.onError?.(exec.error);
        } else if (type === "number_of_executions") {
          exec.executionCount = Number(e.execution_count);
        } else if (type === "end_of_execution") sawEnd = true;
      }
      return exec;
    } catch (err) {
      // Past the backstop the run ends as the server ends one past timeoutMs: an execution with a TimeoutError.
      if (ctl.signal.aborted && !opts.signal?.aborted) {
        exec.error = {
          name: "TimeoutError",
          value: `execution exceeded ${opts.timeoutMs} ms`,
          traceback: "",
        };
        return exec;
      }
      throw mapError(err, "sandbox");
    } finally {
      clearTimeout(timer);
    }
  }

  /** A new kernel (its own variables and imports) for runCode's `context`. */
  async createCodeContext(opts: { language?: string; cwd?: string } = {}): Promise<CodeContext> {
    return this.codeJson<CodeContext>("POST", "/contexts", opts);
  }
  async listCodeContexts(): Promise<CodeContext[]> {
    return this.codeJson<CodeContext[]>("GET", "/contexts");
  }
  /** Restarts a kernel: its variables are cleared, its id kept. */
  async restartCodeContext(context: CodeContext | string): Promise<void> {
    await this.codeJson("POST", `/contexts/${typeof context === "string" ? context : context.id}/restart`);
  }
  async removeCodeContext(context: CodeContext | string): Promise<void> {
    await this.codeJson("DELETE", `/contexts/${typeof context === "string" ? context : context.id}`);
  }

  private async codeJson<T>(method: string, path: string, body?: unknown): Promise<T> {
    const res = await this.call(() =>
      this.native.ports.fetch(CODE_PORT, path, {
        method,
        ...(body !== undefined
          ? { body: JSON.stringify(body), headers: { "content-type": "application/json" } }
          : {}),
        keepAlive: true,
      }),
    );
    if (!res.ok) throw await codeServerError(res);
    if (res.status === 204) return undefined as T;
    return (await res.json()) as T;
  }

  // ------------------------------------------------- secrets

  /** Adds or replaces a credential the egress proxy injects for `hosts`; the sandbox only sees its placeholder. */
  setSecretRule(name: string, rule: SecretRuleInput): Promise<SecretRule> {
    return this.call(() => this.native.setSecretRule(name, rule));
  }
  listSecretRules(): Promise<SecretRule[]> {
    return this.call(() => this.native.listSecretRules());
  }
  deleteSecretRule(name: string): Promise<void> {
    return this.call(() => this.native.deleteSecretRule(name));
  }

  /**
   * @internal The user a command, file write, mkdir or terminal runs as: `user` when the call names one, else the
   * sandbox's default user, as BlinkVM's E2B-compatible API and E2B take it (users.ts), read once per sandbox for this
   * API client. Undefined keeps the native default (root) where the default user cannot be had: a sandbox on a machine
   * (the relay path, whose agent makes folders as root whoever names them, so the default user could not add to folders
   * the SDK made), a key without the `read` scope, or an image without E2B's `user` that cannot make it. Only a settled
   * answer is kept; a failed or passing one is read again by the next call. `limits` bound this call's wait, never the
   * read another call shares, and an aborted call starts nothing.
   */
  async _user(user: string | undefined, limits: CallLimits = {}): Promise<string | undefined> {
    if (user) return user;
    limits.signal?.throwIfAborted();
    if (this.native.path === "relay") return undefined;
    let byId = defaultUsers.get(this._r.client);
    if (!byId) {
      byId = new Map();
      defaultUsers.set(this._r.client, byId);
    }
    let read = byId.get(this.sandboxId);
    if (!read) {
      if (byId.size >= 10_000) byId.clear();
      const ids = byId;
      const forget = () => {
        if (ids.get(this.sandboxId) === mine) ids.delete(this.sandboxId);
      };
      const mine: Promise<string | undefined> = this.readDefaultUser().then(
        (r) => {
          if (!r.keep) forget();
          return r.user;
        },
        (err) => {
          forget();
          throw err;
        },
      );
      read = mine;
      ids.set(this.sandboxId, mine);
      mine.catch(() => {});
    }
    const shared = read;
    return limits.signal || limits.requestTimeoutMs
      ? bounded({ signal: limits.signal, timeoutMs: limits.requestTimeoutMs }, undefined, () => shared)
      : shared;
  }

  /**
   * The sandbox's default user: /etc/e2b/user and /etc/passwd read through the files API (two reads) and resolved by
   * the controller's PROBE rules (users.ts). E2B's `user`, when the image lacks it, is made with the controller's
   * ENSURE_USER, as root (the native default). `keep` says whether the answer holds for the sandbox's life.
   */
  private async readDefaultUser(): Promise<{ user: string | undefined; keep: boolean }> {
    // The bytes as they are, a leading byte-order mark too, as PROBE reads them.
    const dec = new TextDecoder("utf-8", { fatal: false, ignoreBOM: true });
    const NO_SCOPE = Symbol("no read scope");
    const MISSING = Symbol("no such file");
    const text = async (path: string): Promise<string | null | typeof NO_SCOPE> => {
      try {
        const got = await this.call(async () => {
          try {
            return await this.native.files.read(path);
          } catch (raw) {
            // A file that is not there, told by the API's own code before any mapping: a 404 that is neither an ended
            // sandbox (`sandbox_ended`) nor one that names the sandbox (a deleted or unknown one). The words are not
            // matched otherwise: a secret's masking can change "No such file or directory".
            if (
              raw instanceof SandboxError &&
              raw.status === 404 &&
              raw.code !== "sandbox_ended" &&
              !/sandbox/i.test(raw.message)
            )
              return MISSING;
            throw raw;
          }
        }, "sandbox");
        return got === MISSING ? null : dec.decode(got);
      } catch (err) {
        if (!(err instanceof SandboxError)) throw err;
        // A key without the `read` scope keeps the native default. Anything else that names the sandbox (gone, ended)
        // is the call's own error: SandboxNotFoundError (`sandbox_gone`), as the call that needed the user would throw.
        if (err.status === 403 && err.code === "scope_required") return NO_SCOPE;
        // A marker that is there but cannot be read: refused, as the E2B-compatible API refuses it (PROBE exits 3).
        if (err.status === 400 || err.status === 422)
          throw new SandboxError(
            500,
            "default_user_unknown",
            `the sandbox's default user could not be read from ${path}: ${err.message}`,
            {
              fix: 'Name the user the call runs as, such as `user: "root"`, or check the file in the image.',
            },
          );
        throw err;
      }
    };
    // One after the other: two at once open a second connection, which costs more than a second request on the warm
    // one (measured on production: 105-131 ms against 164-203 ms for the first call that names no user).
    const marker = await text(USER_FILE);
    const passwd = await text(PASSWD_FILE);
    if (marker === NO_SCOPE || passwd === NO_SCOPE) return { user: undefined, keep: true };
    const user = probedUser(probeAccountOf(marker, passwd ?? ""));
    const has = (pw: string | null) => Boolean(probeAccountOf(user, pw ?? "").split("\n")[0]);
    if (user !== E2B_DEFAULT_USER || has(passwd)) return { user, keep: true };
    // E2B's user, which the image lacks: made as the E2B-compatible API makes it (exit 0 when it is there by now).
    let exitCode: number;
    try {
      exitCode = (
        await this.call(() =>
          // At "/" and with the standard PATH, so useradd or adduser is found whatever the sandbox's PATH and folder.
          this.native.exec(["/bin/sh", "-c", ENSURE_E2B_USER, "sh", user], {
            cwd: "/",
            env: { PATH: SCRIPT_PATH },
            timeoutMs: 60_000,
          }),
        )
      ).exitCode;
    } catch (err) {
      // A key without the `exec` scope keeps the native default for good.
      if (err instanceof SandboxError && err.status === 403 && err.code === "scope_required")
        return { user: undefined, keep: true };
      // A host that refuses the call before running it: a template that runs shell strings only (for good), or a
      // request past the 64 KiB a host takes with the sandbox's variables (this call; the next one tries again).
      if (refusedBeforeRun(err)) return { user: undefined, keep: (err as SandboxError).status === 501 };
      throw err;
    }
    if (exitCode === 0) return { user, keep: true };
    // It failed, maybe because another handle made it at the same moment: looked at again.
    const again = await text(PASSWD_FILE);
    if (typeof again === "string" && has(again)) return { user, keep: true };
    // An image with neither useradd nor adduser (exit 127) keeps the native default for good. Any other failure refuses
    // the call (retryable, as the E2B-compatible API refuses it), so no call runs as root while the next one could make
    // the user: the two would leave files one cannot change.
    if (exitCode === 127) return { user: undefined, keep: true };
    throw new SandboxError(
      503,
      "default_user_unavailable",
      `E2B's user could not be made (exit ${exitCode})`,
      {
        fix: 'Try again, or name the user the call runs as, such as `user: "root"`.',
        retryable: true,
      },
    );
  }

  /**
   * @internal Runs one of the controller's file scripts (FS_PRELUDE and `script`, users.ts) as root (the native
   * default) for the user that is its last argument: in the sandbox's own folder (`cwd` "."), where the files API takes
   * a relative path from, and with the standard PATH, so `id`, `chown` and `mkdir` are found whatever the sandbox's
   * PATH is. Its exit code; null when the sandbox refuses to run it (a key without the `exec` scope, a template that
   * runs shell strings only, a request too large).
   */
  async _asRoot(script: string, args: string[], limits: CallLimits = {}): Promise<number | null> {
    try {
      const r = await this.call(
        () =>
          this.native.exec(["/bin/sh", "-c", `${FS_PRELUDE}${script}`, "sh", ...args], {
            // A relative path is taken from the sandbox's own folder, as the files API takes it; an absolute one runs at
            // "/", which is there even when that folder was removed.
            cwd: args[0]?.startsWith("/") ? "/" : ".",
            env: { PATH: SCRIPT_PATH },
            timeoutMs: 60_000,
          }),
        "sandbox",
        limits,
      );
      return r.exitCode;
    } catch (err) {
      if ((err instanceof SandboxError && err.status === 403) || refusedBeforeRun(err)) return null;
      throw err;
    }
  }

  /** @internal Runs a call; a paused sandbox with autoResume is resumed first; errors are mapped. */
  async call<T>(
    fn: () => Promise<T>,
    subject: "sandbox" | "file" = "sandbox",
    limits: CallLimits = {},
  ): Promise<T> {
    const once = () =>
      limits.requestTimeoutMs || limits.signal
        ? bounded({ signal: limits.signal, timeoutMs: limits.requestTimeoutMs }, undefined, () => fn())
        : fn();
    try {
      return await once();
    } catch (err) {
      if (this._autoResume && err instanceof SandboxError && /paused/.test(`${err.code} ${err.message}`)) {
        try {
          await resumeForCall(this.native);
        } catch (e) {
          throw mapError(e, subject);
        }
        return mapped(subject, once);
      }
      throw mapError(err, subject);
    }
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.kill();
  }
}

// ------------------------------------------------------------------------------------------------------------------
// Code interpreter
// ------------------------------------------------------------------------------------------------------------------

/** The port BlinkVM's code server listens on in a code-interpreter template. */
export const CODE_PORT = 49999;

export interface CodeContext {
  id: string;
  language: string;
  cwd: string;
}

export interface OutputMessage {
  line: string;
  timestamp: number;
  error: boolean;
}

export interface ExecutionError {
  name: string;
  value: string;
  traceback: string;
}

export interface RunCodeOpts {
  language?: string;
  context?: CodeContext;
  envs?: Record<string, string>;
  timeoutMs?: number;
  signal?: AbortSignal;
  onStdout?: (m: OutputMessage) => void | Promise<void>;
  onStderr?: (m: OutputMessage) => void | Promise<void>;
  onResult?: (r: Result) => void | Promise<void>;
  onError?: (e: ExecutionError) => void | Promise<void>;
}

/** One rich result of a cell: the cell's value (isMainResult) or something it displayed. */
export class Result {
  readonly isMainResult: boolean;
  readonly text?: string;
  readonly html?: string;
  readonly markdown?: string;
  readonly svg?: string;
  readonly png?: string;
  readonly jpeg?: string;
  readonly pdf?: string;
  readonly latex?: string;
  readonly json?: unknown;
  readonly javascript?: string;
  readonly extra?: Record<string, unknown>;
  constructor(raw: Record<string, unknown>) {
    this.isMainResult = Boolean(raw.is_main_result ?? raw.isMainResult);
    for (const k of ["text", "html", "markdown", "svg", "png", "jpeg", "pdf", "latex", "javascript"] as const)
      if (typeof raw[k] === "string") (this as Record<string, unknown>)[k] = raw[k];
    if (raw.json !== undefined) (this as Record<string, unknown>).json = raw.json;
    if (raw.extra && typeof raw.extra === "object") (this as Record<string, unknown>).extra = raw.extra;
  }
  /** The MIME formats this result has. */
  formats(): string[] {
    return ["text", "html", "markdown", "svg", "png", "jpeg", "pdf", "latex", "json", "javascript"].filter(
      (k) => (this as Record<string, unknown>)[k] !== undefined,
    );
  }
}

/** What a cell wrote to stdout and stderr, in the chunks it wrote them (newlines kept: `stdout.join("")`). */
export type Logs = { stdout: string[]; stderr: string[] };

/** What runCode answers: the cell's results, its output, its error and its execution count. */
export interface Execution {
  /** The cell's own value (isMainResult) and everything it displayed, such as a chart or a table. */
  results: Result[];
  logs: Logs;
  /** The error the code raised, or TimeoutError, KernelDied or Restarted; absent when the cell ran to its end. */
  error?: ExecutionError;
  executionCount: number | undefined;
  /** The text of the cell's own value (the first result marked isMainResult); undefined when the cell has none. */
  readonly text?: string | undefined;
}

/**
 * An empty Execution whose `text` reads its main result. `text` is not enumerable, so JSON, spreads and
 * Object.keys show only results, logs, executionCount and (once set) error.
 */
function newExecution(): Execution {
  const exec: Execution = { results: [], logs: { stdout: [], stderr: [] }, executionCount: undefined };
  return Object.defineProperty(exec, "text", {
    get(this: Execution) {
      return this.results.find((r) => r.isMainResult)?.text;
    },
    enumerable: false,
    configurable: true,
  });
}

async function codeServerError(res: Response): Promise<SandboxError> {
  const text = await res.text().catch(() => "");
  if (res.status === 404 && /context/i.test(text))
    return mapError(new SandboxError(404, "not_found", text || "no such code context")) as SandboxError;
  if (res.status === 502 || res.status === 503)
    return new SandboxError(
      res.status,
      "code_server_unavailable",
      "the sandbox's code server did not answer",
      {
        fix: "Create the sandbox from a code-interpreter template (code-interpreter-v1), whose code server listens on port 49999.",
      },
    );
  return mapError(
    new SandboxError(
      res.status,
      "code_server_error",
      text.slice(0, 500) || `code server answered ${res.status}`,
    ),
  ) as SandboxError;
}

// ------------------------------------------------------------------------------------------------------------------
// Ports
// ------------------------------------------------------------------------------------------------------------------

/** A sandbox's ports. They are private: a browser opens `previewUrl(port)`; code sends `token(port)` as a cookie. */
export class Ports {
  readonly #s: Sandbox;
  constructor(s: Sandbox) {
    this.#s = s;
  }

  /** The host name that serves a port: `<port>-<id>.<domain>`. */
  host(port: number): string {
    return `${hostLabel(port, this.#s.sandboxId)}.${this.#s.sandboxDomain}`;
  }

  /**
   * A signed URL a browser can open for a port, valid for `ttlSeconds` (default 3600). One this process already holds
   * for the port under the same API key comes back while at least `max(ttlSeconds / 2, 600)` seconds of its life are
   * left; `fresh: true` always mints a new one.
   */
  previewUrl(port: number, opts: { ttlSeconds?: number; fresh?: boolean } = {}): Promise<string> {
    return mapped("sandbox", () => this.#s.native.preview(port, opts));
  }

  /** The port's private token: send it as `Cookie: odr_preview=<token>` to `host(port)`. */
  async token(port: number, opts: { ttlSeconds?: number } = {}): Promise<string> {
    return (await mapped("sandbox", () => this.#s.native.ports.token(port, opts))).token;
  }

  /** Fetches a path from a server in the sandbox, with the API key (no token needed). */
  fetch(
    port: number,
    path = "/",
    init: { method?: string; headers?: Record<string, string>; body?: string | Uint8Array } = {},
  ): Promise<Response> {
    return mapped("sandbox", () => this.#s.native.ports.fetch(port, path, init));
  }
}

// ------------------------------------------------------------------------------------------------------------------
// Paginators
// ------------------------------------------------------------------------------------------------------------------

abstract class Paginator<T> {
  protected _hasNext = true;
  protected _nextToken: string | undefined;
  get hasNext(): boolean {
    return this._hasNext;
  }
  get nextToken(): string | undefined {
    return this._nextToken;
  }
  abstract nextItems(): Promise<T[]>;
  async *[Symbol.asyncIterator](): AsyncGenerator<T> {
    while (this._hasNext) for (const x of await this.nextItems()) yield x;
  }
}

export class SandboxPaginator extends Paginator<SandboxInfo> {
  private readonly opts: SandboxListOpts;
  constructor(opts: SandboxListOpts = {}) {
    super();
    this.opts = opts;
    this._nextToken = opts.nextToken;
  }
  async nextItems(): Promise<SandboxInfo[]> {
    if (!this._hasNext) return [];
    const r = resolve(this.opts);
    const q = new URLSearchParams();
    for (const [k, v] of Object.entries(labelsOf(this.opts.query?.metadata) ?? {}))
      q.append("label", `${k}:${v}`);
    const states = this.opts.query?.state;
    if (states?.length === 1) q.set("status", states[0] as string);
    q.set("limit", String(this.opts.limit ?? 100));
    if (this._nextToken) q.set("after", this._nextToken);
    const res = await mapped("other", () =>
      r.client.json<{ sandboxes: NativeInfo[]; next?: string | null; nextCursor?: string | null }>(
        `/v1/sandboxes?${q}`,
        {
          idempotent: true,
        },
      ),
    );
    const next = res.next ?? res.nextCursor ?? undefined;
    this._nextToken = next || undefined;
    this._hasNext = Boolean(next);
    const after = this.opts.query?.startedAfter?.getTime();
    return res.sandboxes
      .filter((s) => s.status !== "deleted" && s.status !== "stopping" && s.status !== "ended")
      .map((s) => infoOf(s, r.domain))
      .filter(
        (s) =>
          (!states?.length || states.includes(s.state)) &&
          (!this.opts.query?.template || s.templateId === this.opts.query.template) &&
          (after === undefined || s.startedAt.getTime() >= after),
      );
  }
}

export class SnapshotPaginator extends Paginator<SnapshotInfo> {
  private readonly opts: ConnectionOpts & { sandboxId?: string };
  constructor(opts: ConnectionOpts & { sandboxId?: string } = {}) {
    super();
    this.opts = opts;
  }
  async nextItems(): Promise<SnapshotInfo[]> {
    if (!this._hasNext) return [];
    this._hasNext = false;
    const r = resolve(this.opts);
    const res = await mapped("other", () =>
      r.client.json<{
        snapshots: Array<{ name: string; sandboxId: string; createdAt?: string; bytes?: number }>;
      }>("/v1/snapshots", { idempotent: true }),
    );
    return res.snapshots
      .filter((s) => !this.opts.sandboxId || s.sandboxId === this.opts.sandboxId)
      .map((s) => ({
        snapshotId: s.name,
        names: [s.name],
        sandboxId: s.sandboxId,
        ...(s.createdAt ? { createdAt: new Date(s.createdAt) } : {}),
        ...(typeof s.bytes === "number" ? { bytes: s.bytes } : {}),
      }));
  }
}

// ------------------------------------------------------------------------------------------------------------------
// Filesystem
// ------------------------------------------------------------------------------------------------------------------

export type UploadData = string | ArrayBuffer | ArrayBufferView | Blob | ReadableStream<Uint8Array>;

export const FileType = { FILE: "file", DIR: "dir", SYMLINK: "symlink" } as const;
export type FileType = (typeof FileType)[keyof typeof FileType];

export interface WriteInfo {
  name: string;
  type?: FileType;
  path: string;
}

export interface EntryInfo extends WriteInfo {
  size: number;
  mode: number;
  permissions: string;
  owner: string;
  group: string;
  modifiedTime?: Date;
  symlinkTarget?: string;
}

export interface WriteEntry {
  path: string;
  data: UploadData;
}

export const FilesystemEventType = {
  CHMOD: "chmod",
  CREATE: "create",
  REMOVE: "remove",
  RENAME: "rename",
  WRITE: "write",
} as const;
export type FilesystemEventType = (typeof FilesystemEventType)[keyof typeof FilesystemEventType];

export interface FilesystemEvent {
  /** The path relative to the watched folder. */
  name: string;
  type: FilesystemEventType;
}

export interface FilesystemRequestOpts {
  user?: string;
  requestTimeoutMs?: number;
  signal?: AbortSignal;
}

export interface FilesystemReadOpts extends FilesystemRequestOpts {
  format?: "text" | "bytes" | "blob" | "stream";
}

function permissionsOf(mode: number, type: string): string {
  const t = type === "dir" ? "d" : type === "symlink" ? "l" : "-";
  const bits = "rwxrwxrwx";
  let s = "";
  for (let i = 0; i < 9; i++) s += mode & (1 << (8 - i)) ? bits[i] : "-";
  return t + s;
}

function entryOf(e: FileEntry): EntryInfo {
  const m = String(e.mode ?? "");
  let mode = 0;
  if (/^0?[0-7]{3,4}$/.test(m)) mode = Number.parseInt(m, 8);
  else if (/^[-dlcbps][-rwxsStT]{9}$/.test(m)) {
    for (let i = 0; i < 9; i++)
      if (m[i + 1] !== "-" && m[i + 1] !== "S" && m[i + 1] !== "T") mode |= 1 << (8 - i);
  }
  const type = e.type === "dir" ? FileType.DIR : e.type === "symlink" ? FileType.SYMLINK : FileType.FILE;
  const x = e as FileEntry & { owner?: string; group?: string; target?: string; symlinkTarget?: string };
  return {
    name: e.name,
    path: e.path,
    type,
    size: e.size ?? 0,
    mode,
    permissions: /^[-dl]/.test(m) && m.length === 10 ? m : permissionsOf(mode, e.type),
    owner: x.owner ?? "",
    group: x.group ?? "",
    ...(e.modifiedAt ? { modifiedTime: dateOf(e.modifiedAt) } : {}),
    ...(x.symlinkTarget || x.target ? { symlinkTarget: x.symlinkTarget ?? x.target } : {}),
  };
}

/** A date from ISO text, or epoch seconds or milliseconds. */
function dateOf(v: string | number): Date {
  // Seconds, milliseconds, microseconds or nanoseconds since the epoch, by size.
  if (typeof v === "number")
    return new Date(v > 1e17 ? v / 1e6 : v > 1e14 ? v / 1e3 : v > 1e11 ? v : v * 1000);
  return /^\d+$/.test(v) ? dateOf(Number(v)) : new Date(v);
}

/** The PATH the SDK's own file scripts run with, whatever the sandbox's is (a venv-only PATH lacks `id` and `chown`). */
const SCRIPT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/** The folder a path is in, as `dirname` gives it: "." for a name with no slash, "/" for one at the root. */
function folderOf(path: string): string {
  const trimmed = path.replace(/\/+$/, "") || "/";
  const i = trimmed.lastIndexOf("/");
  return i < 0 ? "." : i === 0 ? "/" : trimmed.slice(0, i);
}

/** A file script that did not do its work: the call fails with what it printed, never a file left as someone else's. */
function scriptFailed(what: string, path: string, code: number): SandboxError {
  return new SandboxError(
    500,
    "default_user_files_failed",
    `could not ${what} '${path}' for the default user (exit ${code})`,
    {
      fix: 'Name the user the call runs as, such as `user: "root"`.',
      retryable: false,
    },
  );
}

/** Limits with an absolute deadline: each step gets the time left, and none starts once it has passed. */
function deadline(opts: CallLimits): () => CallLimits {
  const end = opts.requestTimeoutMs ? Date.now() + opts.requestTimeoutMs : undefined;
  return () => {
    if (end === undefined) return opts;
    const left = end - Date.now();
    if (left <= 0)
      throw new TimeoutError(
        `the call ran past its requestTimeoutMs (${opts.requestTimeoutMs} ms)`,
        408,
        "request_timeout",
      );
    return { ...opts, requestTimeoutMs: left };
  };
}

/** E2B's answer to a mkdir over a file (envd's InvalidArgument). */
function notDirectory(path: string): InvalidArgumentError {
  return new InvalidArgumentError(
    `path already exists but it is not a directory: ${path}`,
    400,
    "not_directory",
  );
}

/** The sandbox refused a file call because its user may not do it (EACCES or EPERM in the guest). */
function deniedToUser(err: unknown): boolean {
  return err instanceof SandboxError && err.code === "permission_denied";
}

const baseName = (p: string) => p.replace(/\/+$/, "").split("/").pop() ?? p;

export class Filesystem {
  readonly #s: Sandbox;
  #mkdirReportsCreated = false;
  constructor(s: Sandbox) {
    this.#s = s;
  }

  /** Reads a file: text by default; `{ format: "bytes" | "blob" | "stream" }` for the others. */
  read(path: string, opts?: FilesystemReadOpts & { format?: "text" }): Promise<string>;
  read(path: string, opts: FilesystemReadOpts & { format: "bytes" }): Promise<Uint8Array>;
  read(path: string, opts: FilesystemReadOpts & { format: "blob" }): Promise<Blob>;
  read(path: string, opts: FilesystemReadOpts & { format: "stream" }): Promise<ReadableStream<Uint8Array>>;
  async read(
    path: string,
    opts: FilesystemReadOpts = {},
  ): Promise<string | Uint8Array | Blob | ReadableStream<Uint8Array>> {
    const n = this.#s.native;
    if (opts.format === "stream") {
      const res = await this.#s.call(
        () =>
          n._dp(`/files${qs({ path })}`, {
            idempotent: true,
            ...(opts.signal ? { signal: opts.signal } : {}),
          }),
        "file",
        opts,
      );
      if (!res.body) return new ReadableStream({ start: (c) => c.close() });
      return res.body;
    }
    const bytes = await this.#s.call(
      () => n.files.read(path, opts.signal ? { signal: opts.signal } : {}),
      "file",
      opts,
    );
    if (opts.format === "bytes") return bytes;
    if (opts.format === "blob") return new Blob([bytes as unknown as ArrayBuffer]);
    return new TextDecoder().decode(bytes);
  }

  /** Writes a file (creating its folders), or many: `write([{ path, data }, ...])`. Streams for large files. */
  write(path: string, data: UploadData, opts?: FilesystemRequestOpts): Promise<WriteInfo>;
  write(files: WriteEntry[], opts?: FilesystemRequestOpts): Promise<WriteInfo[]>;
  async write(
    a: string | WriteEntry[],
    b?: UploadData | FilesystemRequestOpts,
    c?: FilesystemRequestOpts,
  ): Promise<WriteInfo | WriteInfo[]> {
    if (Array.isArray(a)) return this.writeFiles(a, b as FilesystemRequestOpts);
    const opts = c ?? {};
    // The file is the call's user's, as on E2B: the sandbox's default user when it names none. Reading that user, and
    // every step after it, count against the call's one requestTimeoutMs.
    const limits = deadline(opts);
    const user = await this.#s._user(opts.user, limits());
    return this.#put(a, b as UploadData, user, !opts.user, limits);
  }

  /**
   * Writes one file as `user` (undefined: the native default), with no default-user read of its own. For the default
   * user (`implicit`), as E2B and the E2B-compatible API write it: as the user where it may; else (a folder that is
   * root's) as root, its missing folders made the user's (the controller's MKDIRS) and the file given to the user
   * (`own`). A stream, which cannot be sent twice, goes that second way at once. A key that cannot run those scripts
   * writes as root, as before; a script that runs and fails fails the call.
   */
  async #put(
    path: string,
    data: UploadData,
    user: string | undefined,
    implicit: boolean,
    limits: () => CallLimits,
  ): Promise<WriteInfo> {
    const body = await toBody(data);
    const put = (as: string | undefined) => {
      const l = limits();
      return this.#s.call(
        () =>
          this.#s.native.files.write(path, body, {
            ...(as ? { user: as } : {}),
            ...(l.signal ? { signal: l.signal } : {}),
          }),
        "file",
        l,
      );
    };
    const owned = Boolean(implicit && user && user !== "root");
    let r: Awaited<ReturnType<typeof put>>;
    if (owned && !(body instanceof Uint8Array)) {
      r = await this.#rootThenOwn(path, user as string, put, limits, undefined);
    } else {
      try {
        r = await put(user);
      } catch (err) {
        if (!(owned && deniedToUser(err))) throw err;
        r = await this.#rootThenOwn(path, user as string, put, limits, err);
      }
    }
    const written = r?.path ?? path;
    return { name: baseName(written), type: FileType.FILE, path: written };
  }

  /**
   * The E2B-compatible API's write for a file the default user may not write: its missing folders made the user's
   * (MKDIRS), the bytes written as root, the file given to the user (`own`). Where the scripts cannot run (null), the
   * bytes are written as root, as before; a folder that cannot be made fails as `denied` (or permission_denied).
   */
  async #rootThenOwn<R extends { path?: string } | undefined>(
    path: string,
    user: string,
    put: (as: string | undefined) => Promise<R>,
    limits: () => CallLimits,
    denied: unknown,
  ): Promise<R> {
    const made = await this.#s._asRoot(MKDIRS_AS_OWNER, [folderOf(path), user], limits());
    if (made === null) return put(undefined);
    if (made === 13)
      throw (
        denied ??
        new SandboxError(403, "permission_denied", `cannot create the folder of '${path}'`, {
          retryable: false,
        })
      );
    if (made !== 0) throw scriptFailed("make the folder of", path, made);
    const r = await put(undefined);
    const own = await this.#s._asRoot('own "$1"', [r?.path ?? path, user], limits());
    if (own !== 0 && own !== null) throw scriptFailed("give", r?.path ?? path, own);
    return r;
  }

  /** Writes several files, as one user: the default user is read once, before the first write. */
  async writeFiles(files: WriteEntry[], opts: FilesystemRequestOpts = {}): Promise<WriteInfo[]> {
    if (!files.length) return [];
    // The whole batch shares one requestTimeoutMs, its default-user read included.
    const limits = deadline(opts);
    const user = await this.#s._user(opts.user, limits());
    const out: WriteInfo[] = [];
    // Eight at a time: many small files go fast without opening hundreds of requests at once.
    for (let i = 0; i < files.length; i += 8) {
      out.push(
        ...(await Promise.all(
          files.slice(i, i + 8).map((f) => this.#put(f.path, f.data, user, !opts.user, limits)),
        )),
      );
    }
    return out;
  }

  /** Lists a folder (`depth` > 1 lists sub-folders too). */
  async list(path: string, opts: FilesystemRequestOpts & { depth?: number } = {}): Promise<EntryInfo[]> {
    const depth = opts.depth ?? 1;
    const entries = await this.#s.call(
      () => this.#s.native.files.list(path, depth > 1 ? { depth } : {}),
      "file",
      opts,
    );
    return entries.map(entryOf);
  }

  /** Makes a folder and its parents. Returns false when it already existed. */
  /** @deprecated Use `files.mkdir(path)`; this name goes in the next major release. */
  makeDir(path: string, opts: FilesystemRequestOpts = {}): Promise<boolean> {
    return this.mkdir(path, opts);
  }

  /** Makes a folder and its parents. Returns false when it already existed. */
  async mkdir(path: string, opts: FilesystemRequestOpts = {}): Promise<boolean> {
    // One requestTimeoutMs for the whole call, its first look included.
    const limits = deadline(opts);
    if (!this.#mkdirReportsCreated) {
      try {
        const info = await this.getInfo(path, { ...opts, ...limits() });
        if (info.type === FileType.DIR) return false;
        if (info.type === FileType.FILE) throw notDirectory(path);
      } catch (err) {
        // A deleted sandbox (which also matches FileNotFoundError) fails the call here, not as a missing folder.
        if (err instanceof SandboxNotFoundError || !(err instanceof FileNotFoundError)) throw err;
      }
    }
    const user = await this.#s._user(opts.user, limits());
    const mkdir = (as: string | undefined) => {
      const l = limits();
      return this.#s.call(
        () =>
          this.#s.native.files.mkdir(path, {
            parents: true,
            ...(as ? { user: as } : {}),
            ...(l.signal ? { signal: l.signal } : {}),
          }),
        "file",
        l,
      );
    };
    let r: Awaited<ReturnType<typeof mkdir>>;
    try {
      r = await mkdir(user);
    } catch (err) {
      // A host from before not_directory answers a file in the way as already_exists: a parents mkdir meets
      // EEXIST only there, since an existing folder is no error.
      if (err instanceof SandboxError && err.status === 409 && err.code === "already_exists")
        throw notDirectory(path);
      // For the default user where it may not make one (under a root folder): made as root, each new folder the
      // user's (the controller's MKDIRS), as E2B makes it; as root, as before, by a key that cannot run that.
      if (!(!opts.user && user && user !== "root" && deniedToUser(err))) throw err;
      const code = await this.#s._asRoot(MKDIRS_AS_OWNER, [path, user], limits());
      if (code === 13) {
        // Root could not make it either: a file in the way (root sees it where the user could not) is not_directory.
        const info = await this.getInfo(path, { ...opts, ...limits() }).catch(() => null);
        if (info && info.type !== FileType.DIR) throw notDirectory(path);
        throw err;
      }
      if (code === 0) return true;
      if (code !== null) throw scriptFailed("make", path, code);
      try {
        r = await mkdir(undefined);
      } catch (e) {
        if (e instanceof SandboxError && e.status === 409 && e.code === "already_exists")
          throw notDirectory(path);
        throw e;
      }
    }
    if (typeof r?.created === "boolean") {
      this.#mkdirReportsCreated = true;
      return r.created;
    }
    return true;
  }

  /** Moves or renames a file or folder. */
  async rename(oldPath: string, newPath: string, opts: FilesystemRequestOpts = {}): Promise<EntryInfo> {
    await this.#s.call(() => this.#s.native.files.move(oldPath, newPath), "file", opts);
    return this.getInfo(newPath);
  }

  /** Removes a file, or a folder with everything in it. */
  async remove(path: string, opts: FilesystemRequestOpts = {}): Promise<void> {
    await this.#s.call(() => this.#s.native.files.remove(path, { recursive: true }), "file", opts);
  }

  async exists(path: string, opts: FilesystemRequestOpts = {}): Promise<boolean> {
    try {
      await this.#s.call(() => this.#s.native.files.stat(path), "file", opts);
      return true;
    } catch (err) {
      if (err instanceof FileNotFoundError) return false;
      throw err;
    }
  }

  async getInfo(path: string, opts: FilesystemRequestOpts = {}): Promise<EntryInfo> {
    return entryOf(
      await this.#s.call(
        () => this.#s.native.files.stat(path, opts.signal ? { signal: opts.signal } : {}),
        "file",
        opts,
      ),
    );
  }

  /**
   * Calls `onEvent` for every change under a folder until `handle.stop()`. Resolves once the watch is in place, so
   * changes made after it are never missed.
   */
  /** @deprecated Use `files.watch(path, onEvent)`; this name goes in the next major release. */
  watchDir(
    path: string,
    onEvent: (event: FilesystemEvent) => void | Promise<void>,
    opts: FilesystemRequestOpts & {
      recursive?: boolean;
      timeoutMs?: number;
      onExit?: (err?: Error) => void | Promise<void>;
    } = {},
  ): Promise<WatchHandle> {
    return this.watch(path, onEvent, opts);
  }

  async watch(
    path: string,
    onEvent: (event: FilesystemEvent) => void | Promise<void>,
    opts: FilesystemRequestOpts & {
      recursive?: boolean;
      timeoutMs?: number;
      onExit?: (err?: Error) => void | Promise<void>;
    } = {},
  ): Promise<WatchHandle> {
    const ctl = new AbortController();
    const signals = [ctl.signal, ...(opts.signal ? [opts.signal] : [])];
    const res = await this.#s.call(
      () =>
        this.#s.native._dp(`/files/watch${qs({ path, recursive: opts.recursive })}`, {
          signal: AbortSignal.any(signals),
        }),
      "file",
      opts,
    );
    if (!res.body) throw new FileNotFoundError(`cannot watch ${path}`);
    const events = ndjson<{ type: string; path?: string; name?: string }>(res.body);
    const root = path.replace(/\/+$/, "");
    // Wait for the agent's "ready" (older agents send none: the first event, or 1 s, counts as ready).
    const first = await Promise.race([
      events.next(),
      new Promise<null>((r) => setTimeout(() => r(null), 1000)),
    ]);
    const handle = new WatchHandle(ctl);
    const deliver = async (e: { type: string; path?: string; name?: string }) => {
      if (e.type === "ping" || e.type === "ready" || e.type === "heartbeat") return;
      const full = e.path ?? e.name ?? "";
      const name = full.startsWith(`${root}/`) ? full.slice(root.length + 1) : full;
      await onEvent({ name, type: e.type as FilesystemEventType });
    };
    const timer = opts.timeoutMs ? setTimeout(() => ctl.abort(), opts.timeoutMs) : undefined;
    const pending = first && typeof first === "object" && !first.done ? first.value : undefined;
    handle._done = (async () => {
      let failure: Error | undefined;
      try {
        if (pending) await deliver(pending);
        for (;;) {
          const n = await events.next();
          if (n.done) break;
          await deliver(n.value);
        }
      } catch (err) {
        if (!ctl.signal.aborted) failure = mapError(err, "file") as Error;
      } finally {
        clearTimeout(timer);
      }
      await opts.onExit?.(failure);
    })();
    return handle;
  }
}

export class WatchHandle {
  readonly #ctl: AbortController;
  /** @internal */
  _done: Promise<void> = Promise.resolve();
  constructor(ctl: AbortController) {
    this.#ctl = ctl;
  }
  /** Stops watching. */
  async stop(): Promise<void> {
    this.#ctl.abort();
    await this._done.catch(() => {});
  }
}

// ------------------------------------------------------------------------------------------------------------------
// Commands
// ------------------------------------------------------------------------------------------------------------------

export interface CommandRequestOpts {
  requestTimeoutMs?: number;
  signal?: AbortSignal;
}

export interface CommandStartOpts extends CommandRequestOpts {
  background?: boolean;
  cwd?: string;
  user?: string;
  envs?: Record<string, string>;
  onStdout?: (data: string) => void | Promise<void>;
  onStderr?: (data: string) => void | Promise<void>;
  /**
   * Keep a background command's stdin open for sendStdin. Default false, as on E2B: its stdin is /dev/null, so a read
   * ends at once instead of waiting until the timeout. A caller that sends input to a background command passes
   * `stdin: true` (hosts from before this option keep stdin open either way).
   */
  stdin?: boolean;
  /** Kill the command after this long (default 60 000; 0: never). */
  timeoutMs?: number;
  /** A tag that `commands.list()` shows. */
  tag?: string;
  /**
   * Send `cmd` exactly as given, for a caller that wraps its commands itself: no login-bash wrapper (the sandbox runs the
   * string in `/bin/sh -c`), and a background command starts with one plain start call, as SDK 1.0 did before both.
   */
  asGiven?: boolean;
}

export type CommandConnectOpts = Pick<CommandStartOpts, "onStdout" | "onStderr" | "timeoutMs"> &
  CommandRequestOpts;

export interface ProcessInfo {
  pid: number;
  tag?: string;
  cmd: string;
  args: string[];
  envs: Record<string, string>;
  cwd?: string;
}

/**
 * E2B runs `commands.run` in a login bash, `/bin/bash -l -c <cmd>`: bash syntax (`[[ ]]`, arrays, `<(...)`,
 * `/dev/tcp`) and what the login profile sets up (an installer's PATH line, nvm, bun) are what a command written for it
 * expects. These run a command the same way when the image has bash, and in `/bin/sh` in an image without it. The PATH
 * the command was given (the template's, or `envs.PATH`) stays, after the directories the profile adds: a Debian-style
 * `/etc/profile` resets PATH. The PATH merge uses POSIX parameter expansion in-shell (no `$(...)` subshell fork) so it
 * avoids an extra fork per command while leaving `IFS`, globbing, and user variables untouched; only `BLINKVM_RUN_PATH`
 * and transient `_blinkvm_*` locals (unset before `cmd`) belong to the wrapper. The native `exec` and `spawn` keep
 * `/bin/sh -c`.
 */
const LOGIN_BASH_START =
  'export BLINKVM_RUN_PATH="$PATH"; if [ -x /bin/bash ]; then exec /bin/bash -l -c "$0"; fi; exec /bin/sh -c "$0"';
const LOGIN_BASH_KEEP_PATH =
  'if [ -n "${BLINKVM_RUN_PATH-}" ] && [ "$PATH" != "$BLINKVM_RUN_PATH" ]; then _blinkvm_r="$PATH:"; _blinkvm_p=; while [ -n "$_blinkvm_r" ]; do _blinkvm_d="${_blinkvm_r%%:*}"; _blinkvm_r="${_blinkvm_r#*:}"; case ":$BLINKVM_RUN_PATH:" in *":$_blinkvm_d:"*) ;; *) _blinkvm_p="$_blinkvm_p${_blinkvm_p:+:}$_blinkvm_d" ;; esac; done; PATH="$_blinkvm_p${_blinkvm_p:+:}$BLINKVM_RUN_PATH"; unset _blinkvm_r _blinkvm_p _blinkvm_d; fi; unset BLINKVM_RUN_PATH; ';
const LEGACY_LOGIN_BASH_KEEP_PATH =
  'if [ -n "${BLINKVM_RUN_PATH-}" ]; then PATH=$(set -f; IFS=:; p=; for d in $PATH; do case ":$BLINKVM_RUN_PATH:" in *":$d:"*) ;; *) p="$p${p:+:}$d" ;; esac; done; printf %s "$p${p:+:}$BLINKVM_RUN_PATH"); fi; unset BLINKVM_RUN_PATH; ';

/** The argv that runs `cmd` as E2B's `commands.run` does: in a login bash, or `/bin/sh` in an image without bash. */
export function loginBash(cmd: string): string[] {
  return ["/bin/sh", "-c", LOGIN_BASH_START, LOGIN_BASH_KEEP_PATH + cmd];
}

/**
 * Past this many bytes (the wrapped command and its variables, as JSON), `commands.run` sends the command string as is,
 * to `/bin/sh -c` as before: the wrapper's half KiB never takes a command past the 64 KiB a host takes in one request.
 */
const LOGIN_BASH_MAX_BYTES = 60 * 1024;

/**
 * What `commands.run` sends for `cmd`: the login-bash argv, or the string itself when that would be too large. The
 * size counts the escapes a host's JSON writes (`<`, `>` and `&` as `\u003c`, U+2028 and U+2029 as `\u2028`).
 */
export function runCommand(cmd: string, envs?: Record<string, string>): string | string[] {
  const argv = loginBash(cmd);
  const json = JSON.stringify([argv, envs ?? {}]);
  const escapes = 5 * (json.match(/[<>&]/g)?.length ?? 0) + 3 * (json.match(/[\u2028\u2029]/g)?.length ?? 0);
  return new TextEncoder().encode(json).length + escapes <= LOGIN_BASH_MAX_BYTES ? argv : cmd;
}

/**
 * Whether a host refused the login-bash argv before running anything: its own HTTP answer to the call, never an error
 * from the command's output callbacks. A template that runs shell strings only (no data-plane agent) answers 501; a
 * request past 64 KiB (with what the host adds) answers 400. The command string then goes as is, as before.
 */
export function refusedBeforeRun(err: unknown): boolean {
  if (!(err instanceof SandboxError)) return false;
  if (err.status === 400) return /arguments larger than 64 KiB/.test(err.message);
  if (err.status === 501) return /runs a shell string only/.test(err.message);
  return false;
}

/**
 * Runs `cmd` through `run` as the login-bash argv, or as the string when it is too large or a host refuses the argv.
 * `outputSeen` says whether the attempt delivered any output: then the command ran, and it is never sent again.
 */
async function inLoginBash<T>(
  cmd: string,
  envs: Record<string, string> | undefined,
  run: (c: string | string[]) => Promise<T>,
  outputSeen: () => boolean = () => false,
): Promise<T> {
  const c = runCommand(cmd, envs);
  if (typeof c === "string") return run(c);
  try {
    return await run(c);
  } catch (err) {
    if (refusedBeforeRun(err) && !outputSeen()) return run(cmd);
    throw err;
  }
}

/** A process's argv as `commands.list()` shows it: a command `run` started, as E2B's `/bin/bash -l -c <cmd>`. */
export function commandOf(argv: string[]): string[] {
  const [sh, c, start, cmd] = argv;
  if (argv.length === 4 && sh === "/bin/sh" && c === "-c" && start === LOGIN_BASH_START && cmd) {
    if (cmd.startsWith(LOGIN_BASH_KEEP_PATH))
      return ["/bin/bash", "-l", "-c", cmd.slice(LOGIN_BASH_KEEP_PATH.length)];
    if (cmd.startsWith(LEGACY_LOGIN_BASH_KEEP_PATH))
      return ["/bin/bash", "-l", "-c", cmd.slice(LEGACY_LOGIN_BASH_KEEP_PATH.length)];
  }
  return argv;
}

export class Commands {
  /** Signals to wrappers that this SDK's `commands.run` already runs commands in a login bash (#1783). */
  static readonly wrapsLoginShell = true;
  /** Signals to wrappers that `commands.run` takes `asGiven` (a command sent exactly as given). */
  static readonly runsAsGiven = true;
  readonly #s: Sandbox;
  constructor(s: Sandbox) {
    this.#s = s;
  }

  /**
   * Runs a command in bash and waits for it; throws CommandExitError when it exits with a code other than 0. With
   * `background: true`, returns a CommandHandle at once.
   */
  run(cmd: string, opts?: CommandStartOpts & { background?: false }): Promise<CommandResult>;
  run(cmd: string, opts: CommandStartOpts & { background: true }): Promise<CommandHandle>;
  run(cmd: string, opts?: CommandStartOpts): Promise<CommandHandle | CommandResult>;
  async run(cmd: string, opts: CommandStartOpts = {}): Promise<CommandHandle | CommandResult> {
    const timeoutMs = opts.timeoutMs ?? DEFAULT_COMMAND_TIMEOUT_MS;
    // As on E2B, a command that names no user runs as the sandbox's default user (users.ts), not the native root.
    const user = await this.#s._user(opts.user, opts);
    const base = {
      ...(opts.cwd ? { cwd: opts.cwd } : {}),
      ...(opts.envs ? { env: opts.envs } : {}),
      ...(user ? { user } : {}),
      ...(timeoutMs ? { timeoutMs } : {}),
      ...(opts.signal ? { signal: opts.signal } : {}),
    };
    const keepStdin = opts.stdin === true;
    if (opts.asGiven) {
      if (opts.background) {
        const p = await this.#s.call(() =>
          this.#s.native.spawn(cmd, { ...base, keepStdin, ...(opts.tag ? { tag: opts.tag } : {}) }),
        );
        return new CommandHandle(this.#s, p, opts);
      }
      const t0 = Date.now();
      const r = await this.#s.call(() =>
        this.#s.native.exec(cmd, {
          ...base,
          ...(opts.onStdout ? { onStdout: (d: string) => void opts.onStdout?.(d) } : {}),
          ...(opts.onStderr ? { onStderr: (d: string) => void opts.onStderr?.(d) } : {}),
        }),
      );
      return finish(r, timeoutMs, Date.now() - t0);
    }
    if (opts.background) {
      if (typeof this.#s.native._spawnStream === "function") {
        const ctl = new AbortController();
        const streamSignal = opts.signal ? AbortSignal.any([ctl.signal, opts.signal]) : ctl.signal;
        const started = await this.#s.call(() =>
          inLoginBash(cmd, opts.envs, (c) =>
            this.#s.native._spawnStream(c, {
              ...base,
              keepStdin,
              ...(opts.tag ? { tag: opts.tag } : {}),
              signal: streamSignal,
            }),
          ),
        );
        return new CommandHandle(this.#s, started.process, opts, started.events, ctl);
      }
      const p = await this.#s.call(() =>
        inLoginBash(cmd, opts.envs, (c) =>
          this.#s.native.spawn(c, { ...base, keepStdin, ...(opts.tag ? { tag: opts.tag } : {}) }),
        ),
      );
      return new CommandHandle(this.#s, p, opts);
    }
    const t0 = Date.now();
    // Output reached a callback: the command ran, so no refusal-looking error may send it again.
    let delivered = false;
    const r = await this.#s.call(() =>
      inLoginBash(
        cmd,
        opts.envs,
        (c) =>
          this.#s.native.exec(c, {
            ...base,
            ...(opts.onStdout
              ? {
                  onStdout: (d: string) => {
                    delivered = true;
                    void opts.onStdout?.(d);
                  },
                }
              : {}),
            ...(opts.onStderr
              ? {
                  onStderr: (d: string) => {
                    delivered = true;
                    void opts.onStderr?.(d);
                  },
                }
              : {}),
          }),
        () => delivered,
      ),
    );
    return finish(r, timeoutMs, Date.now() - t0);
  }

  /** The commands running in the sandbox. */
  async list(opts: CommandRequestOpts = {}): Promise<ProcessInfo[]> {
    const ps = await this.#s.call(() => this.#s.native.processes.list(), "sandbox", opts);
    return ps
      .filter((p) => p.running !== false)
      .map((p) => {
        const argv = commandOf(p.cmd);
        return {
          pid: p.pid,
          ...(p.tag ? { tag: p.tag } : {}),
          cmd: argv[0] ?? "",
          args: argv.slice(1),
          envs: {},
        };
      });
  }

  /** Kills a command (SIGKILL). Returns false when no such command runs. */
  async kill(pid: number, opts: CommandRequestOpts = {}): Promise<boolean> {
    try {
      await this.#s.call(() => this.#s.native.processes.kill(pid), "sandbox", opts);
      return true;
    } catch (err) {
      if (err instanceof SandboxError && err.status === 404) return false;
      throw err;
    }
  }

  /** Writes to a command's stdin. */
  async sendStdin(pid: number, data: string | Uint8Array, opts: CommandRequestOpts = {}): Promise<void> {
    await this.#s.call(
      () => new Process(this.#s.native, pid).writeStdin(data, opts.signal ? { signal: opts.signal } : {}),
      "sandbox",
      opts,
    );
  }

  /** Closes a command's stdin (it reads end of file). */
  async closeStdin(pid: number, opts: CommandRequestOpts = {}): Promise<void> {
    await this.#s.call(
      () => new Process(this.#s.native, pid).writeStdin("", { close: true }),
      "sandbox",
      opts,
    );
  }

  /** A handle that sends input to a command's stdin, in order. */
  streamInput(pid: number, opts: CommandRequestOpts = {}): CommandInputHandle {
    return new CommandInputHandle(this.#s, pid);
  }

  /** Attaches to a running command by pid: its output so far and from now on. */
  async connect(pid: number, opts: CommandConnectOpts = {}): Promise<CommandHandle> {
    const p = new Process(this.#s.native, pid);
    await this.#s.call(() => p.info());
    return new CommandHandle(this.#s, p, opts);
  }
}

function finish(
  r: { exitCode: number; stdout: string; stderr: string; signal?: string },
  timeoutMs: number,
  took: number,
): CommandResult {
  const result: CommandResult = {
    exitCode: r.exitCode,
    stdout: r.stdout,
    stderr: r.stderr,
    ...(r.signal ? { error: `killed by ${r.signal}` } : {}),
  };
  // A command the agent killed at its timeout exits by a signal (or -1, where the signal is not reported).
  if (
    timeoutMs &&
    r.exitCode !== 0 &&
    (r.signal || r.exitCode < 0 || r.exitCode === 137) &&
    took >= timeoutMs - 250
  )
    throw new TimeoutError(`command timed out after ${timeoutMs} ms`, 408, "command_timeout");
  if (r.exitCode !== 0) throw new CommandExitError(result);
  return result;
}

export class CommandInputHandle {
  readonly #p: Process;
  readonly #s: Sandbox;
  constructor(s: Sandbox, pid: number) {
    this.#s = s;
    this.#p = new Process(s.native, pid);
  }
  send(data: string | Uint8Array): Promise<void> {
    return this.#s.call(() => this.#p.writeStdin(data));
  }
  close(): Promise<void> {
    return this.#s.call(() => this.#p.writeStdin("", { close: true }));
  }
}

/** A command running in the background. */
export class CommandHandle implements Omit<CommandResult, "exitCode" | "error"> {
  readonly pid: number;
  readonly #s: Sandbox;
  readonly #p: Process;
  readonly #ctl: AbortController;
  #stdout = "";
  #stderr = "";
  #exitCode: number | undefined;
  #error: string | undefined;
  readonly #done: Promise<CommandResult>;
  readonly #t0 = Date.now();

  /** @internal */
  constructor(
    s: Sandbox,
    p: Process,
    opts: CommandConnectOpts,
    initialEvents?: AsyncGenerator<ExecEvent>,
    ctl: AbortController = new AbortController(),
  ) {
    this.#s = s;
    this.#p = p;
    this.#ctl = ctl;
    this.pid = p.pid;
    const timeoutMs = opts.timeoutMs ?? 0;
    this.#done = (async () => {
      const signal = opts.signal ? AbortSignal.any([ctl.signal, opts.signal]) : ctl.signal;
      const stream = initialEvents ?? (p.output({ signal }) as AsyncGenerator<ExecEvent>);
      try {
        for await (const e of stream) {
          if (e.type === "stdout") {
            this.#stdout += e.data;
            await opts.onStdout?.(e.data);
          } else if (e.type === "stderr") {
            this.#stderr += e.data;
            await opts.onStderr?.(e.data);
          } else if (e.type === "exit") {
            this.#exitCode = e.exitCode;
            if (e.signal) this.#error = `killed by ${e.signal}`;
            break;
          }
        }
      } catch (err) {
        if (!ctl.signal.aborted) throw mapError(err, "sandbox");
      }
      if (this.#exitCode === undefined)
        throw new SandboxError(499, "disconnected", "stopped listening to the command");
      return finish(
        {
          exitCode: this.#exitCode,
          stdout: this.#stdout,
          stderr: this.#stderr,
          ...(this.#error ? { signal: this.#error.replace("killed by ", "") } : {}),
        },
        timeoutMs,
        Date.now() - this.#t0,
      );
    })();
    this.#done.catch(() => {});
  }

  get stdout(): string {
    return this.#stdout;
  }
  get stderr(): string {
    return this.#stderr;
  }
  get exitCode(): number | undefined {
    return this.#exitCode;
  }
  get error(): string | undefined {
    return this.#error;
  }

  /** Waits for the command to exit; throws CommandExitError on a code other than 0. */
  wait(): Promise<CommandResult> {
    return this.#done;
  }

  /** Stops listening; the command keeps running (`commands.connect(pid)` attaches again). */
  async disconnect(): Promise<void> {
    this.#ctl.abort();
  }

  /** Kills the command. Returns false when it had already exited. */
  async kill(): Promise<boolean> {
    try {
      await this.#p.kill();
      return true;
    } catch (err) {
      if (err instanceof SandboxError && err.status === 404) return false;
      throw mapError(err, "sandbox");
    }
  }

  sendStdin(data: string | Uint8Array): Promise<void> {
    return this.#s.call(() => this.#p.writeStdin(data));
  }

  closeStdin(): Promise<void> {
    return this.#s.call(() => this.#p.writeStdin("", { close: true }));
  }

  async *[Symbol.asyncIterator](): AsyncGenerator<[string | null, string | null, null]> {
    for await (const e of this.#p.output()) {
      if (e.type === "stdout") yield [e.data, null, null];
      else if (e.type === "stderr") yield [null, e.data, null];
      else if (e.type === "exit") return;
    }
  }
}

// ------------------------------------------------------------------------------------------------------------------
// PTY
// ------------------------------------------------------------------------------------------------------------------

export interface PtyCreateOpts extends CommandRequestOpts {
  cols: number;
  rows: number;
  onData: (data: Uint8Array) => void | Promise<void>;
  /** Kill the terminal after this long (default: never). */
  timeoutMs?: number;
  user?: string;
  envs?: Record<string, string>;
  cwd?: string;
  /** The command to run instead of the login shell. */
  cmd?: string;
}

let nextPtyPid = 1_000_000;

export class Pty {
  readonly #s: Sandbox;
  readonly #open = new Map<
    number,
    { pty: NativePty; handlers: Set<(d: Uint8Array) => void | Promise<void>> }
  >();
  constructor(s: Sandbox) {
    this.#s = s;
  }

  /** Opens a terminal; `onData` gets its output. `write`, `resize` and `kill` take the handle's pid. */
  async create(opts: PtyCreateOpts): Promise<PtyHandle> {
    const user = await this.#s._user(opts.user, opts);
    const pty = await this.#s.call(
      () =>
        this.#s.native.pty({
          cols: opts.cols,
          rows: opts.rows,
          ...(opts.cwd ? { cwd: opts.cwd } : {}),
          ...(opts.envs ? { env: opts.envs } : {}),
          ...(user ? { user } : {}),
          ...(opts.cmd ? { cmd: opts.cmd } : {}),
        }),
      "sandbox",
      opts,
    );
    const pid = nextPtyPid++;
    const handlers = new Set<(d: Uint8Array) => void | Promise<void>>([opts.onData]);
    this.#open.set(pid, { pty, handlers });
    pty.onData((d) => {
      for (const h of handlers) void h(d);
    });
    const handle = new PtyHandle(pid, pty, () => this.#open.delete(pid), handlers, opts.onData);
    if (opts.timeoutMs) {
      const t = setTimeout(() => pty.close(), opts.timeoutMs);
      void pty.exited.finally(() => clearTimeout(t));
    }
    return handle;
  }

  /** Attaches another output callback to an open terminal of this sandbox handle. */
  async connect(
    pid: number,
    opts: { onData: (data: Uint8Array) => void | Promise<void>; timeoutMs?: number },
  ): Promise<PtyHandle> {
    const t = this.#get(pid);
    t.handlers.add(opts.onData);
    return new PtyHandle(pid, t.pty, () => this.#open.delete(pid), t.handlers, opts.onData);
  }

  /** @deprecated Use `pty.write(pid, data)`; this name goes in the next major release. */
  sendInput(pid: number, data: Uint8Array | string, opts: CommandRequestOpts = {}): Promise<void> {
    return this.write(pid, data, opts);
  }

  /** Types into an open terminal. */
  async write(pid: number, data: Uint8Array | string, _opts: CommandRequestOpts = {}): Promise<void> {
    this.#get(pid).pty.write(data);
  }

  /** A handle that types into the terminal, in order. */
  streamInput(pid: number): { send(data: string | Uint8Array): Promise<void>; close(): Promise<void> } {
    const t = this.#get(pid);
    return {
      send: async (d) => t.pty.write(d),
      close: async () => {},
    };
  }

  async resize(
    pid: number,
    size: { cols: number; rows: number },
    opts: CommandRequestOpts = {},
  ): Promise<void> {
    this.#get(pid).pty.resize(size.cols, size.rows);
  }

  /** Ends the terminal and its shell. Returns false when it was not open. */
  async kill(pid: number, opts: CommandRequestOpts = {}): Promise<boolean> {
    const t = this.#open.get(pid);
    if (!t) return false;
    t.pty.close();
    this.#open.delete(pid);
    return true;
  }

  #get(pid: number) {
    const t = this.#open.get(pid);
    if (!t) throw new SandboxError(404, "not_found", `no terminal ${pid} is open on this sandbox handle`);
    return t;
  }
}

/** An open terminal. */
export class PtyHandle {
  readonly pid: number;
  readonly #pty: NativePty;
  readonly #forget: () => void;
  readonly #handlers: Set<(d: Uint8Array) => void | Promise<void>>;
  readonly #mine: (d: Uint8Array) => void | Promise<void>;
  #exitCode: number | undefined;
  readonly #done: Promise<CommandResult>;

  constructor(
    pid: number,
    pty: NativePty,
    forget: () => void,
    handlers: Set<(d: Uint8Array) => void | Promise<void>>,
    mine: (d: Uint8Array) => void | Promise<void>,
  ) {
    this.pid = pid;
    this.#pty = pty;
    this.#forget = forget;
    this.#handlers = handlers;
    this.#mine = mine;
    this.#done = new Promise((resolve, reject) => {
      pty.exited.then((code) => {
        this.#exitCode = code;
        forget();
        resolve({ exitCode: code, stdout: "", stderr: "" });
      });
      pty.onClose((err) => {
        if (err) reject(mapError(err, "sandbox"));
        else if (this.#exitCode === undefined)
          resolve({ exitCode: -1, stdout: "", stderr: "", error: "terminal closed" });
      });
    });
    this.#done.catch(() => {});
  }

  get exitCode(): number | undefined {
    return this.#exitCode;
  }
  get stdout(): string {
    return "";
  }
  get stderr(): string {
    return "";
  }

  /** Waits for the shell to exit. */
  wait(): Promise<CommandResult> {
    return this.#done;
  }

  /** Types into the terminal. */
  /** @deprecated Use `handle.write(data)`; this name goes in the next major release. */
  sendInput(data: Uint8Array | string): Promise<void> {
    return this.write(data);
  }

  async write(data: Uint8Array | string): Promise<void> {
    this.#pty.write(data);
  }

  async resize(size: { cols: number; rows: number }): Promise<void> {
    this.#pty.resize(size.cols, size.rows);
  }

  /** Stops delivering output to this handle's callback; the terminal keeps running. */
  async disconnect(): Promise<void> {
    this.#handlers.delete(this.#mine);
  }

  /** Ends the terminal and its shell. */
  async kill(): Promise<boolean> {
    this.#pty.close();
    this.#forget();
    return true;
  }
}

// ------------------------------------------------------------------------------------------------------------------
// Team secrets
// ------------------------------------------------------------------------------------------------------------------

export interface SecretInfo {
  secretId: string;
  name: string;
  /** Hosts the egress proxy injects it for; empty: a plain environment variable. */
  hosts: string[];
  metadata: Record<string, string>;
  createdAt?: Date;
  updatedAt?: Date;
}

interface TeamSecret {
  name: string;
  hosts?: string[];
  createdAt?: string;
  updatedAt?: string;
}

function secretInfo(s: TeamSecret): SecretInfo {
  return {
    secretId: s.name,
    name: s.name,
    hosts: s.hosts ?? [],
    metadata: {},
    ...(s.createdAt ? { createdAt: new Date(s.createdAt) } : {}),
    ...(s.updatedAt ? { updatedAt: new Date(s.updatedAt) } : {}),
  };
}

/**
 * The team's secrets: write-only values a sandbox takes by name (`Sandbox.create({ envs })` cannot leak them). A secret
 * with `hosts` reaches only those hosts, through the egress proxy; the sandbox sees a placeholder.
 */
export class Secret {
  static async create(
    name: string,
    value: string,
    opts: ConnectionOpts & { hosts?: string[] } = {},
  ): Promise<SecretInfo> {
    const r = resolve(opts);
    return secretInfo(
      await mapped("other", () =>
        r.client.json<TeamSecret>(`/v1/secrets/${encodeURIComponent(name)}`, {
          method: "PUT",
          body: { value, ...(opts.hosts ? { hosts: opts.hosts } : {}) },
          idempotent: true,
        }),
      ),
    );
  }
  static update(
    name: string,
    value: string,
    opts: ConnectionOpts & { hosts?: string[] } = {},
  ): Promise<SecretInfo> {
    return Secret.create(name, value, opts);
  }
  static async list(opts: ConnectionOpts = {}): Promise<SecretInfo[]> {
    const r = resolve(opts);
    const res = await mapped("other", () =>
      r.client.json<{ secrets: TeamSecret[] } | TeamSecret[]>("/v1/secrets", { idempotent: true }),
    );
    return (Array.isArray(res) ? res : res.secrets).map(secretInfo);
  }
  static async getInfo(name: string, opts: ConnectionOpts = {}): Promise<SecretInfo> {
    const s = (await Secret.list(opts)).find((x) => x.name === name);
    if (!s) throw new SandboxError(404, "not_found", `no secret named ${name}`);
    return s;
  }
  static async exists(name: string, opts: ConnectionOpts = {}): Promise<boolean> {
    return (await Secret.list(opts)).some((x) => x.name === name);
  }
  static async delete(name: string, opts: ConnectionOpts = {}): Promise<boolean> {
    const r = resolve(opts);
    try {
      await r.client.json(`/v1/secrets/${encodeURIComponent(name)}`, { method: "DELETE", idempotent: true });
      return true;
    } catch (err) {
      if (err instanceof SandboxError && err.status === 404) return false;
      throw mapError(err);
    }
  }
}

/** @internal For the Template builder. */
export function _resolve(opts: ConnectionOpts = {}) {
  return resolve(opts);
}
