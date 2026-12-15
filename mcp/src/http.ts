import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { homedir } from "node:os";
import { join, resolve } from "node:path";

export const DEFAULT_API_URL = "https://api.blinkvm.dev";
export const USER_AGENT = "blinkvm-ci-mcp/0.1.0";
const TIMEOUT_MS = 20_000;

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly body?: unknown,
  ) {
    super(message);
  }
}

export type Env = Record<string, string | undefined>;
export type Fetch = typeof fetch;

/** Base URL from BLINKVM_API_URL or the production default. Only https URLs without credentials are accepted. */
export function apiUrl(env: Env = process.env): string {
  const raw = env.BLINKVM_API_URL?.trim() || DEFAULT_API_URL;
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw new ApiError(0, "invalid_api_url", `BLINKVM_API_URL is not a valid URL: ${raw}`);
  }
  if (u.protocol !== "https:") throw new ApiError(0, "invalid_api_url", "BLINKVM_API_URL must use https.");
  if (u.username || u.password) throw new ApiError(0, "invalid_api_url", "BLINKVM_API_URL must not embed credentials.");
  return u.origin;
}

export async function request(
  path: string,
  opts: { method?: "GET" | "POST"; body?: unknown; token?: string; env?: Env; fetchImpl?: Fetch } = {},
): Promise<unknown> {
  const fetchImpl = opts.fetchImpl ?? globalThis.fetch;
  const headers: Record<string, string> = { accept: "application/json", "user-agent": USER_AGENT };
  if (opts.body !== undefined) headers["content-type"] = "application/json";
  if (opts.token) headers.authorization = `Bearer ${opts.token}`;
  const res = await fetchImpl(`${apiUrl(opts.env)}${path}`, {
    method: opts.method ?? "GET",
    headers,
    body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  const text = await res.text();
  let data: unknown = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = { raw: text.slice(0, 500) };
  }
  if (!res.ok) {
    const err = (data as { error?: { code?: string; message?: string } } | null)?.error;
    throw new ApiError(res.status, err?.code ?? `http_${res.status}`, err?.message ?? `HTTP ${res.status}`, data);
  }
  return data;
}

/** Same location the blinkvm-agent CLI uses, so a token from either tool works in both. */
export function credentialsPath(env: Env = process.env): string {
  if (env.BLINKVM_CONFIG_DIR?.trim()) return join(resolve(env.BLINKVM_CONFIG_DIR.trim()), "credentials.json");
  if (env.XDG_CONFIG_HOME?.trim()) return join(resolve(env.XDG_CONFIG_HOME.trim()), "blinkvm", "credentials.json");
  return join(homedir(), ".config", "blinkvm", "credentials.json");
}

export interface TokenSource {
  token: string;
  source: "env" | "credentials_file";
}

/** BLINKVM_TOKEN first, then the saved credentials file when it is bound to the same API origin. */
export function resolveToken(env: Env = process.env): TokenSource | null {
  const fromEnv = env.BLINKVM_TOKEN?.trim();
  if (fromEnv) return { token: fromEnv, source: "env" };
  const file = credentialsPath(env);
  if (!existsSync(file)) return null;
  try {
    const saved = JSON.parse(readFileSync(file, "utf8")) as { token?: unknown; apiUrl?: unknown };
    if (typeof saved.token !== "string" || !saved.token.trim()) return null;
    const savedOrigin = typeof saved.apiUrl === "string" ? new URL(saved.apiUrl).origin : DEFAULT_API_URL;
    if (savedOrigin !== apiUrl(env)) return null;
    return { token: saved.token.trim(), source: "credentials_file" };
  } catch {
    return null;
  }
}

export function saveCredentials(record: Record<string, unknown>, env: Env = process.env): string {
  const file = credentialsPath(env);
  const dir = resolve(file, "..");
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = join(dir, `.credentials.${process.pid}.${randomBytes(6).toString("hex")}.tmp`);
  try {
    writeFileSync(tmp, `${JSON.stringify(record, null, 2)}\n`, { mode: 0o600, flag: "wx" });
    try {
      chmodSync(tmp, 0o600);
    } catch {
      // Non-POSIX filesystems.
    }
    renameSync(tmp, file);
  } catch (err) {
    rmSync(tmp, { force: true });
    throw err;
  }
  return file;
}

export function maskToken(token: string): string {
  if (token.length <= 12) return `${token.slice(0, 4)}...`;
  return `${token.slice(0, 8)}...${token.slice(-4)}`;
}
