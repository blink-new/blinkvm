/**
 * The error classes of the `Sandbox` API. Every one extends SandboxError (status, code, fix, retryable), so a catch of
 * SandboxError still sees them all; the subclasses say what went wrong the way sandbox SDKs commonly name it.
 */

import { SandboxError } from "./index.js";

export { SandboxError };

type Extra = ConstructorParameters<typeof SandboxError>[3];

function make(name: string) {
  return class extends SandboxError {
    constructor(message: string, status = 0, code = "error", extra: Extra = {}) {
      super(status, code, message, extra);
      this.name = name;
    }
  };
}

/** A call or a command ran out of time (HTTP 408/504, a command's timeoutMs, a sandbox that is gone or asleep). */
export class TimeoutError extends make("TimeoutError") {}
/** An argument was refused (HTTP 400/422). */
export class InvalidArgumentError extends make("InvalidArgumentError") {}
/** The sandbox's disk is full (HTTP 507). */
export class NotEnoughSpaceError extends make("NotEnoughSpaceError") {}
/** Something named does not exist (HTTP 404). */
export class NotFoundError extends make("NotFoundError") {}
/** A file or folder in the sandbox does not exist. */
export class FileNotFoundError extends NotFoundError {
  constructor(message: string, status = 404, code = "not_found", extra: Extra = {}) {
    super(message, status, code, extra);
    this.name = "FileNotFoundError";
  }
}
/** The sandbox does not exist, or no longer does. */
export class SandboxNotFoundError extends NotFoundError {
  constructor(message: string, status = 404, code = "not_found", extra: Extra = {}) {
    super(message, status, code, extra);
    this.name = "SandboxNotFoundError";
  }
}
/** The API key is missing, wrong, expired or lacks a scope (HTTP 401/403). */
export class AuthenticationError extends make("AuthenticationError") {}
/** Too many requests or the team's limits (HTTP 429); `retryAfter` says when to try again. */
export class RateLimitError extends make("RateLimitError") {}
/**
 * The team runs as many sandboxes at once as its limit allows (HTTP 429, code `quota_sandboxes`). Only running,
 * starting and resuming sandboxes count; paused ones never do. `fix` names the billing page where concurrency packs
 * raise the limit; pausing or deleting a running sandbox frees a slot at once.
 */
export class ConcurrencyLimitError extends RateLimitError {
  constructor(message: string, status = 429, code = "quota_sandboxes", extra: Extra = {}) {
    super(message, status, code, extra);
    this.name = "ConcurrencyLimitError";
  }
}
/** A template could not be found or used. */
export class TemplateError extends make("TemplateError") {}
/** A template build failed. */
export class BuildError extends make("BuildError") {}
/** Uploading a template's files failed. */
export class FileUploadError extends BuildError {
  constructor(message: string, status = 0, code = "upload_failed", extra: Extra = {}) {
    super(message, status, code, extra);
    this.name = "FileUploadError";
  }
}

/** What a command returned. */
export interface CommandResult {
  exitCode: number;
  error?: string;
  stdout: string;
  stderr: string;
}

/** A command exited with a code other than 0: `commands.run` and `handle.wait()` throw it, with all its output. */
export class CommandExitError extends SandboxError implements CommandResult {
  readonly result: CommandResult;
  constructor(result: CommandResult) {
    super(0, "command_failed", result.error || `command exited with code ${result.exitCode}`);
    this.name = "CommandExitError";
    this.result = result;
  }
  get exitCode(): number {
    return this.result.exitCode;
  }
  get error(): string | undefined {
    return this.result.error;
  }
  get stdout(): string {
    return this.result.stdout;
  }
  get stderr(): string {
    return this.result.stderr;
  }
}

/** What a failed call is about, so a 404 becomes the right not-found class. */
export type ErrorSubject = "sandbox" | "file" | "template" | "other";

/** The same error as the class that names it (a SandboxError from the API, a timeout, an abort), or `err` itself. */
export function mapError(err: unknown, subject: ErrorSubject = "other"): unknown {
  if (!(err instanceof SandboxError)) {
    if (err instanceof Error && err.name === "TimeoutError")
      return new TimeoutError(err.message || "the request timed out", 408, "request_timeout");
    return err;
  }
  // Already one of the classes above.
  if (err.constructor !== SandboxError) return err;
  const extra: Extra = {
    ...(err.fix ? { fix: err.fix } : {}),
    retryable: err.retryable,
    ...(err.retryAfter !== undefined ? { retryAfter: err.retryAfter } : {}),
    ...(err.scope ? { scope: err.scope } : {}),
  };
  const raw = err.fix ? err.message.replace(` Fix: ${err.fix}`, "") : err.message;
  const s = err.status;
  let out: SandboxError;
  if (s === 404) {
    out =
      subject === "file"
        ? new FileNotFoundError(raw, s, err.code, extra)
        : subject === "sandbox"
          ? // The sandbox itself is gone (deleted, or never existed): its own code, apart from a lost process's 404.
            new SandboxNotFoundError(
              raw,
              s,
              /process|pid|session|terminal/i.test(raw) ? err.code : "sandbox_gone",
              extra,
            )
          : subject === "template"
            ? new TemplateError(raw, s, err.code, extra)
            : new NotFoundError(raw, s, err.code, extra);
  } else if (s === 401 || s === 403) out = new AuthenticationError(raw, s, err.code, extra);
  else if (s === 429 && err.code === "quota_sandboxes")
    out = new ConcurrencyLimitError(raw, s, err.code, extra);
  else if (s === 429) out = new RateLimitError(raw, s, err.code, extra);
  else if (s === 408 || s === 504 || err.code === "timeout" || err.code === "request_timeout")
    out = new TimeoutError(raw, s, err.code, extra);
  else if (s === 400 || s === 422) out = new InvalidArgumentError(raw, s, err.code, extra);
  else if (s === 507) out = new NotEnoughSpaceError(raw, s, err.code, extra);
  else return err;
  if (err.stack) out.stack = err.stack;
  return out;
}

/** Runs `fn`, rethrowing its failure as the class that names it. */
export async function mapped<T>(subject: ErrorSubject, fn: () => Promise<T>): Promise<T> {
  try {
    return await fn();
  } catch (err) {
    throw mapError(err, subject);
  }
}
