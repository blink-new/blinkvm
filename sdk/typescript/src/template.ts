/**
 * Templates in code: `Template().fromImage("node:22").aptInstall(["git"]).runCmd("npm i -g pnpm")`, then
 * `Template.build(template, "my-template")`. The builder writes a Dockerfile (and a build context for copied files),
 * and BlinkVM's template builder builds it; `Sandbox.create("my-template")` starts from it.
 */

import { BuildError, FileUploadError, mapped, TemplateError } from "./errors.js";
import {
  nodeMods,
  type ReadyCheck,
  SandboxError,
  type TemplateBuild,
  tarFrom,
  withStartHook,
} from "./index.js";
import { _resolve, type ConnectionOpts } from "./sandbox.js";

type Step =
  | { type: "RUN"; cmd: string; user?: string }
  | { type: "COPY"; src: string; dest: string; user?: string; mode?: number }
  | { type: "ENV"; envs: Record<string, string> }
  | { type: "WORKDIR"; path: string }
  | { type: "USER"; user: string };

/** A command that says the template's service is ready (waitForPort, waitForURL, ...). */
export class ReadyCmd {
  readonly check: ReadyCheck;
  constructor(check: ReadyCheck) {
    this.check = check;
  }
  getCmd(): string {
    const c = this.check;
    return "cmd" in c ? c.cmd : "port" in c ? `port ${c.port}` : `url ${c.url}`;
  }
}

export const waitForPort = (port: number) => new ReadyCmd({ port });
export const waitForURL = (url: string, statusCode = 200) =>
  new ReadyCmd(
    statusCode === 200
      ? { url }
      : { cmd: `[ "$(curl -s -o /dev/null -w '%{http_code}' ${JSON.stringify(url)})" = "${statusCode}" ]` },
  );
export const waitForProcess = (name: string) =>
  new ReadyCmd({ cmd: `pgrep ${JSON.stringify(name)} >/dev/null` });
export const waitForFile = (file: string) => new ReadyCmd({ cmd: `[ -f ${JSON.stringify(file)} ]` });
export const waitForTimeout = (ms: number) => new ReadyCmd({ cmd: `sleep ${Math.max(0, ms) / 1000}` });

export interface TemplateOptions {
  /** Where `copy` sources are read from (default: the current directory). */
  fileContextPath?: string;
  /** Gitignore-style patterns (path segments, globs, trailing `/` for dirs, `!` negation) left out of copies. */
  fileIgnorePatterns?: string[];
}

interface IgnoreRule {
  re: RegExp;
  dirOnly: boolean;
  negated: boolean;
}

function escapeRegExp(ch: string): string {
  return ch.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function globToRegExp(pat: string, anchored: boolean): RegExp {
  if (pat === "**") return new RegExp(anchored ? "^.*$" : "(?:^|/).*$");
  let body = "";
  let i = 0;
  while (i < pat.length) {
    if (pat.startsWith("**/", i) && (i === 0 || pat[i - 1] === "/")) {
      body += "(?:.*/)?";
      i += 3;
      while (pat.startsWith("**/", i)) i += 3;
      continue;
    }
    if (pat.slice(i) === "/**" && i > 0) {
      body += "/.*";
      i += 3;
      continue;
    }
    const ch = pat[i] as string;
    if (ch === "\\" && i + 1 < pat.length) {
      body += escapeRegExp(pat[i + 1] as string);
      i += 2;
      continue;
    }
    if (ch === "*" && pat[i + 1] === "*") {
      // Gitignore treats `**` inside a segment (e.g. `src/**.json`) as a single-segment wildcard.
      body += "[^/]*";
      i += 2;
      continue;
    }
    if (ch === "*") {
      body += "[^/]*";
      i += 1;
      continue;
    }
    if (ch === "?") {
      body += "[^/]";
      i += 1;
      continue;
    }
    if (ch === "[") {
      let j = i + 1;
      let neg = false;
      if (j < pat.length && (pat[j] === "!" || pat[j] === "^")) {
        neg = true;
        j++;
      }
      if (j < pat.length && pat[j] === "]") j++;
      while (j < pat.length && pat[j] !== "]") {
        if (pat[j] === "\\" && j + 1 < pat.length) j += 2;
        else j++;
      }
      if (j < pat.length && pat[j] === "]") {
        const rawInner = pat.slice(i + 1 + (neg ? 1 : 0), j);
        // JS RegExp parses an unescaped leading `]` as an empty character class; escape it for POSIX/gitignore parity.
        const inner = rawInner.startsWith("]") ? `\\]${rawInner.slice(1)}` : rawInner;
        const cls = neg ? `[^/${inner}]` : `(?!/)[${inner}]`;
        try {
          new RegExp(cls);
          body += cls;
          i = j + 1;
          continue;
        } catch {}
      }
    }
    body += escapeRegExp(ch);
    i += 1;
  }
  return new RegExp(anchored ? `^${body}$` : `(?:^|/)${body}$`);
}

function compileIgnoreRule(raw: string): IgnoreRule | null {
  let s = raw.replace(/\r$/, "");
  // Strip trailing unescaped spaces (gitignore semantics).
  while (s.endsWith(" ") && !s.endsWith("\\ ")) s = s.slice(0, -1);
  if (!s || s.startsWith("#")) return null;
  let negated = false;
  if (s.startsWith("!")) {
    negated = true;
    s = s.slice(1);
  }
  let dirOnly = false;
  while (s.endsWith("/") && !s.endsWith("\\/")) {
    dirOnly = true;
    s = s.slice(0, -1);
  }
  if (!s) return null;
  let anchored = false;
  if (s.startsWith("./")) {
    anchored = true;
    s = s.slice(2);
  } else if (s.startsWith("/")) {
    anchored = true;
    s = s.slice(1);
  }
  if (!s) return null;
  if (s.includes("/")) anchored = true;
  return { re: globToRegExp(s, anchored), dirOnly, negated };
}

function normalizeRelPath(relPath: string): string {
  let p = relPath.replace(/\\/g, "/");
  while (p.startsWith("./")) p = p.slice(2);
  while (p.startsWith("/")) p = p.slice(1);
  while (p.endsWith("/")) p = p.slice(0, -1);
  return p === "." ? "" : p;
}

function matchIgnoreRules(rules: readonly IgnoreRule[], path: string, isDir: boolean): boolean {
  let ignored = false;
  for (const r of rules) {
    if (r.dirOnly && !isDir) continue;
    if (r.re.test(path)) ignored = !r.negated;
  }
  return ignored;
}

/** @internal Compiles gitignore/E2B-style `fileIgnorePatterns` into a `(relPath, isDir) => ignored` predicate. */
export function _createIgnoreMatcher(
  patterns: readonly string[],
): (relPath: string, isDir: boolean) => boolean {
  const rules: IgnoreRule[] = [];
  for (const raw of patterns) {
    const r = compileIgnoreRule(raw);
    if (r) rules.push(r);
  }
  if (!rules.length) return () => false;
  return (relPath: string, isDir: boolean) => {
    const rel = normalizeRelPath(relPath);
    if (!rel) return false;
    const parts = rel.split("/");
    for (let k = 1; k < parts.length; k++) {
      if (matchIgnoreRules(rules, parts.slice(0, k).join("/"), true)) return true;
    }
    return matchIgnoreRules(rules, rel, isDir);
  };
}

export interface BuildOptions extends ConnectionOpts {
  /** The template's name (`Template.build(t, name)` passes it too). */
  alias?: string;
  name?: string;
  /** Tags a create may pin this build by, as `<name>:<tag>`. */
  tags?: string[];
  /** vCPUs and memory (MiB) the template's sandboxes ask for. */
  cpuCount?: number;
  memoryMB?: number;
  /** The size the build runs on. */
  buildSize?: string;
  arch?: "x64" | "arm64";
  /** Free space on the template's disk for its sandboxes' own writes, in MiB (256 to 65536; 20480: about 20 GiB). */
  diskFreeMiB?: number;
  /** Called with each new build log line while it builds. */
  onBuildLogs?: (entry: LogEntry) => void;
  /** Stop waiting after this long (default 30 minutes). */
  timeoutMs?: number;
}

export interface BuildInfo {
  alias: string;
  name: string;
  templateId: string;
  buildId: string;
  tags: string[];
  /** The sandbox the build runs in (a failed build leaves it, failed: `Sandbox.kill(buildSandboxId)` removes it). */
  buildSandboxId?: string;
}

export class LogEntry {
  readonly timestamp: Date;
  readonly level: "debug" | "info" | "warn" | "error";
  readonly message: string;
  constructor(timestamp: Date, level: LogEntry["level"], message: string) {
    this.timestamp = timestamp;
    this.level = level;
    this.message = message;
  }
  toString(): string {
    return `[${this.timestamp.toISOString()}] ${this.level.toUpperCase()} ${this.message}`;
  }
}

/** A logger for onBuildLogs that prints each line. */
export function defaultBuildLogger(opts: { minLevel?: LogEntry["level"] } = {}): (e: LogEntry) => void {
  const order = ["debug", "info", "warn", "error"];
  const min = order.indexOf(opts.minLevel ?? "info");
  return (e) => {
    if (order.indexOf(e.level) >= min) console.log(e.toString());
  };
}

const q = (s: string) => JSON.stringify(s);
const arr = <T>(x: T | T[]): T[] => (Array.isArray(x) ? x : [x]);
const shq = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;

export class TemplateBase {
  private from: { image?: string; template?: string; dockerfile?: string } = {};
  private readonly steps: Step[] = [];
  private startCmd: string | undefined;
  private ready: ReadyCheck | undefined;
  private noCache = false;
  private readonly opts: TemplateOptions;

  constructor(opts: TemplateOptions = {}) {
    this.opts = opts;
  }

  // ------------------------------------------------------------- bases

  fromImage(image: string, _credentials?: { username: string; password: string }): this {
    this.from = { image };
    return this;
  }
  fromDebianImage(variant = "stable"): this {
    return this.fromImage(`debian:${variant}`);
  }
  fromUbuntuImage(variant = "latest"): this {
    return this.fromImage(`ubuntu:${variant}`);
  }
  fromFedoraImage(variant = "latest"): this {
    return this.fromImage(`fedora:${variant}`);
  }
  fromAlpineImage(variant = "latest"): this {
    return this.fromImage(`alpine:${variant}`);
  }
  fromArchImage(variant = "latest"): this {
    return this.fromImage(`archlinux:${variant}`);
  }
  fromPythonImage(version = "3"): this {
    return this.fromImage(`python:${version}`);
  }
  fromNodeImage(variant = "lts"): this {
    return this.fromImage(`node:${variant}`);
  }
  fromBunImage(variant = "latest"): this {
    return this.fromImage(`oven/bun:${variant}`);
  }
  /** BlinkVM's default template: Debian with Node, Python, git and the usual tools. */
  fromBaseImage(): this {
    return this.fromTemplate("default");
  }
  /** Another template of the team's (or `<team>/<name>`, a published one) to build on. */
  fromTemplate(template: string): this {
    this.from = template === "base" || template === "default" ? { template: "default" } : { template };
    return this;
  }
  /** A Dockerfile, as its text or a path to it. Its steps run first; the builder's steps follow. */
  fromDockerfile(contentOrPath: string): this {
    this.from = { dockerfile: contentOrPath };
    return this;
  }

  // ------------------------------------------------------------- steps

  runCmd(command: string | string[], opts: { user?: string } = {}): this {
    for (const cmd of arr(command))
      this.steps.push({ type: "RUN", cmd, ...(opts.user ? { user: opts.user } : {}) });
    return this;
  }
  /** Copies local files (relative to fileContextPath) into the image. */
  copy(
    src: string | string[],
    dest: string,
    opts: { user?: string; mode?: number; forceUpload?: boolean } = {},
  ): this {
    for (const s of arr(src))
      this.steps.push({
        type: "COPY",
        src: s,
        dest,
        ...(opts.user ? { user: opts.user } : {}),
        ...(opts.mode !== undefined ? { mode: opts.mode } : {}),
      });
    return this;
  }
  copyItems(items: Array<{ src: string | string[]; dest: string; user?: string; mode?: number }>): this {
    for (const i of items) this.copy(i.src, i.dest, i);
    return this;
  }
  remove(path: string | string[], opts: { recursive?: boolean; force?: boolean; user?: string } = {}): this {
    const flags = `${opts.recursive ? "r" : ""}${opts.force ? "f" : ""}`;
    return this.runCmd(`rm ${flags ? `-${flags} ` : ""}${arr(path).map(shq).join(" ")}`, opts);
  }
  rename(src: string, dest: string, opts: { force?: boolean; user?: string } = {}): this {
    return this.runCmd(`mv ${opts.force ? "-f " : ""}${shq(src)} ${shq(dest)}`, opts);
  }
  /** @deprecated Use `mkdir(path)`; this name goes in the next major release. */
  makeDir(path: string | string[], opts: { mode?: number; user?: string } = {}): this {
    return this.mkdir(path, opts);
  }
  mkdir(path: string | string[], opts: { mode?: number; user?: string } = {}): this {
    const mode = opts.mode !== undefined ? `-m ${opts.mode.toString(8)} ` : "";
    return this.runCmd(`mkdir -p ${mode}${arr(path).map(shq).join(" ")}`, opts);
  }
  makeSymlink(src: string, dest: string, opts: { force?: boolean; user?: string } = {}): this {
    return this.runCmd(`ln -s${opts.force ? "f" : ""} ${shq(src)} ${shq(dest)}`, opts);
  }
  setWorkdir(path: string): this {
    this.steps.push({ type: "WORKDIR", path });
    return this;
  }
  setUser(user: string): this {
    this.steps.push({ type: "USER", user });
    return this;
  }
  setEnvs(envs: Record<string, string>): this {
    this.steps.push({ type: "ENV", envs });
    return this;
  }
  pipInstall(packages?: string | string[], opts: { g?: boolean } = {}): this {
    const pkgs = packages === undefined ? "-r requirements.txt" : arr(packages).map(shq).join(" ");
    return this.runCmd(`pip install --no-cache-dir ${opts.g === false ? "--user " : ""}${pkgs}`, {
      ...(opts.g === false ? {} : { user: "root" }),
    });
  }
  npmInstall(packages?: string | string[], opts: { g?: boolean; dev?: boolean } = {}): this {
    const pkgs = packages === undefined ? "" : ` ${arr(packages).map(shq).join(" ")}`;
    return this.runCmd(`npm install${opts.g ? " -g" : ""}${opts.dev ? " --save-dev" : ""}${pkgs}`, {
      ...(opts.g ? { user: "root" } : {}),
    });
  }
  bunInstall(packages?: string | string[], opts: { g?: boolean; dev?: boolean } = {}): this {
    const pkgs = packages === undefined ? "" : ` ${arr(packages).map(shq).join(" ")}`;
    return this.runCmd(
      `bun ${packages === undefined ? "install" : "add"}${opts.g ? " -g" : ""}${opts.dev ? " -d" : ""}${pkgs}`,
      {
        ...(opts.g ? { user: "root" } : {}),
      },
    );
  }
  aptInstall(packages: string | string[], opts: { noInstallRecommends?: boolean } = {}): this {
    return this.runCmd(
      `apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y ${opts.noInstallRecommends ? "--no-install-recommends " : ""}${arr(packages).map(shq).join(" ")} && rm -rf /var/lib/apt/lists/*`,
      { user: "root" },
    );
  }
  gitClone(url: string, path?: string, opts: { branch?: string; depth?: number; user?: string } = {}): this {
    return this.runCmd(
      `git clone ${opts.branch ? `--branch ${shq(opts.branch)} ` : ""}${opts.depth ? `--depth ${opts.depth} ` : ""}${shq(url)}${path ? ` ${shq(path)}` : ""}`,
      opts,
    );
  }
  /** @deprecated Use `startCommand(cmd, ready)`; this name goes in the next major release. */
  setStartCmd(startCommand: string, readyCommand: string | ReadyCmd): this {
    return this.startCommand(startCommand, readyCommand);
  }

  /** @deprecated Use `readyCheck(ready)`; this name goes in the next major release. */
  setReadyCmd(readyCommand: string | ReadyCmd): this {
    return this.readyCheck(readyCommand);
  }

  /** Starts `command` at the template's boot and waits for `ready`: sandboxes start with it running. */
  startCommand(startCommand: string, readyCommand: string | ReadyCmd): this {
    this.startCmd = startCommand;
    return this.readyCheck(readyCommand);
  }
  /** How the template's service is known to be ready (a command, or waitForPort, waitForURL, ...). */
  readyCheck(readyCommand: string | ReadyCmd): this {
    this.ready = typeof readyCommand === "string" ? { cmd: readyCommand } : readyCommand.check;
    return this;
  }
  /** Builds every step again, without the build cache. */
  skipCache(): this {
    this.noCache = true;
    return this;
  }

  // ------------------------------------------------------------- output

  /** @internal The Dockerfile, with copied files read from the build context (`ctx/<n>/...`). */
  async _dockerfile(
    parentTag?: string,
  ): Promise<{ dockerfile: string; copies: Array<{ index: number; src: string }> }> {
    const lines: string[] = [];
    if (this.from.dockerfile !== undefined) {
      const d = this.from.dockerfile;
      let text = d;
      if (!/\n/.test(d) && !/^\s*FROM\s/i.test(d)) {
        const n = await nodeMods();
        text = new TextDecoder().decode(
          await n.fs.readFile(n.path.resolve(this.opts.fileContextPath ?? ".", d)),
        );
      }
      lines.push(text.replace(/\s+$/, ""));
    } else if (this.from.template) {
      if (!parentTag) throw new TemplateError(`template ${this.from.template} has no image to build on`);
      lines.push(`FROM ${parentTag}`);
    } else {
      lines.push(`FROM ${this.from.image ?? "debian:bookworm"}`);
    }
    if (this.noCache) lines.push(`ARG BLINKVM_CACHE_BUST=${Date.now()}`);
    let user = "root";
    const copies: Array<{ index: number; src: string }> = [];
    const asUser = (want: string | undefined, line: string) => {
      if (want && want !== user) lines.push(`USER ${want}`, line, `USER ${user}`);
      else lines.push(line);
    };
    // A file goes to the destination path itself (inside it when it ends with /); a folder's contents go into the
    // destination folder.
    const dirs = new Map<number, boolean>();
    if (this.steps.some((s) => s.type === "COPY")) {
      const n = await nodeMods();
      const root = n.path.resolve(this.opts.fileContextPath ?? ".");
      for (const [i, s] of this.steps.entries())
        if (s.type === "COPY")
          dirs.set(
            i,
            await n.fs.lstat(n.path.resolve(root, s.src)).then(
              (st) => st.isDirectory(),
              () => false,
            ),
          );
    }
    const base = (p: string) => p.replace(/\/+$/, "").split("/").pop() ?? p;
    this.steps.forEach((s, i) => {
      switch (s.type) {
        case "RUN":
          asUser(s.user, `RUN ${s.cmd.includes("\n") ? JSON.stringify(["/bin/sh", "-c", s.cmd]) : s.cmd}`);
          break;
        case "COPY": {
          copies.push({ index: i, src: s.src });
          const flags = `${s.user ? `--chown=${s.user} ` : ""}${s.mode !== undefined ? `--chmod=${s.mode.toString(8)} ` : ""}`;
          lines.push(`COPY ${flags}${q(dirs.get(i) ? `ctx/${i}/` : `ctx/${i}/${base(s.src)}`)} ${q(s.dest)}`);
          break;
        }
        case "ENV":
          for (const [k, v] of Object.entries(s.envs)) lines.push(`ENV ${k}=${q(v)}`);
          break;
        case "WORKDIR":
          lines.push(`WORKDIR ${q(s.path)}`);
          break;
        case "USER":
          user = s.user;
          lines.push(`USER ${s.user}`);
          break;
      }
    });
    // A microVM template's image ends as root (its builder refuses another final user); the last setUser is the user
    // the start command runs as. Commands run as root unless they name a user.
    if (user !== "root" && !(this.startCmd || this.ready)) lines.push("USER root");
    let dockerfile = `${lines.join("\n")}\n`;
    if (this.startCmd || this.ready)
      dockerfile = withStartHook(dockerfile, {
        ...(this.startCmd ? { startCmd: this.startCmd } : {}),
        ...(this.ready ? { ready: this.ready } : {}),
        ...(user !== "root" ? { startUser: user } : {}),
      });
    return { dockerfile, copies };
  }

  /** @internal The build context: each copy's files under `ctx/<step>/`, as a tar.gz (Node, Bun and Deno). */
  async _context(
    copies: Array<{ index: number; src: string }>,
    dockerfile: string,
  ): Promise<Uint8Array | undefined> {
    if (!copies.length) return undefined;
    const n = await nodeMods();
    const zlib = (n as unknown as { zlib: { gzipSync(b: Uint8Array): Uint8Array } }).zlib;
    const root = n.path.resolve(this.opts.fileContextPath ?? ".");
    const isIgnored = _createIgnoreMatcher(this.opts.fileIgnorePatterns ?? []);
    const load = (m: string) => import(/* @vite-ignore */ `node:${m}`);
    // biome-ignore lint/suspicious/noExplicitAny: Node's fs and os, loaded only where they exist.
    const fsm: any = await load("fs/promises");
    // biome-ignore lint/suspicious/noExplicitAny: as above.
    const fsSync: any = await load("fs");
    // biome-ignore lint/suspicious/noExplicitAny: as above.
    const os: any = await load("os");
    // biome-ignore lint/suspicious/noExplicitAny: as above.
    const pathm: any = await load("path");
    const stage = await fsm.mkdtemp(n.path.join(os.tmpdir(), "blinkvm-ctx-"));
    try {
      for (const c of copies) {
        const from = n.path.resolve(root, c.src);
        if (!from.startsWith(root)) throw new FileUploadError(`copy source ${c.src} is outside ${root}`);
        const dir = n.path.join(stage, "ctx", String(c.index));
        await fsm.mkdir(dir, { recursive: true });
        const st = await fsm.stat(from).catch(() => null);
        if (!st) throw new FileUploadError(`copy source ${c.src} does not exist in ${root}`);
        await fsm.cp(from, st.isDirectory() ? dir : n.path.join(dir, pathm.basename(from)), {
          recursive: true,
          verbatimSymlinks: true,
          ...(st.isDirectory()
            ? {
                filter: (p: string) => {
                  const rel = n.path.relative(root, p);
                  if (!rel) return true;
                  let isDir = false;
                  try {
                    isDir = fsSync.lstatSync(p).isDirectory();
                  } catch {}
                  return !isIgnored(rel, isDir);
                },
              }
            : {}),
        });
      }
      // With a context, the builder reads the Dockerfile from it.
      await fsm.writeFile(n.path.join(stage, "Dockerfile"), dockerfile);
      const files: string[] = [];
      const walk = async (rel: string) => {
        for (const e of (await fsm.readdir(n.path.join(stage, rel), { withFileTypes: true })) as Array<{
          name: string;
          isDirectory(): boolean;
        }>) {
          const r = rel ? `${rel}/${e.name}` : e.name;
          if (e.isDirectory()) await walk(r);
          else files.push(r);
        }
      };
      await walk("");
      return zlib.gzipSync(await tarFrom(n, stage, files.sort()));
    } finally {
      await fsm.rm(stage, { recursive: true, force: true });
    }
  }

  // ------------------------------------------------------------- statics

  /** Builds the template and waits until it is ready. */
  static async build(
    template: TemplateBase,
    name: string,
    opts?: Omit<BuildOptions, "alias">,
  ): Promise<BuildInfo>;
  static async build(template: TemplateBase, opts: BuildOptions): Promise<BuildInfo>;
  static async build(template: TemplateBase, a: string | BuildOptions, b?: BuildOptions): Promise<BuildInfo> {
    const opts = typeof a === "string" ? { ...b, name: a } : a;
    const info = await TemplateBase.buildInBackground(template, opts);
    const deadline = Date.now() + (opts.timeoutMs ?? 30 * 60_000);
    let seen = 0;
    for (;;) {
      const st = await TemplateBase.getBuildStatus(info, { ...opts, logsOffset: seen });
      for (const e of st.logEntries) opts.onBuildLogs?.(e);
      seen += st.logEntries.length;
      if (st.status === "ready") return info;
      if (st.status === "error")
        throw new BuildError(
          st.reason?.message ?? `template ${info.name} failed to build`,
          500,
          "build_failed",
        );
      if (Date.now() > deadline)
        throw new BuildError(`template ${info.name} is still building`, 504, "timeout");
      await new Promise((res) => setTimeout(res, 2000));
    }
  }

  /** Starts the build and returns at once; follow it with getBuildStatus. */
  static async buildInBackground(
    template: TemplateBase,
    name: string,
    opts?: Omit<BuildOptions, "alias">,
  ): Promise<BuildInfo>;
  static async buildInBackground(template: TemplateBase, opts: BuildOptions): Promise<BuildInfo>;
  static async buildInBackground(
    template: TemplateBase,
    a: string | BuildOptions,
    b?: BuildOptions,
  ): Promise<BuildInfo> {
    const opts = typeof a === "string" ? { ...b, name: a } : a;
    const name = opts.name ?? opts.alias;
    if (!name) throw new SandboxError(400, "bad_request", "a template build needs a name");
    const r = _resolve(opts);
    const parentName = (template as unknown as { from: { template?: string } }).from.template;
    let parentTag: string | undefined;
    if (parentName) {
      const p = await mapped("template", () =>
        r.client.json<{ tag?: string; image?: string }>(`/v1/templates/${parentName}`, { idempotent: true }),
      );
      parentTag = p.tag ?? p.image;
    }
    const { dockerfile, copies } = await template._dockerfile(parentTag);
    const context = await template._context(copies, dockerfile);
    const t = await mapped("template", () =>
      r.client.templates.build({
        name,
        ...(context ? { context, dockerfilePath: "Dockerfile" } : { dockerfile }),
        ...(opts.tags ? { tags: opts.tags } : {}),
        ...(parentName ? { fromTemplate: parentName } : {}),
        ...(opts.cpuCount ? { cpuCount: opts.cpuCount } : {}),
        ...(opts.memoryMB ? { memoryMB: opts.memoryMB } : {}),
        ...(opts.buildSize ? { buildSize: opts.buildSize } : {}),
        ...(opts.arch ? { arch: opts.arch } : {}),
        ...(opts.diskFreeMiB !== undefined ? { diskFreeMiB: opts.diskFreeMiB } : {}),
        wait: false,
      }),
    );
    // This build's version is its tag's suffix (`odr-template/<team>-<name>:<version>`): its status is read by version,
    // so a concurrent build of the same name never answers for it.
    const tb = t as { version?: number | string; tag?: string; buildSandboxId?: string };
    const v = tb.version ?? tb.tag?.slice(tb.tag.lastIndexOf(":") + 1);
    return {
      alias: name,
      name,
      templateId: name,
      buildId: v ? String(v) : "current",
      tags: opts.tags ?? [],
      ...(tb.buildSandboxId ? { buildSandboxId: tb.buildSandboxId } : {}),
    };
  }

  /** A build's status and the log lines from `logsOffset` on. */
  static async getBuildStatus(
    data: Pick<BuildInfo, "templateId" | "buildId">,
    opts: ConnectionOpts & { logsOffset?: number } = {},
  ): Promise<{
    templateID: string;
    buildID: string;
    status: "building" | "ready" | "error";
    logEntries: LogEntry[];
    logs: string[];
    reason?: { message: string };
  }> {
    const r = _resolve(opts);
    const name = data.templateId;
    const versioned = Boolean(data.buildId && data.buildId !== "current");
    const [t, logs] = await Promise.all([
      mapped("template", () =>
        r.client.json<{ status: string; error?: string }>(
          versioned ? `/v1/templates/${name}/builds/${data.buildId}` : `/v1/templates/${name}`,
          { idempotent: true },
        ),
      ),
      mapped("template", () =>
        versioned ? r.client.templates.buildLogs(name, data.buildId) : r.client.templates.logs(name),
      ).catch(() => ({ status: "", logs: [] as string[] })),
    ]);
    const lines = (logs.logs ?? []).slice(opts.logsOffset ?? 0);
    const status = t.status === "ready" ? "ready" : t.status === "failed" ? "error" : "building";
    return {
      templateID: name,
      buildID: data.buildId,
      status,
      logs: lines,
      logEntries: lines.map((l) => new LogEntry(new Date(), /error/i.test(l) ? "error" : "info", l)),
      ...(t.error ? { reason: { message: t.error } } : {}),
    };
  }

  static async exists(name: string, opts: ConnectionOpts = {}): Promise<boolean> {
    const r = _resolve(opts);
    try {
      await r.client.templates.get(name);
      return true;
    } catch (err) {
      if (err instanceof SandboxError && err.status === 404) return false;
      throw err;
    }
  }
  static aliasExists(alias: string, opts: ConnectionOpts = {}): Promise<boolean> {
    return TemplateBase.exists(alias, opts);
  }
  static async getInfo(name: string, opts: ConnectionOpts = {}) {
    const r = _resolve(opts);
    return mapped("template", () => r.client.templates.get(name)) as Promise<{
      name: string;
      status: string;
      public?: boolean;
      error?: string;
    }>;
  }
  static async list(opts: ConnectionOpts = {}) {
    const r = _resolve(opts);
    const res = (await mapped("template", () => r.client.templates.list())) as
      | { templates: Array<{ name: string; status: string; public?: boolean }> }
      | Array<{ name: string; status: string; public?: boolean }>;
    return Array.isArray(res) ? res : res.templates;
  }
  static async delete(name: string, opts: ConnectionOpts = {}): Promise<boolean> {
    const r = _resolve(opts);
    try {
      await r.client.templates.delete(name);
      return true;
    } catch (err) {
      if (err instanceof SandboxError && err.status === 404) return false;
      throw err;
    }
  }
  /** The template's builds (versions), newest first, and the current one. */
  static async listBuilds(
    name: string,
    opts: ConnectionOpts = {},
  ): Promise<{ current?: number | string; builds: TemplateBuild[] }> {
    const r = _resolve(opts);
    return mapped("template", () => r.client.templates.builds(name));
  }
  /** Makes a kept build the one new sandboxes start from (promote or roll back). */
  static async setCurrentBuild(
    name: string,
    version: number | string,
    opts: ConnectionOpts = {},
  ): Promise<void> {
    const r = _resolve(opts);
    await mapped("template", () => r.client.templates.setCurrent(name, version));
  }
  /** Publishes the template so every team may create from it as `<team>/<name>`; false unpublishes. */
  static async publish(
    name: string,
    isPublic = true,
    opts: ConnectionOpts = {},
  ): Promise<{ publicName?: string }> {
    const r = _resolve(opts);
    return mapped("template", () => r.client.templates.publish(name, isPublic));
  }
  /** The Dockerfile the builder writes (copies read from `ctx/<step>/`). */
  static async toDockerfile(template: TemplateBase): Promise<string> {
    return (await template._dockerfile("<parent template>")).dockerfile;
  }
}

/** `Template()` or `new Template()`: a template builder. */
export const Template = Object.assign(
  function Template(opts?: TemplateOptions): TemplateBase {
    return new TemplateBase(opts);
  },
  {
    build: TemplateBase.build,
    buildInBackground: TemplateBase.buildInBackground,
    getBuildStatus: TemplateBase.getBuildStatus,
    exists: TemplateBase.exists,
    aliasExists: TemplateBase.aliasExists,
    getInfo: TemplateBase.getInfo,
    list: TemplateBase.list,
    delete: TemplateBase.delete,
    listBuilds: TemplateBase.listBuilds,
    setCurrentBuild: TemplateBase.setCurrentBuild,
    publish: TemplateBase.publish,
    toDockerfile: TemplateBase.toDockerfile,
  },
) as unknown as {
  (opts?: TemplateOptions): TemplateBase;
  new (opts?: TemplateOptions): TemplateBase;
} & Pick<
  typeof TemplateBase,
  | "build"
  | "buildInBackground"
  | "getBuildStatus"
  | "exists"
  | "aliasExists"
  | "getInfo"
  | "list"
  | "delete"
  | "listBuilds"
  | "setCurrentBuild"
  | "publish"
  | "toDockerfile"
>;
