import { lstatSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import { isMap, isScalar, isSeq, parseDocument, type Node, type Pair } from "yaml";
import { BLINK_PER_MINUTE_USD, GITHUB_PER_MINUTE_USD, LIVE_VCPUS, type Platform, RUNNER_LABELS, type Vcpus } from "./prices.js";

export type Visibility = "private" | "public" | "unknown";

export type SkipReason =
  | "already_blinkvm"
  | "dynamic_expression"
  | "self_hosted"
  | "multi_label_or_group"
  | "macos_waitlist"
  | "windows_not_enabled"
  | "size_not_enabled"
  | "unknown_label"
  | "missing_runs_on"
  | "multiline_value"
  | "pull_request_target_refused"
  | "public_repo_pull_request"
  | "unknown_visibility_pull_request"
  | "unparseable_workflow";

export interface JobPreview {
  job: string;
  line: number | null;
  from: string | null;
  to: string | null;
  platform: Platform | null;
  vcpus: Vcpus | null;
  change: boolean;
  reason: SkipReason | null;
  note: string | null;
}

export interface FilePreview {
  file: string;
  triggers: string[];
  blocked: SkipReason | null;
  jobs: JobPreview[];
}

export interface SwitchPreview {
  root: string;
  repoVisibility: Visibility;
  files: FilePreview[];
  summary: { workflows: number; jobs: number; switchable: number; skipped: number; alreadyBlinkvm: number };
  securityFindings: { file: string; code: SkipReason; message: string }[];
  patch: string;
  nextSteps: string[];
}

export interface PreviewOptions {
  dir: string;
  repoVisibility?: Visibility;
  /** Public repo with pull_request triggers: switch anyway. Only when the user explicitly accepts fork-PR risk. */
  allowPublicPullRequest?: boolean;
  /** Map GitHub-hosted 2-core ubuntu-latest jobs to blink-4vcpu (the benchmarked upgrade) instead of same-size blink. */
  upgradeTo4vcpu?: boolean;
}

interface Classified {
  change: boolean;
  to: string | null;
  platform: Platform | null;
  vcpus: Vcpus | null;
  reason: SkipReason | null;
  note: string | null;
}

function nearestLive(n: number): Vcpus | null {
  for (const v of LIVE_VCPUS) if (v >= n) return v;
  return null;
}

/** Maps one GitHub-hosted runs-on label to a BlinkVM label, or explains why the job stays where it is. */
export function classifyLabel(label: string, upgradeTo4vcpu = false): Classified {
  const skip = (reason: SkipReason, note: string, platform: Platform | null = null): Classified => ({
    change: false,
    to: null,
    platform,
    vcpus: null,
    reason,
    note,
  });
  const l = label.trim();
  const lower = l.toLowerCase();
  if (l.includes("${{")) return skip("dynamic_expression", "Expression-based runs-on (for example a matrix); edit the matrix values by hand if wanted.");
  if (/^blink(?:$|-)/.test(lower)) return skip("already_blinkvm", "Already on a BlinkVM runner.");
  if (lower === "self-hosted") return skip("self_hosted", "Self-hosted runner left untouched.");
  if (/^macos-/.test(lower)) return skip("macos_waitlist", "Hosted macOS is waitlist only; keep the current runner.");
  if (/^windows-/.test(lower)) return skip("windows_not_enabled", "Hosted Windows is not yet enabled; keep the current runner.");

  const m = /^ubuntu-(latest|\d\d\.\d\d)(-arm(?:64)?)?(?:-(\d+)-cores?)?$/.exec(lower);
  if (!m) return skip("unknown_label", `Label "${l}" is not a GitHub-hosted Ubuntu label; left untouched.`);
  const platform: Platform = m[2] ? "linux-arm64" : "linux-x64";
  const requested = m[3] ? Number(m[3]) : 2;
  let vcpus = nearestLive(requested);
  if (vcpus === null) {
    return skip("size_not_enabled", `${requested} vCPU is above the largest live size (16 vCPU); 32 and 64 vCPU are not yet enabled.`, platform);
  }
  if (upgradeTo4vcpu && platform === "linux-x64" && vcpus === 2) vcpus = 4;
  const version = m[1];
  return {
    change: true,
    to: RUNNER_LABELS[platform][vcpus],
    platform,
    vcpus,
    reason: null,
    note:
      version !== "latest" && version !== "26.04"
        ? `BlinkVM's Linux image is Ubuntu 26.04 (the workflow pinned ${l}); run the workflow once to confirm.`
        : null,
  };
}

function scalarValue(node: unknown): string | null {
  return isScalar(node) && node.value !== null && node.value !== undefined ? String(node.value) : null;
}

/** Trigger names from `on:` in string, list, or map form. Returns null when `on:` cannot be read safely. */
export function readTriggers(onNode: unknown): string[] | null {
  if (onNode === undefined || onNode === null) return null;
  const s = scalarValue(onNode);
  if (s !== null) return [s];
  if (isSeq(onNode)) {
    const out: string[] = [];
    for (const item of onNode.items) {
      const v = scalarValue(item);
      if (v === null) return null;
      out.push(v);
    }
    return out;
  }
  if (isMap(onNode)) {
    const out: string[] = [];
    for (const pair of onNode.items as Pair[]) {
      const k = scalarValue(pair.key);
      if (k === null) return null;
      out.push(k);
    }
    return out;
  }
  return null;
}

function lineOf(text: string, offset: number): number {
  let line = 1;
  for (let i = 0; i < offset && i < text.length; i++) if (text.charCodeAt(i) === 10) line++;
  return line;
}

interface Edit {
  start: number;
  end: number;
  replacement: string;
}

export function previewWorkflowText(
  file: string,
  text: string,
  visibility: Visibility,
  opts: Pick<PreviewOptions, "allowPublicPullRequest" | "upgradeTo4vcpu"> = {},
): { preview: FilePreview; edited: string; findings: SwitchPreview["securityFindings"] } {
  const findings: SwitchPreview["securityFindings"] = [];
  const doc = parseDocument(text, { keepSourceTokens: false, uniqueKeys: false });
  const root = doc.contents;
  if (doc.errors.length > 0 || !isMap(root)) {
    findings.push({ file, code: "unparseable_workflow", message: "Workflow YAML could not be parsed; nothing is switched (fail closed)." });
    return { preview: { file, triggers: [], blocked: "unparseable_workflow", jobs: [] }, edited: text, findings };
  }

  const triggers = readTriggers(root.get("on", true));
  let blocked: SkipReason | null = null;
  if (triggers === null) {
    blocked = "unparseable_workflow";
    findings.push({ file, code: blocked, message: "Could not read the on: triggers safely; nothing is switched (fail closed)." });
  } else if (triggers.includes("pull_request_target")) {
    blocked = "pull_request_target_refused";
    findings.push({
      file,
      code: blocked,
      message: "Workflow uses pull_request_target, which runs fork code with base-repository secrets. Never switched automatically.",
    });
  } else if (triggers.includes("pull_request") && visibility !== "private") {
    if (visibility === "public" && !opts.allowPublicPullRequest) {
      blocked = "public_repo_pull_request";
      findings.push({
        file,
        code: blocked,
        message: "Public repository with pull_request: fork PRs would run untrusted code on paid runners. Skipped unless the user explicitly accepts this.",
      });
    } else if (visibility === "unknown") {
      blocked = "unknown_visibility_pull_request";
      findings.push({
        file,
        code: blocked,
        message: "Repository visibility is unknown and the workflow uses pull_request; confirm the repository is private first (fail closed).",
      });
    }
  }

  const jobs: JobPreview[] = [];
  const edits: Edit[] = [];
  const jobsNode = root.get("jobs", true);
  if (isMap(jobsNode)) {
    for (const pair of jobsNode.items as Pair[]) {
      const job = scalarValue(pair.key) ?? "?";
      const body = pair.value;
      const base = { job, platform: null, vcpus: null, to: null, change: false } as const;
      if (!isMap(body)) continue;
      if (body.has("uses")) continue; // Reusable workflow call: runner is chosen by the called workflow.
      const runsOn = body.get("runs-on", true) as Node | undefined;
      if (runsOn === undefined) {
        jobs.push({ ...base, line: null, from: null, reason: "missing_runs_on", note: null });
        continue;
      }
      const line = runsOn.range ? lineOf(text, runsOn.range[0]) : null;
      if (isSeq(runsOn) || isMap(runsOn)) {
        const from = text.slice(runsOn.range?.[0] ?? 0, runsOn.range?.[1] ?? 0).trim();
        let skip: SkipReason = "multi_label_or_group";
        let note = "Multi-label or runner-group selector left untouched.";
        if (isSeq(runsOn) && runsOn.items.some((i) => scalarValue(i)?.toLowerCase() === "self-hosted")) {
          skip = "self_hosted";
          note = "Self-hosted runner left untouched.";
        }
        jobs.push({ ...base, line, from, reason: skip, note });
        continue;
      }
      const from = scalarValue(runsOn);
      if (from === null || !runsOn.range) {
        jobs.push({ ...base, line, from: null, reason: "missing_runs_on", note: null });
        continue;
      }
      const c = classifyLabel(from, opts.upgradeTo4vcpu);
      const [start, valueEnd] = runsOn.range;
      if (c.change && text.slice(start, valueEnd).includes("\n")) {
        jobs.push({ ...base, line, from, reason: "multiline_value", note: "Multi-line runs-on value left untouched." });
        continue;
      }
      if (c.change && blocked) {
        jobs.push({ ...base, line, from, platform: c.platform, vcpus: c.vcpus, reason: blocked, note: "Blocked by the workflow trigger check above." });
        continue;
      }
      jobs.push({ job, line, from, to: c.to, platform: c.platform, vcpus: c.vcpus, change: c.change, reason: c.reason, note: c.note });
      if (c.change && c.to) {
        const lineEnd = text.indexOf("\n", valueEnd);
        const rest = text.slice(valueEnd, lineEnd === -1 ? text.length : lineEnd);
        const marker = rest.includes("#") ? "" : ` # blinkvm:was ${from}`;
        edits.push({ start, end: valueEnd, replacement: `${c.to}${marker}` });
      }
    }
  }

  let edited = text;
  for (const e of edits.sort((a, b) => b.start - a.start)) {
    edited = edited.slice(0, e.start) + e.replacement + edited.slice(e.end);
  }
  return { preview: { file, triggers: triggers ?? [], blocked, jobs }, edited, findings };
}

/** Unified diff with 3 lines of context, usable with `git apply`. */
export function unifiedDiff(file: string, before: string, after: string): string {
  if (before === after) return "";
  const a = before.split("\n");
  const b = after.split("\n");
  if (a.length !== b.length) throw new Error("line count changed; edits must stay on one line");
  const changed: number[] = [];
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) changed.push(i);
  const ctx = 3;
  const hunks: [number, number][] = [];
  for (const i of changed) {
    const lo = Math.max(0, i - ctx);
    const hi = Math.min(a.length - 1, i + ctx);
    const last = hunks[hunks.length - 1];
    if (last && lo <= last[1] + 1) last[1] = hi;
    else hunks.push([lo, hi]);
  }
  const out = [`diff --git a/${file} b/${file}`, `--- a/${file}`, `+++ b/${file}`];
  for (const [lo, hi] of hunks) {
    // A trailing newline makes the final split element empty; exclude it from hunk bodies.
    const end = a[a.length - 1] === "" && hi === a.length - 1 ? hi - 1 : hi;
    const n = end - lo + 1;
    out.push(`@@ -${lo + 1},${n} +${lo + 1},${n} @@`);
    for (let i = lo; i <= end; i++) {
      if (a[i] === b[i]) out.push(` ${a[i]}`);
      else out.push(`-${a[i]}`, `+${b[i]}`);
    }
  }
  return `${out.join("\n")}\n`;
}

function isInside(root: string, p: string): boolean {
  const rel = relative(root, p);
  return rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel);
}

/** Lists .github/workflows/*.yml|yaml under dir, refusing symlinks that point outside the repository. */
export function listWorkflowFiles(dir: string): { root: string; files: { abs: string; rel: string }[] } {
  const root = realpathSync(resolve(dir));
  const wfDir = join(root, ".github", "workflows");
  let entries: string[];
  try {
    entries = readdirSync(wfDir);
  } catch {
    return { root, files: [] };
  }
  const files: { abs: string; rel: string }[] = [];
  for (const name of entries.sort()) {
    if (!/\.ya?ml$/i.test(name)) continue;
    const abs = join(wfDir, name);
    const st = lstatSync(abs);
    if (st.isSymbolicLink()) {
      const real = realpathSync(abs);
      if (!isInside(root, real)) continue;
    } else if (!st.isFile()) continue;
    files.push({ abs, rel: relative(root, abs).split(sep).join("/") });
  }
  return { root, files };
}

export function previewSwitch(opts: PreviewOptions): SwitchPreview {
  const visibility: Visibility = opts.repoVisibility ?? "unknown";
  const { root, files } = listWorkflowFiles(opts.dir);
  const previews: FilePreview[] = [];
  const findings: SwitchPreview["securityFindings"] = [];
  const patches: string[] = [];
  for (const f of files) {
    const text = readFileSync(f.abs, "utf8");
    const r = previewWorkflowText(f.rel, text, visibility, opts);
    previews.push(r.preview);
    findings.push(...r.findings);
    const d = unifiedDiff(f.rel, text, r.edited);
    if (d) patches.push(d);
  }
  const all = previews.flatMap((p) => p.jobs);
  const switchable = all.filter((j) => j.change).length;
  const alreadyBlinkvm = all.filter((j) => j.reason === "already_blinkvm").length;
  const nextSteps =
    switchable > 0
      ? [
          "Show this diff to the user and get explicit approval before changing any file.",
          "After approval, apply it on a new branch (save the patch and run `git apply`, or run `blinkvm-agent switch --dir .`), commit, and open a pull request.",
          "The BlinkVM GitHub App must be installed on the repository first; check with blinkvm_status.",
          "Roll back any job by restoring the label in its `# blinkvm:was <label>` comment (or `blinkvm-agent switch --rollback`).",
        ]
      : files.length === 0
        ? ["No .github/workflows/*.yml files were found in this directory."]
        : ["No job can be switched automatically. Explain the skip reasons to the user."];
  return {
    root,
    repoVisibility: visibility,
    files: previews,
    summary: {
      workflows: files.length,
      jobs: all.length,
      switchable,
      skipped: all.length - switchable - alreadyBlinkvm,
      alreadyBlinkvm,
    },
    securityFindings: findings,
    patch: patches.join(""),
    nextSteps,
  };
}

/** Per-minute price pair for a switched job, for display. */
export function priceFor(platform: Platform, vcpus: Vcpus): { blink: number; github: number } {
  return { blink: BLINK_PER_MINUTE_USD[platform][vcpus], github: GITHUB_PER_MINUTE_USD[platform][vcpus] };
}
