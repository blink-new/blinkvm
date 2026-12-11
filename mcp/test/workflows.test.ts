import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { classifyLabel, previewSwitch, previewWorkflowText } from "../src/workflows.js";

const dirs: string[] = [];
function repo(files: Record<string, string>): string {
  const d = mkdtempSync(join(tmpdir(), "blinkvm-mcp-test-"));
  dirs.push(d);
  mkdirSync(join(d, ".github", "workflows"), { recursive: true });
  for (const [name, text] of Object.entries(files)) writeFileSync(join(d, ".github", "workflows", name), text);
  return d;
}
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

const PUSH_ONLY = `name: CI
on:
  push:
    branches: [main]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
  big:
    runs-on: ubuntu-24.04-8-cores # keep comment
    steps:
      - run: echo hi
  arm:
    runs-on: 'ubuntu-24.04-arm'
    steps:
      - run: echo hi
  win:
    runs-on: windows-latest
    steps:
      - run: echo hi
  mac:
    runs-on: macos-14
    steps:
      - run: echo hi
  matrix:
    runs-on: \${{ matrix.os }}
    steps:
      - run: echo hi
  done:
    runs-on: blink-4vcpu
    steps:
      - run: echo hi
  group:
    runs-on: [self-hosted, linux]
    steps:
      - run: echo hi
  reuse:
    uses: ./.github/workflows/other.yml
`;

describe("classifyLabel", () => {
  it("maps GitHub-hosted Ubuntu labels to live BlinkVM sizes", () => {
    expect(classifyLabel("ubuntu-latest").to).toBe("blink");
    expect(classifyLabel("ubuntu-latest", true).to).toBe("blink-4vcpu");
    expect(classifyLabel("ubuntu-22.04-4-cores").to).toBe("blink-4vcpu");
    expect(classifyLabel("ubuntu-latest-16-cores").to).toBe("blink-16vcpu");
    expect(classifyLabel("ubuntu-24.04-arm").to).toBe("blink-arm64");
    expect(classifyLabel("ubuntu-24.04-arm", true).to).toBe("blink-arm64");
    expect(classifyLabel("ubuntu-latest-6-cores").to).toBe("blink-8vcpu");
  });

  it("skips sizes and platforms that are not live", () => {
    expect(classifyLabel("ubuntu-latest-32-cores").reason).toBe("size_not_enabled");
    expect(classifyLabel("windows-2025").reason).toBe("windows_not_enabled");
    expect(classifyLabel("macos-latest").reason).toBe("macos_waitlist");
    expect(classifyLabel("my-custom-runner").reason).toBe("unknown_label");
    expect(classifyLabel("blink-8vcpu").reason).toBe("already_blinkvm");
  });
});

describe("previewSwitch", () => {
  it("switches eligible jobs, keeps comments, and skips the rest", () => {
    const d = repo({ "ci.yml": PUSH_ONLY });
    const r = previewSwitch({ dir: d });
    const jobs = Object.fromEntries(r.files[0]!.jobs.map((j) => [j.job, j]));
    expect(jobs.test?.to).toBe("blink");
    expect(jobs.big?.to).toBe("blink-8vcpu");
    expect(jobs.arm?.to).toBe("blink-arm64");
    expect(jobs.win?.reason).toBe("windows_not_enabled");
    expect(jobs.mac?.reason).toBe("macos_waitlist");
    expect(jobs.matrix?.reason).toBe("dynamic_expression");
    expect(jobs.done?.reason).toBe("already_blinkvm");
    expect(jobs.group?.reason).toBe("self_hosted");
    expect(jobs.reuse).toBeUndefined();
    expect(r.summary).toEqual({ workflows: 1, jobs: 8, switchable: 3, skipped: 4, alreadyBlinkvm: 1 });
    expect(r.patch).toContain("-    runs-on: ubuntu-latest\n+    runs-on: blink # blinkvm:was ubuntu-latest");
    expect(r.patch).toContain("+    runs-on: blink-8vcpu # keep comment");
    expect(r.patch).toContain("+    runs-on: blink-arm64 # blinkvm:was ubuntu-24.04-arm");
    expect(r.patch).toContain("diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml");
  });

  it("refuses pull_request_target workflows even on private repositories", () => {
    const d = repo({
      "pr.yml": "on: pull_request_target\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps: [{run: echo}]\n",
    });
    const r = previewSwitch({ dir: d, repoVisibility: "private" });
    expect(r.summary.switchable).toBe(0);
    expect(r.files[0]!.blocked).toBe("pull_request_target_refused");
    expect(r.files[0]!.jobs[0]!.reason).toBe("pull_request_target_refused");
    expect(r.securityFindings[0]!.code).toBe("pull_request_target_refused");
    expect(r.patch).toBe("");
  });

  it("fails closed on pull_request when visibility is unknown", () => {
    const text = "on:\n  pull_request:\n  push:\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps: [{run: echo}]\n";
    const unknown = previewSwitch({ dir: repo({ "ci.yml": text }) });
    expect(unknown.summary.switchable).toBe(0);
    expect(unknown.files[0]!.blocked).toBe("unknown_visibility_pull_request");

    const priv = previewSwitch({ dir: repo({ "ci.yml": text }), repoVisibility: "private" });
    expect(priv.summary.switchable).toBe(1);

    const pub = previewSwitch({ dir: repo({ "ci.yml": text }), repoVisibility: "public" });
    expect(pub.files[0]!.blocked).toBe("public_repo_pull_request");
    expect(pub.summary.switchable).toBe(0);

    const pubOptIn = previewSwitch({ dir: repo({ "ci.yml": text }), repoVisibility: "public", allowPublicPullRequest: true });
    expect(pubOptIn.summary.switchable).toBe(1);
  });

  it("allowPublicPullRequest never unlocks unknown visibility", () => {
    const text = "on: [push, pull_request]\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps: [{run: echo}]\n";
    const r = previewSwitch({ dir: repo({ "ci.yml": text }), allowPublicPullRequest: true });
    expect(r.summary.switchable).toBe(0);
  });

  it("fails closed on unparseable YAML and odd triggers", () => {
    const r = previewSwitch({ dir: repo({ "bad.yml": "on: [push\njobs: {", "noon.yml": "jobs:\n  t:\n    runs-on: ubuntu-latest\n" }) });
    expect(r.summary.switchable).toBe(0);
    expect(r.files.map((f) => f.blocked)).toEqual(["unparseable_workflow", "unparseable_workflow"]);
  });

  it("produces a patch that git apply accepts", async () => {
    const d = repo({ "ci.yml": PUSH_ONLY });
    const r = previewSwitch({ dir: d, upgradeTo4vcpu: true });
    const { execFileSync } = await import("node:child_process");
    execFileSync("git", ["init", "-q"], { cwd: d });
    writeFileSync(join(d, "p.diff"), r.patch);
    execFileSync("git", ["apply", "--check", "p.diff"], { cwd: d });
    expect(r.patch).toContain("+    runs-on: blink-4vcpu # blinkvm:was ubuntu-latest");
  });

  it("ignores workflow symlinks that escape the repository and handles a missing workflows dir", () => {
    const outside = mkdtempSync(join(tmpdir(), "blinkvm-mcp-out-"));
    dirs.push(outside);
    writeFileSync(join(outside, "evil.yml"), PUSH_ONLY);
    const d = repo({});
    symlinkSync(join(outside, "evil.yml"), join(d, ".github", "workflows", "evil.yml"));
    expect(previewSwitch({ dir: d }).summary.workflows).toBe(0);
    const empty = mkdtempSync(join(tmpdir(), "blinkvm-mcp-empty-"));
    dirs.push(empty);
    expect(previewSwitch({ dir: empty }).nextSteps[0]).toContain("No .github/workflows");
  });

  it("handles CRLF files without breaking line endings", () => {
    const text = "on: push\r\njobs:\r\n  t:\r\n    runs-on: ubuntu-latest\r\n    steps: [{run: echo}]\r\n";
    const r = previewWorkflowText("ci.yml", text, "unknown");
    expect(r.edited).toBe(text.replace("runs-on: ubuntu-latest", "runs-on: blink # blinkvm:was ubuntu-latest"));
  });
});
