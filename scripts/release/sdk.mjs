#!/usr/bin/env node
import { execFileSync } from "node:child_process";
// One place for the client packages' names and version: sdk/release.json. A rename or a version bump is an edit there
// followed by `node scripts/release/sdk.mjs stamp`; CI runs `check` so the code never drifts from it.
//
//   stamp                                write names, version, repository and license into the npm and Python
//                                        packages, the CLI shim, the MCP Registry entry (sdk/mcp/server.json, from
//                                        "mcpRegistry") and every source file that names a package; the
//                                        Python import package (sdk/python/src/<pypi name with _>) and the CLI's
//                                        Go folder (cli/cmd/<binary>) move with it
//   check                                exit 1 if a file does not match sdk/release.json
//   where                                list the other files that still name the current packages (docs, site):
//                                        what a rename edits by hand
//   npm-platform <binaries dir> <out>    one npm package per platform, each holding its CLI binary
//   homebrew <checksums file> <base URL> print a Homebrew formula for the release archives
//
// "cliVersion" (optional) is the version of the npm CLI platform packages. It defaults to "version"; set it to the
// release already on npm for an SDK-only release: the SDK then depends on those CLI packages, `npm-platform` writes
// that version, and the release workflow skips publishing it because npm already has it.
//
// SDK_RELEASE_ROOT points it at another checkout (the tests use a copy).
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = process.env.SDK_RELEASE_ROOT ?? join(dirname(fileURLToPath(import.meta.url)), "../..");
const cfg = JSON.parse(readFileSync(join(root, "sdk/release.json"), "utf8"));
const CLI_VERSION = cfg.cliVersion ?? cfg.version;
// An exact semver version (no leading zeros, dot-separated prerelease identifiers), never a range.
if (!/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$/.test(CLI_VERSION))
  throw new Error(`cliVersion ${CLI_VERSION} is not a version`);
/** The Python import package matches the PyPI name (`pip install blinkvm`, `import blinkvm`). */
const PY_MODULE = cfg.pypi.replace(/[-.]/g, "_");
const PY_SRC = "sdk/python/src";
/** The CLI's Go command folder is named after the command (`go build ./cmd/<binary>` names the binary). */
const CLI_CMD = "cli/cmd";
export const PLATFORMS = [
  // npm os/cpu, Go GOOS/GOARCH, archive suffix
  { npm: "darwin-arm64", os: "darwin", cpu: "arm64", goos: "darwin", goarch: "arm64" },
  { npm: "darwin-x64", os: "darwin", cpu: "x64", goos: "darwin", goarch: "amd64" },
  { npm: "linux-x64", os: "linux", cpu: "x64", goos: "linux", goarch: "amd64" },
  { npm: "linux-arm64", os: "linux", cpu: "arm64", goos: "linux", goarch: "arm64" },
  { npm: "win32-x64", os: "win32", cpu: "x64", goos: "windows", goarch: "amd64" },
  { npm: "win32-arm64", os: "win32", cpu: "arm64", goos: "windows", goarch: "arm64" },
];

const read = (p) => readFileSync(join(root, p), "utf8");
const json = (p) => JSON.parse(read(p));
const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const SHIM_DIR = "sdk/typescript/bin";
const shimPath = (name) => `${SHIM_DIR}/${name}.cjs`;
/** The one folder in `dir` (the Python import package, the CLI command) under its current name, before a rename. */
const onlyFolder = (dir) => {
  const found = readdirSync(join(root, dir), { withFileTypes: true }).filter((d) => d.isDirectory());
  if (found.length !== 1) throw new Error(`expected one folder in ${dir}, found ${found.length}`);
  return found[0].name;
};
const currentPyModule = () => onlyFolder(PY_SRC);
/** The shim under its current name (one .cjs file), before a rename. */
const currentShim = () => {
  const found = readdirSync(join(root, SHIM_DIR)).filter((f) => f.endsWith(".cjs"));
  if (found.length !== 1) throw new Error(`expected one .cjs file in ${SHIM_DIR}, found ${found.length}`);
  return `${SHIM_DIR}/${found[0]}`;
};
// npm checks this URL against the GitHub repository that issued the provenance statement.
const repository = (directory) => ({
  type: "git",
  url: `git+${cfg.repository}.git`,
  ...(directory ? { directory } : {}),
});
/** Every npm package points readers at the site and at support. */
const AUTHOR_EMAIL = "support@blinkvm.dev";
const links = () => ({ homepage: cfg.homepage, bugs: cfg.bugs, author: `${cfg.product} <${AUTHOR_EMAIL}>` });
/** The npm and Python packages each carry the license text (Apache-2.0 asks every copy to include it). */
const LICENSE_COPIES = ["sdk/typescript/LICENSE", "sdk/mcp/LICENSE", "sdk/python/LICENSE"];
/** Source files that import the TypeScript SDK by its package name. */
const SDK_IMPORTERS = [
  "sdk/mcp/src/server.ts",
  "sdk/typescript/examples/ai-sdk.ts",
  "sdk/typescript/examples/claude-tool-use.ts",
];

/**
 * The MCP Registry entry (https://registry.modelcontextprotocol.io) for the MCP server: `mcp-publisher publish` in
 * sdk/mcp sends it once the npm package of the same version is out.
 */
function mcpServer() {
  const r = cfg.mcpRegistry;
  return {
    $schema: "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
    name: r.name,
    title: r.title,
    description: r.description,
    version: cfg.version,
    repository: { url: cfg.repository, source: "github", subfolder: "sdk/mcp" },
    websiteUrl: r.websiteUrl ?? cfg.homepage,
    packages: [
      {
        registryType: "npm",
        registryBaseUrl: "https://registry.npmjs.org",
        identifier: cfg.npm.mcp,
        version: cfg.version,
        runtimeHint: "npx",
        transport: { type: "stdio" },
        environmentVariables: [
          {
            name: "BLINK_SANDBOX_API_KEY",
            description: `${cfg.product} API key or scoped token. Not needed after \`${cfg.binary} login\` on the same machine.`,
            isRequired: false,
            isSecret: true,
            format: "string",
          },
          {
            name: "SANDBOX_ID",
            description: "Optional sandbox the tools use when a call names none.",
            isRequired: false,
            isSecret: false,
            format: "string",
          },
        ],
      },
    ],
  };
}

/** The files as they should be, from the config. */
function expected() {
  const out = new Map();
  const sdk = json("sdk/typescript/package.json");
  const prevSdk = sdk.name;
  sdk.name = cfg.npm.sdk;
  sdk.version = cfg.version;
  sdk.description = `${cfg.product} runs AI-agent sandboxes and GitHub Actions CI jobs on fresh Linux VMs, billed per second (sandboxes with no minimum, CI jobs with a 60-second minimum per job). The TypeScript SDK (Sandbox.create, commands, files, terminals, templates) and the ${cfg.binary} CLI.`;
  sdk.repository = repository("sdk/typescript");
  Object.assign(sdk, links());
  sdk.bin = { [cfg.binary]: `bin/${cfg.binary}.cjs` };
  sdk.optionalDependencies = Object.fromEntries(
    PLATFORMS.map((p) => [`${cfg.npm.cliPlatformPrefix}${p.npm}`, CLI_VERSION]),
  );
  out.set("sdk/typescript/package.json", `${JSON.stringify(sdk, null, 2)}\n`);
  const mcp = json("sdk/mcp/package.json");
  const prevMcp = mcp.name;
  mcp.name = cfg.npm.mcp;
  mcp.version = cfg.version;
  mcp.description = `MCP server for ${cfg.product}: create sandboxes, run commands, edit files and open preview URLs from any MCP client.`;
  mcp.repository = repository("sdk/mcp");
  Object.assign(mcp, links());
  mcp.bin = { [cfg.npm.mcpBinary]: "dist/server.js" };
  mcp.dependencies = { [cfg.npm.sdk]: cfg.version };
  // The official MCP Registry accepts an npm package only when its package.json carries the server's registry name.
  if (cfg.mcpRegistry) mcp.mcpName = cfg.mcpRegistry.name;
  else delete mcp.mcpName;
  out.set("sdk/mcp/package.json", `${JSON.stringify(mcp, null, 2)}\n`);
  if (cfg.mcpRegistry) out.set("sdk/mcp/server.json", `${JSON.stringify(mcpServer(), null, 2)}\n`);
  let py = read("sdk/python/pyproject.toml");
  py = py
    .replace(/^name = ".*"$/m, `name = "${cfg.pypi}"`)
    .replace(/^version = ".*"$/m, `version = "${cfg.version}"`)
    .replace(
      /^description = ".*"$/m,
      `description = "${cfg.product} runs AI-agent sandboxes and GitHub Actions CI jobs on fresh Linux VMs, billed per second (sandboxes with no minimum, CI jobs with a 60-second minimum per job). The Python SDK: Sandbox.create, commands, files, terminals, templates, and the ${cfg.binary} CLI."`,
    )
    .replace(
      /^authors = \[\{ name = ".*?", email = ".*?" \}\]$/m,
      `authors = [{ name = "${cfg.product}", email = "${AUTHOR_EMAIL}" }]`,
    )
    .replace(/^Repository = ".*"\n?/m, "")
    .replace(/^\[project\.urls\]$/m, `[project.urls]\nRepository = "${cfg.repository}"`)
    .replace(/^\S+ = "\w+\._cli:main"$/m, `${cfg.binary} = "${PY_MODULE}._cli:main"`)
    .replace(/"src\/\w+(\/bin[^"]*)?"/g, (_, bin = "") => `"src/${PY_MODULE}${bin}"`);
  out.set("sdk/python/pyproject.toml", py);
  const shim = read(currentShim())
    .replace(/^const name = ".*";$/m, `const name = "${cfg.binary}";`)
    .replace(/^const prefix = ".*";$/m, `const prefix = "${cfg.npm.cliPlatformPrefix}";`);
  out.set(shimPath(cfg.binary), shim);
  // The packages' old names, exactly and in quotes, wherever code imports, aliases or shows them (the MCP server
  // resolves the SDK through tsconfig paths).
  const renames = [
    [prevMcp, cfg.npm.mcp],
    [prevSdk, cfg.npm.sdk],
  ].filter(([from, to]) => from !== to);
  const renameSdk = (text) =>
    renames.reduce(
      (t, [from, to]) =>
        t.replace(new RegExp(`"${esc(from)}(/native)?"`, "g"), (_m, sub) => `"${to}${sub ?? ""}"`),
      text,
    );
  for (const f of [
    ...SDK_IMPORTERS,
    "sdk/mcp/tsconfig.json",
    "sdk/mcp/tsconfig.build.json",
  ])
    out.set(f, renameSdk(read(f)));
  out.set(
    "sdk/mcp/src/server.ts",
    renameSdk(read("sdk/mcp/src/server.ts")).replace(
      /serverInfo: \{ name: "(.*?)", version: ".*?" \}/,
      (_m, name) => `serverInfo: { name: "${name}", version: "${cfg.version}" }`,
    ),
  );
  out.set(
    "sdk/typescript/src/index.ts",
    read("sdk/typescript/src/index.ts").replace(
      /^export const CLI_CONFIG_DIR = ".*";$/m,
      `export const CLI_CONFIG_DIR = "${cfg.binary}";`,
    ),
  );
  out.set(
    `${PY_SRC}/${PY_MODULE}/_client.py`,
    read(`${PY_SRC}/${currentPyModule()}/_client.py`).replace(
      /^CLI_CONFIG_DIR = ".*"$/m,
      `CLI_CONFIG_DIR = "${cfg.binary}"`,
    ),
  );
  out.set(
    `${CLI_CMD}/${cfg.binary}/name.go`,
    read(`${CLI_CMD}/${onlyFolder(CLI_CMD)}/name.go`).replace(
      /^const cliName = ".*"$/m,
      `const cliName = "${cfg.binary}"`,
    ),
  );
  for (const f of LICENSE_COPIES) out.set(f, read("cli/LICENSE"));
  return out;
}

/** Every name a release publishes or installs, longest first so a name inside another is counted once. */
const names = () =>
  [
    cfg.npm.cliPlatformPrefix,
    cfg.npm.mcp,
    cfg.npm.sdk,
    cfg.npm.mcpBinary,
    cfg.binary,
    cfg.pypi,
    cfg.repository,
  ]
    .filter((v, i, a) => a.indexOf(v) === i)
    .sort((a, b) => b.length - a.length);

const [cmd, ...args] = process.argv.slice(2);
if (cmd === "stamp" || cmd === "check") {
  const stale = [];
  const oldShim = currentShim();
  // Move the Python import package and the CLI command folder first, so the files written below land in them.
  for (const [dir, from, to] of [
    [PY_SRC, currentPyModule(), PY_MODULE],
    [CLI_CMD, onlyFolder(CLI_CMD), cfg.binary],
  ]) {
    if (from === to) continue;
    if (cmd === "stamp") renameSync(join(root, dir, from), join(root, dir, to));
    stale.push(`${dir}/${from}`);
  }
  for (const [p, text] of expected()) {
    if (existsSync(join(root, p)) && read(p) === text) continue;
    if (cmd === "stamp") writeFileSync(join(root, p), text);
    stale.push(p);
  }
  if (oldShim !== shimPath(cfg.binary)) {
    if (cmd === "stamp") rmSync(join(root, oldShim));
    stale.push(oldShim);
  }
  if (cmd === "check" && stale.length) {
    console.error(
      `Client package manifests differ from sdk/release.json; run \`node scripts/release/sdk.mjs stamp\`:\n  ${stale.join("\n  ")}`,
    );
    process.exit(1);
  }
  console.log(stale.length ? `stamped ${stale.join(", ")}` : "manifests match sdk/release.json");
} else if (cmd === "where") {
  const stamped = new Set([...expected().keys(), "sdk/release.json", currentShim()]);
  const counts = new Map();
  for (const name of names()) {
    let out = "";
    try {
      out = execFileSync("git", ["grep", "-c", "-F", "-e", name, "--", ".", ":!llms*.txt"], {
        cwd: root,
        encoding: "utf8",
      });
    } catch {
      continue; // no match
    }
    for (const line of out.trim().split("\n")) {
      const i = line.lastIndexOf(":");
      const file = line.slice(0, i);
      if (stamped.has(file)) continue;
      counts.set(file, (counts.get(file) ?? 0) + Number(line.slice(i + 1)));
    }
  }
  console.log(
    `Files that name ${names().join(", ")} and that stamp does not rewrite (edit them by hand in a rename):`,
  );
  for (const [file, n] of [...counts].sort()) console.log(`  ${file}: ${n}`);
} else if (cmd === "npm-platform") {
  const [bins, out] = args;
  for (const p of PLATFORMS) {
    const exe = p.os === "win32" ? ".exe" : "";
    const src = join(bins, `${cfg.binary}-${p.goos}-${p.goarch}${exe}`);
    if (!existsSync(src)) throw new Error(`missing ${src}`);
    const dir = join(out, p.npm);
    mkdirSync(join(dir, "bin"), { recursive: true });
    copyFileSync(src, join(dir, "bin", `${cfg.binary}${exe}`));
    chmodSync(join(dir, "bin", `${cfg.binary}${exe}`), 0o755);
    const pkg = {
      name: `${cfg.npm.cliPlatformPrefix}${p.npm}`,
      version: CLI_VERSION,
      description: `The ${cfg.binary} CLI binary for ${p.npm}; installed by ${cfg.npm.sdk}.`,
      license: "Apache-2.0",
      repository: repository(),
      ...links(),
      os: [p.os],
      cpu: [p.cpu],
      files: ["bin"],
      publishConfig: { access: "public" },
    };
    writeFileSync(join(dir, "package.json"), `${JSON.stringify(pkg, null, 2)}\n`);
    copyFileSync(join(root, "cli/LICENSE"), join(dir, "LICENSE"));
    writeFileSync(
      join(dir, "README.md"),
      `The \`${cfg.binary}\` binary for ${p.npm}. Install \`${cfg.npm.sdk}\` instead.\n`,
    );
  }
  console.log(`wrote ${PLATFORMS.length} packages to ${out}`);
} else if (cmd === "homebrew") {
  const [sums, base] = args;
  const sha = Object.fromEntries(
    readFileSync(sums, "utf8")
      .trim()
      .split("\n")
      .map((l) => l.split(/\s+/).reverse()),
  );
  const asset = (os, arch) => `${cfg.binary}-${cfg.version}-${os}-${arch}.tar.gz`;
  const block = (os, arch) =>
    `      url "${base}/${asset(os, arch)}"\n      sha256 "${sha[asset(os, arch)]}"`;
  const cls = cfg.binary
    .split(/[-_]/)
    .map((w) => w[0].toUpperCase() + w.slice(1))
    .join("");
  console.log(`class ${cls} < Formula
  desc "CLI for BlinkVM (blinkvm.dev) sandboxes and GitHub Actions runners"
  homepage "${cfg.repository}"
  version "${cfg.version}"
  license "Apache-2.0"
  on_macos do
    on_arm do
${block("darwin", "arm64")}
    end
    on_intel do
${block("darwin", "amd64")}
    end
  end
  on_linux do
    on_arm do
${block("linux", "arm64")}
    end
    on_intel do
${block("linux", "amd64")}
    end
  end
  def install
    bin.install "${cfg.binary}"
  end
  test do
    system "#{bin}/${cfg.binary}", "version"
  end
end`);
} else {
  console.error(
    "usage: sdk.mjs stamp | check | where | npm-platform <bins> <out> | homebrew <checksums> <base URL>",
  );
  process.exit(2);
}
