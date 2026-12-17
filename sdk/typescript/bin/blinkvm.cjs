#!/usr/bin/env node
// Runs the CLI: a native binary shipped in a per-platform package (<prefix><os>-<arch>), installed automatically as an
// optional dependency. BLINK_SANDBOX_BINARY points at a binary of your own instead. `node scripts/release/sdk.mjs
// stamp` writes `name` and `prefix` (and this file's name) from sdk/release.json; edit them there.
"use strict";
const { spawnSync } = require("node:child_process");
const name = "blinkvm";
const prefix = "@blinkdotnew/blinkvm-cli-";
const exe = process.platform === "win32" ? ".exe" : "";
const pkg = `${prefix}${process.platform}-${process.arch}`;
let bin = process.env.BLINK_SANDBOX_BINARY;
if (!bin) {
  try {
    bin = require.resolve(`${pkg}/bin/${name}${exe}`);
  } catch {
    console.error(
      `${name}: no CLI binary for ${process.platform}-${process.arch} (${pkg} is not installed).\n` +
        `Reinstall without --no-optional, or set BLINK_SANDBOX_BINARY to a ${name} binary.`,
    );
    process.exit(1);
  }
}
const r = spawnSync(bin, process.argv.slice(2), { stdio: "inherit" });
if (r.error) {
  console.error(`${name}: ${r.error.message}`);
  process.exit(1);
}
process.exit(r.status ?? 1);
