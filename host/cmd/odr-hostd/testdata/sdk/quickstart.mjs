// serve-local's SDK check (servelocal_sdk_test.go): the TypeScript SDK's quickstart and lifecycle against
// odr-hostd serve-local, with nothing set but BLINK_SANDBOX_URL and BLINK_SANDBOX_API_KEY. Read on stdin by
// `node --input-type=module`, run in a folder where @blinkdotnew/blinkvm is installed.
import assert from "node:assert/strict";
import { CommandExitError, Sandbox, SandboxNotFoundError } from "@blinkdotnew/blinkvm";

const HELLO = 'print("hello from blinkvm")\n';

async function listed(query) {
  const ids = [];
  const pages = Sandbox.list({ ...(query ? { query } : {}), limit: 1 });
  while (pages.hasNext) for (const s of await pages.nextItems()) ids.push(s.sandboxId);
  return ids;
}

// A plain create takes the default template.
const sbx = await Sandbox.create();
const id = sbx.sandboxId;
let info = await sbx.getInfo();
assert.equal(info.state, "running");
assert.equal(info.templateId, "default");

await sbx.files.write("/home/user/hello.py", HELLO);
assert.equal(await sbx.files.read("/home/user/hello.py"), HELLO);
const run = await sbx.commands.run("python3 hello.py", { cwd: "/home/user" });
assert.equal(run.exitCode, 0);
assert.equal(run.stdout, "hello from blinkvm\n");
await assert.rejects(
  sbx.commands.run("echo oops >&2; exit 3"),
  (e) => e instanceof CommandExitError && e.exitCode === 3 && e.stderr.includes("oops"),
);

await sbx.setTimeout(10 * 60_000);
info = await Sandbox.getInfo(id);
assert.ok(info.endAt.getTime() > Date.now() + 9 * 60_000, `endAt ${info.endAt.toISOString()}`);

// Pause, read it paused, then resume it; Sandbox.connect resumes a paused sandbox.
assert.equal(await sbx.pause(), true);
assert.equal((await Sandbox.getInfo(id)).state, "paused");
assert.ok((await listed({ state: ["paused"] })).includes(id));
await sbx.resume();
assert.equal((await sbx.getInfo()).state, "running");
await sbx.pause();
const back = await Sandbox.connect(id);
assert.equal((await back.getInfo()).state, "running");
assert.equal(await back.files.read("/home/user/hello.py"), HELLO);

// A create with options; the template named "default" is the same template.
const opts = await Sandbox.create({
  allowInternetAccess: false,
  timeoutMs: 120_000,
  envs: { GREETING: "hi" },
  metadata: { app: "sdk-check" },
});
const named = await Sandbox.create("default");
const optsInfo = await opts.getInfo();
assert.deepEqual(optsInfo.metadata, { app: "sdk-check" });
assert.equal(optsInfo.network?.mode, "none");
assert.equal((await opts.commands.run("echo $GREETING")).stdout, "hi\n");
assert.equal((await named.getInfo()).templateId, "default");

// The list pages (one sandbox a page here) and filters on metadata.
const all = await listed();
for (const s of [id, opts.sandboxId, named.sandboxId]) assert.ok(all.includes(s), `${s} listed`);
assert.deepEqual(await listed({ metadata: { app: "sdk-check" } }), [opts.sandboxId]);

assert.equal(await named.kill(), true);
assert.equal(await Sandbox.kill(opts.sandboxId), true);
assert.equal(await back.kill(), true);
assert.equal(await Sandbox.kill(id), false);
await assert.rejects(Sandbox.getInfo(id), (e) => e instanceof SandboxNotFoundError);
assert.deepEqual(await listed(), []);
console.log("OK typescript");
