#!/usr/bin/env node
// ondemand-runners cache agent. Runs on each runner machine for its one job, as GitHub's cache service endpoint
// (ACTIONS_RESULTS_URL), so actions/cache, actions/setup-* and BuildKit's `type=gha` cache use S3 in the same region:
//
// - Cache API calls (twirp) go to the controller, which checks the job's token and answers with presigned S3 URLs.
// - Uploads arrive here in Azure Blob form (the clients speak it); blocks are staged on local disk and sent to S3 as
//   a parallel multipart upload when the client commits. Downloads stream from S3, with Azure's range header mapped.
// - Every other call (artifacts) passes through to GitHub unchanged. If the controller cannot be reached, cache calls
//   also go to GitHub's own cache for the rest of the job, so a cache outage never fails a job.
//
// It holds no credentials: every request carries the job's own token or a ticket the controller signed.
// Node 18 or later, no dependencies. Configuration is in the environment (see below).
import { createHash, randomUUID } from "node:crypto";
import { once } from "node:events";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import path from "node:path";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";

const env = process.env;
const CONTROLLER = (env.ODR_CACHE_CONTROLLER ?? "").replace(/\/+$/, "");
const PORT = Number(env.ODR_CACHE_PORT ?? 47100);
const BIND = env.ODR_CACHE_BIND ?? "0.0.0.0";
const PUBLIC_URL = (env.ODR_CACHE_PUBLIC_URL ?? `http://127.0.0.1:${PORT}`).replace(/\/+$/, "");
const UPSTREAM = (env.ODR_CACHE_UPSTREAM ?? "https://results-receiver.actions.githubusercontent.com").replace(
  /\/+$/,
  "",
);
const DIR = env.ODR_CACHE_DIR ?? "/var/lib/odr-cache";
const MIB = 1024 * 1024;
const num = (v, d) => (Number(v) > 0 ? Number(v) : d);
const PART_BYTES = num(env.ODR_CACHE_PART_MB, 32) * MIB;
// 16 streams (about 80 MB/s each) fill the link; a download holds at most 16 ranges in memory.
const CONCURRENCY = Math.ceil(num(env.ODR_CACHE_CONCURRENCY, 16));
const DOWNLOAD_CHUNK = Math.ceil(num(env.ODR_CACHE_DOWNLOAD_CHUNK_MB, 8) * MIB);
const DOWNLOAD_CONCURRENCY = Math.ceil(num(env.ODR_CACHE_DOWNLOAD_CONCURRENCY, 24));
const CACHE_PATH = "/twirp/github.actions.results.api.v1.CacheService/";
/**
 * How long one controller call may take, its answer's body included. Past it the call counts as an outage: a cache step
 * gets GitHub's cache (or a skipped save) in seconds, never waits out its own timeout on a stalled controller.
 */
const CONTROLLER_TIMEOUT_MS = num(env.ODR_CACHE_CONTROLLER_TIMEOUT_MS, 5000);
/** Where the agent writes the port it listens on once it does (the guest agent waits for it before using the agent). */
const READY_FILE = env.ODR_CACHE_READY_FILE;
const TICKET_SCHEME = "odr-ticket:";
/** Downloads go only to S3 over HTTPS, so the agent cannot be used to reach anything else (the metadata service). */
const S3_URL = /^https:\/\/[a-z0-9.-]+\.amazonaws\.com\//;
/** Tests only: one more origin downloads may use. */
const TEST_ORIGIN = env.ODR_CACHE_TEST_ORIGIN;

const opts = { keepAlive: true, maxSockets: 64, scheduling: "lifo" };
const agents = [new https.Agent(opts), new http.Agent(opts)];
const libFor = (url) => (url.startsWith("https:") ? https : http);
const agentFor = (url) => agents[url.startsWith("https:") ? 0 : 1];
/** Set once the controller fails; cache calls then go to GitHub for the rest of this machine's life. */
let fallback = false;

const log = (event, fields = {}) =>
  console.log(JSON.stringify({ t: new Date().toISOString(), event, ...fields }));
const sha = (s) => createHash("sha256").update(s).digest("hex");
const b64url = (s) => Buffer.from(s).toString("base64url");

async function readBody(req) {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  return Buffer.concat(chunks);
}

function send(res, status, body = "", headers = {}) {
  const buf = Buffer.isBuffer(body) ? body : Buffer.from(body);
  res.writeHead(status, { "content-length": buf.length, ...headers });
  res.end(buf);
}

/** Azure's response headers that the blob clients read on success. */
function azureHeaders(extra = {}) {
  return {
    "x-ms-request-id": randomUUID(),
    "x-ms-version": "2023-11-03",
    "x-ms-request-server-encrypted": "true",
    date: new Date().toUTCString(),
    ...extra,
  };
}

/** One HTTP/HTTPS request returning status, headers and body buffer. */
function request(url, { method = "GET", headers = {}, body, signal } = {}) {
  return new Promise((resolve, reject) => {
    const req = libFor(url).request(url, { method, headers, agent: agentFor(url), signal }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () =>
        resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }),
      );
      res.on("error", reject);
    });
    req.on("error", reject);
    if (body === undefined) req.end();
    else if (typeof body.pipe === "function") body.pipe(req);
    else req.end(body);
  });
}

async function controller(pathname, body, headers = {}) {
  // One deadline for the request and its body: a controller that answers headers and then stalls is an outage too.
  const signal = AbortSignal.timeout(CONTROLLER_TIMEOUT_MS);
  const res = await fetch(`${CONTROLLER}${pathname}`, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: typeof body === "string" ? body : JSON.stringify(body),
    signal,
  });
  return { status: res.status, text: await res.text() };
}

/** The entry a cache call names (`key` and `version` of its body), or "". */
function entryOf(body) {
  try {
    const b = JSON.parse(body.toString() || "{}");
    return typeof b.key === "string" && typeof b.version === "string" ? `${b.version}\0${b.key}` : "";
  } catch {
    return "";
  }
}

/** Upload tickets the controller gave, to the entry each reserves. */
const tickets = new Map();
/** Entries reserved through the controller: GitHub has no reservation of them, so their finalize never goes there. */
const reserved = new Set();
/** Entries whose upload this agent discarded: their finalize is answered here and the save is skipped. */
const discarded = new Set();

/**
 * Answers a finalize for an entry the controller reserved but cannot finish (it is gone, or the upload was discarded):
 * the save is skipped, as a save that loses a race on GitHub's cache is, and the job goes on. GitHub cannot take it (it
 * never reserved the entry), and an error here would fail a BuildKit `type=gha` export.
 */
function skipFinalize(res, method, entry) {
  log("save_skipped", { method, entry: sha(entry).slice(0, 12) });
  return send(res, 200, JSON.stringify({ ok: true, entry_id: "0" }), { "content-type": "application/json" });
}

/** Passes a request through to GitHub's results service unchanged. */
async function passThrough(req, res, body) {
  const headers = { ...req.headers };
  delete headers.host;
  delete headers.connection;
  delete headers["content-length"];
  const up = await fetch(`${UPSTREAM}${req.url}`, {
    method: req.method,
    headers,
    body: body?.length ? body : undefined,
  });
  const out = Buffer.from(await up.arrayBuffer());
  const h = {};
  for (const [k, v] of up.headers)
    if (!["content-length", "content-encoding", "transfer-encoding", "connection"].includes(k)) h[k] = v;
  send(res, up.status, out, h);
}

async function cacheCall(req, res) {
  const method = req.url.slice(CACHE_PATH.length).split("?")[0];
  const body = await readBody(req);
  const entry = entryOf(body);
  const finalize = method === "FinalizeCacheEntryUpload";
  if (finalize && entry && discarded.has(entry)) return skipFinalize(res, method, entry);
  if (!fallback && CONTROLLER) {
    try {
      const r = await controller(`/cache${CACHE_PATH}${method}`, body.toString(), {
        authorization: req.headers.authorization ?? "",
      });
      if (r.status === 401 || r.status === 403) {
        // The controller does not serve this job's cache (its owner turned the cache off, or the repository is no longer
        // served): the job gets GitHub's cache, as with the cache off, never the refusal.
        log("controller_refused", { method, status: r.status });
      } else if (r.status < 500) {
        let text = r.text;
        if (r.status === 200) {
          const data = JSON.parse(text);
          if (
            typeof data.signed_upload_url === "string" &&
            data.signed_upload_url.startsWith(TICKET_SCHEME)
          ) {
            const ticket = data.signed_upload_url.slice(TICKET_SCHEME.length);
            if (entry) {
              tickets.set(ticket, entry);
              reserved.add(entry);
            }
            data.signed_upload_url = `${PUBLIC_URL}/odr/up/${ticket}`;
          }
          if (typeof data.signed_download_url === "string" && data.signed_download_url !== "")
            data.signed_download_url = `${PUBLIC_URL}/odr/dl/${b64url(data.signed_download_url)}`;
          text = JSON.stringify(data);
        }
        log("cache_call", { method, status: r.status });
        return send(res, r.status, text, { "content-type": "application/json" });
      } else log("controller_error", { method, status: r.status });
    } catch (err) {
      log("controller_unreachable", { method, error: String(err) });
    }
    fallback = true;
    log("fallback_to_github");
  }
  if (finalize && entry && reserved.has(entry)) return skipFinalize(res, method, entry);
  return passThrough(req, res, body);
}

// ---- Uploads: Azure Put Blob, Put Block and Put Block List, staged on disk, then one S3 multipart upload. ----

async function stageBody(req, file) {
  await fs.promises.mkdir(path.dirname(file), { recursive: true, mode: 0o700 });
  const tmp = `${file}.${randomUUID()}.tmp`;
  await pipeline(req, fs.createWriteStream(tmp));
  await fs.promises.rename(tmp, file);
}

/** Streams bytes [start, end) of the concatenation of `files` (each { file, size }). */
async function* concatRange(files, start, end) {
  let offset = 0;
  for (const f of files) {
    const fEnd = offset + f.size;
    if (fEnd > start && offset < end && f.size > 0) {
      const from = Math.max(start, offset) - offset;
      const to = Math.min(end, fEnd) - offset;
      for await (const chunk of fs.createReadStream(f.file, { start: from, end: to - 1, highWaterMark: MIB }))
        yield chunk;
    }
    offset = fEnd;
    if (offset >= end) break;
  }
}

async function putPart(url, files, start, end) {
  for (let attempt = 1; ; attempt++) {
    try {
      const r = await request(url, {
        method: "PUT",
        headers: { "content-length": end - start },
        body: Readable.from(concatRange(files, start, end)),
      });
      if (r.status === 200 && r.headers.etag) return r.headers.etag;
      throw new Error(`part upload ${r.status}: ${r.body.toString().slice(0, 200)}`);
    } catch (err) {
      if (attempt >= 4) throw err;
      await new Promise((ok) => setTimeout(ok, 500 * 2 ** attempt));
    }
  }
}

/** Uploads the staged files, in order, as one S3 object, through the controller's multipart URLs. */
async function commit(ticket, files) {
  const total = files.reduce((n, f) => n + f.size, 0);
  let partBytes = PART_BYTES;
  if (Math.ceil(total / partBytes) > 10_000) partBytes = Math.ceil(total / 10_000 / MIB) * MIB;
  const parts = Math.max(1, Math.ceil(total / partBytes));
  const startRes = await controller("/cache/upload/start", {
    ticket,
    parts,
    bytes: total,
    single: parts === 1,
  });
  // The cache is full: a refusal the client must not retry.
  if (startRes.status === 413)
    throw Object.assign(new Error(/"error":"([^"]*)/.exec(startRes.text)?.[1] ?? "cache full"), {
      status: 413,
    });
  if (startRes.status !== 200)
    throw new Error(`upload start ${startRes.status}: ${startRes.text.slice(0, 200)}`);
  const { uploadId, urls } = JSON.parse(startRes.text);
  const etags = new Array(parts);
  const began = Date.now();
  try {
    let next = 0;
    const worker = async () => {
      while (next < parts) {
        const i = next++;
        etags[i] = await putPart(urls[i], files, i * partBytes, Math.min(total, (i + 1) * partBytes));
      }
    };
    await Promise.all(Array.from({ length: Math.min(CONCURRENCY, parts) }, worker));
    const done = await controller("/cache/upload/complete", { ticket, uploadId, etags });
    if (done.status !== 200) throw new Error(`upload complete ${done.status}: ${done.text.slice(0, 200)}`);
  } catch (err) {
    await controller("/cache/upload/abort", { ticket, uploadId }).catch(() => undefined);
    throw err;
  }
  const seconds = (Date.now() - began) / 1000;
  log("upload_done", {
    bytes: total,
    parts,
    seconds,
    mbPerSecond: Math.round(total / MIB / Math.max(seconds, 0.001)),
  });
  return total;
}

async function upload(req, res, ticket, query) {
  const dir = path.join(DIR, sha(ticket).slice(0, 32));
  const comp = query.get("comp");
  // The staged blocks are removed before the answer goes out, so a next upload can never race the cleanup.
  const cleanup = () => fs.promises.rm(dir, { recursive: true, force: true }).catch(() => undefined);
  try {
    if (comp === "block") {
      const id = query.get("blockid") ?? "";
      await stageBody(req, path.join(dir, `b-${sha(id).slice(0, 40)}`));
      return send(res, 201, "", azureHeaders());
    }
    let files;
    if (comp === "blocklist") {
      const ids = [
        ...(await readBody(req)).toString().matchAll(/<(Latest|Uncommitted|Committed)>([^<]*)<\/\1>/g),
      ].map((m) => m[2]);
      files = await Promise.all(
        ids.map(async (id) => {
          const file = path.join(dir, `b-${sha(id).slice(0, 40)}`);
          return { file, size: (await fs.promises.stat(file)).size };
        }),
      );
    } else if (!comp) {
      const file = path.join(dir, "whole");
      await stageBody(req, file);
      files = [{ file, size: (await fs.promises.stat(file)).size }];
    } else return send(res, 400, `unsupported comp=${comp}`);
    await commit(ticket, files);
    await cleanup();
    return send(
      res,
      201,
      "",
      azureHeaders({ etag: `"${randomUUID()}"`, "last-modified": new Date().toUTCString() }),
    );
  } catch (err) {
    log("upload_failed", { error: String(err) });
    if (comp !== "block") await cleanup();
    if (err?.status === 413)
      return send(
        res,
        413,
        `<?xml version="1.0"?><Error><Code>CacheQuotaExceeded</Code><Message>${String(err).replace(/[<&>]/g, "")}</Message></Error>`,
        { "content-type": "application/xml" },
      );
    // Any other failure (the controller or S3 gone mid-upload) discards the upload: the client is told it is stored, and
    // its finalize is answered here as a skipped save (skipFinalize), so a cache outage never fails the job.
    const entry = tickets.get(ticket);
    if (entry) discarded.add(entry);
    return send(
      res,
      201,
      "",
      azureHeaders({ etag: `"${randomUUID()}"`, "last-modified": new Date().toUTCString() }),
    );
  }
}

// ---- Downloads: stream from the presigned S3 URL, honoring Range or Azure's x-ms-range. ----

/** One ranged GET into memory, retried on transient failures. Resolves { status, headers, body }. */
async function getRange(url, start, end, etag, signal) {
  for (let attempt = 1; ; attempt++) {
    try {
      const r = await request(url, {
        headers: { range: `bytes=${start}-${end}`, ...(etag ? { "if-match": etag } : {}) },
        signal,
      });
      if (r.status === 206 || r.status === 200 || r.status === 416) return r;
      if (r.status >= 400 && r.status < 500 && r.status !== 408 && r.status !== 429) attempt = 4;
      throw new Error(`download ${r.status}`);
    } catch (err) {
      if (signal?.aborted || attempt >= 4) throw err;
      await new Promise((ok) => setTimeout(ok, 300 * 2 ** attempt));
    }
  }
}

/**
 * A whole-object GET, fetched as parallel S3 ranges pinned by ETag (`If-Match`) and written in order, cancelling
 * in-flight S3 requests immediately if the client disconnects or any range fails validation.
 */
async function parallelDownload(res, url) {
  const began = Date.now();
  const ac = new AbortController();
  res.once("close", () => !res.writableEnded && ac.abort());
  const first = await getRange(url, 0, Math.min(DOWNLOAD_CHUNK, 2 * MIB) - 1, "", ac.signal);
  if (first.status === 416)
    return send(res, 200, "", { "x-ms-blob-type": "BlockBlob", "accept-ranges": "bytes" });
  const total =
    first.status === 206
      ? Number(/\/(\d+)$/.exec(String(first.headers["content-range"]))?.[1])
      : first.body.length;
  if (!Number.isFinite(total)) throw new Error("download range");
  const etag = first.headers.etag;
  const h = { "x-ms-blob-type": "BlockBlob", "accept-ranges": "bytes", "content-length": total };
  for (const k of ["content-type", "etag", "last-modified"]) if (first.headers[k]) h[k] = first.headers[k];
  res.writeHead(200, h);
  const write = (b) => {
    if (ac.signal.aborted || res.destroyed) throw new Error("abort");
    return res.write(b) ? undefined : once(res, "drain", { signal: ac.signal });
  };
  await write(first.body);
  const chunks = Math.ceil((total - first.body.length) / DOWNLOAD_CHUNK);
  const pending = new Map();
  let next = 0;
  const start = (i) => {
    const s = first.body.length + i * DOWNLOAD_CHUNK;
    const e = Math.min(total, s + DOWNLOAD_CHUNK) - 1;
    pending.set(
      i,
      getRange(url, s, e, etag, ac.signal)
        .then((r) => {
          if (
            r.status !== 206 ||
            r.body.length !== e - s + 1 ||
            (etag && r.headers.etag && r.headers.etag !== etag) ||
            (r.headers["content-range"] && r.headers["content-range"] !== `bytes ${s}-${e}/${total}`)
          )
            throw new Error(`download ${s}-${e}`);
          return r.body;
        })
        .catch((err) => ({ err })),
    );
  };
  try {
    for (let i = 0; i < chunks; i++) {
      while (!ac.signal.aborted && next < chunks && next < i + DOWNLOAD_CONCURRENCY) start(next++);
      const got = await pending.get(i);
      pending.delete(i);
      if (got.err) throw got.err;
      await write(got);
    }
  } catch (err) {
    ac.abort();
    throw err;
  }
  res.end();
  const seconds = (Date.now() - began) / 1000;
  log("download_done", {
    bytes: total,
    seconds,
    mbPerSecond: Math.round(total / MIB / Math.max(seconds, 0.001)),
  });
}

function download(req, res, encoded) {
  const url = Buffer.from(encoded, "base64url").toString();
  if (!S3_URL.test(url) && !(TEST_ORIGIN && url.startsWith(`${TEST_ORIGIN}/`)))
    return send(res, 400, "bad URL");
  const range = req.headers["x-ms-range"] ?? req.headers.range;
  const onErr = (err) => {
    log("download_failed", { error: String(err) });
    if (!res.headersSent) send(res, 502, "download failed");
    else res.destroy(err);
  };
  if (req.method === "GET" && !range) return parallelDownload(res, url).catch(onErr);
  const up = libFor(url).request(
    url,
    { method: req.method, headers: range ? { range } : {}, agent: agentFor(url) },
    (s3) => {
      const h = { "x-ms-blob-type": "BlockBlob", "accept-ranges": "bytes" };
      for (const k of ["content-length", "content-range", "content-type", "etag", "last-modified"])
        if (s3.headers[k]) h[k] = s3.headers[k];
      res.writeHead(s3.statusCode ?? 502, h);
      s3.pipe(res);
    },
  );
  up.on("error", onErr);
  up.end();
}

const server = http.createServer(async (req, res) => {
  try {
    const u = new URL(req.url, "http://agent");
    if (req.method === "POST" && u.pathname.startsWith(CACHE_PATH)) return await cacheCall(req, res);
    const up = /^\/odr\/up\/([A-Za-z0-9_.-]+)$/.exec(u.pathname);
    if (up && req.method === "PUT") return await upload(req, res, up[1], u.searchParams);
    const dl = /^\/odr\/dl\/([A-Za-z0-9_-]+)$/.exec(u.pathname);
    if (dl && (req.method === "GET" || req.method === "HEAD")) return download(req, res, dl[1]);
    if (u.pathname === "/odr/health") return send(res, 200, JSON.stringify({ ok: true, fallback }));
    if (u.pathname.startsWith("/twirp/")) return await passThrough(req, res, await readBody(req));
    return send(res, 404, "not found");
  } catch (err) {
    log("request_failed", { url: req.url, error: String(err) });
    if (!res.headersSent) send(res, 502, "error");
    else res.destroy();
  }
});
server.requestTimeout = 0;
server.on("error", (err) => {
  // The port is taken (EADDRINUSE) or cannot be bound: no ready file, so nothing is pointed at this agent.
  log("listen_failed", { port: PORT, error: String(err) });
  process.exit(1);
});
server.listen(PORT, BIND, () => {
  const port = server.address().port;
  if (READY_FILE) {
    const tmp = `${READY_FILE}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, `${port}\n`);
    fs.renameSync(tmp, READY_FILE);
  }
  log("listening", { bind: BIND, port, public: PUBLIC_URL, controller: CONTROLLER });
});
