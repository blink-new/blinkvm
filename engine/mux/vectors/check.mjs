// Reference parser and receiver for mux v1 (engine/mux/SPEC.md), and the source of the test vectors.
//
//   node engine/mux/vectors/check.mjs           exit 1 when frames.json or sessions.json disagree with this file
//   node engine/mux/vectors/check.mjs --write   regenerate both files
//
// Each vector's expectation is written by hand below; the check proves this reference receiver produces it, so the
// vectors and the specification cannot drift apart. The Rust and Go implementations run the JSON files. No
// dependencies.
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";

export const HEADER = 12;
export const MAX_PAYLOAD = 1 << 20;
export const MAX_JSON = 64 << 10;
export const MAX_STREAMS = 4096;
export const INITIAL_WINDOW = 256 << 10;
export const MAX_WINDOW = 2 ** 31 - 1;
export const MAX_BUFFERED = 64 << 20;
export const TYPES = { open: 1, data: 2, window: 3, close: 4, reset: 5, ping: 6 };
const NAMES = Object.fromEntries(Object.entries(TYPES).map(([k, v]) => [v, k]));
export const FLAGS = { open: 0x01, data: 0x03, window: 0, close: 0, reset: 0, ping: 0x01 };
export const REPLY = 0x01;
export const FIN = 0x01;
export const STDERR = 0x02;
export const ACK = 0x01;
export const GUEST_OPS = [
  "exec",
  "attach",
  "signal",
  "resize",
  "session.list",
  "session.release",
  "proc.list",
  "fs.read",
  "fs.write",
  "fs.stat",
  "fs.list",
  "fs.mkdir",
  "fs.remove",
  "fs.move",
  "fs.watch",
  "fs.symlink",
  "fs.archive.read",
  "fs.archive.write",
  "port.connect",
  "sys.clone",
  "sys.time",
  "sys.env",
  "sys.info",
  "sys.metrics",
  "sys.sync",
  "sys.quiesce",
  "sys.thaw",
  "sys.events",
  "sys.shutdown",
  "sys.idle",
  "sys.reclaim",
  "fanout.run",
  "fanout.shard",
  "fanout.reply",
];

class MuxError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

/** Payload bytes of a structured payload: {json}, {hex}, {text} or {zeros: n}. */
export function payloadBytes(p) {
  if (!p) return Buffer.alloc(0);
  if ("json" in p) return Buffer.from(JSON.stringify(p.json));
  if ("hex" in p) return Buffer.from(p.hex, "hex");
  if ("text" in p) return Buffer.from(p.text);
  if ("zeros" in p) return Buffer.alloc(p.zeros);
  throw new Error(`bad payload ${JSON.stringify(p)}`);
}

export function encode(f) {
  const payload = payloadBytes(f.payload);
  const h = Buffer.alloc(HEADER);
  h.writeUInt32LE(f.stream, 0);
  h.writeUInt8(typeof f.type === "number" ? f.type : TYPES[f.type], 4);
  h.writeUInt8(f.flags ?? 0, 5);
  h.writeUInt16LE(f.reserved ?? 0, 6);
  h.writeUInt32LE(f.length ?? payload.length, 8);
  return Buffer.concat([h, payload]);
}

/**
 * Parses one frame from the start of buf. Returns {frame, size}, or null when more bytes are needed. Throws a
 * MuxError with a connection error code for a frame that breaks a stateless rule (SPEC sections 1 and 2.4). The
 * length is checked from the header alone, before any payload is read.
 */
export function parse(buf) {
  if (buf.length < HEADER) return null;
  const stream = buf.readUInt32LE(0);
  const typeNum = buf.readUInt8(4);
  const flags = buf.readUInt8(5);
  const reserved = buf.readUInt16LE(6);
  const length = buf.readUInt32LE(8);
  const type = NAMES[typeNum];
  if (!type) throw new MuxError("protocol_error", `unknown type ${typeNum}`);
  if (reserved !== 0) throw new MuxError("protocol_error", "reserved bits set");
  if (flags & ~FLAGS[type])
    throw new MuxError("protocol_error", `undefined flags 0x${flags.toString(16)} on ${type}`);
  if (length > MAX_PAYLOAD) throw new MuxError("frame_too_large", `length ${length}`);
  if ((type === "open" || type === "close" || type === "reset") && length > MAX_JSON) {
    throw new MuxError("frame_too_large", `JSON payload ${length}`);
  }
  if (stream === 0 && (type === "data" || type === "window" || type === "close")) {
    throw new MuxError("protocol_error", `${type} on stream 0`);
  }
  if (stream !== 0 && type === "ping") throw new MuxError("protocol_error", "ping off stream 0");
  if (type === "window" && length !== 4)
    throw new MuxError("protocol_error", "window payload is not 4 bytes");
  if (type === "ping" && length !== 8) throw new MuxError("protocol_error", "ping payload is not 8 bytes");
  if (buf.length < HEADER + length) return null;
  const payload = buf.subarray(HEADER, HEADER + length);
  if (type === "window" && payload.readUInt32LE(0) === 0) throw new MuxError("protocol_error", "window of 0");
  return { frame: { stream, type, flags, payload }, size: HEADER + length };
}

function jsonObject(bytes, depthLimit = 32) {
  let v;
  try {
    v = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    return null;
  }
  if (typeof v !== "object" || v === null || Array.isArray(v)) return null;
  const depth = (x) =>
    typeof x === "object" && x !== null ? 1 + Math.max(0, ...Object.values(x).map(depth)) : 0;
  return depth(v) > depthLimit ? undefined : v;
}

/**
 * The framing state machine of one side (role "host" or "guest"). receive() returns the actions the SPEC requires:
 * [] to accept, [{reset: {stream, code}}] to refuse one stream, or [{error: code}] to end the connection. send()
 * records the side's own frames, so a sequence can set up streams it opened.
 */
export class Receiver {
  constructor(role) {
    this.role = role;
    this.helloSeen = false;
    this.lastPeer = 0;
    this.lastOwn = 0;
    this.streams = new Map(); // id -> {own, op, replied, peerFin, peerClosed, ownClosed, recvWindow, sendWindow}
  }
  peerOpens(id) {
    return this.role === "guest" ? id % 2 === 1 : id % 2 === 0 && id !== 0;
  }
  send(f) {
    if (f.stream === 0 || f.type !== "open") {
      const s = this.streams.get(f.stream);
      if (s && f.type === "close") {
        s.ownClosed = true;
        if (s.peerClosed) this.streams.delete(f.stream);
      }
      if (s && f.type === "reset") this.streams.delete(f.stream);
      if (s && f.type === "window") {
        s.recvWindow += f.payload.readUInt32LE(0);
        s.credited += f.payload.readUInt32LE(0);
      }
      return;
    }
    if (f.flags & REPLY) {
      const s = this.streams.get(f.stream);
      if (s) s.replied = true;
      return;
    }
    this.lastOwn = f.stream;
    this.streams.set(f.stream, this.fresh(true, f.payload));
  }
  fresh(own, payload) {
    const json = jsonObject(payload);
    return {
      own,
      op: json?.op,
      replied: false,
      received: 0,
      credited: 0,
      peerFin: false,
      peerClosed: false,
      ownClosed: false,
      recvWindow: INITIAL_WINDOW,
      sendWindow: INITIAL_WINDOW,
    };
  }
  /** Data bytes received and not yet credited back, over every open stream (SPEC 3.2). */
  outstanding() {
    let sum = 0;
    for (const s of this.streams.values()) sum += Math.max(0, s.received - s.credited);
    return sum;
  }
  /** Known but already freed by this side: late frames for it are discarded. */
  gone(id) {
    if (this.streams.has(id)) return false;
    return this.peerOpens(id) ? id <= this.lastPeer : id <= this.lastOwn;
  }
  receive(f) {
    try {
      return this.step(f);
    } catch (e) {
      if (e instanceof MuxError) return [{ error: e.code }];
      throw e;
    }
  }
  step(f) {
    const fail = (code, msg) => {
      throw new MuxError(code, msg);
    };
    if (!this.helloSeen) {
      if (f.stream !== 0 || f.type !== "open" || f.flags !== 0)
        fail("protocol_error", "first frame is not a hello");
      const hello = jsonObject(f.payload);
      if (!hello) fail("protocol_error", "hello is not a JSON object");
      if (hello.mux !== 1) fail("unsupported_version", `mux ${hello.mux}`);
      this.helloSeen = true;
      return [];
    }
    if (f.stream === 0) {
      if (f.type === "open") fail("protocol_error", "second hello");
      if (f.type === "reset") {
        const r = jsonObject(f.payload);
        if (!r || typeof r.code !== "string") fail("protocol_error", "reset without a code");
        return [{ closed: r.code }];
      }
      return f.type === "ping" && !(f.flags & ACK) ? [{ pong: f.payload.toString("hex") }] : [];
    }
    const id = f.stream;
    if (f.type === "open" && !(f.flags & REPLY)) {
      if (!this.peerOpens(id)) fail("protocol_error", `stream ${id} has the wrong parity for an open`);
      if (id <= this.lastPeer) fail("protocol_error", `stream ${id} is not above ${this.lastPeer}`);
      this.lastPeer = id;
      const json = jsonObject(f.payload);
      if (this.streams.size >= MAX_STREAMS) return [{ reset: { stream: id, code: "too_many_streams" } }];
      if (!json || typeof json.op !== "string") return [{ reset: { stream: id, code: "bad_request" } }];
      if (this.role === "host" || !GUEST_OPS.includes(json.op)) {
        return [{ reset: { stream: id, code: "unknown_op" } }];
      }
      this.streams.set(id, this.fresh(false, f.payload));
      return [];
    }
    const known = this.peerOpens(id) ? id <= this.lastPeer : id <= this.lastOwn;
    if (!known) fail("protocol_error", `stream ${id} was never opened`);
    const s = this.streams.get(id);
    if (!s) return []; // late frame for a stream this side already freed
    if (s.peerClosed && f.type !== "reset") fail("protocol_error", `${f.type} after the peer's close`);
    if (s.ownClosed && (f.type === "data" || f.type === "window")) return []; // discarded, not counted
    switch (f.type) {
      case "open": {
        if (!s.own) fail("protocol_error", "reply on a stream the peer opened");
        if (s.replied) fail("protocol_error", "second reply");
        if (!jsonObject(f.payload)) fail("protocol_error", "reply is not a JSON object");
        s.replied = true;
        return [];
      }
      case "data": {
        if (s.peerFin) fail("protocol_error", "data after FIN");
        if (s.own && !s.replied) fail("protocol_error", "data before the reply");
        if (f.flags & STDERR && this.role === "guest") fail("protocol_error", "STDERR from the host");
        if (f.payload.length > s.recvWindow) fail("flow_control", "data beyond the window");
        s.received += f.payload.length;
        if (this.outstanding() > MAX_BUFFERED)
          fail("flow_control", "more than 64 MiB outstanding on the connection");
        s.recvWindow -= f.payload.length;
        if (f.flags & FIN) s.peerFin = true;
        return [];
      }
      case "window": {
        const inc = f.payload.readUInt32LE(0);
        if (s.sendWindow + inc > MAX_WINDOW) fail("flow_control", "window above 2^31-1");
        s.sendWindow += inc;
        return [];
      }
      case "close": {
        if (f.payload.length > 0 && !jsonObject(f.payload))
          fail("protocol_error", "close is not a JSON object");
        s.peerClosed = true;
        if (s.ownClosed) {
          this.streams.delete(id);
          return [];
        }
        return [{ close: id }];
      }
      case "reset": {
        const r = jsonObject(f.payload);
        if (!r || typeof r.code !== "string") fail("protocol_error", "reset without a code");
        this.streams.delete(id);
        return [];
      }
    }
    return fail("internal", "unreachable");
  }
}

// ---- vectors ------------------------------------------------------------------------------------------------------

const hello = (role) => ({
  stream: 0,
  type: "open",
  payload: {
    json: role === "host" ? { mux: 1, role, agent: "odr-hostd/0" } : { mux: 1, role, agent: "odr-guest/0" },
  },
});
const open = (stream, op, args) => ({
  stream,
  type: "open",
  payload: { json: args ? { op, args } : { op } },
});
const reply = (stream, json = {}) => ({ stream, type: "open", flags: REPLY, payload: { json } });
const data = (stream, payload, flags = 0) => ({ stream, type: "data", flags, payload });
const win = (stream, inc) => {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(inc);
  return { stream, type: "window", payload: { hex: b.toString("hex") } };
};
const close = (stream, json) => ({ stream, type: "close", payload: json ? { json } : undefined });
const reset = (stream, code, message = "") => ({
  stream,
  type: "reset",
  payload: { json: { code, message } },
});
const ping = (hex, flags = 0) => ({ stream: 0, type: "ping", flags, payload: { hex } });
const header = (stream, type, flags, reserved, length) => ({ stream, type, flags, reserved, length });

const FRAMES = [
  ["hello from the host", hello("host")],
  ["hello from the guest", hello("guest")],
  ["exec of true", open(1, "exec", { cmd: ["/bin/true"] })],
  ["exec reply", reply(1, { session: "s-1", pid: 42, offset: 0 })],
  ["empty data", data(1, undefined)],
  ["data with FIN", data(3, { text: "hello\n" }, FIN)],
  ["standard error", data(1, { text: "warning\n" }, STDERR)],
  ["standard error with FIN", data(1, { hex: "00ff" }, STDERR | FIN)],
  ["window of 1 MiB", win(5, 1 << 20)],
  ["window of 2^31-1", win(5, MAX_WINDOW)],
  ["close without a result", close(7)],
  ["close with an exit code", close(1, { exitCode: 0 })],
  ["reset of a stream", reset(9, "not_found", "no such file")],
  ["connection error", reset(0, "shutdown")],
  ["ping", ping("0102030405060708")],
  ["ping answer", ping("0102030405060708", ACK)],
  ["largest stream ID", data(0xffffffff, { text: "x" })],
  ["data of exactly 1 MiB", data(1, { zeros: MAX_PAYLOAD })],
  [
    "open JSON of exactly 64 KiB",
    { stream: 1, type: "open", payload: { text: `{"op":"exec","pad":"${"a".repeat(MAX_JSON - 22)}"}` } },
  ],
].map(([name, f]) => ({ name, f }));

const BAD_FRAMES = [
  ["type 0", header(1, 0, 0, 0, 0), "protocol_error"],
  ["type 7", header(1, 7, 0, 0, 0), "protocol_error"],
  ["reserved bits set", header(1, 2, 0, 1, 0), "protocol_error"],
  ["undefined data flag 0x04", header(1, 2, 0x04, 0, 0), "protocol_error"],
  ["flag on a close", header(1, 4, 0x01, 0, 0), "protocol_error"],
  ["flag 0x02 on an open", header(1, 1, 0x02, 0, 0), "protocol_error"],
  ["frame of 1 MiB + 1", header(1, 2, 0, 0, MAX_PAYLOAD + 1), "frame_too_large"],
  ["largest length", header(1, 2, 0, 0, 0xffffffff), "frame_too_large"],
  ["open JSON of 64 KiB + 1", header(1, 1, 0, 0, MAX_JSON + 1), "frame_too_large"],
  ["reset JSON of 64 KiB + 1", header(1, 5, 0, 0, MAX_JSON + 1), "frame_too_large"],
  ["data on stream 0", header(0, 2, 0, 0, 0), "protocol_error"],
  ["window on stream 0", { ...win(0, 1) }, "protocol_error"],
  ["close on stream 0", header(0, 4, 0, 0, 0), "protocol_error"],
  ["ping on stream 1", { ...ping("0000000000000000"), stream: 1 }, "protocol_error"],
  ["window of 3 bytes", header(1, 3, 0, 0, 3), "protocol_error"],
  ["window of 0", win(1, 0), "protocol_error"],
  ["ping of 4 bytes", header(0, 6, 0, 0, 4), "protocol_error"],
].map(([name, f, error]) => ({ name, f, error }));

const INCOMPLETE = [
  ["11 bytes of a header", "010000000200000000000000".slice(0, 22)],
  [
    "header promising 6 bytes, 5 present",
    `${encode(data(1, { text: "hello\n" }))
      .toString("hex")
      .slice(0, -2)}`,
  ],
];

// Sequences: the receiver's role, then steps. "send" is a frame this side sent; "recv" a frame it received, with
// the actions it must take: [] (accept), [{reset: {stream, code}}], [{close: stream}] (answer the peer's close),
// [{pong: hex}], [{closed: code}] (the peer ended the connection) or [{error: code}] (end the connection).
const H = hello("host");
const G = hello("guest");
const ok = [];
const err = (code) => [{ error: code }];
const SEQUENCES = [
  {
    name: "exec of true, guest side",
    role: "guest",
    steps: [
      { recv: H, expect: ok },
      { recv: open(1, "exec", { cmd: ["/bin/true"] }), expect: ok },
      { send: reply(1, { session: "s-1", pid: 7, offset: 0 }) },
      { send: close(1, { exitCode: 0 }) },
      { recv: close(1), expect: ok },
      { recv: data(1, { text: "late" }), expect: ok },
    ],
  },
  {
    name: "fan-out: a shard child runs its inherited command, guest side",
    role: "guest",
    steps: [
      { recv: H, expect: ok },
      { recv: open(1, "fanout.run", { id: "f-1" }), expect: ok },
      { send: reply(1, { session: "fanout-f-1", pid: 41, offset: 0, shard: 3, shards: 8 }) },
      { send: data(1, { text: "Tests 412 passed\n" }) },
      { send: close(1, { exitCode: 0 }) },
      { recv: close(1), expect: ok },
    ],
  },
  {
    name: "fan-out: a shard's output and result reach the parent, guest side",
    role: "guest",
    steps: [
      { recv: H, expect: ok },
      { recv: open(1, "fanout.reply", { id: "f-1", concurrent: 8 }), expect: ok },
      { send: close(1, {}) },
      { recv: open(3, "fanout.shard", { id: "f-1", shard: 2 }), expect: ok },
      { recv: data(3, { text: "Tests 397 passed\n" }), expect: ok },
      { send: win(3, 17) },
      { recv: close(3, { exitCode: 0, durationUs: 30512000 }), expect: [{ close: 3 }] },
      { send: close(3, {}) },
    ],
  },
  {
    name: "fan-out: the host refuses, host side",
    role: "host",
    steps: [
      { send: H },
      { recv: G, expect: ok },
      {
        send: open(1, "fanout.reply", {
          id: "f-1",
          error: { code: "fanout_refused", message: "a shared host" },
        }),
      },
      { recv: close(1, {}), expect: [{ close: 1 }] },
    ],
  },
  {
    name: "exec with standard error, host side",
    role: "host",
    steps: [
      { send: H },
      { recv: G, expect: ok },
      { send: open(1, "exec", { cmd: "echo hi; echo oops >&2" }) },
      { recv: reply(1, { session: "s-1", pid: 9, offset: 0 }), expect: ok },
      { recv: data(1, { text: "hi\n" }), expect: ok },
      { recv: data(1, { text: "oops\n" }, STDERR), expect: ok },
      { recv: close(1, { exitCode: 0 }), expect: [{ close: 1 }] },
    ],
  },
  {
    name: "unary operation: close without a reply",
    role: "host",
    steps: [
      { recv: G, expect: ok },
      { send: open(3, "fs.stat", { path: "/etc/hostname" }) },
      {
        recv: close(3, { name: "hostname", path: "/etc/hostname", type: "file", size: 9 }),
        expect: [{ close: 3 }],
      },
    ],
  },
  {
    name: "small write pipelined with its open",
    role: "guest",
    steps: [
      { recv: H, expect: ok },
      { recv: open(1, "fs.write", { path: "/tmp/a" }), expect: ok },
      { recv: data(1, { text: "abc" }, FIN), expect: ok },
      { recv: data(1, { text: "more" }), expect: err("protocol_error") },
    ],
  },
  {
    name: "the host may grant beyond the initial window",
    role: "guest",
    steps: [
      { recv: H, expect: ok },
      { recv: open(1, "fs.read", { path: "/big" }), expect: ok },
      { send: reply(1, { size: 4 << 20, mode: "0644", modifiedAt: 0 }) },
      { recv: win(1, 4 << 20), expect: ok },
      { recv: win(1, MAX_WINDOW - INITIAL_WINDOW - (4 << 20)), expect: ok },
      { recv: win(1, 1), expect: err("flow_control") },
    ],
  },
  {
    name: "data beyond the initial window",
    role: "guest",
    steps: [
      { recv: H, expect: ok },
      { recv: open(1, "fs.write", { path: "/tmp/b" }), expect: ok },
      { recv: data(1, { zeros: INITIAL_WINDOW }), expect: ok },
      { recv: data(1, { zeros: 1 }), expect: err("flow_control") },
    ],
  },
  {
    name: "a window frame lets more data in",
    role: "guest",
    steps: [
      { recv: H, expect: ok },
      { recv: open(1, "fs.write", { path: "/tmp/c" }), expect: ok },
      { recv: data(1, { zeros: INITIAL_WINDOW }), expect: ok },
      { send: win(1, 1 << 20) },
      { recv: data(1, { zeros: 1 << 20 }), expect: ok },
    ],
  },
  {
    name: "first frame is not a hello",
    role: "guest",
    steps: [{ recv: open(1, "exec", { cmd: ["/bin/true"] }), expect: err("protocol_error") }],
  },
  {
    name: "a hello from a later version",
    role: "guest",
    steps: [
      {
        recv: { stream: 0, type: "open", payload: { json: { mux: 2, role: "host" } } },
        expect: err("unsupported_version"),
      },
    ],
  },
  {
    name: "a second hello",
    role: "guest",
    steps: [
      { recv: H, expect: ok },
      { recv: H, expect: err("protocol_error") },
    ],
  },
  {
    name: "operations pipelined behind the hello",
    role: "guest",
    steps: [
      { recv: H, expect: ok },
      { recv: open(1, "sys.clone", { unixNano: 1, hostname: "sb-1" }), expect: ok },
      { recv: open(3, "exec", { cmd: ["/bin/true"] }), expect: ok },
    ],
  },
  {
    name: "an open with the guest's parity sent by the host",
    role: "guest",
    steps: [
      { recv: H, expect: ok },
      { recv: open(2, "exec"), expect: err("protocol_error") },
    ],
  },
  {
    name: "stream IDs must grow",
    role: "guest",
    steps: [
      { recv: H, expect: ok },
      { recv: open(5, "sys.info"), expect: ok },
      { recv: open(3, "sys.info"), expect: err("protocol_error") },
    ],
  },
  {
    name: "a reused stream ID",
    role: "guest",
    steps: [
      { recv: H, expect: ok },
      { recv: open(1, "sys.info"), expect: ok },
      { send: close(1, { agent: "odr-guest/0" }) },
      { recv: close(1), expect: ok },
      { recv: open(1, "sys.info"), expect: err("protocol_error") },
    ],
  },
  {
    name: "IDs may skip",
    role: "guest",
    steps: [
      { recv: H, expect: ok },
      { recv: open(101, "sys.info"), expect: ok },
    ],
  },
  {
    name: "data for a stream never opened",
    role: "guest",
    steps: [
      { recv: H, expect: ok },
      { recv: data(7, { text: "x" }), expect: err("protocol_error") },
    ],
  },
  {
    name: "unknown operation",
    role: "guest",
    steps: [
      { recv: H, expect: ok },
      { recv: open(1, "fs.teleport"), expect: [{ reset: { stream: 1, code: "unknown_op" } }] },
      { recv: data(1, { text: "discarded" }), expect: ok },
      { recv: open(3, "sys.info"), expect: ok },
    ],
  },
  {
    name: "open payload that is not an object",
    role: "guest",
    steps: [
      { recv: H, expect: ok },
      {
        recv: { stream: 1, type: "open", payload: { text: "[1,2]" } },
        expect: [{ reset: { stream: 1, code: "bad_request" } }],
      },
      {
        recv: { stream: 3, type: "open", payload: { text: "{not json" } },
        expect: [{ reset: { stream: 3, code: "bad_request" } }],
      },
      {
        recv: { stream: 5, type: "open", payload: { json: { args: {} } } },
        expect: [{ reset: { stream: 5, code: "bad_request" } }],
      },
    ],
  },
  {
    name: "JSON nested deeper than 32",
    role: "guest",
    steps: [
      { recv: H, expect: ok },
      {
        recv: {
          stream: 1,
          type: "open",
          payload: { text: `{"op":"exec","args":${'{"a":'.repeat(32)}1${"}".repeat(32)}}` },
        },
        expect: [{ reset: { stream: 1, code: "bad_request" } }],
      },
      {
        recv: {
          stream: 3,
          type: "open",
          payload: { text: `{"op":"exec","args":${'{"a":'.repeat(31)}1${"}".repeat(31)}}` },
        },
        expect: ok,
      },
    ],
  },
  {
    name: "the guest opens a stream in v1",
    role: "host",
    steps: [
      { recv: G, expect: ok },
      { recv: open(2, "port.forward"), expect: [{ reset: { stream: 2, code: "unknown_op" } }] },
    ],
  },
  {
    name: "standard error from the host",
    role: "guest",
    steps: [
      { recv: H, expect: ok },
      { recv: open(1, "exec", { cmd: ["cat"], stdin: true }), expect: ok },
      { recv: data(1, { text: "x" }, STDERR), expect: err("protocol_error") },
    ],
  },
  {
    name: "data from the responder before its reply",
    role: "host",
    steps: [
      { recv: G, expect: ok },
      { send: open(1, "fs.read", { path: "/a" }) },
      { recv: data(1, { text: "x" }), expect: err("protocol_error") },
    ],
  },
  {
    name: "a second reply",
    role: "host",
    steps: [
      { recv: G, expect: ok },
      { send: open(1, "fs.read", { path: "/a" }) },
      { recv: reply(1, { size: 1 }), expect: ok },
      { recv: reply(1, { size: 1 }), expect: err("protocol_error") },
    ],
  },
  {
    name: "a reply on a stream the peer opened",
    role: "guest",
    steps: [
      { recv: H, expect: ok },
      { recv: open(1, "sys.info"), expect: ok },
      { recv: reply(1), expect: err("protocol_error") },
    ],
  },
  {
    name: "a reset frees the stream and late frames are dropped",
    role: "guest",
    steps: [
      { recv: H, expect: ok },
      { recv: open(1, "exec", { cmd: ["sleep", "100"] }), expect: ok },
      { recv: reset(1, "cancelled"), expect: ok },
      { recv: data(1, { text: "late" }), expect: ok },
      { recv: win(1, 10), expect: ok },
      { recv: close(1), expect: ok },
    ],
  },
  {
    name: "the host detaches by closing first",
    role: "guest",
    steps: [
      { recv: H, expect: ok },
      { recv: open(1, "exec", { cmd: ["sleep", "100"], session: "dev" }), expect: ok },
      { send: reply(1, { session: "dev", pid: 11, offset: 0 }) },
      { recv: close(1), expect: [{ close: 1 }] },
      { recv: data(1, { text: "after close" }), expect: err("protocol_error") },
    ],
  },
  {
    name: "a second close",
    role: "host",
    steps: [
      { recv: G, expect: ok },
      { send: open(1, "sys.sync") },
      { recv: close(1, {}), expect: [{ close: 1 }] },
      { recv: close(1, {}), expect: err("protocol_error") },
    ],
  },
  {
    name: "a close that is not JSON",
    role: "host",
    steps: [
      { recv: G, expect: ok },
      { send: open(1, "sys.sync") },
      { recv: { stream: 1, type: "close", payload: { text: "done" } }, expect: err("protocol_error") },
    ],
  },
  {
    name: "a reset without a code",
    role: "host",
    steps: [
      { recv: G, expect: ok },
      { send: open(1, "sys.sync") },
      {
        recv: { stream: 1, type: "reset", payload: { json: { message: "no" } } },
        expect: err("protocol_error"),
      },
    ],
  },
  {
    name: "ping is answered, an answer is not",
    role: "guest",
    steps: [
      { recv: H, expect: ok },
      { recv: ping("a1a2a3a4a5a6a7a8"), expect: [{ pong: "a1a2a3a4a5a6a7a8" }] },
      { recv: ping("a1a2a3a4a5a6a7a8", ACK), expect: ok },
    ],
  },
  {
    name: "the peer ends the connection",
    role: "host",
    steps: [
      { recv: G, expect: ok },
      { recv: reset(0, "shutdown", "powering off"), expect: [{ closed: "shutdown" }] },
    ],
  },
  {
    name: "64 MiB outstanding per connection, then one byte more",
    role: "guest",
    steps: [
      { recv: H, expect: ok },
      { repeat: 257, recv: open(1, "fs.write", { path: "/tmp/f" }), expect: ok },
      { repeat: 256, recv: data(1, { zeros: INITIAL_WINDOW }), expect: ok },
      { recv: data(513, { zeros: 1 }), expect: err("flow_control") },
    ],
  },
  {
    name: "credit returned on one stream makes room on another",
    role: "guest",
    steps: [
      { recv: H, expect: ok },
      { repeat: 257, recv: open(1, "fs.write", { path: "/tmp/f" }), expect: ok },
      { repeat: 256, recv: data(1, { zeros: INITIAL_WINDOW }), expect: ok },
      { send: win(1, INITIAL_WINDOW) },
      { recv: data(513, { zeros: INITIAL_WINDOW }), expect: ok },
    ],
  },
  {
    name: "4,096 open streams, then one more",
    role: "guest",
    steps: [
      { recv: H, expect: ok },
      { repeat: MAX_STREAMS, recv: open(1, "exec", { cmd: ["/bin/cat"], stdin: true }), expect: ok },
      {
        recv: open(2 * MAX_STREAMS + 1, "sys.info"),
        expect: [{ reset: { stream: 2 * MAX_STREAMS + 1, code: "too_many_streams" } }],
      },
      { recv: reset(1, "cancelled"), expect: ok },
      { recv: open(2 * MAX_STREAMS + 3, "sys.info"), expect: ok },
    ],
  },
];

/**
 * Bytes as they appear in the JSON files: a hex string, or for long runs of one byte value
 * {"hex": head, "fill": byte, "count": n, "tail": hex} meaning head, then the byte n times, then tail.
 */
export function toRep(buf) {
  let best = { at: 0, len: 0 };
  for (let i = 0; i < buf.length; ) {
    let j = i;
    while (j < buf.length && buf[j] === buf[i]) j++;
    if (j - i > best.len) best = { at: i, len: j - i };
    i = j;
  }
  if (best.len < 256) return buf.toString("hex");
  return {
    hex: buf.subarray(0, best.at).toString("hex"),
    fill: buf.subarray(best.at, best.at + 1).toString("hex"),
    count: best.len,
    tail: buf.subarray(best.at + best.len).toString("hex"),
  };
}

export function fromRep(v) {
  if (typeof v === "string") return Buffer.from(v, "hex");
  return Buffer.concat([
    Buffer.from(v.hex, "hex"),
    Buffer.alloc(v.count, Number.parseInt(v.fill, 16)),
    Buffer.from(v.tail, "hex"),
  ]);
}

export function build() {
  const frames = {
    version: 1,
    note: "Generated by check.mjs. Each valid entry decodes to `frame`; each invalid one must fail with `error` as soon as its header is read; each incomplete one needs more bytes.",
    valid: FRAMES.map(({ name, f }) => ({
      name,
      bytes: toRep(encode(f)),
      frame: {
        stream: f.stream,
        type: f.type,
        flags: f.flags ?? 0,
        payloadLength: payloadBytes(f.payload).length,
      },
    })),
    invalid: BAD_FRAMES.map(({ name, f, error }) => ({
      name,
      bytes: toRep(encode(f).subarray(0, HEADER + Math.min(payloadBytes(f.payload).length, 16))),
      error,
    })),
    incomplete: INCOMPLETE.map(([name, hex]) => ({ name, bytes: hex })),
  };
  const sessions = {
    version: 1,
    note: "Generated by check.mjs. Feed each step to one side's framing layer in order; `send` frames are that side's own. A `repeat` step is sent `repeat` times with the stream ID advancing by 2.",
    sequences: SEQUENCES.map((q) => ({
      name: q.name,
      role: q.role,
      steps: q.steps.map((s) => {
        const f = s.send ?? s.recv;
        const step = { [s.send ? "send" : "recv"]: toRep(encode(f)) };
        if (s.repeat) step.repeat = s.repeat;
        if (s.recv) step.expect = s.expect;
        return step;
      }),
    })),
  };
  return { frames, sessions };
}

function strip(o) {
  return JSON.parse(JSON.stringify(o));
}

export function verify({ frames, sessions }) {
  const problems = [];
  for (const v of frames.valid) {
    const raw = fromRep(v.bytes);
    const r = parse(raw);
    if (!r || r.size !== raw.length) problems.push(`valid "${v.name}": did not parse whole`);
    else if (
      r.frame.stream !== v.frame.stream ||
      r.frame.type !== v.frame.type ||
      r.frame.flags !== v.frame.flags
    )
      problems.push(`valid "${v.name}": header mismatch`);
    else if (r.frame.payload.length !== v.frame.payloadLength)
      problems.push(`valid "${v.name}": payload length`);
    else if (!encode({ ...r.frame, payload: { hex: r.frame.payload.toString("hex") } }).equals(raw))
      problems.push(`valid "${v.name}": does not re-encode to the same bytes`);
  }
  for (const v of frames.invalid) {
    let code = "accepted";
    try {
      parse(fromRep(v.bytes));
    } catch (e) {
      code = e.code;
    }
    if (code !== v.error) problems.push(`invalid "${v.name}": got ${code}, want ${v.error}`);
  }
  for (const v of frames.incomplete) {
    if (parse(fromRep(v.bytes)) !== null) problems.push(`incomplete "${v.name}": parsed`);
  }
  for (const q of sessions.sequences) {
    const rx = new Receiver(q.role);
    let i = 0;
    for (const step of q.steps) {
      for (let k = 0; k < (step.repeat ?? 1); k++, i++) {
        const raw = fromRep(step.send ?? step.recv);
        if (step.repeat) raw.writeUInt32LE(raw.readUInt32LE(0) + 2 * k, 0);
        let parsed;
        let got;
        try {
          parsed = parse(raw);
        } catch (e) {
          got = [{ error: e.code }];
        }
        if (step.send) {
          rx.send(parsed.frame);
          continue;
        }
        got ??= rx.receive(parsed.frame);
        if (!isDeepStrictEqual(got, step.expect)) {
          problems.push(
            `sequence "${q.name}" step ${i}: got ${JSON.stringify(got)}, want ${JSON.stringify(step.expect)}`,
          );
        }
      }
    }
  }
  return problems;
}

const here = dirname(fileURLToPath(import.meta.url));
if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const built = strip(build());
  const files = { frames: join(here, "frames.json"), sessions: join(here, "sessions.json") };
  if (process.argv.includes("--write")) {
    for (const [k, path] of Object.entries(files))
      writeFileSync(path, `${JSON.stringify(built[k], null, 2)}\n`);
  }
  const onDisk = {};
  const problems = [];
  for (const [k, path] of Object.entries(files)) {
    onDisk[k] = JSON.parse(readFileSync(path, "utf8"));
    if (!isDeepStrictEqual(onDisk[k], built[k]))
      problems.push(`${k}.json is stale: run node engine/mux/vectors/check.mjs --write`);
  }
  problems.push(...verify(onDisk));
  if (problems.length) {
    console.error(problems.join("\n"));
    process.exit(1);
  }
  const steps = onDisk.sessions.sequences.reduce(
    (n, q) => n + q.steps.reduce((m, s) => m + (s.repeat ?? 1), 0),
    0,
  );
  console.log(
    `mux vectors ok: ${onDisk.frames.valid.length} valid, ${onDisk.frames.invalid.length} invalid, ${onDisk.frames.incomplete.length} incomplete frames; ${onDisk.sessions.sequences.length} sequences, ${steps} steps`,
  );
}
