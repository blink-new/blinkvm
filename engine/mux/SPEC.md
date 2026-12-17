# Mux v1: one vsock connection carries every command, file and port of a VM as independent streams

Status: version 1, December 7, 2026. The frame layout and limits are fixed by
[architecture section 7](../../docs/design/architecture.md#7-contracts-between-subsystems-version-1); this document
adds the payloads, the operations, error codes, sessions and re-attach. The host daemon (`host/internal/mux`, Go) and
the guest agent (`engine/guest`, Rust) both pass every vector in [`vectors/`](vectors/). A change to anything below
goes through a pull request that updates this file, the vectors and section 7 together.

Words: the **host** is the host daemon, the **guest** is the agent inside the VM. The **opener** of a stream sends its
first frame; the **responder** answers. "MUST" marks what a peer checks and refuses; everything else is behaviour.

## 1. Frames

Every frame is a 12-byte header and a payload. All integers are little-endian.

```
offset  size  field
0       4     stream    u32   0 = the connection; odd = opened by the host; even (≥ 2) = opened by the guest
4       1     type      u8    1 open, 2 data, 3 window, 4 close, 5 reset, 6 ping
5       1     flags     u8    per type, below; undefined bits MUST be 0
6       2     reserved  u16   MUST be 0
8       4     length    u32   payload bytes, MUST be ≤ 1,048,576
12      len   payload
```

| Type     | Flags                                    | Payload                                      | Streams |
| -------- | ---------------------------------------- | -------------------------------------------- | ------- |
| 1 open   | `0x01` REPLY: the responder's acceptance | JSON object, ≤ 65,536 bytes                  | any     |
| 2 data   | `0x01` FIN, `0x02` STDERR                | raw bytes, may be empty                      | not 0   |
| 3 window | none                                     | exactly 4 bytes: u32 increment, ≥ 1          | not 0   |
| 4 close  | none                                     | empty, or a JSON object ≤ 65,536 bytes       | not 0   |
| 5 reset  | none                                     | JSON object `{"code", "message"}` ≤ 65,536 B | any     |
| 6 ping   | `0x01` ACK                               | exactly 8 bytes, opaque                      | 0 only  |

- **FIN** ends the sender's direction of the stream: it sends no more data on it. A FIN frame may carry bytes.
- **STDERR** marks bytes from a process's standard error. It is valid only on `exec` and `attach` streams, sent by the
  guest.
- **JSON** is UTF-8, one object, nesting at most 32 deep. A JSON field this document does not define is ignored, so
  new optional fields need no version change.

## 2. The connection

1. **The host connects** to the guest's vsock port 10790 (the Go agent's line-JSON protocol keeps port 10789 until it
   retires). A listening vsock socket survives a snapshot, so a clone answers as soon as its vCPUs run.
2. **Each side's first frame is a hello:** an `open` on stream 0 without REPLY. Neither side waits for the other's
   hello before sending more: the host writes its hello and its first operations in one write.

   ```json
   {"mux": 1, "role": "host", "agent": "odr-hostd/0.4.0"}
   {"mux": 1, "role": "guest", "agent": "odr-guest/0.1.0", "boot": "5d0c…", "generation": 3, "sessions": 2,
    "ops": ["exec", "attach", "…"]}
   ```

   `boot` is the guest kernel's boot ID; it differs between two clones only after a reboot, so it says whether the
   host reached the same guest. `generation` counts the VM-generation changes the agent has seen (section 5.3).
   `ops` lists the operations the guest serves. A hello whose `mux` is not 1 is refused with `unsupported_version`.

3. **Stream IDs grow.** Each side numbers its streams in increasing order (host 1, 3, 5, …; guest 2, 4, 6, …) and
   never reuses an ID on that connection. IDs restart on a new connection.
4. **Stream 0** carries only the hellos, pings and a reset that ends the connection.
5. **Ping:** a peer answers a ping with a ping carrying ACK and the same 8 bytes, before any later frame it was going to
   send. Either side may ping at any time; the host uses it for liveness and round-trip time.
6. **Ending the connection:** a reset on stream 0 with a connection error code (section 7), then the socket is
   closed. Closing the socket without it is a connection loss (section 6).

## 3. Streams

### 3.1 Life of a stream

```
opener                                   responder
open {"op", "args", "session"?}   ──►
                                  ◄──    open REPLY {…}      streaming operations only (section 4)
data … (FIN)                      ◄─►    data … (FIN)
                                  ◄──    close {result}      or reset {"code", "message"}
close {}                          ──►
```

1. **Open.** The payload is `{"op": "<name>", "args": {…}}`; `args` may be left out when empty. The opener may send
   data right after its open, within the initial window, without waiting for the reply. If the open is refused, that
   data is discarded.
2. **Reply.** A streaming operation is accepted with an open carrying REPLY, sent once, before the responder's
   first data. A unary operation answers with its close alone.
3. **Close** means "I am finished with this stream and will send nothing more on it". The responder's close carries
   the operation's result. A side that receives a close sends no more data on that stream and answers with its own
   close (an empty payload is fine). A stream's state is freed once each side has sent and received a close.
4. **Reset** ends a stream at once in both directions, with an error. Nothing answers it. Either side may reset any
   open stream.
5. **Late frames.** Data, window and close frames that arrive for a stream this side has already closed or reset are
   discarded and do not count against any window. A frame for a stream ID that was never opened is a
   `protocol_error`.
6. **At most 4,096 streams are open at once** per connection, counting both sides. An open beyond that is answered
   with a reset `too_many_streams`; the connection stays up.

### 3.2 Flow control

- Each direction of each stream has its own window, starting at **262,144 bytes** when the stream opens.
- A data frame's payload length is subtracted from the sender's window; a sender MUST NOT send more than the window.
  Open, close, reset, window and ping frames are not counted.
- The receiver grants more with a window frame once it has passed bytes on (to a client, a pipe or a file), so its
  buffer for a stream never exceeds what it granted. It may grant beyond 256 KiB at any time; bulk transfers grant
  several MiB to fill the link.
- A window above 2³¹ − 1 or data beyond the window is a `flow_control` connection error.
- **At most 64 MiB is buffered per connection,** whatever the windows allow (4,096 streams at 256 KiB each would be
  1 GiB). A stream's **outstanding** bytes are the data bytes sent on it minus the window increments returned for it,
  counted as 0 when negative. The sender keeps the sum over all open streams at or below 67,108,864 bytes and waits
  for window frames when it would go above; a receiver that counts more is a `flow_control` connection error.
- A receiver grants increments only for bytes it has passed on, and grants ahead of that only from what is left of
  its own 64 MiB. Its memory for one connection is therefore at most 64 MiB, and the host's is lower still when it
  grants slowly to a slow client.

## 4. Operations

All are opened by the host. Even (guest-opened) stream IDs are reserved for later versions; in v1 the host answers
a guest open with a reset `unknown_op`. Paths are UTF-8 strings; a relative path is resolved against the agent's working directory (`cwd` in `sys.clone`, default `/`); a file name that is not valid UTF-8 is
returned as `nameBase64`/`pathBase64` instead. Times are nanoseconds since the Unix epoch. Sizes are bytes.

"Unary" means the guest answers with one close. "Streaming" means a REPLY, data, then a close.

### 4.1 Processes

An `exec` with a `user` and no `cwd` uses that account's home when the agent started in `/` and neither the
image nor `sys.clone` specified a directory. The child enters the home as that user and keeps `/` if the home
is unavailable. An explicit directory (including `/`) takes precedence.

| Op                | Kind      | Args                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     | Reply                                                                                                                                                                                   | Data                                                                                                                                                                                        | Close (result)                                                                                    |
| ----------------- | --------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| `exec`            | streaming | `cmd`: argument list, or a string run by `/bin/sh -c`; `cwd`; `env` (object, added to the sandbox's); `clearEnv`; `user` (name or number); `stdin` (`true` keeps a pipe open until FIN; default: `/dev/null`); `pty` `{cols, rows, term}`; `timeoutMs` (kills the process group); `leaderTimeoutMs` (kills the session's own process alone; its children run on, and a later `timeoutMs` then never fires); `buffer` (bytes, default 1 MiB, ≤ 16 MiB); `onFull` (`drop` or `block`); `tag`; `labels`; `session` (an ID the host chooses) | `{"session", "pid", "offset": 0}`                                                                                                                                                       | guest → host: output (STDERR flag for standard error; one channel with a pty). host → guest: input; FIN closes standard input                                                               | `{"exitCode"}` or `{"signal", "exitCode": null}`; `"timedOut": true`; `"dropped"`; `"durationUs"` |
| `attach`          | streaming | `session`; `offset` (output bytes already received); `follow` (default `true`; `false` sends what is kept and closes); `output` (default `true`; `false` attaches for input only)                                                                                                                                                                                                                                                                                                                                                        | `{"session", "pid", "offset", "dropped", "exited"}`, and `stdin` (optional: `false` when the process's input pipe is closed or was never opened; older guests and records leave it out) | as `exec`, from `offset`                                                                                                                                                                    | as `exec`                                                                                         |
| `signal`          | unary     | `session` or `pid`; `signal` (name like `"SIGINT"` or a number, default `SIGTERM`); `group` (default `true`: the whole process group)                                                                                                                                                                                                                                                                                                                                                                                                    | —                                                                                                                                                                                       | —                                                                                                                                                                                           | `{}`                                                                                              |
| `resize`          | unary     | `session`; `cols`; `rows`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                | —                                                                                                                                                                                       | —                                                                                                                                                                                           | `{}`                                                                                              |
| `session.list`    | streaming | —                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        | `{}`                                                                                                                                                                                    | NDJSON, one line per session and record: `session, pid, cmd` (≤ 4,096 bytes of JSON), `tag, labels, startedAt, exitedAt, exitCode, signal, end` (output bytes so far), `attached`, `record` | `{"count"}`                                                                                       |
| `session.release` | unary     | `session`; `kill` (default `false`: refused with `session_busy` while it runs)                                                                                                                                                                                                                                                                                                                                                                                                                                                           | —                                                                                                                                                                                       | —                                                                                                                                                                                           | `{}`                                                                                              |
| `proc.list`       | streaming | —                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        | `{}`                                                                                                                                                                                    | NDJSON, one line per process in the VM: `pid, ppid, user, cmd, rssBytes, cpuNs`, and `session` when the process belongs to one                                                              | `{"count"}`                                                                                       |

### 4.2 Files

| Op                 | Kind      | Args                                                                                                                                                                                   | Reply                            | Data                                                                                                   | Close                                                 |
| ------------------ | --------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------- | ------------------------------------------------------------------------------------------------------ | ----------------------------------------------------- |
| `fs.read`          | streaming | `path`; `offset` (default 0); `length` (default: to the end)                                                                                                                           | `{"size", "mode", "modifiedAt"}` | guest → host: the bytes, FIN on the last frame                                                         | `{"bytes"}`                                           |
| `fs.write`         | streaming | `path`; `mode` (octal string, default `"0644"`); `parents` (create missing directories); `atomic` (default `true`); `append`; `offset` (not with `atomic`); `user` (done as that user) | `{}`                             | host → guest: the bytes, FIN at the end                                                                | `{"bytes", "size"}`                                   |
| `fs.stat`          | unary     | `path`; `follow` (default `false`)                                                                                                                                                     | —                                | —                                                                                                      | an entry (below)                                      |
| `fs.list`          | streaming | `path`; `recursive`; `depth` (default 1, or unlimited with `recursive`)                                                                                                                | `{}`                             | NDJSON entries                                                                                         | `{"count"}`                                           |
| `fs.mkdir`         | unary     | `path`; `parents` (default `true`); `mode` (default `"0755"`); `user` (done as that user)                                                                                              | —                                | —                                                                                                      | `{}`                                                  |
| `fs.remove`        | unary     | `path`; `recursive`                                                                                                                                                                    | —                                | —                                                                                                      | `{}`                                                  |
| `fs.move`          | unary     | `from`; `to`; `overwrite` (default `true`)                                                                                                                                             | —                                | —                                                                                                      | `{}`                                                  |
| `fs.watch`         | streaming | `path`; `recursive`                                                                                                                                                                    | `{}`                             | NDJSON events `{"type": "create" \| "write" \| "remove" \| "rename" \| "chmod" \| "overflow", "path"}` | `{}` after the host's close                           |
| `fs.symlink`       | unary     | `target`; `link`                                                                                                                                                                       | —                                | —                                                                                                      | `{}`                                                  |
| `fs.archive.read`  | streaming | `path` (a directory)                                                                                                                                                                   | the session reply of `exec`      | guest → host: a gzipped tar of the tree, FIN at the end; standard error frames carry `tar`'s messages  | the session result of `exec`; `exitCode` 0 is success |
| `fs.archive.write` | streaming | `path` (a directory, created if missing)                                                                                                                                               | the session reply of `exec`      | host → guest: a gzipped tar, FIN at the end                                                            | the session result of `exec`; `exitCode` 0 is success |

An **entry** is `{"name", "path", "type": "file" | "dir" | "symlink" | "other", "size", "mode", "modifiedAt", "target"?}`
(`target` for symlinks).

- **An atomic write** goes to a hidden temporary file in the same directory and is renamed over `path` when FIN
  arrives. If the stream is reset or the connection is lost first, the temporary file is removed and `path` is
  untouched. A non-atomic write applies bytes as they arrive.
- **A small file is one write:** open, then a data frame with FIN, without waiting for the reply.
- **Archives run the image's `tar`** (`tar -czf - -C <path> .` out, `tar -xzf - -C <path>` in) as a session on the
  stream, so their reply and close are those of `exec`. Members that would land outside `path` are refused by `tar`
  itself (it strips a leading `/` and skips `..`).

### 4.3 Ports

| Op             | Kind      | Args                                      | Reply                                      | Data                                                                         | Close                                |
| -------------- | --------- | ----------------------------------------- | ------------------------------------------ | ---------------------------------------------------------------------------- | ------------------------------------ |
| `port.connect` | streaming | `port`; `address` (default `"127.0.0.1"`) | `{}` once the guest's TCP connection is up | raw TCP bytes both ways; FIN shuts down that direction (`shutdown(SHUT_WR)`) | `{}` when both directions have ended |

Refused with `connection_refused` when nothing listens. Port streams are not sessions: a connection loss closes the
guest's TCP socket.

### 4.4 Control

A guest advertising `exec.pause` accepts `pauseDeadlines: true` on `sys.info` before a user pause or on
`sys.reclaim` before an idle pause. On wake, `sys.info` or `sys.time` carries `pausedNs`, the nanoseconds the
owner kept the sandbox paused (zero for idle alone). The guest adds that interval once to running commands'
`timeoutMs` and `leaderTimeoutMs` deadlines, capped by elapsed guest time. An overdue timer waits up to two
seconds for the wake call. Other guest timers keep their usual clock.

| Op             | Kind      | Args                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  | Close (result)                                                                                                                         |
| -------------- | --------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| `sys.clone`    | unary     | `unixNano` (the host's clock); `hostname`; `machineId` (32 hex digits); `entropy` (base64, 32–256 bytes); `env` (replaces the sandbox's environment); `cwd` (the working directory for commands and relative paths); `mounts` `[{source, target, type, options}]`; `hooks` (default `true`); `role` (`"clone"`, the default, or `"shard"`, section 5.3); `keep` (with `shard`: the process group that asked for the fan-out); `fanout` (with `shard`: `{"id", "shard"}`, section 5.6) | `{"generation", "hooks": [{"name", "exitCode", "durationUs"}], "stopped", "thawed", "durationUs"}`                                     |
| `sys.time`     | unary     | `unixNano`                                                                                                                                                                                                                                                                                                                                                                                                                                                                            | `{}`                                                                                                                                   |
| `sys.env`      | unary     | `env`; `replace` (default `true`)                                                                                                                                                                                                                                                                                                                                                                                                                                                     | `{}`                                                                                                                                   |
| `sys.info`     | unary     | —                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     | `{"agent", "kernel", "boot", "generation", "uptimeNs", "unixNano", "sessions", "memTotal", "memAvailable", "cpus"}`                    |
| `sys.metrics`  | unary     | —                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     | `{"cpuNs", "memUsed", "memTotal", "diskUsed", "diskTotal", "load1"}`                                                                   |
| `sys.sync`     | unary     | —                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     | `{}` after every filesystem is synced                                                                                                  |
| `sys.quiesce`  | unary     | `freeze` (default `true`)                                                                                                                                                                                                                                                                                                                                                                                                                                                             | `{"durationUs"}` once every filesystem is synced and, with `freeze`, frozen (`FIFREEZE`)                                               |
| `sys.thaw`     | unary     | —                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     | `{}` once every filesystem frozen by `sys.quiesce` is thawed                                                                           |
| `sys.events`   | streaming | —                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     | `{}` after the host's close; data: NDJSON events (section 5.4)                                                                         |
| `sys.shutdown` | unary     | `reboot` (default `false`)                                                                                                                                                                                                                                                                                                                                                                                                                                                            | `{}`, then the VM powers off                                                                                                           |
| `sys.idle`     | streaming | `quietMs` (default 1000); `cpuPercent` (default 2); `floorMs` (default 30000)                                                                                                                                                                                                                                                                                                                                                                                                         | `{}` after the host's close; data: NDJSON `idle` and `active` events (section 5.5)                                                     |
| `sys.reclaim`  | unary     | `dropCaches` (`"all"`, the default, `"page"` or `"none"`); `compact` (default `true`); `reportOrder` (default 0)                                                                                                                                                                                                                                                                                                                                                                      | `{"before", "after", "freedBytes", "durationUs"}`, each of `before` and `after` being `{"memFree", "cached", "memAvailable"}` in bytes |
| `fanout.run`   | streaming | `id` (in a shard child: the fan-out request it inherited, section 5.6)                                                                                                                                                                                                                                                                                                                                                                                                                | `{"session", "pid", "offset", "shard", "shards"}`, then output and a close as `exec`                                                   |
| `fanout.shard` | host data | `id`; `shard` (1 to N); the host sends the shard's output as data, then a close with the shard's result                                                                                                                                                                                                                                                                                                                                                                               | `{}` after the host's close                                                                                                            |
| `fanout.reply` | unary     | `id`; `concurrent` (shards the host runs at once) or `error` `{"code", "message"}`                                                                                                                                                                                                                                                                                                                                                                                                    | `{}`                                                                                                                                   |

## 5. Sessions, clones and events

### 5.1 Sessions outlive the connection

- **Every `exec` makes a session**, named by the host's `session` argument or by the guest (`s-<n>`). An ID is 1–64
  bytes of `A–Z a–z 0–9 . _ -`. An `exec` whose `session` already exists is refused with `session_exists`, so a host
  that is unsure whether its open arrived can retry safely.
- **The output log.** The guest numbers a session's output bytes from 0 in the order the process wrote them, across
  both channels, and keeps the newest `buffer` bytes in a ring. Buffers grow as output arrives, so a quiet session
  costs no buffer.
- **While a stream is attached** the guest sends output as it arrives and never drops a byte the host has not been
  sent: when the window and the ring are both full it stops reading the process's pipe, and the process blocks.
- **Rings share 64 MiB per VM.** When all sessions together hold 64 MiB, a session that needs more space treats its
  ring as full.
- **While no stream is attached** a full ring drops its oldest bytes (`onFull: "drop"`, the default) or blocks the
  process (`"block"`). The close and the attach reply report `dropped`, the bytes lost to the ring.
- **What ends a stream, and what it does to the process:**

  | Event on an `exec` or `attach` stream | The process                          | The session                       |
  | ------------------------------------- | ------------------------------------ | --------------------------------- |
  | The process exits, output drained     | —                                    | guest sends close with the result |
  | The host sends close                  | keeps running: the host has detached | kept; re-attach later             |
  | The host sends reset                  | its process group gets `SIGKILL`     | kept until released               |
  | The connection is lost                | keeps running                        | kept; re-attach later             |

- **Attach.** `attach {session, offset}` sends output from `offset`, the number of output bytes the host already
  received. If those bytes have left the ring, the reply's `offset` is the oldest kept byte and `dropped` says how
  many were lost. Several streams may attach to one session at once, each from its own offset; while any of them is
  behind, the ring keeps its bytes (so the slowest reader can block the process). An attach with `output: false`
  only writes. Data the host sends on any attach stream goes to standard input, if it is still open.
- **After exit** a session keeps its result and ring until the host has received a close with its exit, or until it is
  released, or until 256 newer exited sessions push it out. The guest counts a close as received once the host closes
  or resets that stream after it; a host close carrying `{"detach": true}` detaches without acknowledging an exit, so a
  detach that crosses the guest's exit close in flight still leaves the session kept; a session several streams read
  stays until each has acknowledged its own close.
- **A record stays after the host has read the exit** of a session an `exec` started (an archive's helper leaves
  none). The session goes as above, its ring leaving the 64 MiB, and leaves a read-only record of its `session.list`
  line (tag included), its close result and its output, until 5 minutes after the host first acknowledged a close with
  its exit; a read never extends that, and from then on the session takes no new reader even while a slow one still
  holds it. Another reader (a second client of the sandbox) attaches by the session's name
  from any kept offset and gets the output on its channels, then a close with the exit (`"exited": true` in the
  reply). A record takes no input, no `resize`, and no `signal` (refused with `not_found`, "the process exited",
  because its process ID may name another process by now); a read of it is never an exit waiting for an
  acknowledgement. `session.list` lists records after the sessions, marked `"record": true`, with their output's
  length in `end` (kept when the record gives up its output), and an `exec` for a record's name is refused with
  `session_exists`. At most 64 records stay (the oldest goes first), and their output shares its own 8 MiB, apart from
  the rings: past it the oldest records give up their output first, keeping their line and exit, with the bytes
  counted in `dropped`. `session.release` drops a record at once. A read of a record holds no output of its own: it
  sends from the record as its window allows, so readers waiting for window never hold more than the 8 MiB. A record
  whose time ends, or that is pushed out, takes no new attach, and a read under way of it, or of output it gave up, is
  reset (`session_not_found`, `output_dropped`); the reader attaches again and learns what was dropped (the sandbox
  API's host does so within the same response: a `start` event with the new offset and `dropped`, then the rest and
  the exit). Its timer never counts as activity.
- **An exit the host has not acknowledged** (the connection reset first) keeps its session for the host's re-attach
  until one host connection has been up 20 s without reading it. The guest counts ticks of a 5-second timer: a wakeup
  that reports one or two periods since the one before it on the same connection is one tick, one that reports none
  is no tick, and one that reports more than two is a jump (every guest clock moves forward by the stored time at a
  wake, before or after the guest sees the reset) that restarts the count; missed periods never fire in a burst. It
  counts nothing while no host is connected and starts again at each new connection; the fifth tick forgets the
  session. At most 64 exited sessions are kept this way at once; past that the oldest goes first. When all rings
  reach 64 MiB, a kept session gives up its ring bytes first (counted in `dropped`) but keeps its exit. The names of
  sessions forgotten before the host read their exit are remembered (the newest 4,096), so an `exec` sent again for
  one, after its reply was lost, is refused with `session_exists` instead of running a second time. At most 4,096
  sessions live at once.

### 5.2 Re-attach after a reset, per operation

A clone, a fork and a resume all reset the vsock connection. A snapshot of a running VM ends the guest's end but can
leave the host's end open with nothing on it to say so, so the host drops the connection itself after every snapshot.
The host reconnects, reads the hello, and then:

| Stream that was open                                     | What the host does                                                                                                  |
| -------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| `exec`, `attach`                                         | `attach {session, offset}` with the bytes it had received                                                           |
| `fs.read`                                                | opens `fs.read` again from the byte it had reached                                                                  |
| `fs.write`                                               | atomic: writes the whole file again (the guest discarded the partial one); non-atomic: writes again from `offset` 0 |
| `fs.list`, `session.list`, `proc.list`, unary operations | runs them again; all are safe to repeat except `fs.move` and `fs.remove`, whose `not_found` on a retry means "done" |
| `fs.watch`, `sys.events`                                 | opens them again; events between the loss and the new stream are missed, and the guest sends `overflow` first       |
| `port.connect`                                           | nothing: the TCP connection is gone, as after a network failure; the client reconnects                              |

**What a reset promises.** Output (`exec`, `attach`, `fs.read`) arrives exactly once: the host re-attaches from the
bytes it counted, and drops every frame the old connection still delivers once a stream has resumed, so no byte is
repeated or counted twice; the guest keeps an exited session until the host has read its close (section 5.1), so a
process that exits during the reset still gives its last output and exit code. There are two exceptions:

- Output that leaves the session's ring while the host is away is lost (past the ring's `buffer`, 1 MiB by default,
  or given up for a running command when all rings reach 64 MiB), and the attach reply's `dropped` (the host's
  `Dropped`) counts it.
- An exited session the guest no longer keeps when the host re-attaches (pushed out of the 64 it keeps, or one host
  connection was up 20 s without reading its exit, or 256 newer exited sessions pushed it out, or its 5 minutes of
  record after the host read its exit ended) loses its last output and exit code: the re-attach is refused with
  `session_not_found`. An `exec` whose reply was lost is sent again and
  refused with `session_exists`, so the command does not run twice, and its attach then gets `session_not_found`.

Standard input arrives at least once, in order: the guest passes on every byte it
received before the loss, then the host sends again the bytes the guest had not granted back, so a process may read
that run of input a second time, right after its first copy. Exactly-once input needs an input offset in the attach
reply (a later version).

`boot` in the new hello tells the host whether this is the same guest: an unchanged `boot` and `generation` mean only
the connection was lost; a changed `generation` means the VM was cloned or restored (section 5.3).

### 5.3 Clones run their hooks before user code

- The guest kernel exposes the **VM generation ID**; it changes on every clone, fork and restore. The agent counts the
  changes it sees in `generation` and the kernel reseeds its random generator by itself.
- **The host sends `sys.clone` as the first operation after every clone, fork or resume**, in the same write as its
  hello. It sets the clock first (the host stamps `unixNano` as it sends the call, so any step before it would leave
  the clone behind by that step's time), then the host name and machine ID, adds `entropy` to the kernel's pool,
  applies `env` and `mounts`, and runs the image's hooks: the executables in `/etc/odr/after-clone.d/`, in name order,
  as root, each with `ODR_GENERATION` set, each limited to 10 s.
- **Order guarantee:** every operation other than `sys.*` that arrives after a `sys.clone` open waits until that
  `sys.clone` has closed. The host therefore pipelines `sys.clone` and the first command without a round trip.
- **What a clone inherits:** the whole machine at the moment of capture. The sandbox API documents each of these for
  forks, and hooks or the `generation` event exist to refresh them:
  - **Secrets and tokens** in process memory, in the environment and on disk (a runner's job token, cloud
    credentials, `~/.docker/config.json`, git credentials). Every child holds the same ones; a token that must be
    unique per child is fetched again after the fork.
  - **Random state held in user space** (a language runtime's or TLS library's generator seeded once). The kernel
    reseeds itself from the generation ID and `entropy`; a process does not, unless it reseeds on the `generation`
    event or a hook restarts it.
  - **Open files, temporary files, sessions and their output**, each child with its own copy; writes diverge.
  - **Connections.** Loopback connections are copied with both ends. Connections to the network are copied in the
    kernel with the same addresses and sequence numbers, so the host never lets a child's copy reach the network
    (below). Connections to the agent end at every capture (next item).
  - **Containers started through the image's own daemon** are the daemon's children, not the workload's, and keep
    running in every child.
- **A child made for fan-out** (`role: "shard"`) starts with its network closed by the host. Before any other
  operation runs, the agent: sets the clock; thaws filesystems; kills every process of the cgroups the image lists
  in `/etc/odr/shard-stop` (lines starting with `/`, below `/sys/fs/cgroup`), which the parent's agent froze for the
  snapshot, so they are killed before they run an instruction, and waits until each is empty; stops (`SIGKILL`)
  every workload process (one the agent started, or its descendant, section 5.5) outside the process group in
  `keep`, and every process the file names, with all of its descendants (a pool host's bootstrap lists the cgroup
  `/system.slice/odr-guest.service` and the names `odr-guest`, `Runner.Listener` and `Runner.Worker`: the CI runner
  and the job's steps under it, and `umount /run/odr-runner`, the runner's registration); unmounts each mount the file
  lists with `umount <path>`; answers an error if any of those processes is still alive or a listed mount remains;
  releases the sessions of
  the processes it stopped; sets the host name, machine ID and entropy; runs the hooks; and only then sends the close,
  with `stopped` (the number of processes stopped). The image's own services (started by its init: a container
  daemon, a log daemon) keep running, so a step that needs them still has them. A workload process that sets its own timer slack
  loses the mark and is not stopped unless `/etc/odr/shard-stop` names it, the same hole as in section 5.5. **The host lifts the network
  block only after that close arrives without error,** and sends the shard's `exec` only after lifting it. A reset, or
  no close within 10 s, means the host destroys the child. Connections the kept process holds were copied from the
  parent; the host's per-slot firewall drops the child's flows that existed before the fork, so only new connections
  reach the network.
- **Checkpoints.** Before the engine captures a VM the host sends `sys.quiesce`; after the capture, the source gets
  `sys.thaw` and every clone of that image gets `sys.clone`, which thaws first (`thawed: true`). **Writing a snapshot
  resets the VM's vsock transport,** so every connection to the source ends at the capture: the host thaws the source
  on a new connection, and its sessions continue and are re-attached by offset (section 5.2).
- **The CI path** is `sys.clone` with the runner's host name, then `exec` of the runner with its configuration in the
  environment; the host reads the runner's progress from the output.

### 5.4 Events

`sys.events` sends one NDJSON line per event until the host closes it:

| `type`          | Fields                            | When                                             |
| --------------- | --------------------------------- | ------------------------------------------------ |
| `session.exit`  | `session`, `exitCode` or `signal` | a session's process exited                       |
| `oom`           | `pid`, `cmd`                      | the guest kernel killed a process for memory     |
| `generation`    | `generation`                      | the VM generation ID changed                     |
| `overflow`      | `missed`                          | events were lost (a slow reader, or a reconnect) |
| `fanout`        | `id`, `n`                         | a step asked for a fan-out (section 5.6)         |
| `fanout.cancel` | `id`                              | the step that asked for it went away             |

### 5.5 Idle, the next timer and staying awake

An always-on sandbox is paused while it is idle (architecture section 4.13). The host decides; the agent reports what
only the guest knows, and costs nothing while the guest is idle.

- **`sys.idle`** sends `{"type": "idle", "since", "nextTimerUnixNano", "nextTimerIn", "shortTimers", "awake": false}` when the guest
  becomes idle and `{"type": "active", "reason"}` when that ends. `reason` is `stream`, `connection`, `cpu` or
  `awake`. The first event says the current state.
- **Idle** means, for `quietMs`: no `exec`, `attach` or `port.connect` stream carried data; no established inbound TCP
  connection to a socket listening in the guest; guest CPU time (all of `/proc/stat` except idle and iowait) under
  `cpuPercent` of the vCPUs; and no stay-awake hold.
- **What it costs.** The agent checks only when its own streams go quiet (one timer, `quietMs` after the last data) and
  when a hold changes; while the guest is idle the agent sets no timer and wakes for nothing. It reports `active` for
  what it sees itself (a stream, a hold). The host learns about CPU and inbound connections from its own counters
  (vCPU time, the slot's connection tracking) without waking the guest, so the agent does not poll for them.
- **The next timer is the workload's only, and only if it is due at least `floorMs` from now.** The workload is
  every task the agent started and their descendants, orphans included: the agent sets its own timer slack to
  50,021 ns at start (the kernel's default plus 21 ns), every process it starts inherits it, and a task whose
  `/proc/<pid>/timerslack_ns` holds that value is the workload's. The image's own services (an init system, container
  daemons, anything the agent did not start) are never counted. Among the workload's tasks the agent reads, when the
  guest becomes idle: sleeps and short poll timeouts (entries of `/proc/timer_list` whose slack is the workload's
  50,021 ns), long poll, epoll and select timeouts (their timeout from the task's system-call arguments, matched to
  the entry with the slack the kernel gives that timeout), armed `timerfd`s (their time left in
  `/proc/<pid>/fdinfo`), and POSIX timers when a workload task has one. `alarm()` and interval timers are not seen,
  and neither are the timers of a workload process that sets its own timer slack (it no longer carries the mark).
  When the agent puts each session in its own cgroup, the cgroup becomes the first test and the slack the fallback.
  `nextTimerUnixNano` is the earliest such timer on the guest's wall clock and `nextTimerIn` is nanoseconds from the
  report; both are `null` when none is due at least `floorMs` away. `shortTimers` is `true` when workload timers due
  sooner than `floorMs` exist. The host pauses an idle sandbox whatever short timers exist and wakes it at
  `nextTimerUnixNano`, less its resume time. While a sandbox is paused, timers shorter than the idle period do not
  fire; a sleep or timer due later wakes it on time; work that must keep running holds a stay-awake lock.
- **Staying awake.** A process keeps the sandbox awake by holding an exclusive `flock` on a file it opened for
  writing in `/run/blink/awake/` (created by the agent, sticky and writable by everyone). It takes the lock before the
  file appears there (create it under another name and rename it in), so the agent never sees it unlocked. The agent
  watches that directory with inotify for files created, renamed in, deleted or closed after writing, and tests each
  file with a non-blocking `flock`. A hold ends when its process closes the file or exits, so a crashed process never
  keeps a sandbox awake. `blink-guest awake --for 10m` and `blink-guest awake -- <command>` hold
  one for a time or for the life of a command.
- **Before a warm pause** the host sends `sys.reclaim`. The agent syncs, drops the page cache and slab caches
  (`/proc/sys/vm/drop_caches`), sets the kernel's free-page reporting order to `reportOrder` (0, the default, reports
  every free page; the kernel's own 9 reports only whole 2 MiB blocks), compacts memory, and replies with the guest's
  free memory before and after. The agent puts the kernel's order back at its next activity, so a running guest never
  reports small blocks. Giving the freed pages back is the VMM's part, through its balloon device: free-page reporting
  in VMs that are never checkpointed, or inflating the balloon by up to `freedBytes` before the pause and deflating it
  after the resume in VMs that are (section 4.2 of the architecture). Only the host sees what the VMM has given back,
  so the host reads its owned memory after the reply until it stops falling (no drop over 1 MiB for 3 s, at most
  30 s) and records that settled figure as the warm sandbox's owned memory. A worked CI image settles in 10–14 s.

### 5.6 Fan-out inside a job

A step forks its job's VM into N children and runs one shard of a command in each (architecture section 4.9):

```
blink-guest fanout -n 8 [--timeout 30m] [--collect 'reports/*.xml'] -- pnpm test --shard={i}/{n}
```

- **The command.** `{i}` (1 to N) and `{n}` are replaced in it, and it runs with `BLINK_SHARD` (1 to N),
  `BLINK_SHARDS`, `CI_NODE_INDEX` (0 to N − 1) and `CI_NODE_TOTAL` set, in the step's own environment and working
  directory at the moment of the call. `blink-guest fanout` prints how many shards run at once, then each shard's
  output as one log group (`::group::shard 3/8`) as each shard ends, and exits 0 when every shard exits 0, otherwise
  with the first failing shard's code (1 for a shard that never ran). `--collect` copies each shard's files matching
  the patterns into the step's directory under `.blink-fanout/<shard>/`.
- **1. Step to agent.** `blink-guest fanout` connects to `/run/blink/fanout.sock` in the parent and writes one JSON
  line, `{"n", "cmd", "env", "cwd", "timeoutMs", "collect"}`. The agent refuses at once (`fanout_refused`) when the
  VM is itself a shard or a fan-out is already running; otherwise it keeps the request in memory under a new `id` and
  sends the `fanout` event (section 5.4). The agent writes back JSON lines: `{"accepted": {"id", "concurrent"}}` or
  `{"error": {"code", "message"}}`, then `{"shard", "data"}` (base64) and `{"shard", "close"}` per shard, then
  `{"done": {"exitCode"}}`.
- **2. Host decides.** The job's allowance is `fanoutMax`, a deployment setting (default 16) a team may override. A
  job on a host shared by teams has 0, and a shard has none, so fan-out is one level deep. The host answers with
  `fanout.reply`: `{"id", "concurrent"}` (how many shards it runs at once: all N, or as many as it has room for, the
  rest queued) or `{"id", "error"}`. A full host means a slower run, never a refused one.
- **3. Fork.** `sys.quiesce` (which, with a fan-out pending, first freezes the cgroups `/etc/odr/shard-stop` lists,
  so the snapshot holds the job's runner frozen; only the parent's `sys.thaw` thaws them), the engine's checkpoint,
  `sys.thaw` (on a new connection unless the VMM keeps the
  parent's connection), then each child restored with its network closed and given `sys.clone` with `role: "shard"`,
  `keep: 0` and `fanout: {"id", "shard"}`. The child's agent holds the same pending request, copied with the parent's
  memory; the command, environment and directory are never sent again. `keep: 0` stops the runner and the whole step
  in the child, including its copy of `blink-guest fanout`. A child whose `id` is unknown answers `bad_request`.
- **4. Run.** Once `sys.clone` closes, the host opens the child's network, then opens `fanout.run {"id"}`. The agent
  runs the shard as session `fanout-<id>` and answers like `exec`. Nothing runs before the network opens.
- **5. Results to the parent.** For each shard the host opens `fanout.shard {"id", "shard"}` on the parent and copies
  the child's output into it as data (standard output and error together, as a log reads), then copies the files
  `--collect` names (`fs.archive.read` in the child, `fs.archive.write` in the parent), then closes the stream with the
  shard's result: `exitCode` or `signal`, and `timedOut`, `error` or `durationUs` when they apply. The agent passes
  each to the waiting command and closes the stream with `{}`. Then the host destroys the child.
- **6. Ends.** `timeoutMs` is the host's limit per shard. A child that fails to restore, or gives no `sys.clone`
  close within 10 s, ends its shard with `error`. If the step's command goes away before `done`, the agent sends
  `fanout.cancel` and the host destroys the children. Children are metered like any VM, with the team's ID and the
  parent job's ID, so the job's bill includes them.

## 6. Connection loss

- The guest learns of it from a read or write error on the socket, or from the vsock transport reset a snapshot
  restore sends. It frees every stream, closes `port.connect` sockets and `fs.watch` watches, removes the temporary
  files of unfinished atomic writes, and keeps every session (section 5.1).
- The host treats every open stream as reset by `connection_lost`, reconnects and follows section 5.2.
- The guest serves one connection at a time. A new connection replaces the old one, which is closed: this is how the
  host recovers from a connection it believes is dead.

## 7. Errors

A reset carries `{"code", "message"}` and, for errors from the guest's operating system, `"errno"`. Codes are stable;
messages are for people. A connection error is a reset on stream 0 followed by closing the socket.

| Code                  | Scope      | Meaning                                                                                                              | HTTP status in the sandbox API |
| --------------------- | ---------- | -------------------------------------------------------------------------------------------------------------------- | ------------------------------ |
| `protocol_error`      | connection | a frame broke a MUST: bad type, flags, reserved bits, ID order, stream 0 use, missing hello, bad window or ping size | 502                            |
| `frame_too_large`     | connection | `length` above 1,048,576, or a JSON payload above 65,536 bytes                                                       | 502                            |
| `flow_control`        | connection | data beyond the window, or a window above 2³¹ − 1                                                                    | 502                            |
| `unsupported_version` | connection | the hello's `mux` is not 1                                                                                           | 502                            |
| `shutdown`            | connection | the peer is going away (the VM is stopping)                                                                          | 503                            |
| `internal`            | either     | a bug or an unexpected state on the peer                                                                             | 500                            |
| `bad_request`         | stream     | missing or wrong arguments, bad JSON, JSON too deep; a `fs.read` path with a loop of links (`ELOOP`)                 | 400                            |
| `unknown_op`          | stream     | an operation the peer does not serve                                                                                 | 501                            |
| `too_many_streams`    | stream     | 4,096 streams already open                                                                                           | 429                            |
| `not_found`           | stream     | no such file, directory, process or command (`ENOENT`, `ESRCH`)                                                      | 404                            |
| `already_exists`      | stream     | the target exists (`EEXIST`)                                                                                         | 409                            |
| `permission_denied`   | stream     | `EACCES`, `EPERM`                                                                                                    | 403                            |
| `is_a_directory`      | stream     | `EISDIR`                                                                                                             | 400                            |
| `not_directory`       | stream     | `ENOTDIR`                                                                                                            | 400                            |
| `not_empty`           | stream     | `ENOTEMPTY`                                                                                                          | 409                            |
| `no_space`            | stream     | `ENOSPC`, `EDQUOT`                                                                                                   | 507                            |
| `read_only`           | stream     | `EROFS`                                                                                                              | 409                            |
| `exec_failed`         | stream     | the command could not start for a reason other than `not_found` or `permission_denied`                               | 400                            |
| `io_error`            | stream     | any other operating-system error; `errno` says which                                                                 | 500                            |
| `session_not_found`   | stream     | no such session                                                                                                      | 404                            |
| `session_exists`      | stream     | an `exec` reused a session ID                                                                                        | 409                            |
| `session_busy`        | stream     | `session.release` of a running session without `kill`                                                                | 409                            |
| `stdin_closed`        | stream     | input sent after standard input closed                                                                               | 409                            |
| `connection_refused`  | stream     | `port.connect` found nothing listening                                                                               | 502                            |
| `timeout`             | stream     | an operation's own limit passed (a hook, a mount)                                                                    | 504                            |
| `cancelled`           | stream     | the host gave up on the stream                                                                                       | 499                            |
| `fanout_refused`      | stream     | the host will not fan this job out: no allowance, a shared host, or the VM is itself a shard (section 5.6)           | 403                            |
| `connection_lost`     | local only | never sent: what each side reports for streams open when the socket failed                                           | 503                            |

## 8. How the sandbox API maps onto streams

The sandbox product's data-plane paths (`docs/design/sandbox.md` in the sandbox work) map one to one, so the host
daemon translates each HTTP or WebSocket call into one stream and the API does not change.

| Data-plane call                                                                                | Stream                                                                                                               |
| ---------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| `POST /exec` (wait for the result)                                                             | `exec`; the host collects output until the close                                                                     |
| `POST /exec?stream=1` (NDJSON events)                                                          | `exec`; each data frame becomes a `stdout` or `stderr` event; the close becomes `exit`                               |
| `POST /exec` with `background: true`                                                           | `exec`, then the host closes its side after the reply (detach)                                                       |
| `GET /processes/{pid}/output?from=n&follow=0`                                                  | `attach {session, offset, follow: false}`; `from` must become a byte offset (issue 44)                               |
| `POST /processes/{pid}/stdin`                                                                  | `attach {output: false}`, data, FIN when `close=1`, then the host closes                                             |
| `GET /processes/{pid}`                                                                         | `session.list`, the one line for that session                                                                        |
| `POST /processes/{pid}/signal`, `DELETE /processes/{pid}`                                      | `signal`                                                                                                             |
| `GET /processes`                                                                               | `proc.list`, joined with `session.list`                                                                              |
| `GET /pty` (WebSocket)                                                                         | `exec` with `pty`; binary messages are data; a resize message is a `resize` stream; reconnect is `attach` (issue 51) |
| `GET`, `HEAD /files` (with `Range`)                                                            | `fs.read` with `offset` and `length`; `HEAD` is `fs.stat`                                                            |
| `PUT /files`                                                                                   | `fs.write`                                                                                                           |
| `DELETE /files`, `GET /files/list`, `GET /files/stat`, `POST /files/mkdir`, `POST /files/move` | `fs.remove`, `fs.list`, `fs.stat`, `fs.mkdir`, `fs.move`                                                             |
| `GET /files/watch` (issue 60)                                                                  | `fs.watch`                                                                                                           |
| `GET`, `PUT /files/archive`                                                                    | `fs.archive.read`, `fs.archive.write` (gzipped tar)                                                                  |
| `POST /_link` (host only)                                                                      | `fs.symlink`                                                                                                         |
| `PUT /_restore` (host only)                                                                    | none: on microVMs pause, fork and resume restore memory and disk layers instead of a file archive                    |
| `/ports/{port}/…`, preview URLs                                                                | `port.connect`, one stream per TCP connection                                                                        |
| SSH (issue 61)                                                                                 | `port.connect` to the image's SSH server, or `exec` with `pty` when the image has none                               |
| `GET /metrics`, `GET /health`                                                                  | `sys.metrics`, `sys.info`                                                                                            |
| `PUT /_env` (host only)                                                                        | `sys.env`                                                                                                            |

The `pid` in those paths stays the API's process handle; the host keeps the `pid` → `session` map it learns from each
`exec` reply.

## 9. Limits, in one place

| Limit                                   | Value                         | On violation                        |
| --------------------------------------- | ----------------------------- | ----------------------------------- |
| Frame payload                           | ≤ 1,048,576 bytes             | `frame_too_large`, connection       |
| JSON payload (open, close, reset)       | ≤ 65,536 bytes, depth ≤ 32    | `frame_too_large` / `bad_request`   |
| Open streams per connection, both sides | ≤ 4,096                       | `too_many_streams`, stream          |
| Initial window, each direction          | 262,144 bytes                 | —                                   |
| Largest window                          | 2³¹ − 1 bytes                 | `flow_control`, connection          |
| Session ID                              | 1–64 bytes, `[A-Za-z0-9._-]`  | `bad_request`                       |
| Live sessions                           | ≤ 4,096                       | `too_many_streams` on `exec`        |
| Exited sessions kept                    | 256, oldest dropped first     | —                                   |
| Records of exits the host read          | 64, 5 min, 8 MiB of output    | oldest first                        |
| Command in a `session.list` line        | 4,096 bytes of JSON, then `…` | —                                   |
| Output ring per session                 | default 1 MiB, ≤ 16 MiB       | `bad_request`                       |
| Output rings, all sessions together     | 64 MiB per VM                 | rings behave as full                |
| Buffered per connection (outstanding)   | 64 MiB                        | `flow_control`, connection          |
| Hook run time                           | 10 s each                     | hook killed; its `exitCode` is null |

## 10. Test vectors

[`vectors/frames.json`](vectors/frames.json) holds single frames: the bytes in hex, the decoded fields, and for an
invalid frame the connection error a parser must report. [`vectors/sessions.json`](vectors/sessions.json) holds
sequences a receiver checks in order: the frames it receives, in either role, and what it must do (accept, reset one
stream with a code, or end the connection with a code). Every implementation runs both files in its tests;
[`vectors/check.mjs`](vectors/check.mjs) is a small reference parser that keeps the vectors consistent with this
document in CI.

The implementations are the Rust crate in this directory (`src/frame.rs`, `src/conn.rs`, used by the guest agent)
and the Go package in [`go/`](go/) (used by the host daemon). Both run the vectors, a coverage-guided fuzzer of the
parser and connection state in both roles (`fuzz/` and `go test -fuzz=FuzzConn`), and the Rust side also runs
200,000 mutated vector inputs in every test run. CI runs all of it, with 30 s of each fuzzer.
