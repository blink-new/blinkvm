//! Mux v1: one vsock connection carrying many streams between the host daemon and the guest agent.
//!
//! The specification is `engine/mux/SPEC.md`; `engine/mux/vectors/` holds the test vectors every implementation
//! passes. This crate has the frame codec ([`frame`]) and the connection state machine ([`conn`]) that enforces
//! every rule a peer must check. It does no I/O, so the guest agent and tests drive it the same way.

pub mod conn;
pub mod frame;

pub use conn::{Action, Conn, Role};
pub use frame::{Frame, Type};

/// A connection error (SPEC section 7): the connection ends with a reset on stream 0 carrying `code()`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Protocol(&'static str),
    FrameTooLarge,
    FlowControl(&'static str),
    UnsupportedVersion,
}

impl Error {
    pub fn code(&self) -> &'static str {
        match self {
            Error::Protocol(_) => "protocol_error",
            Error::FrameTooLarge => "frame_too_large",
            Error::FlowControl(_) => "flow_control",
            Error::UnsupportedVersion => "unsupported_version",
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Protocol(m) | Error::FlowControl(m) => write!(f, "{}: {m}", self.code()),
            _ => f.write_str(self.code()),
        }
    }
}

impl std::error::Error for Error {}

/// Operations the guest serves in v1 (SPEC section 4).
pub const GUEST_OPS: &[&str] = &[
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

/// Parses a JSON object payload: valid UTF-8, one object, nesting at most 32 deep. The depth is checked on the raw
/// bytes before parsing, so a hostile payload cannot drive the parser's recursion.
pub fn json_object(bytes: &[u8]) -> Option<serde_json::Map<String, serde_json::Value>> {
    if json_depth(bytes)? > 32 {
        return None;
    }
    match serde_json::from_slice::<serde_json::Value>(bytes).ok()? {
        serde_json::Value::Object(m) => Some(m),
        _ => None,
    }
}

/// The deepest nesting of objects and arrays, or None for unbalanced brackets.
fn json_depth(bytes: &[u8]) -> Option<usize> {
    let (mut depth, mut max, mut in_str, mut esc) = (0usize, 0usize, false, false);
    for &b in bytes {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' | b'[' => {
                depth += 1;
                max = max.max(depth);
            }
            b'}' | b']' => depth = depth.checked_sub(1)?,
            _ => {}
        }
    }
    Some(max)
}
