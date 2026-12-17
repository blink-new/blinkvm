//! The state one side keeps for a connection, and every check SPEC sections 2 and 3 require of a receiver.
//!
//! `recv` takes each frame the peer sent and returns what the side must do; `sent` records the side's own frames so
//! the state follows both directions. The flow-control counters are the receiver's view; the sender's view of the
//! same windows is in `send_window` and `may_send`.

use std::collections::HashMap;

use crate::frame::{ACK, FIN, Frame, REPLY, STDERR, Type};
use crate::{Error, GUEST_OPS, json_object};

pub const MAX_STREAMS: usize = 4096;
pub const INITIAL_WINDOW: u64 = 256 << 10;
pub const MAX_WINDOW: u64 = (1 << 31) - 1;
pub const MAX_BUFFERED: u64 = 64 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Host,
    Guest,
}

/// What the receiving side must do with a frame it accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Refuse a stream the peer opened, with this code; the connection stays up.
    Reset { stream: u32, code: &'static str },
    /// The peer closed this stream first: answer with a close.
    Close(u32),
    /// Answer a ping with these 8 bytes and ACK.
    Pong([u8; 8]),
    /// The peer ended the connection with this code.
    Closed(String),
}

#[derive(Debug)]
struct Stream {
    own: bool,
    replied: bool,
    peer_fin: bool,
    peer_closed: bool,
    own_closed: bool,
    recv_window: u64,
    send_window: u64,
    received: u64,
    credited: u64,
    sent: u64,
    credit_in: u64,
}

impl Stream {
    fn new(own: bool) -> Stream {
        Stream {
            own,
            replied: false,
            peer_fin: false,
            peer_closed: false,
            own_closed: false,
            recv_window: INITIAL_WINDOW,
            send_window: INITIAL_WINDOW,
            received: 0,
            credited: 0,
            sent: 0,
            credit_in: 0,
        }
    }
}

#[derive(Debug)]
pub struct Conn {
    role: Role,
    hello_seen: bool,
    last_peer: u32,
    last_own: u32,
    streams: HashMap<u32, Stream>,
}

impl Conn {
    pub fn new(role: Role) -> Conn {
        Conn {
            role,
            hello_seen: false,
            last_peer: 0,
            last_own: 0,
            streams: HashMap::new(),
        }
    }

    pub fn role(&self) -> Role {
        self.role
    }

    pub fn open_streams(&self) -> usize {
        self.streams.len()
    }

    fn peer_opens(&self, id: u32) -> bool {
        match self.role {
            Role::Guest => id % 2 == 1,
            Role::Host => id.is_multiple_of(2) && id != 0,
        }
    }

    fn known(&self, id: u32) -> bool {
        if self.peer_opens(id) {
            id <= self.last_peer
        } else {
            id <= self.last_own
        }
    }

    /// The next ID this side may open.
    pub fn next_id(&self) -> u32 {
        let first = if self.role == Role::Host { 1 } else { 2 };
        if self.last_own == 0 {
            first
        } else {
            self.last_own + 2
        }
    }

    /// Bytes this side has received and not yet credited back, over every open stream (SPEC 3.2).
    pub fn outstanding_in(&self) -> u64 {
        self.streams
            .values()
            .map(|s| s.received.saturating_sub(s.credited))
            .sum()
    }

    /// Bytes this side has sent and the peer has not credited back, over every open stream.
    pub fn outstanding_out(&self) -> u64 {
        self.streams
            .values()
            .map(|s| s.sent.saturating_sub(s.credit_in))
            .sum()
    }

    /// How many data bytes this side may send on `stream` now: the stream's window, capped by the connection's
    /// 64 MiB of outstanding data.
    pub fn may_send(&self, stream: u32) -> u64 {
        let Some(s) = self.streams.get(&stream) else {
            return 0;
        };
        if s.own_closed || s.peer_closed {
            return 0;
        }
        let room = MAX_BUFFERED.saturating_sub(self.outstanding_out());
        s.send_window.min(room)
    }

    pub fn send_window(&self, stream: u32) -> Option<u64> {
        self.streams.get(&stream).map(|s| s.send_window)
    }

    /// Records a frame this side sent.
    pub fn sent(&mut self, f: &Frame) {
        if f.ty == Type::Open && f.stream != 0 {
            if f.flags & REPLY != 0 {
                if let Some(s) = self.streams.get_mut(&f.stream) {
                    s.replied = true;
                }
            } else {
                self.last_own = f.stream;
                self.streams.insert(f.stream, Stream::new(true));
            }
            return;
        }
        let Some(s) = self.streams.get_mut(&f.stream) else {
            return;
        };
        match f.ty {
            Type::Data => {
                s.send_window = s.send_window.saturating_sub(f.payload.len() as u64);
                s.sent += f.payload.len() as u64;
            }
            Type::Window => {
                let inc = f.window_increment() as u64;
                s.recv_window += inc;
                s.credited += inc;
            }
            Type::Close => {
                s.own_closed = true;
                if s.peer_closed {
                    self.streams.remove(&f.stream);
                }
            }
            Type::Reset => {
                self.streams.remove(&f.stream);
            }
            _ => {}
        }
    }

    /// Checks a frame the peer sent. `Ok(None)` accepts it (or discards a late frame); `Ok(Some(action))` names
    /// what this side must do; `Err` ends the connection with that error's code.
    pub fn recv(&mut self, f: &Frame) -> Result<Option<Action>, Error> {
        if !self.hello_seen {
            if f.stream != 0 || f.ty != Type::Open || f.flags != 0 {
                return Err(Error::Protocol("first frame is not a hello"));
            }
            let hello =
                json_object(f.payload).ok_or(Error::Protocol("hello is not a JSON object"))?;
            if hello.get("mux").and_then(|v| v.as_f64()) != Some(1.0) {
                return Err(Error::UnsupportedVersion);
            }
            self.hello_seen = true;
            return Ok(None);
        }
        if f.stream == 0 {
            return match f.ty {
                Type::Open => Err(Error::Protocol("second hello")),
                Type::Reset => {
                    let r =
                        json_object(f.payload).ok_or(Error::Protocol("reset without a code"))?;
                    let code = r
                        .get("code")
                        .and_then(|v| v.as_str())
                        .ok_or(Error::Protocol("reset without a code"))?;
                    Ok(Some(Action::Closed(code.to_string())))
                }
                Type::Ping if f.flags & ACK == 0 => {
                    Ok(Some(Action::Pong(f.payload.try_into().unwrap())))
                }
                _ => Ok(None),
            };
        }
        let id = f.stream;
        if f.ty == Type::Open && f.flags & REPLY == 0 {
            if !self.peer_opens(id) {
                return Err(Error::Protocol("open with the wrong parity"));
            }
            if id <= self.last_peer {
                return Err(Error::Protocol("stream ID did not grow"));
            }
            self.last_peer = id;
            if self.streams.len() >= MAX_STREAMS {
                return Ok(Some(Action::Reset {
                    stream: id,
                    code: "too_many_streams",
                }));
            }
            let Some(open) = json_object(f.payload) else {
                return Ok(Some(Action::Reset {
                    stream: id,
                    code: "bad_request",
                }));
            };
            let Some(op) = open.get("op").and_then(|v| v.as_str()) else {
                return Ok(Some(Action::Reset {
                    stream: id,
                    code: "bad_request",
                }));
            };
            if self.role == Role::Host || !GUEST_OPS.contains(&op) {
                return Ok(Some(Action::Reset {
                    stream: id,
                    code: "unknown_op",
                }));
            }
            self.streams.insert(id, Stream::new(false));
            return Ok(None);
        }
        if !self.known(id) {
            return Err(Error::Protocol("frame for a stream never opened"));
        }
        let outstanding = self.outstanding_in();
        let Some(s) = self.streams.get_mut(&id) else {
            return Ok(None); // late frame for a stream this side already freed
        };
        if s.peer_closed && f.ty != Type::Reset {
            return Err(Error::Protocol("frame after the peer's close"));
        }
        if s.own_closed && matches!(f.ty, Type::Data | Type::Window) {
            return Ok(None);
        }
        match f.ty {
            Type::Open => {
                if !s.own {
                    return Err(Error::Protocol("reply on a stream the peer opened"));
                }
                if s.replied {
                    return Err(Error::Protocol("second reply"));
                }
                json_object(f.payload).ok_or(Error::Protocol("reply is not a JSON object"))?;
                s.replied = true;
                Ok(None)
            }
            Type::Data => {
                let n = f.payload.len() as u64;
                if s.peer_fin {
                    return Err(Error::Protocol("data after FIN"));
                }
                if s.own && !s.replied {
                    return Err(Error::Protocol("data before the reply"));
                }
                if f.flags & STDERR != 0 && self.role == Role::Guest {
                    return Err(Error::Protocol("STDERR from the host"));
                }
                if n > s.recv_window {
                    return Err(Error::FlowControl("data beyond the window"));
                }
                let before = s.received.saturating_sub(s.credited);
                let after = (s.received + n).saturating_sub(s.credited);
                if outstanding - before + after > MAX_BUFFERED {
                    return Err(Error::FlowControl(
                        "more than 64 MiB outstanding on the connection",
                    ));
                }
                s.received += n;
                s.recv_window -= n;
                if f.flags & FIN != 0 {
                    s.peer_fin = true;
                }
                Ok(None)
            }
            Type::Window => {
                let inc = f.window_increment() as u64;
                if s.send_window + inc > MAX_WINDOW {
                    return Err(Error::FlowControl("window above 2^31-1"));
                }
                s.send_window += inc;
                s.credit_in += inc;
                Ok(None)
            }
            Type::Close => {
                if !f.payload.is_empty() && json_object(f.payload).is_none() {
                    return Err(Error::Protocol("close is not a JSON object"));
                }
                s.peer_closed = true;
                if s.own_closed {
                    self.streams.remove(&id);
                    return Ok(None);
                }
                Ok(Some(Action::Close(id)))
            }
            Type::Reset => {
                let r = json_object(f.payload).ok_or(Error::Protocol("reset without a code"))?;
                r.get("code")
                    .and_then(|v| v.as_str())
                    .ok_or(Error::Protocol("reset without a code"))?;
                self.streams.remove(&id);
                Ok(None)
            }
            Type::Ping => unreachable!("parse refuses ping off stream 0"),
        }
    }
}
