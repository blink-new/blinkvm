//! Frames: a 12-byte little-endian header and a payload (SPEC section 1).

use crate::Error;

pub const HEADER: usize = 12;
pub const MAX_PAYLOAD: usize = 1 << 20;
pub const MAX_JSON: usize = 64 << 10;

pub const REPLY: u8 = 0x01;
pub const FIN: u8 = 0x01;
pub const STDERR: u8 = 0x02;
pub const ACK: u8 = 0x01;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Type {
    Open = 1,
    Data = 2,
    Window = 3,
    Close = 4,
    Reset = 5,
    Ping = 6,
}

impl Type {
    fn from_u8(v: u8) -> Option<Type> {
        Some(match v {
            1 => Type::Open,
            2 => Type::Data,
            3 => Type::Window,
            4 => Type::Close,
            5 => Type::Reset,
            6 => Type::Ping,
            _ => return None,
        })
    }
    /// Flag bits defined for this type; every other bit must be 0.
    pub fn allowed_flags(self) -> u8 {
        match self {
            Type::Open => REPLY,
            Type::Data => FIN | STDERR,
            Type::Ping => ACK,
            Type::Window | Type::Close | Type::Reset => 0,
        }
    }
    pub fn carries_json(self) -> bool {
        matches!(self, Type::Open | Type::Close | Type::Reset)
    }
    pub fn name(self) -> &'static str {
        match self {
            Type::Open => "open",
            Type::Data => "data",
            Type::Window => "window",
            Type::Close => "close",
            Type::Reset => "reset",
            Type::Ping => "ping",
        }
    }
}

/// A parsed frame borrowing its payload from the input buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame<'a> {
    pub stream: u32,
    pub ty: Type,
    pub flags: u8,
    pub payload: &'a [u8],
}

impl Frame<'_> {
    /// The increment of a window frame (parse has checked the length).
    pub fn window_increment(&self) -> u32 {
        u32::from_le_bytes(self.payload[..4].try_into().unwrap())
    }
}

/// Checks the header at the start of `buf` against every stateless rule, before any payload is read. Returns the
/// type, flags and payload length, or None when fewer than 12 bytes are present.
pub fn check_header(buf: &[u8]) -> Result<Option<(u32, Type, u8, usize)>, Error> {
    if buf.len() < HEADER {
        return Ok(None);
    }
    let stream = u32::from_le_bytes(buf[0..4].try_into().unwrap());
    let ty = Type::from_u8(buf[4]).ok_or(Error::Protocol("unknown frame type"))?;
    let flags = buf[5];
    let reserved = u16::from_le_bytes(buf[6..8].try_into().unwrap());
    let len = u32::from_le_bytes(buf[8..12].try_into().unwrap()) as usize;
    if reserved != 0 {
        return Err(Error::Protocol("reserved bits set"));
    }
    if flags & !ty.allowed_flags() != 0 {
        return Err(Error::Protocol("undefined flag bits"));
    }
    if len > MAX_PAYLOAD || (ty.carries_json() && len > MAX_JSON) {
        return Err(Error::FrameTooLarge);
    }
    if stream == 0 && matches!(ty, Type::Data | Type::Window | Type::Close) {
        return Err(Error::Protocol("data, window or close on stream 0"));
    }
    if stream != 0 && ty == Type::Ping {
        return Err(Error::Protocol("ping off stream 0"));
    }
    if ty == Type::Window && len != 4 {
        return Err(Error::Protocol("window payload is not 4 bytes"));
    }
    if ty == Type::Ping && len != 8 {
        return Err(Error::Protocol("ping payload is not 8 bytes"));
    }
    Ok(Some((stream, ty, flags, len)))
}

/// Parses one frame from the start of `buf`. Returns the frame and the bytes it used, or None when more bytes are
/// needed.
pub fn parse(buf: &[u8]) -> Result<Option<(Frame<'_>, usize)>, Error> {
    let Some((stream, ty, flags, len)) = check_header(buf)? else {
        return Ok(None);
    };
    if buf.len() < HEADER + len {
        return Ok(None);
    }
    let payload = &buf[HEADER..HEADER + len];
    if ty == Type::Window && u32::from_le_bytes(payload.try_into().unwrap()) == 0 {
        return Err(Error::Protocol("window of 0"));
    }
    Ok(Some((
        Frame {
            stream,
            ty,
            flags,
            payload,
        },
        HEADER + len,
    )))
}

/// Writes a header for a payload of `len` bytes.
pub fn header(stream: u32, ty: Type, flags: u8, len: usize) -> [u8; HEADER] {
    debug_assert!(len <= MAX_PAYLOAD);
    let mut h = [0u8; HEADER];
    h[0..4].copy_from_slice(&stream.to_le_bytes());
    h[4] = ty as u8;
    h[5] = flags;
    h[8..12].copy_from_slice(&(len as u32).to_le_bytes());
    h
}

/// Appends a whole frame to `out`.
pub fn encode(out: &mut Vec<u8>, stream: u32, ty: Type, flags: u8, payload: &[u8]) {
    out.extend_from_slice(&header(stream, ty, flags, payload.len()));
    out.extend_from_slice(payload);
}
