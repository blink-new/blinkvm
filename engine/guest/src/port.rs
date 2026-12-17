//! `port.connect` (SPEC section 4.3): one stream is one TCP connection to a port inside the guest. Bytes move both
//! ways within the stream's windows; FIN shuts down one direction; the stream closes when both have ended.
//!
//! A loopback target reaches a server on either family: `127.0.0.1` refused dials `::1`, and the reverse, as a server
//! started on `localhost` binds `::1` alone where `localhost` resolves there first (Node 17 and later).

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::os::fd::{AsRawFd, RawFd};
use std::time::{Duration, Instant};

use serde_json::{Map, Value, json};

use crate::{Agent, FdRole, IN, OUT, Op, REPLY, Type, frame};

pub struct Port {
    pub sock: TcpStream,
    /// Bytes from the host not yet written to the socket, and the streams' credit owed for them.
    pub pending: Vec<u8>,
    pub host_fin: bool,
    pub sock_eof: bool,
    /// The socket's read side is out of epoll while the stream's window is full.
    pub paused: bool,
}

impl Agent {
    pub(crate) fn port_connect(&mut self, stream: u32, args: &Map<String, Value>) {
        self.activity();
        let Some(port) = args
            .get("port")
            .and_then(Value::as_u64)
            .filter(|p| (1..=65535).contains(p))
        else {
            return self.reset(stream, "bad_request", "port is 1 to 65535");
        };
        let port = port as u16;
        let address = args.get("address").and_then(Value::as_str);
        // A loopback connect completes or fails at once, so a blocking connect never stalls the loop; the fallback
        // dial is bounded besides (FALLBACK_TIMEOUT).
        let dialed = match loopback(address) {
            Some(named_v6) => {
                // No address: the family a port answered on lately goes first. A named loopback goes first as named.
                let now = Instant::now();
                let cached = address.is_none() && self.port_families.v6_first(port, now);
                let dialed = dial_loopback(port, named_v6 || cached);
                if address.is_none() {
                    self.port_families.learn(port, dialed.as_ref().ok(), now);
                }
                dialed.map(|d| d.sock).map_err(|e| {
                    let refused = format!("nothing listens on 127.0.0.1:{port} or [::1]:{port}");
                    (e, refused)
                })
            }
            None => {
                let addr = address.unwrap_or_default();
                TcpStream::connect((addr, port))
                    .map_err(|e| (e, format!("nothing listens on {addr}:{port}")))
            }
        };
        let sock = match dialed {
            Ok(s) => s,
            Err((e, refused)) if e.raw_os_error() == Some(libc::ECONNREFUSED) => {
                return self.reset(stream, "connection_refused", &refused);
            }
            Err((e, _)) => return self.reset_io(stream, &e),
        };
        let _ = sock.set_nonblocking(true);
        let _ = sock.set_nodelay(true);
        let fd = sock.as_raw_fd();
        self.send(stream, Type::Open, REPLY, b"{}");
        self.watch(fd, IN, FdRole::Port { stream });
        if let Some(l) = self.link.as_mut() {
            l.ops.insert(
                stream,
                Op::Port(Port {
                    sock,
                    pending: Vec::new(),
                    host_fin: false,
                    sock_eof: false,
                    paused: false,
                }),
            );
        }
    }

    /// The socket is readable or writable: move bytes in both directions.
    pub(crate) fn port_event(&mut self, fd: RawFd, stream: u32, bits: u32) {
        self.activity();
        if bits & OUT != 0 {
            self.port_write(stream);
        }
        if bits & (IN | libc::EPOLLHUP as u32 | libc::EPOLLERR as u32) != 0 {
            self.port_read(fd, stream);
        }
    }

    fn port_read(&mut self, fd: RawFd, stream: u32) {
        enum Next {
            Pause,
            Eof,
            Data(usize),
            Stop,
        }
        let mut buf = std::mem::take(&mut self.scratch);
        buf.resize(64 << 10, 0);
        loop {
            let next = {
                let Some(l) = self.link.as_mut() else { break };
                let room = l.conn.may_send(stream).min(buf.len() as u64) as usize;
                let Some(Op::Port(p)) = l.ops.get_mut(&stream) else {
                    break;
                };
                if p.sock_eof {
                    break;
                }
                if room == 0 {
                    p.paused = true;
                    Next::Pause
                } else {
                    match p.sock.read(&mut buf[..room]) {
                        Ok(0) => {
                            p.sock_eof = true;
                            Next::Eof
                        }
                        Ok(n) => Next::Data(n),
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Next::Stop,
                        Err(_) => {
                            p.sock_eof = true;
                            Next::Eof
                        }
                    }
                }
            };
            match next {
                Next::Pause => {
                    self.ep.delete(fd);
                    break;
                }
                Next::Eof => {
                    self.send(stream, Type::Data, frame::FIN, b"");
                    self.port_maybe_close(stream);
                    break;
                }
                Next::Data(n) => {
                    let data = buf[..n].to_vec();
                    self.send(stream, Type::Data, 0, &data);
                }
                Next::Stop => break,
            }
        }
        self.scratch = buf;
    }

    /// Data from the host for a port stream: written to the socket, credited as the socket takes it.
    pub(crate) fn port_data(&mut self, stream: u32, flags: u8, payload: &[u8]) {
        self.activity();
        if let Some(Op::Port(p)) = self.link.as_mut().and_then(|l| l.ops.get_mut(&stream)) {
            p.pending.extend_from_slice(payload);
            p.host_fin |= flags & frame::FIN != 0;
        }
        self.port_write(stream);
    }

    fn port_write(&mut self, stream: u32) {
        let Some(Op::Port(p)) = self.link.as_mut().and_then(|l| l.ops.get_mut(&stream)) else {
            return;
        };
        let mut wrote = 0;
        while wrote < p.pending.len() {
            match p.sock.write(&p.pending[wrote..]) {
                Ok(n) if n > 0 => wrote += n,
                _ => break,
            }
        }
        p.pending.drain(..wrote);
        let fd = p.sock.as_raw_fd();
        let (pending, fin, paused) = (!p.pending.is_empty(), p.host_fin, p.paused);
        if !pending && fin {
            let _ = p.sock.shutdown(std::net::Shutdown::Write);
        }
        let events = if paused { 0 } else { IN } | if pending { OUT } else { 0 };
        self.ep.modify(fd, events);
        if wrote > 0 {
            self.credit(stream, wrote);
        }
        self.port_maybe_close(stream);
    }

    /// A window frame for a port stream: read the socket again.
    pub(crate) fn port_resume(&mut self, stream: u32) {
        let Some(Op::Port(p)) = self.link.as_mut().and_then(|l| l.ops.get_mut(&stream)) else {
            return;
        };
        if p.paused {
            p.paused = false;
            let fd = p.sock.as_raw_fd();
            let events = IN | if p.pending.is_empty() { 0 } else { OUT };
            let _ = self.ep.add(fd, events);
            self.port_read(fd, stream);
        }
    }

    fn port_maybe_close(&mut self, stream: u32) {
        let Some(Op::Port(p)) = self.link.as_ref().and_then(|l| l.ops.get(&stream)) else {
            return;
        };
        if p.sock_eof && p.host_fin && p.pending.is_empty() {
            if let Some(Op::Port(p)) = self.link.as_mut().and_then(|l| l.ops.remove(&stream)) {
                self.unwatch(p.sock.as_raw_fd());
            }
            self.close(stream, json!({}));
        }
    }
}

/// How long a port whose server answered only on `::1` is dialed there first, from the dial that found it there.
const FAMILY_TTL: Duration = Duration::from_secs(30);
/// Ports remembered at most; past it the stale ones go, then all of them.
const FAMILY_MAX: usize = 1024;
/// The most the fallback dial may hold the agent's loop, should a full accept queue drop its SYN.
const FALLBACK_TIMEOUT: Duration = Duration::from_millis(500);

/// Ports whose server answered only on `::1` lately, and when it was found there: their next `port.connect` dials `::1`
/// first, so a server bound to `::1` alone pays one refused loopback connect every `FAMILY_TTL`, not on every request.
/// Answers on `::1` dialed first never renew it, so IPv4 is tried again once it ends; an IPv4 answer forgets it.
#[derive(Default)]
pub struct Families {
    v6: HashMap<u16, Instant>,
}

impl Families {
    fn v6_first(&self, port: u16, now: Instant) -> bool {
        self.v6
            .get(&port)
            .is_some_and(|at| now.saturating_duration_since(*at) < FAMILY_TTL)
    }

    /// Records what a dial reached: `::1` after IPv4 refused keeps the port there first; IPv4, or no answer at all,
    /// forgets it; `::1` dialed first changes nothing.
    fn learn(&mut self, port: u16, dialed: Option<&Dialed>, now: Instant) {
        match dialed {
            Some(Dialed {
                v6: true,
                fell_back: true,
                ..
            }) => {}
            Some(Dialed { v6: true, .. }) => return,
            _ => {
                self.v6.remove(&port);
                return;
            }
        }
        if self.v6.len() >= FAMILY_MAX && !self.v6.contains_key(&port) {
            self.v6
                .retain(|_, at| now.saturating_duration_since(*at) < FAMILY_TTL);
            if self.v6.len() >= FAMILY_MAX {
                self.v6.clear();
            }
        }
        self.v6.insert(port, now);
    }
}

/// Whether `address` names the loopback by number, and if so whether IPv6 first: none and `127.0.0.1` are IPv4 first,
/// `::1` (bracketed or not) IPv6 first. Any other address, `localhost` included, is dialed as named.
fn loopback(address: Option<&str>) -> Option<bool> {
    match address {
        None | Some("127.0.0.1") => Some(false),
        Some("::1" | "[::1]") => Some(true),
        Some(_) => None,
    }
}

/// A loopback connection, whether it is IPv6, and whether the first family failed before it.
#[derive(Debug)]
struct Dialed {
    sock: TcpStream,
    v6: bool,
    fell_back: bool,
}

/// Connects to `port` on the loopback, `::1` first when `v6_first`, else `127.0.0.1`. The other family is dialed when
/// IPv4 refuses, or when `::1` fails at all (refused, or no IPv6 in the guest). When both fail, the first family's
/// error, so a refusal stays a refusal even where the guest has no IPv6.
fn dial_loopback(port: u16, v6_first: bool) -> io::Result<Dialed> {
    let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port);
    let (first, second) = if v6_first { (v6, v4) } else { (v4, v6) };
    match TcpStream::connect(first) {
        Ok(sock) => Ok(Dialed {
            sock,
            v6: v6_first,
            fell_back: false,
        }),
        Err(e) if v6_first || e.raw_os_error() == Some(libc::ECONNREFUSED) => {
            match TcpStream::connect_timeout(&second, FALLBACK_TIMEOUT) {
                Ok(sock) => Ok(Dialed {
                    sock,
                    v6: !v6_first,
                    fell_back: true,
                }),
                Err(_) => Err(e),
            }
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    /// A port nothing listens on, on either family.
    fn free_port() -> u16 {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        l.local_addr().unwrap().port()
    }

    fn peer_is_v6(s: &TcpStream) -> bool {
        s.peer_addr().unwrap().is_ipv6()
    }

    #[test]
    fn ipv4_server_answers_on_ipv4() {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = l.local_addr().unwrap().port();
        let d = dial_loopback(port, false).unwrap();
        assert!(!d.v6 && !d.fell_back && !peer_is_v6(&d.sock));
        // An IPv6-first dial of an IPv4-only server is refused on ::1 and lands on 127.0.0.1.
        let d = dial_loopback(port, true).unwrap();
        assert!(!d.v6 && d.fell_back && !peer_is_v6(&d.sock));
    }

    #[test]
    fn ipv6_only_server_answers_after_ipv4_refused() {
        let l = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
        let port = l.local_addr().unwrap().port();
        assert_eq!(
            TcpStream::connect((Ipv4Addr::LOCALHOST, port))
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ECONNREFUSED)
        );
        let d = dial_loopback(port, false).unwrap();
        assert!(d.v6 && d.fell_back && peer_is_v6(&d.sock));
        let d = dial_loopback(port, true).unwrap();
        assert!(d.v6 && !d.fell_back && peer_is_v6(&d.sock));
    }

    #[test]
    fn dual_stack_server_answers_on_the_first_family() {
        let l4 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = l4.local_addr().unwrap().port();
        let _l6 = TcpListener::bind((Ipv6Addr::LOCALHOST, port)).unwrap();
        assert!(!dial_loopback(port, false).unwrap().v6);
        assert!(dial_loopback(port, true).unwrap().v6);
    }

    #[test]
    fn nothing_listening_is_refused() {
        let port = free_port();
        for v6_first in [false, true] {
            let e = dial_loopback(port, v6_first).unwrap_err();
            assert_eq!(e.raw_os_error(), Some(libc::ECONNREFUSED));
        }
    }

    /// A real connection with the given family flags, for `Families::learn`.
    fn dialed(v6: bool, fell_back: bool) -> (TcpListener, Dialed) {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let sock = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        (
            l,
            Dialed {
                sock,
                v6,
                fell_back,
            },
        )
    }

    #[test]
    fn families_remember_ipv6_found_after_ipv4_refused() {
        let mut f = Families::default();
        let t0 = Instant::now();
        assert!(!f.v6_first(8081, t0));
        let (_l, found) = dialed(true, true);
        f.learn(8081, Some(&found), t0);
        assert!(f.v6_first(8081, t0 + Duration::from_secs(29)));
        assert!(!f.v6_first(8081, t0 + FAMILY_TTL));
        assert!(!f.v6_first(8082, t0));
        // Answers on ::1 dialed first never renew it, so IPv4 is tried again when it ends.
        let (_l2, hit) = dialed(true, false);
        f.learn(8081, Some(&hit), t0 + Duration::from_secs(29));
        assert!(!f.v6_first(8081, t0 + FAMILY_TTL));
        // An IPv4 answer, or none, forgets the port.
        let (_l3, v4) = dialed(false, true);
        f.learn(8081, Some(&v4), t0);
        assert!(!f.v6_first(8081, t0));
        f.learn(8081, Some(&found), t0);
        f.learn(8081, None, t0);
        assert!(!f.v6_first(8081, t0));
    }

    #[test]
    fn families_stay_bounded() {
        let mut f = Families::default();
        let t0 = Instant::now();
        let (_l, found) = dialed(true, true);
        for p in 0..FAMILY_MAX as u16 {
            f.learn(p, Some(&found), t0);
        }
        f.learn(60000, Some(&found), t0 + FAMILY_TTL);
        assert_eq!(f.v6.len(), 1);
        assert!(f.v6_first(60000, t0 + FAMILY_TTL));
    }

    #[test]
    fn loopback_names() {
        assert_eq!(loopback(None), Some(false));
        assert_eq!(loopback(Some("127.0.0.1")), Some(false));
        assert_eq!(loopback(Some("localhost")), None);
        assert_eq!(loopback(Some("::1")), Some(true));
        assert_eq!(loopback(Some("[::1]")), Some(true));
        assert_eq!(loopback(Some("10.0.0.2")), None);
    }
}
