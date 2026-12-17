//! Coverage-guided fuzzing of the frame parser and the connection state, in both roles. The host parses bytes the
//! guest controls, so nothing here may panic, allocate beyond the limits, or accept a frame the spec refuses.
//!
//!   cargo +nightly fuzz run conn -- -max_total_time=60
#![no_main]

use libfuzzer_sys::fuzz_target;
use mux::conn::{Conn, MAX_BUFFERED, MAX_STREAMS, Role};
use mux::frame;

const HELLO: &[u8] =
    b"\x00\x00\x00\x00\x01\x00\x00\x00\x16\x00\x00\x00{\"mux\":1,\"role\":\"x\"}  ";

fuzz_target!(|data: &[u8]| {
    for role in [Role::Host, Role::Guest] {
        let mut c = Conn::new(role);
        let _ = c.recv(&frame::parse(HELLO).unwrap().unwrap().0);
        let mut at = 0;
        while at < data.len() {
            let Ok(Some((f, used))) = frame::parse(&data[at..]) else {
                break;
            };
            at += used;
            if c.recv(&f).is_err() {
                break;
            }
            assert!(c.open_streams() <= MAX_STREAMS);
            assert!(c.outstanding_in() <= MAX_BUFFERED);
        }
    }
});
