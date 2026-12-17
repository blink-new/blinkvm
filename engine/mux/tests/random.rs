//! A stable-toolchain fuzz pass that runs in every CI build: mutated vector bytes fed through the parser and the
//! connection state of both roles must never panic or break a limit. The coverage-guided target is in fuzz/.

use mux::conn::{Conn, MAX_BUFFERED, MAX_STREAMS, Role};
use mux::frame::{self, MAX_PAYLOAD};

#[path = "vectors.rs"]
#[allow(dead_code)]
mod vectors;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn corpus() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for file in ["frames.json", "sessions.json"] {
        let path = format!("{}/vectors/{file}", env!("CARGO_MANIFEST_DIR"));
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let mut walk = vec![&v];
        while let Some(x) = walk.pop() {
            match x {
                serde_json::Value::Object(o) => {
                    for (k, val) in o {
                        if matches!(k.as_str(), "bytes" | "send" | "recv") {
                            let b = vectors::bytes(val);
                            if b.len() < 4096 {
                                out.push(b);
                            }
                        } else {
                            walk.push(val);
                        }
                    }
                }
                serde_json::Value::Array(a) => walk.extend(a),
                _ => {}
            }
        }
    }
    out
}

/// Feeds `input` through one side and checks the invariants; returns when the connection would end.
pub fn run(role: Role, input: &[u8]) {
    let mut c = Conn::new(role);
    let mut at = 0;
    while at < input.len() {
        match frame::parse(&input[at..]) {
            Err(_) | Ok(None) => return,
            Ok(Some((f, used))) => {
                assert!(used <= input.len() - at && f.payload.len() <= MAX_PAYLOAD);
                at += used;
                if c.recv(&f).is_err() {
                    return;
                }
                assert!(c.open_streams() <= MAX_STREAMS);
                assert!(c.outstanding_in() <= MAX_BUFFERED);
            }
        }
    }
}

#[test]
fn mutated_vectors_never_panic() {
    let corpus = corpus();
    assert!(corpus.len() > 100);
    let iterations: usize = std::env::var("MUX_FUZZ_ITERATIONS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(200_000);
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let hello_host = &corpus
        .iter()
        .find(|b| b.len() > 12 && b[12..].starts_with(br#"{"mux":1,"role":"host""#))
        .unwrap()
        .clone();
    for _ in 0..iterations {
        // A hello, then a few frames from the corpus, then byte-level mutations.
        let mut input = hello_host.clone();
        for _ in 0..1 + rng.below(6) {
            input.extend_from_slice(&corpus[rng.below(corpus.len())]);
        }
        for _ in 0..rng.below(8) {
            let i = rng.below(input.len());
            match rng.below(4) {
                0 => input[i] ^= 1 << rng.below(8),
                1 => input[i] = rng.next() as u8,
                2 => input.truncate(i.max(1)),
                _ => input.insert(i, rng.next() as u8),
            }
        }
        run(Role::Guest, &input);
        run(Role::Host, &input);
    }
}
