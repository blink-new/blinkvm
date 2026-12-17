//! Runs engine/mux/vectors/*.json, the vectors every implementation passes.

use mux::conn::{Action, Conn, Role};
use mux::frame;
use serde_json::{Value, json};

fn load(name: &str) -> Value {
    let path = format!("{}/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Bytes in the vectors' representation: a hex string, or {hex, fill, count, tail}.
pub fn bytes(v: &Value) -> Vec<u8> {
    match v {
        Value::String(s) => hex(s),
        Value::Object(o) => {
            let mut b = hex(o["hex"].as_str().unwrap());
            let fill = hex(o["fill"].as_str().unwrap())[0];
            b.resize(b.len() + o["count"].as_u64().unwrap() as usize, fill);
            b.extend(hex(o["tail"].as_str().unwrap()));
            b
        }
        _ => panic!("bad bytes {v}"),
    }
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn frames() {
    let v = load("frames.json");
    for f in v["valid"].as_array().unwrap() {
        let raw = bytes(&f["bytes"]);
        let (fr, used) = frame::parse(&raw)
            .unwrap()
            .unwrap_or_else(|| panic!("{}: incomplete", f["name"]));
        assert_eq!(used, raw.len(), "{}", f["name"]);
        assert_eq!(
            fr.stream as u64,
            f["frame"]["stream"].as_u64().unwrap(),
            "{}",
            f["name"]
        );
        assert_eq!(
            fr.ty.name(),
            f["frame"]["type"].as_str().unwrap(),
            "{}",
            f["name"]
        );
        assert_eq!(
            fr.flags as u64,
            f["frame"]["flags"].as_u64().unwrap(),
            "{}",
            f["name"]
        );
        assert_eq!(
            fr.payload.len() as u64,
            f["frame"]["payloadLength"].as_u64().unwrap(),
            "{}",
            f["name"]
        );
        let mut again = Vec::new();
        frame::encode(&mut again, fr.stream, fr.ty, fr.flags, fr.payload);
        assert_eq!(again, raw, "{}: re-encode", f["name"]);
    }
    for f in v["invalid"].as_array().unwrap() {
        let err = frame::parse(&bytes(&f["bytes"])).expect_err(f["name"].as_str().unwrap());
        assert_eq!(err.code(), f["error"].as_str().unwrap(), "{}", f["name"]);
    }
    for f in v["incomplete"].as_array().unwrap() {
        assert!(
            frame::parse(&bytes(&f["bytes"])).unwrap().is_none(),
            "{}",
            f["name"]
        );
    }
}

fn action_json(a: Option<Action>) -> Value {
    match a {
        None => json!([]),
        Some(Action::Reset { stream, code }) => {
            json!([{"reset": {"stream": stream, "code": code}}])
        }
        Some(Action::Close(id)) => json!([{"close": id}]),
        Some(Action::Pong(p)) => json!([{"pong": to_hex(&p)}]),
        Some(Action::Closed(code)) => json!([{"closed": code}]),
    }
}

#[test]
fn sequences() {
    let v = load("sessions.json");
    let mut steps_run = 0;
    for q in v["sequences"].as_array().unwrap() {
        let name = q["name"].as_str().unwrap();
        let role = if q["role"] == "host" {
            Role::Host
        } else {
            Role::Guest
        };
        let mut c = Conn::new(role);
        for (i, step) in q["steps"].as_array().unwrap().iter().enumerate() {
            let send = step.get("send");
            let mut raw = bytes(send.unwrap_or(&step["recv"]));
            let base = u32::from_le_bytes(raw[0..4].try_into().unwrap());
            for k in 0..step.get("repeat").and_then(|r| r.as_u64()).unwrap_or(1) as u32 {
                raw[0..4].copy_from_slice(&(base + 2 * k).to_le_bytes());
                steps_run += 1;
                let got = match frame::parse(&raw) {
                    Err(e) => json!([{"error": e.code()}]),
                    Ok(p) => {
                        let (fr, _) = p.expect("vector frames are complete");
                        if send.is_some() {
                            c.sent(&fr);
                            continue;
                        }
                        match c.recv(&fr) {
                            Ok(a) => action_json(a),
                            Err(e) => json!([{"error": e.code()}]),
                        }
                    }
                };
                assert_eq!(got, step["expect"], "sequence {name:?}, step {i}, copy {k}");
            }
        }
    }
    assert!(steps_run > 5000, "ran {steps_run} steps");
}
