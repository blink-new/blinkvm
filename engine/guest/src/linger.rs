//! Read-only records of exited commands, kept after the host read their exit (SPEC section 5.1).
//!
//! The host acknowledging a close with a session's exit means one reader has all of it, not every reader: another
//! client of the sandbox may still want the same output (a second worker of an adapter, a log viewer). So when a
//! session the API started goes, as it did before, once the host has read its exit and nothing holds it, it leaves a
//! record: its `session.list` line, its close result and its output. The session itself is gone: its ring no longer
//! counts toward the VM's ring budget, its name resolves to no process, so no signal or input reaches a process ID the
//! kernel may have reused, and no read of the record touches the keep queue of exits not yet read.
//!
//! A record is readable until `WINDOW` after the host first read the exit (never extended by a read). At most `CAP`
//! records stay, the oldest going first, and their output shares `BYTES`: past it the oldest records give up their
//! output first, keeping their line, exit and output length, with the bytes counted in `dropped`. A read of a record
//! holds no output of its own: it sends from the record as the stream's window allows, and is reset if the record ends
//! or gives up bytes it has not sent yet (the reader re-attaches and learns what was dropped). So the records' output
//! never takes more than `BYTES`, however many readers wait.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::session::Ring;

/// How long a record stays readable after the host first read its exit.
pub const WINDOW: Duration = Duration::from_secs(300);
/// At most this many records stay; past it the oldest goes first.
pub const CAP: usize = 64;
/// Output all records hold together; past it the oldest records give up their output first.
pub const BYTES: usize = 8 << 20;

pub struct Record {
    pub id: String,
    /// Names this record and no other, even one later kept under the same session name: a read looks it up by this.
    pub serial: u64,
    /// The session's `session.list` line, as it was when the session went.
    pub line: Value,
    /// The close result the first reader got.
    pub result: Value,
    pub ring: Ring,
    /// Output bytes no longer kept: dropped by the session's ring, or given up by this record.
    pub dropped: u64,
    pub end: Instant,
}

#[derive(Default)]
pub struct Lingering {
    /// Records, oldest first.
    order: VecDeque<Record>,
    /// Output bytes the records hold.
    bytes: usize,
    /// The last serial given out.
    serial: u64,
}

impl Lingering {
    pub fn get(&self, id: &str) -> Option<&Record> {
        self.order.iter().find(|r| r.id == id)
    }

    pub fn by_serial(&self, serial: u64) -> Option<&Record> {
        self.order.iter().find(|r| r.serial == serial)
    }

    pub fn contains(&self, id: &str) -> bool {
        self.get(id).is_some()
    }

    #[cfg(test)]
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn len(&self) -> usize {
        self.order.len()
    }

    /// The records' `session.list` lines, oldest first.
    pub fn lines(&self) -> impl Iterator<Item = &Value> + '_ {
        self.order.iter().map(|r| &r.line)
    }

    /// Keeps a record under a new serial: past `CAP` the oldest records go, and past `BYTES` the oldest records give up
    /// their output first, then the new one its oldest bytes. A record that gives up output keeps its length (`end`).
    pub fn add(&mut self, mut r: Record) {
        self.remove(&r.id);
        self.serial += 1;
        r.serial = self.serial;
        while self.order.len() >= CAP {
            if let Some(old) = self.order.pop_front() {
                self.bytes -= old.ring.kept();
            }
        }
        let need = r.ring.kept();
        for old in self.order.iter_mut() {
            if self.bytes + need <= BYTES {
                break;
            }
            let n = old.ring.kept();
            if n > 0 {
                old.dropped += n as u64;
                old.ring = Ring::empty_at(old.ring.end);
                self.bytes -= n;
            }
        }
        while self.bytes + r.ring.kept() > BYTES && r.ring.kept() > 0 {
            r.dropped += r.ring.drop_oldest() as u64;
        }
        self.bytes += r.ring.kept();
        self.order.push_back(r);
    }

    /// Drops the record of session `id`; true when there was one.
    pub fn remove(&mut self, id: &str) -> bool {
        let Some(i) = self.order.iter().position(|r| r.id == id) else {
            return false;
        };
        if let Some(r) = self.order.remove(i) {
            self.bytes -= r.ring.kept();
        }
        true
    }

    /// Drops the records whose window ended by `now`.
    pub fn expire(&mut self, now: Instant) {
        let mut freed = 0;
        self.order.retain(|r| {
            let keep = r.end > now;
            if !keep {
                freed += r.ring.kept();
            }
            keep
        });
        self.bytes -= freed;
    }

    /// When the next window ends.
    pub fn next_end(&self) -> Option<Instant> {
        self.order.iter().map(|r| r.end).min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn record(id: &str, bytes: usize, end: Instant) -> Record {
        let mut ring = Ring::default();
        if bytes > 0 {
            ring.push(false, vec![b'o'; bytes]);
        }
        Record {
            id: id.into(),
            serial: 0,
            line: json!({"session": id}),
            result: json!({"exitCode": 0}),
            ring,
            dropped: 0,
            end,
        }
    }

    #[test]
    fn windows_end_and_the_count_cap_pushes_out_the_oldest() {
        let t0 = Instant::now();
        let mut l = Lingering::default();
        l.add(record("a", 10, t0 + WINDOW));
        l.add(record("b", 10, t0 + Duration::from_secs(10)));
        assert_eq!(l.next_end(), Some(t0 + Duration::from_secs(10)));
        l.expire(t0 + Duration::from_secs(10));
        assert!(l.contains("a") && !l.contains("b"));
        assert_eq!(l.bytes(), 10);
        assert!(l.remove("a") && !l.remove("a"));
        assert_eq!((l.bytes(), l.next_end()), (0, None));

        for i in 0..=CAP {
            l.add(record(&format!("r{i}"), 1, t0 + WINDOW));
        }
        assert_eq!(l.len(), CAP);
        assert!(!l.contains("r0") && l.contains(&format!("r{CAP}")));
        assert_eq!(l.bytes(), CAP);
    }

    #[test]
    fn output_shares_its_own_budget_and_records_keep_their_exit() {
        let t0 = Instant::now();
        let mut l = Lingering::default();
        l.add(record("a", BYTES / 2, t0 + WINDOW));
        l.add(record("b", BYTES / 2, t0 + WINDOW));
        assert_eq!(l.bytes(), BYTES);
        // A third record past the budget: the oldest gives up its output, keeping its record.
        l.add(record("c", 100, t0 + WINDOW));
        let a = l.get("a").expect("the oldest record went with its output");
        assert_eq!(
            (a.ring.kept(), a.dropped, a.ring.end),
            (0, (BYTES / 2) as u64, (BYTES / 2) as u64)
        );
        assert_eq!(l.get("b").unwrap().ring.kept(), BYTES / 2);
        assert_eq!(l.bytes(), BYTES / 2 + 100);
        // One record larger than the whole budget keeps its newest bytes.
        let mut big = record("d", 0, t0 + WINDOW);
        let mut ring = Ring::default();
        for _ in 0..3 {
            ring.push(false, vec![b'x'; BYTES / 2]);
            ring.push(true, vec![b'y'; 1]);
        }
        big.ring = ring;
        l.add(big);
        assert!(l.bytes() <= BYTES);
        let d = l.get("d").unwrap();
        assert!(d.dropped > 0 && d.ring.kept() + d.dropped as usize == 3 * (BYTES / 2 + 1));
        assert_eq!(
            d.ring.end,
            3 * (BYTES / 2 + 1) as u64,
            "a record lost its output length"
        );
    }

    #[test]
    fn a_name_kept_again_gets_a_new_serial() {
        let t0 = Instant::now();
        let mut l = Lingering::default();
        l.add(record("a", 1, t0 + WINDOW));
        let first = l.get("a").unwrap().serial;
        l.remove("a");
        l.add(record("a", 1, t0 + WINDOW));
        assert!(
            l.by_serial(first).is_none(),
            "a read of the first record would read the second"
        );
        assert!(l.get("a").unwrap().serial > first);
    }
}
