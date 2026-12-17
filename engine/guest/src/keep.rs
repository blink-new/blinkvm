//! Exited sessions kept for a host that has not acknowledged their exit (SPEC section 5.1).
//!
//! A close with a session's exit can go out just before a reset, and the host's re-attach then needs the session's
//! ring and exit. The session is kept until the host acknowledges that close (it closes or resets the stream after
//! it), or until one host connection has been up for 20 s since the close without reading it.
//!
//! Time is counted in ticks of a 5-second timer, never by reading a clock: at a wake every guest clock jumps forward
//! by the time the VM was stored (issue 416), before or after the agent sees the connection drop. The kernel reports
//! how many periods passed since the last read: a wakeup that reports one or two periods (since the one before it, or
//! the arming of the timer, on the same connection) counts as one tick; one that reports none is no tick; one that
//! reports more than two is a jump, which restarts every count instead of firing the missed ticks. Ticks count only while a host is connected, and every
//! count restarts when a new connection comes. A session goes on its fifth counted tick, so after at least 20 s of
//! one live connection, whatever the clocks did.

use std::collections::{HashMap, VecDeque};
use std::time::Duration;

/// The timer's period.
pub const TICK: Duration = Duration::from_secs(5);
/// Ticks on one live connection after which an unacknowledged exit is forgotten.
pub const TICKS: u8 = 5;
/// At most this many exited sessions are kept for an acknowledgement; past it the oldest goes first.
pub const CAP: usize = 64;

#[derive(Default)]
pub struct Kept {
    /// Session keys, oldest close first.
    order: VecDeque<u64>,
    entries: HashMap<u64, Entry>,
    connected: bool,
}

#[derive(Default)]
struct Entry {
    /// Ticks counted on the current connection.
    ticks: u8,
    /// Closes with the exit sent on the current connection and not yet acknowledged, one per stream: a session read
    /// by several streams is kept until every one of them has acknowledged its own close.
    unacked: u32,
}

impl Kept {
    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    pub fn contains(&self, key: u64) -> bool {
        self.entries.contains_key(&key)
    }

    /// The kept sessions, oldest close first.
    pub fn oldest_first(&self) -> impl Iterator<Item = u64> + '_ {
        self.order.iter().copied()
    }

    /// A close with session `key`'s exit went out on one stream. Returns the sessions the cap pushes out, oldest
    /// first.
    pub fn closed(&mut self, key: u64) -> Vec<u64> {
        let e = self.entries.entry(key).or_insert_with(|| {
            self.order.push_back(key);
            Entry::default()
        });
        e.ticks = 0;
        e.unacked += 1;
        let mut out = Vec::new();
        while self.order.len() > CAP {
            if let Some(k) = self.order.pop_front() {
                self.entries.remove(&k);
                out.push(k);
            }
        }
        out
    }

    /// The host acknowledged one stream's close with session `key`'s exit. True when no close of it is left
    /// unacknowledged, and the session is no longer kept here.
    pub fn acked(&mut self, key: u64) -> bool {
        let Some(e) = self.entries.get_mut(&key) else {
            return true;
        };
        e.unacked = e.unacked.saturating_sub(1);
        if e.unacked > 0 {
            return false;
        }
        self.remove(key);
        true
    }

    /// The session is no longer kept here: it was forgotten another way.
    pub fn remove(&mut self, key: u64) {
        if self.entries.remove(&key).is_some() {
            self.order.retain(|&k| k != key);
        }
    }

    /// A host connected: every count starts again, and no close sent before it is waiting for an acknowledgement.
    pub fn connected(&mut self) {
        self.connected = true;
        self.entries.values_mut().for_each(|e| {
            e.ticks = 0;
            e.unacked = 0;
        });
    }

    /// The host's connection is gone: nothing counts until the next one, and no close sent on it will be
    /// acknowledged (the sessions stay kept for the next connection's re-attach).
    pub fn disconnected(&mut self) {
        self.connected = false;
        self.entries.values_mut().for_each(|e| e.unacked = 0);
    }

    /// Whether the timer should run: something is kept and a host is connected.
    pub fn ticking(&self) -> bool {
        self.connected && !self.order.is_empty()
    }

    /// One wakeup of the timer, `periods` after the one before it (the timerfd's expiration count). No period is no
    /// tick; more than two is a jump, which restarts every count. Returns the sessions whose time ran out, oldest first.
    pub fn tick(&mut self, periods: u64) -> Vec<u64> {
        if !self.connected || periods == 0 {
            return Vec::new();
        }
        if periods > 2 {
            self.entries.values_mut().for_each(|e| e.ticks = 0);
            return Vec::new();
        }
        let mut out = Vec::new();
        for k in &self.order {
            if let Some(e) = self.entries.get_mut(k) {
                e.ticks += 1;
                if e.ticks >= TICKS {
                    out.push(*k);
                }
            }
        }
        for k in &out {
            self.remove(*k);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::{CAP, Kept, TICKS};

    fn live(key: u64) -> Kept {
        let mut k = Kept::default();
        k.connected();
        assert!(k.closed(key).is_empty());
        k
    }

    #[test]
    fn a_session_goes_after_twenty_seconds_of_one_live_connection_that_never_reads_it() {
        let mut k = live(1);
        for _ in 1..TICKS {
            assert!(k.tick(1).is_empty());
        }
        assert_eq!(k.tick(1), vec![1]);
        assert!(k.is_empty() && !k.ticking());
    }

    #[test]
    fn a_clock_an_hour_ahead_while_the_host_is_away_counts_nothing() {
        let mut k = live(1);
        k.disconnected();
        assert!(!k.ticking());
        // An hour of periods: the timer is off, and a wakeup that still comes counts nothing.
        for _ in 0..720 {
            assert!(k.tick(1).is_empty());
        }
        k.connected();
        for _ in 1..TICKS {
            assert!(k.tick(1).is_empty());
        }
        assert!(k.contains(1));
        assert_eq!(k.tick(1), vec![1]);
    }

    #[test]
    fn a_jump_then_a_reset_at_once_keeps_the_session() {
        let mut k = live(1);
        // Four real ticks, then a jump of an hour, then the reset at once.
        for _ in 1..TICKS {
            assert!(k.tick(1).is_empty());
        }
        assert!(k.tick(720).is_empty());
        k.disconnected();
        k.connected();
        for _ in 1..TICKS {
            assert!(k.tick(1).is_empty());
        }
        assert!(k.contains(1));
    }

    #[test]
    fn a_jump_restarts_the_count_and_never_fires_missed_ticks() {
        let mut k = live(1);
        for _ in 1..TICKS {
            assert!(k.tick(1).is_empty());
        }
        // A wake from disk after 30 s stored: six periods are due at once. They restart the count.
        assert!(k.tick(6).is_empty());
        for _ in 1..TICKS {
            assert!(k.tick(1).is_empty());
        }
        assert!(k.contains(1));
        // Two periods in one wakeup (a slow loop) still count as one tick.
        assert_eq!(k.tick(2), vec![1]);
    }

    #[test]
    fn a_wake_from_disk_jumping_before_and_after_the_reset_keeps_the_session() {
        let mut k = live(1);
        for _ in 1..TICKS {
            assert!(k.tick(1).is_empty());
        }
        // The clock jumps 30 s before the agent sees the connection drop, then again after the new one comes.
        assert!(k.tick(6).is_empty());
        k.disconnected();
        assert!(k.tick(6).is_empty());
        k.connected();
        assert!(k.tick(6).is_empty());
        for _ in 1..TICKS {
            assert!(k.tick(1).is_empty());
        }
        assert!(k.contains(1));
    }

    #[test]
    fn a_warm_pause_jumps_the_clock_with_the_connection_still_up_and_keeps_the_session() {
        let mut k = live(1);
        for _ in 1..TICKS {
            assert!(k.tick(1).is_empty());
        }
        // A pause in memory: no reset, the connection still looks up, and 60 s of periods are due at the resume.
        assert!(k.tick(12).is_empty());
        assert!(k.contains(1));
        for _ in 1..TICKS {
            assert!(k.tick(1).is_empty());
        }
        assert!(k.contains(1));
        assert_eq!(k.tick(1), vec![1]);
    }

    #[test]
    fn an_acknowledged_exit_is_no_longer_kept() {
        let mut k = live(1);
        assert!(k.acked(1));
        assert!(k.is_empty());
        for _ in 0..TICKS {
            assert!(k.tick(1).is_empty());
        }
    }

    #[test]
    fn a_session_read_by_two_streams_is_kept_until_both_acknowledge() {
        let mut k = live(1);
        assert!(k.closed(1).is_empty()); // the second reader's close
        assert!(!k.acked(1), "the first stream's acknowledgement let it go");
        assert!(k.contains(1));
        assert!(k.acked(1));
        assert!(!k.contains(1));
    }

    #[test]
    fn closes_on_a_lost_connection_are_never_acknowledged_but_stay_kept() {
        let mut k = live(1);
        assert!(k.closed(1).is_empty());
        k.disconnected();
        k.connected();
        assert!(k.contains(1));
        // The re-attach on the new connection sends its own close, and its acknowledgement lets the session go.
        assert!(k.closed(1).is_empty());
        assert!(k.acked(1));
    }

    #[test]
    fn a_wakeup_that_reads_no_period_is_no_tick() {
        let mut k = live(1);
        for _ in 0..100 {
            assert!(k.tick(0).is_empty());
        }
        for _ in 1..TICKS {
            assert!(k.tick(1).is_empty());
        }
        assert!(k.contains(1));
        assert_eq!(k.tick(1), vec![1]);
    }

    #[test]
    fn one_session_acknowledged_leaves_another_kept() {
        let mut k = live(1);
        assert!(k.closed(2).is_empty());
        assert!(k.acked(1));
        assert!(!k.contains(1));
        assert!(
            k.contains(2),
            "an acknowledgement of one session let another go"
        );
        for _ in 1..TICKS {
            assert!(k.tick(1).is_empty());
        }
        assert!(k.contains(2));
    }

    #[test]
    fn a_new_connection_restarts_the_count_without_a_jump() {
        let mut k = live(1);
        for _ in 1..TICKS {
            assert!(k.tick(1).is_empty());
        }
        k.disconnected();
        k.connected();
        for _ in 1..TICKS {
            assert!(k.tick(1).is_empty());
        }
        assert!(k.contains(1), "the count went on across the new connection");
        assert_eq!(k.tick(1), vec![1]);
    }

    #[test]
    fn after_a_reset_the_re_attachs_acknowledgement_lets_the_session_go() {
        // The close before the reset is never acknowledged; the re-attach's close on the new connection is. Whether the
        // agent saw the old connection end first or only the new one start, the count is back to that one close.
        for saw_the_end in [true, false] {
            let mut k = live(1);
            if saw_the_end {
                k.disconnected();
            }
            k.connected();
            assert!(k.closed(1).is_empty());
            assert!(
                k.acked(1),
                "the session waits for the lost close's acknowledgement"
            );
            assert!(!k.contains(1));
        }
    }

    #[test]
    fn the_cap_is_sixty_four() {
        let mut k = live(0);
        for key in 1..64 {
            assert!(k.closed(key).is_empty());
        }
        assert_eq!(
            k.closed(64),
            vec![0],
            "the 65th kept session did not push out the first"
        );
    }

    #[test]
    fn the_cap_pushes_out_the_oldest_first() {
        let mut k = Kept::default();
        k.connected();
        for key in 0..CAP as u64 {
            assert!(k.closed(key).is_empty());
        }
        assert_eq!(k.closed(100), vec![0]);
        assert_eq!(k.closed(101), vec![1]);
        assert!(k.contains(100) && k.contains(2) && !k.contains(0));
        // A session closed again (a resumed attach) keeps its place and restarts its count.
        assert!(k.closed(2).is_empty());
        assert_eq!(k.closed(102), vec![2]);
    }
}
