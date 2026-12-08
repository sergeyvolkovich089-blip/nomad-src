//! The supervision ledger — the ring the manager's verdicts land in
//! and `DEV_OP_EVENTS` drains as one repr(C) page (docs/servers.md §6
//! step 5, the observability half that was missing: the deaths, the
//! respawn outcomes and the stop-sequence reports used to vanish with
//! the reply words that carried them).
//!
//! The discipline is the kill path's: a push writes a fixed slot —
//! **zero allocation**, ever (the composition root's heap is a bump
//! arena; supervision must not eat it). The ring holds
//! [`DEV_EVENTS_MAX`] events — exactly the page's capacity, so a
//! caught-up poll drains the whole ring in one reply; older events
//! are dropped, and the `seq` field stays honest about the hole (the
//! next event's number keeps counting; a reader that sees
//! `next_seq - since > DEV_EVENTS_MAX` knows it lost the middle).

use devabi::{DevEventRecord, DEV_EVENTS_MAX};

/// The vacant-slot sentinel (a record's `seq` is never `0`).
const EMPTY: DevEventRecord = DevEventRecord {
    seq: 0,
    kind: 0,
    verdict: 0,
    device_id: 0,
    task_id: 0,
    pci_stop: 0,
    cmd_after: 0,
    q_executed: 0,
    q_skipped: 0,
    q_map_failures: 0,
    _reserved: 0,
};

/// The fixed-depth ring of supervision events.
#[derive(Debug)]
pub struct EventLog {
    slots: [DevEventRecord; DEV_EVENTS_MAX],
    /// The oldest live slot's index.
    head: usize,
    /// How many slots are live.
    len: usize,
    /// The sequence number the next push takes (`1`-based).
    next_seq: u64,
}

impl EventLog {
    /// An empty ledger — the first event takes `seq` `1`.
    pub const fn new() -> Self {
        Self { slots: [EMPTY; DEV_EVENTS_MAX], head: 0, len: 0, next_seq: 1 }
    }

    /// The sequence number the next push will take (a caller's next
    /// `since` — rides every `EVENTS` reply).
    pub const fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// How many events are live.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether the ring is empty.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Pushes one event: the ledger stamps the `seq` (the caller's
    /// record arrives with `seq = 0`), a full ring drops the oldest
    /// event (the numbers keep counting — the reader can tell).
    pub fn push(&mut self, mut rec: DevEventRecord) {
        rec.seq = self.next_seq;
        self.next_seq += 1;
        if self.len < DEV_EVENTS_MAX {
            self.slots[(self.head + self.len) % DEV_EVENTS_MAX] = rec;
            self.len += 1;
        } else {
            self.slots[self.head] = rec;
            self.head = (self.head + 1) % DEV_EVENTS_MAX;
        }
    }

    /// The live events with `seq > since`, oldest first (the whole
    /// ring when `since` is `0` and nothing was dropped — the
    /// `EVENTS` page-writing loop's iterator).
    pub fn since(&self, since: u64) -> impl Iterator<Item = &DevEventRecord> {
        let (head, len) = (self.head, self.len);
        (0..len)
            .map(move |i| &self.slots[(head + i) % DEV_EVENTS_MAX])
            .filter(move |rec| rec.seq > since)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use devabi::{DEV_EVT_DEATH, DEV_EVT_RESPAWN};

    fn rec(kind: u32) -> DevEventRecord {
        DevEventRecord { kind, ..EMPTY }
    }

    #[test]
    fn the_ring_stamps_monotonic_sequences() {
        let mut log = EventLog::new();
        assert!(log.is_empty());
        assert_eq!(log.next_seq(), 1, "the first event is number 1");
        log.push(rec(DEV_EVT_DEATH));
        log.push(rec(DEV_EVT_RESPAWN));
        assert_eq!(log.len(), 2);
        let seqs: alloc::vec::Vec<u64> = log.since(0).map(|r| r.seq).collect();
        assert_eq!(seqs, alloc::vec![1, 2], "oldest first, monotonic");
        assert_eq!(log.since(0).map(|r| r.kind).collect::<alloc::vec::Vec<_>>(),
            alloc::vec![DEV_EVT_DEATH, DEV_EVT_RESPAWN]);
    }

    #[test]
    fn the_since_filter_answers_only_the_newer() {
        let mut log = EventLog::new();
        for _ in 0..5 {
            log.push(rec(DEV_EVT_DEATH));
        }
        assert_eq!(log.since(0).count(), 5);
        assert_eq!(log.since(3).count(), 2, "seq 4 and 5");
        assert_eq!(log.since(5).count(), 0, "caught up");
        assert_eq!(log.next_seq(), 6);
        // A since beyond the frontier answers nothing, never wraps.
        assert_eq!(log.since(99).count(), 0);
    }

    #[test]
    fn a_full_ring_drops_the_oldest_and_keeps_counting() {
        let mut log = EventLog::new();
        for i in 0..(DEV_EVENTS_MAX as u64) {
            let mut r = rec(DEV_EVT_DEATH);
            r.device_id = i;
            log.push(r);
        }
        assert_eq!(log.len(), DEV_EVENTS_MAX);
        assert_eq!(log.since(0).next().unwrap().device_id, 0,
            "nothing dropped yet");
        // One more: the oldest (device 0) goes, the numbers continue.
        log.push(rec(DEV_EVT_RESPAWN));
        assert_eq!(log.len(), DEV_EVENTS_MAX);
        let oldest = log.since(0).next().unwrap();
        assert_eq!(oldest.device_id, 1, "the first was dropped");
        assert_eq!(oldest.seq, 2);
        assert_eq!(log.next_seq(), (DEV_EVENTS_MAX as u64) + 2);
        // The whole ring still answers one page.
        assert_eq!(log.since(0).count(), DEV_EVENTS_MAX);
        assert_eq!(log.since(1).count(), DEV_EVENTS_MAX, "seq 2..73 all live");
        assert_eq!(log.since(2).count(), DEV_EVENTS_MAX - 1, "seq 3..73");
    }
}
