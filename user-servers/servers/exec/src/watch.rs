//! The watch plane (PM v6, DRIVER-MODEL.md §4.1): a class server's
//! subscription to a client's **death** and **exec**, layered on top of
//! the keeper's own delivery.
//!
//! # Why a layer and not a kernel bind
//!
//! A task has exactly one `TASK_EXIT_BIND` and one `TASK_FAULT_BIND`;
//! a second bind overwrites the first. The manager is the apps'
//! keeper — it holds the bind (the pid-badged death watch the reap
//! keys on). A class server binding the client itself would steal the
//! death from the keeper (no reap, no `waitpid`, no restart). So the
//! keeper receives the event first and fans it out here.
//!
//! # Consent and identity: the ticket
//!
//! 1. The client app asks for a **ticket** on itself (`WATCH_TICKET`):
//!    a reference to the manager's private anchor object, rights
//!    `TRANSFER` only, badged with the ticket id. It can be moved, not
//!    copied (no `MINT`), so one ticket is one watch.
//! 2. The client hands it to the class server at session open.
//! 3. The server redeems it over **its own** manager door (`WATCH`),
//!    conveying a sink — a reference to its doorbell under a badge in
//!    the [`PM_WATCH_SINK_BADGE`] namespace.
//! 4. The manager checks the ticket is a reference to ITS anchor
//!    (`CAP_SAME` — a forged channel under the same badge fails),
//!    consumes the row and answers the **attested pid**.
//!
//! Nobody can watch a pid without the pid's consent (ROADMAP §5:
//! the invisible stays invisible), and the server learns who opened
//! the session from the keeper, not from the client's word.
//!
//! # Delivery never blocks the keeper
//!
//! An event is a raw death-shaped word sent with `IPC_TRY_SEND` on the
//! sink — the server's loop routes it through its death branch
//! (`Handler::notify`, the badge = the sink's). A full sink keeps the
//! row pending and the next pass of the manager's loop retries
//! ([`Watches::flush`]); a dead sink (the server is gone) drops the
//! row. Every event is final: the row retires once it is delivered
//! (an exec ends the old image's sessions — the new image watches
//! afresh).
//!
//! # Budgets
//!
//! Fixed tables (the manager's allocation-free discipline). Tickets are
//! capped per pid so one app cannot starve the table; they retire with
//! the pid's death or exec, and ids are never reused (a stale ticket
//! reference redeems nothing).

use permabi::{PM_DEATH_KILL, PM_WATCH_SINK_BADGE, pm_watch_exec_word};

/// Outstanding (issued, not yet redeemed) tickets, system-wide.
pub const TICKETS_MAX: usize = 64;
/// Outstanding tickets per pid.
pub const TICKETS_PER_PID: usize = 4;
/// Live watches, system-wide.
pub const WATCHES_MAX: usize = 64;

/// The kill path's death word (`PM_OP_KILL`, `SIGKILL`): the kernel's
/// own `TASK_DEATH_KILL` shape, payload zero.
pub const KILL_WORD: u64 = PM_DEATH_KILL;

/// Why the plane refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WatchRefusal {
    /// The table (or the pid's ticket budget) is full.
    Full,
    /// The ticket id is unknown: never issued, already redeemed, or
    /// retired with its pid.
    BadTicket,
    /// The sink's badge is outside the sink namespace.
    BadSink,
    /// No watch with that id belongs to the caller.
    NoWatch,
}

/// The outcome of one try-send on a sink (the seam's answer).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SinkSend {
    /// Delivered: the row retires, its sink reference is released.
    Sent,
    /// The sink's ring is full: keep the row, retry on the next pass.
    Full,
    /// The sink is dead (the server is gone): drop the row.
    Dead,
}

/// Where the flush delivers: the seam's try-send and the release of a
/// retired row's sink reference.
pub trait SinkPort {
    fn send(&mut self, sink: u64, word: u64) -> SinkSend;
    fn release(&mut self, sink: u64);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Ticket {
    id: u64,
    pid: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Watch {
    id: u64,
    pid: u64,
    /// The brand that redeemed (the only one that may `UNWATCH`).
    owner: u64,
    /// The sink reference (the manager's view, a cap word).
    sink: u64,
    /// The event waiting for delivery (`None` = armed, quiet).
    pending: Option<u64>,
}

/// The watch plane's state: the ticket and watch tables.
#[derive(Debug)]
pub struct Watches {
    tickets: [Option<Ticket>; TICKETS_MAX],
    watches: [Option<Watch>; WATCHES_MAX],
    next_ticket: u64,
    next_watch: u64,
    /// How many rows hold an undelivered event (the flush fast path:
    /// zero means the loop's pass costs one compare).
    pending: usize,
}

impl Watches {
    pub const fn new() -> Self {
        Self {
            tickets: [None; TICKETS_MAX],
            watches: [None; WATCHES_MAX],
            next_ticket: 1,
            next_watch: 1,
            pending: 0,
        }
    }

    /// Issues a ticket id for `pid` (the caller checked the pid is a
    /// live app and is the caller itself).
    pub fn issue(&mut self, pid: u64) -> Result<u64, WatchRefusal> {
        let mine = self.tickets.iter().flatten().filter(|t| t.pid == pid).count();
        if mine >= TICKETS_PER_PID {
            return Err(WatchRefusal::Full);
        }
        let slot = self.tickets.iter_mut().find(|t| t.is_none()).ok_or(WatchRefusal::Full)?;
        let id = self.next_ticket;
        // Ids are never reused (a stale reference redeems nothing); the
        // badge is a full word, the counter cannot wrap in practice.
        self.next_ticket += 1;
        *slot = Some(Ticket { id, pid });
        Ok(id)
    }

    /// Undoes an issue whose reference could not be minted.
    pub fn cancel(&mut self, id: u64) {
        for t in self.tickets.iter_mut() {
            if t.is_some_and(|t| t.id == id) {
                *t = None;
            }
        }
    }

    /// Consumes ticket `id`: the issuer's pid, once.
    pub fn redeem(&mut self, id: u64) -> Result<u64, WatchRefusal> {
        for t in self.tickets.iter_mut() {
            if let Some(row) = *t {
                if row.id == id {
                    *t = None;
                    return Ok(row.pid);
                }
            }
        }
        Err(WatchRefusal::BadTicket)
    }

    /// Arms a watch on `pid` for `owner`, delivering to `sink` (whose
    /// kernel badge the caller read: it must be in the sink namespace,
    /// so the server's death branch can tell it from a client's door).
    pub fn add(&mut self, pid: u64, owner: u64, sink: u64, sink_badge: u64) -> Result<u64, WatchRefusal> {
        if sink_badge & PM_WATCH_SINK_BADGE == 0 {
            return Err(WatchRefusal::BadSink);
        }
        let slot = self.watches.iter_mut().find(|w| w.is_none()).ok_or(WatchRefusal::Full)?;
        let id = self.next_watch;
        self.next_watch += 1;
        *slot = Some(Watch { id, pid, owner, sink, pending: None });
        Ok(id)
    }

    /// Drops watch `id` if `owner` created it: the sink to release.
    pub fn remove(&mut self, owner: u64, id: u64) -> Result<u64, WatchRefusal> {
        for w in self.watches.iter_mut() {
            if let Some(row) = *w {
                if row.id == id && row.owner == owner {
                    if row.pending.is_some() {
                        self.pending -= 1;
                    }
                    *w = None;
                    return Ok(row.sink);
                }
            }
        }
        Err(WatchRefusal::NoWatch)
    }

    /// The pid died (any path: exit, fault, kill): every watch of it
    /// gets the death word, its tickets retire.
    pub fn on_death(&mut self, pid: u64, word: u64) {
        self.post(pid, word);
    }

    /// The pid's image was replaced (the exec relay): every watch of
    /// it gets the exec event (the old image's sessions are dead), its
    /// tickets retire — the new image asks afresh.
    pub fn on_exec(&mut self, pid: u64) {
        self.post(pid, pm_watch_exec_word());
    }

    fn post(&mut self, pid: u64, word: u64) {
        for t in self.tickets.iter_mut() {
            if t.is_some_and(|t| t.pid == pid) {
                *t = None;
            }
        }
        for w in self.watches.iter_mut().flatten() {
            // The first event is final (a death after an undelivered
            // exec is still the end of the same sessions).
            if w.pid == pid && w.pending.is_none() {
                w.pending = Some(word);
                self.pending += 1;
            }
        }
    }

    /// Delivers every pending event through the port (the seam's
    /// try-send), releasing each retired row's sink reference. Cheap
    /// when nothing is pending — the loop calls it every pass.
    pub fn flush(&mut self, port: &mut impl SinkPort) {
        if self.pending == 0 {
            return;
        }
        for w in self.watches.iter_mut() {
            let Some(row) = *w else { continue };
            let Some(word) = row.pending else { continue };
            match port.send(row.sink, word) {
                SinkSend::Full => continue,
                SinkSend::Sent | SinkSend::Dead => {
                    self.pending -= 1;
                    *w = None;
                    port.release(row.sink);
                }
            }
        }
    }

    /// Live watch rows (the verification surface).
    pub fn watch_count(&self) -> usize {
        self.watches.iter().flatten().count()
    }

    /// Outstanding tickets.
    pub fn ticket_count(&self) -> usize {
        self.tickets.iter().flatten().count()
    }

    /// Rows holding an undelivered event.
    pub fn pending_count(&self) -> usize {
        self.pending
    }
}

impl Default for Watches {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use permabi::{PM_DEATH_EXIT, pm_watch_is_exec};
    use std::vec::Vec;

    const SINK: u64 = PM_WATCH_SINK_BADGE | 7;

    /// The scripted port: answers every send with `answer`, logs both.
    struct Port {
        answer: SinkSend,
        sent: Vec<(u64, u64)>,
        released: Vec<u64>,
    }

    impl Port {
        fn new(answer: SinkSend) -> Self {
            Self { answer, sent: Vec::new(), released: Vec::new() }
        }
    }

    impl SinkPort for Port {
        fn send(&mut self, sink: u64, word: u64) -> SinkSend {
            self.sent.push((sink, word));
            self.answer
        }
        fn release(&mut self, sink: u64) {
            self.released.push(sink);
        }
    }

    #[test]
    fn a_ticket_redeems_once_and_names_its_issuer() {
        let mut w = Watches::new();
        let t = w.issue(0x1001).unwrap();
        assert_eq!(w.redeem(t), Ok(0x1001));
        assert_eq!(w.redeem(t), Err(WatchRefusal::BadTicket), "one ticket, one watch");
        assert_eq!(w.redeem(999), Err(WatchRefusal::BadTicket));
    }

    #[test]
    fn ticket_ids_are_never_reused() {
        let mut w = Watches::new();
        let a = w.issue(1).unwrap();
        w.cancel(a);
        let b = w.issue(1).unwrap();
        assert_ne!(a, b, "a stale reference must not redeem a fresh row");
        assert_eq!(w.redeem(a), Err(WatchRefusal::BadTicket));
    }

    #[test]
    fn one_pid_cannot_starve_the_ticket_table() {
        let mut w = Watches::new();
        for _ in 0..TICKETS_PER_PID {
            w.issue(5).unwrap();
        }
        assert_eq!(w.issue(5), Err(WatchRefusal::Full));
        assert!(w.issue(6).is_ok(), "another pid still gets one");
    }

    #[test]
    fn a_death_retires_the_pids_tickets() {
        let mut w = Watches::new();
        let t = w.issue(5).unwrap();
        w.on_death(5, PM_DEATH_EXIT);
        assert_eq!(w.redeem(t), Err(WatchRefusal::BadTicket), "a dead pid's ticket redeems nothing");
        assert_eq!(w.ticket_count(), 0);
    }

    #[test]
    fn a_sink_outside_the_namespace_refuses() {
        let mut w = Watches::new();
        assert_eq!(w.add(5, 0xAA, 0x40, 7), Err(WatchRefusal::BadSink));
        assert!(w.add(5, 0xAA, 0x40, SINK).is_ok());
    }

    #[test]
    fn death_delivers_once_and_releases_the_sink() {
        let mut w = Watches::new();
        let id = w.add(5, 0xAA, 0x40, SINK).unwrap();
        let _other = w.add(6, 0xAA, 0x41, SINK).unwrap();
        w.on_death(5, PM_DEATH_EXIT | 3);
        let mut port = Port::new(SinkSend::Sent);
        w.flush(&mut port);
        assert_eq!(port.sent, [(0x40, PM_DEATH_EXIT | 3)]);
        assert_eq!(port.released, [0x40]);
        assert_eq!(w.watch_count(), 1, "pid 6's watch stays armed");
        assert_eq!(w.remove(0xAA, id), Err(WatchRefusal::NoWatch), "the row retired");
    }

    #[test]
    fn a_full_sink_keeps_the_event_for_the_next_pass() {
        let mut w = Watches::new();
        w.add(5, 0xAA, 0x40, SINK).unwrap();
        w.on_exec(5);
        let mut full = Port::new(SinkSend::Full);
        w.flush(&mut full);
        assert!(full.released.is_empty(), "nothing retires on a full sink");
        assert_eq!(w.pending_count(), 1);
        let mut port = Port::new(SinkSend::Sent);
        w.flush(&mut port);
        assert!(pm_watch_is_exec(port.sent[0].1));
        assert_eq!(w.pending_count(), 0);
        assert_eq!(w.watch_count(), 0);
    }

    #[test]
    fn the_first_event_is_final() {
        let mut w = Watches::new();
        w.add(5, 0xAA, 0x40, SINK).unwrap();
        w.on_exec(5);
        w.on_death(5, KILL_WORD);
        let mut port = Port::new(SinkSend::Sent);
        w.flush(&mut port);
        assert_eq!(port.sent.len(), 1);
        assert!(pm_watch_is_exec(port.sent[0].1));
    }

    #[test]
    fn a_dead_sink_drops_the_row() {
        let mut w = Watches::new();
        w.add(5, 0xAA, 0x40, SINK).unwrap();
        w.on_death(5, KILL_WORD);
        let mut port = Port::new(SinkSend::Dead);
        w.flush(&mut port);
        assert_eq!((w.watch_count(), port.released.len()), (0, 1));
    }

    #[test]
    fn only_the_owner_unwatches() {
        let mut w = Watches::new();
        let id = w.add(5, 0xAA, 0x40, SINK).unwrap();
        assert_eq!(w.remove(0xBB, id), Err(WatchRefusal::NoWatch));
        assert_eq!(w.remove(0xAA, id), Ok(0x40));
    }

    #[test]
    fn flush_is_free_when_quiet() {
        let mut w = Watches::new();
        w.add(5, 0xAA, 0x40, SINK).unwrap();
        let mut port = Port::new(SinkSend::Sent);
        w.flush(&mut port);
        assert!(port.sent.is_empty(), "no event, no send");
    }
}
