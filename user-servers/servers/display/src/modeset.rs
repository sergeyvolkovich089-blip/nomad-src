//! Modeset transactions (DISPLAY.md §2.2), without hardware: the
//! topology snapshot with its revisions, `test` and `commit` of one
//! card's whole configuration, a bounded queue, the revision rechecks,
//! rollback, and the buffer release that waits for the switch.
//!
//! The card's own judgement sits behind [`Backend`]: it says whether a
//! whole configuration is possible (shared bandwidth, routes) and
//! programs it. This module never touches a register.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

/// One mode an output publishes. The id is valid for one topology
/// revision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModeInfo {
    pub id: u32,
    pub width: u32,
    pub height: u32,
    /// Millihertz.
    pub refresh_mhz: u32,
}

/// One connector with its CRTC route folded in (a first version has one
/// plane per output).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Output {
    pub id: u32,
    pub connected: bool,
    pub modes: Vec<ModeInfo>,
}

/// The snapshot a client reads. The generation changes when the device
/// instance does (restart, reset), the topology revision with hot-plug
/// or a changed mode set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Topology {
    pub generation: u32,
    pub revision: u32,
    pub outputs: Vec<Output>,
}

impl Topology {
    fn output(&self, id: u32) -> Option<&Output> {
        self.outputs.iter().find(|o| o.id == id)
    }
}

/// One output of a proposed configuration: which mode, which buffer.
/// An output left out of a transaction is switched off by it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Active {
    pub output: u32,
    pub mode: u32,
    pub buffer: u32,
}

/// A proposed configuration with the revisions it was built against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transaction {
    pub generation: u32,
    pub topology: u32,
    pub config: u32,
    pub active: Vec<Active>,
}

/// Why a configuration was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Another generation or revision than the live one.
    Stale,
    /// An output the topology does not have, or named twice.
    BadOutput,
    /// A mode that output does not publish.
    BadMode,
    /// The output has no monitor.
    Disconnected,
    /// The buffer is unknown, not the caller's, or smaller than the mode.
    BadBuffer,
    /// The card cannot drive all of it at once.
    Resources,
    /// The queue of accepted commits is full.
    Busy,
    /// The device is lost: nothing is accepted.
    Lost,
}

/// How a programming attempt failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplyError {
    /// Nothing changed on the card.
    Untouched,
    /// The card changed and was restored to the previous configuration.
    RolledBack,
    /// The card changed and could not be restored.
    Unrecoverable,
}

/// The card, as far as this module needs it.
pub trait Backend {
    fn topology(&self) -> &Topology;
    /// Whether the whole configuration is possible. Leaves the card as
    /// it is.
    fn check(&mut self, active: &[Active]) -> Result<(), Refusal>;
    /// Programs the configuration.
    fn apply(&mut self, active: &[Active]) -> Result<(), ApplyError>;
}

/// What the server knows about buffers.
pub trait Buffers {
    /// `(width, height)` when `id` is a live buffer of the caller.
    fn size_of(&self, owner: u64, id: u32) -> Option<(u32, u32)>;
}

/// What a finished commit reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// The configuration is live; `released` buffers left the scanout
    /// and may be reused or destroyed.
    CommitDone { op: u64, config: u32, released: Vec<u32> },
    /// The commit did not take; the previous configuration stands (or
    /// was restored). The new buffers were never on the scanout.
    CommitFailed { op: u64, why: Refusal },
    /// The card is gone or unrecoverable; every output is unusable.
    DeviceLost { op: u64 },
}

/// The accepted commits wait here, at most this many.
pub const QUEUE_MAX: usize = 4;

struct Pending {
    op: u64,
    owner: u64,
    tx: Transaction,
}

/// One card's modeset state.
pub struct Modeset<B: Backend> {
    pub backend: B,
    /// The configuration revision (bumped by every committed change).
    pub config: u32,
    live: Vec<Active>,
    queue: VecDeque<Pending>,
    next_op: u64,
    lost: bool,
}

impl<B: Backend> Modeset<B> {
    pub fn new(backend: B) -> Self {
        Modeset { backend, config: 1, live: Vec::new(), queue: VecDeque::new(), next_op: 1, lost: false }
    }

    /// What the card shows now.
    pub fn live(&self) -> &[Active] {
        &self.live
    }

    /// The buffers on the scanout (they may not be freed).
    pub fn on_scanout(&self, id: u32) -> bool {
        self.live.iter().any(|a| a.buffer == id)
    }

    fn validate(&self, owner: u64, tx: &Transaction, buffers: &dyn Buffers) -> Result<(), Refusal> {
        if self.lost {
            return Err(Refusal::Lost);
        }
        let topo = self.backend.topology();
        if tx.generation != topo.generation || tx.topology != topo.revision || tx.config != self.config {
            return Err(Refusal::Stale);
        }
        for (i, a) in tx.active.iter().enumerate() {
            if tx.active[..i].iter().any(|b| b.output == a.output) {
                return Err(Refusal::BadOutput);
            }
            let out = topo.output(a.output).ok_or(Refusal::BadOutput)?;
            let mode = out.modes.iter().find(|m| m.id == a.mode).ok_or(Refusal::BadMode)?;
            if !out.connected {
                return Err(Refusal::Disconnected);
            }
            match buffers.size_of(owner, a.buffer) {
                Some((w, h)) if w >= mode.width && h >= mode.height => {}
                _ => return Err(Refusal::BadBuffer),
            }
        }
        Ok(())
    }

    /// `ATOMIC_TEST`: validates the server's part and asks the card.
    /// Changes nothing.
    pub fn test(&mut self, owner: u64, tx: &Transaction, buffers: &dyn Buffers) -> Result<(), Refusal> {
        self.validate(owner, tx, buffers)?;
        self.backend.check(&tx.active)
    }

    /// `ATOMIC_COMMIT`, the accepting half: validates, queues, answers
    /// the operation number. The card is not touched until [`step`].
    ///
    /// [`step`]: Modeset::step
    pub fn commit(&mut self, owner: u64, tx: Transaction, buffers: &dyn Buffers) -> Result<u64, Refusal> {
        self.validate(owner, &tx, buffers)?;
        if self.queue.len() >= QUEUE_MAX {
            return Err(Refusal::Busy);
        }
        let op = self.next_op;
        self.next_op += 1;
        self.queue.push_back(Pending { op, owner, tx });
        Ok(op)
    }

    /// Runs the oldest accepted commit against the state as it is now:
    /// revisions and buffers are checked again (a hot-plug or a
    /// destroyed buffer since acceptance cancels it), the card
    /// re-checks, then programs. `None` when the queue is empty.
    pub fn step(&mut self, buffers: &dyn Buffers) -> Option<Event> {
        let Pending { op, owner, tx } = self.queue.pop_front()?;
        let failed = |why| Some(Event::CommitFailed { op, why });
        if let Err(why) = self.validate(owner, &tx, buffers) {
            return failed(why);
        }
        if let Err(why) = self.backend.check(&tx.active) {
            return failed(why);
        }
        match self.backend.apply(&tx.active) {
            Ok(()) => {
                let old = core::mem::replace(&mut self.live, tx.active);
                self.config += 1;
                let released = old
                    .iter()
                    .map(|a| a.buffer)
                    .filter(|id| !self.live.iter().any(|n| n.buffer == *id))
                    .collect();
                Some(Event::CommitDone { op, config: self.config, released })
            }
            Err(ApplyError::Untouched | ApplyError::RolledBack) => failed(Refusal::Resources),
            Err(ApplyError::Unrecoverable) => {
                self.lost = true;
                self.live.clear();
                self.queue.clear();
                Some(Event::DeviceLost { op })
            }
        }
    }

    /// Whether the device was given up.
    pub fn is_lost(&self) -> bool {
        self.lost
    }
}

/// A card's modeset as the server holds it: object-safe, so `Display`
/// does not carry the backend's type.
pub trait Card {
    fn topology(&self) -> &Topology;
    fn config(&self) -> u32;
    fn is_lost(&self) -> bool;
    fn on_scanout(&self, id: u32) -> bool;
    /// What the card shows now.
    fn live(&self) -> &[Active];
    fn test(&mut self, owner: u64, tx: &Transaction, buffers: &dyn Buffers) -> Result<(), Refusal>;
    fn commit(&mut self, owner: u64, tx: Transaction, buffers: &dyn Buffers) -> Result<u64, Refusal>;
    fn step(&mut self, buffers: &dyn Buffers) -> Option<Event>;
}

impl<B: Backend> Card for Modeset<B> {
    fn topology(&self) -> &Topology {
        self.backend.topology()
    }
    fn config(&self) -> u32 {
        self.config
    }
    fn is_lost(&self) -> bool {
        Modeset::is_lost(self)
    }
    fn on_scanout(&self, id: u32) -> bool {
        Modeset::on_scanout(self, id)
    }
    fn live(&self) -> &[Active] {
        Modeset::live(self)
    }
    fn test(&mut self, owner: u64, tx: &Transaction, buffers: &dyn Buffers) -> Result<(), Refusal> {
        Modeset::test(self, owner, tx, buffers)
    }
    fn commit(&mut self, owner: u64, tx: Transaction, buffers: &dyn Buffers) -> Result<u64, Refusal> {
        Modeset::commit(self, owner, tx, buffers)
    }
    fn step(&mut self, buffers: &dyn Buffers) -> Option<Event> {
        Modeset::step(self, buffers)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::collections::BTreeMap;

    const OWNER: u64 = 7;

    fn mode(id: u32, w: u32, h: u32) -> ModeInfo {
        ModeInfo { id, width: w, height: h, refresh_mhz: 60_000 }
    }

    /// Two outputs; the card can drive at most `budget` pixels in total.
    struct Card {
        topo: Topology,
        budget: u64,
        shown: Vec<Active>,
        /// What the next `apply` does instead of succeeding.
        fail: Option<ApplyError>,
        applies: u32,
    }

    impl Card {
        fn new(budget: u64) -> Self {
            let outs = (1..=2)
                .map(|id| Output { id, connected: true, modes: std::vec![mode(1, 1920, 1080), mode(2, 1280, 720)] })
                .collect();
            Card { topo: Topology { generation: 1, revision: 1, outputs: outs }, budget, shown: Vec::new(), fail: None, applies: 0 }
        }
    }

    impl Backend for Card {
        fn topology(&self) -> &Topology {
            &self.topo
        }
        fn check(&mut self, active: &[Active]) -> Result<(), Refusal> {
            let px: u64 = active
                .iter()
                .map(|a| {
                    let m = self.topo.output(a.output).unwrap().modes.iter().find(|m| m.id == a.mode).unwrap();
                    m.width as u64 * m.height as u64
                })
                .sum();
            if px > self.budget { Err(Refusal::Resources) } else { Ok(()) }
        }
        fn apply(&mut self, active: &[Active]) -> Result<(), ApplyError> {
            self.applies += 1;
            if let Some(e) = self.fail.take() {
                return Err(e);
            }
            self.shown = active.to_vec();
            Ok(())
        }
    }

    #[derive(Default)]
    struct Bufs(BTreeMap<u32, (u64, u32, u32)>);
    impl Buffers for Bufs {
        fn size_of(&self, owner: u64, id: u32) -> Option<(u32, u32)> {
            self.0.get(&id).filter(|b| b.0 == owner).map(|b| (b.1, b.2))
        }
    }

    fn bufs() -> Bufs {
        let mut b = Bufs::default();
        for id in 1..=4 {
            b.0.insert(id, (OWNER, 1920, 1080));
        }
        b.0.insert(9, (OWNER + 1, 1920, 1080)); // a stranger's
        b.0.insert(10, (OWNER, 640, 480)); // too small
        b
    }

    fn tx(ms: &Modeset<Card>, active: &[Active]) -> Transaction {
        let t = ms.backend.topology();
        Transaction { generation: t.generation, topology: t.revision, config: ms.config, active: active.to_vec() }
    }

    fn a(output: u32, mode: u32, buffer: u32) -> Active {
        Active { output, mode, buffer }
    }

    #[test]
    fn a_test_changes_nothing_and_a_commit_goes_through_the_queue() {
        let mut ms = Modeset::new(Card::new(2 * 1920 * 1080));
        let b = bufs();
        let t = tx(&ms, &[a(1, 1, 1)]);
        assert_eq!(ms.test(OWNER, &t, &b), Ok(()));
        assert_eq!((ms.backend.applies, ms.config), (0, 1), "a test programs nothing");
        let op = ms.commit(OWNER, t, &b).unwrap();
        assert_eq!(ms.backend.applies, 0, "accepted, not applied");
        assert_eq!(ms.step(&b), Some(Event::CommitDone { op, config: 2, released: Vec::new() }));
        assert_eq!(ms.live(), &[a(1, 1, 1)]);
        assert_eq!(ms.step(&b), None);
    }

    #[test]
    fn two_monitors_may_pass_one_by_one_and_fail_together() {
        let mut ms = Modeset::new(Card::new(1920 * 1080 + 1280 * 720));
        let b = bufs();
        assert_eq!(ms.test(OWNER, &tx(&ms, &[a(1, 1, 1)]), &b), Ok(()));
        assert_eq!(ms.test(OWNER, &tx(&ms, &[a(2, 1, 2)]), &b), Ok(()));
        assert_eq!(ms.test(OWNER, &tx(&ms, &[a(1, 1, 1), a(2, 1, 2)]), &b), Err(Refusal::Resources));
        assert_eq!(ms.test(OWNER, &tx(&ms, &[a(1, 1, 1), a(2, 2, 2)]), &b), Ok(()), "a smaller second mode fits");
    }

    #[test]
    fn the_server_refuses_what_the_topology_and_buffers_cannot_back() {
        let mut ms = Modeset::new(Card::new(u64::MAX));
        let b = bufs();
        let cases = [
            (std::vec![a(3, 1, 1)], Refusal::BadOutput),
            (std::vec![a(1, 1, 1), a(1, 2, 2)], Refusal::BadOutput),
            (std::vec![a(1, 5, 1)], Refusal::BadMode),
            (std::vec![a(1, 1, 99)], Refusal::BadBuffer),
            (std::vec![a(1, 1, 9)], Refusal::BadBuffer),
            (std::vec![a(1, 1, 10)], Refusal::BadBuffer),
        ];
        for (active, why) in cases {
            assert_eq!(ms.test(OWNER, &tx(&ms, &active), &b), Err(why));
        }
        ms.backend.topo.outputs[1].connected = false;
        assert_eq!(ms.test(OWNER, &tx(&ms, &[a(2, 1, 1)]), &b), Err(Refusal::Disconnected));
        let mut old = tx(&ms, &[a(1, 1, 1)]);
        old.generation = 0;
        assert_eq!(ms.test(OWNER, &old, &b), Err(Refusal::Stale));
    }

    #[test]
    fn a_hotplug_between_accept_and_apply_cancels_the_commit() {
        let mut ms = Modeset::new(Card::new(u64::MAX));
        let b = bufs();
        let op = ms.commit(OWNER, tx(&ms, &[a(1, 1, 1)]), &b).unwrap();
        ms.backend.topo.revision += 1;
        assert_eq!(ms.step(&b), Some(Event::CommitFailed { op, why: Refusal::Stale }));
        assert_eq!((ms.backend.applies, ms.config, ms.live().len()), (0, 1, 0), "the card was never touched");
    }

    #[test]
    fn the_queue_is_bounded_and_runs_in_order() {
        let mut ms = Modeset::new(Card::new(u64::MAX));
        let b = bufs();
        let t = tx(&ms, &[a(1, 1, 1)]);
        let ops: Vec<u64> = (0..QUEUE_MAX).map(|_| ms.commit(OWNER, t.clone(), &b).unwrap()).collect();
        assert_eq!(ms.commit(OWNER, t, &b), Err(Refusal::Busy));
        // The first applies; the rest were built for config 1 and are stale now.
        assert!(matches!(ms.step(&b), Some(Event::CommitDone { op, .. }) if op == ops[0]));
        for &op in &ops[1..] {
            assert_eq!(ms.step(&b), Some(Event::CommitFailed { op, why: Refusal::Stale }));
        }
    }

    #[test]
    fn the_old_buffer_is_released_only_when_the_new_one_is_on_the_scanout() {
        let mut ms = Modeset::new(Card::new(u64::MAX));
        let b = bufs();
        ms.commit(OWNER, tx(&ms, &[a(1, 1, 1)]), &b).unwrap();
        ms.step(&b);
        assert!(ms.on_scanout(1));
        let op = ms.commit(OWNER, tx(&ms, &[a(1, 1, 2)]), &b).unwrap();
        assert!(ms.on_scanout(1), "still scanned until the switch is confirmed");
        assert_eq!(ms.step(&b), Some(Event::CommitDone { op, config: 3, released: std::vec![1] }));
        assert!(!ms.on_scanout(1) && ms.on_scanout(2));
        // The same buffer on a new mode is not released.
        let op = ms.commit(OWNER, tx(&ms, &[a(1, 2, 2)]), &b).unwrap();
        assert_eq!(ms.step(&b), Some(Event::CommitDone { op, config: 4, released: Vec::new() }));
    }

    #[test]
    fn a_failure_after_the_card_changed_keeps_the_old_state_or_loses_the_device() {
        let mut ms = Modeset::new(Card::new(u64::MAX));
        let b = bufs();
        ms.commit(OWNER, tx(&ms, &[a(1, 1, 1)]), &b).unwrap();
        ms.step(&b);
        // Applying fails but the card was restored: the previous state stands.
        ms.backend.fail = Some(ApplyError::RolledBack);
        let op = ms.commit(OWNER, tx(&ms, &[a(1, 1, 2)]), &b).unwrap();
        assert_eq!(ms.step(&b), Some(Event::CommitFailed { op, why: Refusal::Resources }));
        assert_eq!((ms.config, ms.live()), (2, &[a(1, 1, 1)][..]));
        // Applying fails and the card cannot be restored: the device is lost.
        ms.backend.fail = Some(ApplyError::Unrecoverable);
        let op = ms.commit(OWNER, tx(&ms, &[a(1, 1, 2)]), &b).unwrap();
        assert_eq!(ms.step(&b), Some(Event::DeviceLost { op }));
        assert!(ms.is_lost() && ms.live().is_empty());
        assert_eq!(ms.commit(OWNER, tx(&ms, &[a(1, 1, 2)]), &b), Err(Refusal::Lost));
    }
}
