//! Modeset transactions (DISPLAY.md §2.2), without hardware: the
//! topology snapshot with its revisions, `test` and `commit` of one
//! card's whole configuration, a bounded queue, the revision rechecks,
//! rollback, and the buffer release that waits for the switch.
//!
//! A present that the card has not finished is a [`Flight`]: until it
//! lands, both the old and the new buffer belong to the output. Nothing
//! changes the configuration while one is on its way.
//!
//! A card that stopped answering is lost: nothing is lit, nothing is
//! accepted. [`Modeset::restart`] puts another one in its place.
//!
//! The card sits behind [`Backend`]: it says whether a whole
//! configuration is possible (shared bandwidth, routes), programs it
//! and shows the buffers. This module never touches a register.

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use displayabi::{Cursor, Rect};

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

    /// The mode of an output by its id.
    pub fn mode(&self, output: u32, mode: u32) -> Option<ModeInfo> {
        self.output(output)?.modes.iter().find(|m| m.id == mode).copied()
    }

    /// The first connected output and its preferred (first) mode.
    pub fn default_route(&self) -> Option<(u32, ModeInfo)> {
        self.outputs.iter().filter(|o| o.connected).find_map(|o| Some((o.id, *o.modes.first()?)))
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

/// A server buffer as a backend sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Image {
    pub id: u32,
    /// The server's own linear view.
    pub va: u64,
    pub width: u32,
    pub height: u32,
    /// The layout the client got (pitch in pixels, pieces).
    pub layout: displayabi::Layout,
    pub format: u64,
}

/// Why a buffer did not reach the output or the card.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShowError {
    /// The card is sound and shows what it showed before.
    Refused,
    /// The card is out of memory for another buffer.
    NoMemory,
    /// The card stopped answering.
    Lost,
}

/// How a backend shows pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Traits {
    /// PRESENT copies into a fixed framebuffer (the GOP): no buffer is
    /// ever on the scanout itself, and one smaller than the mode is fine.
    pub copies: bool,
    /// The buffer is free for the next frame when its present is over.
    pub sync: bool,
    /// A present is over at the start of a refresh.
    pub vblank: bool,
    /// The outputs have a cursor.
    pub cursor: bool,
}

/// How far a present has come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flip {
    /// The card is at it.
    Pending,
    /// The image is on the output since `time` (`TIME_NOW` ticks; zero:
    /// since now).
    Shown { time: u64 },
}

/// The card: its outputs and the way pixels get there. Every call but
/// [`Backend::present`] returns when the card has done the work.
pub trait Backend {
    /// The snapshot of the last [`Backend::refresh`].
    fn topology(&self) -> &Topology;
    /// Looks at the monitors again.
    fn refresh(&mut self) -> Result<(), ShowError> {
        Ok(())
    }
    fn traits(&self) -> Traits;
    /// The formats the card shows, the preferred one first.
    fn formats(&self) -> &[u64];
    /// Whether the whole configuration is possible. Leaves the card as
    /// it is.
    fn check(&mut self, active: &[Active]) -> Result<(), Refusal>;
    /// Programs the configuration and shows its buffers. Every one of
    /// them was attached before.
    fn apply(&mut self, active: &[Active]) -> Result<(), ApplyError>;
    /// Gives the card access to a buffer. `piece` mints the reference to
    /// the piece with that index (`None`: the kernel refused).
    fn attach(&mut self, _image: &Image, _piece: &mut dyn FnMut(usize) -> Option<u64>) -> Result<(), ShowError> {
        Ok(())
    }
    /// Ends that access. After `Ok` the card cannot reach the memory.
    fn detach(&mut self, _id: u32) -> Result<(), ShowError> {
        Ok(())
    }
    /// Shows `rect` of the image on a lit output that has no present
    /// pending. The caller keeps the rectangle inside both the image and
    /// the mode.
    fn present(&mut self, output: u32, image: &Image, rect: Rect) -> Result<Flip, ShowError>;
    /// The end of a pending present, waited for if `wait`. Any error but
    /// [`ShowError::Lost`] means the old image is back.
    fn flip(&mut self, _output: u32, _wait: bool) -> Result<Flip, ShowError> {
        Err(ShowError::Refused)
    }
    /// Shows, changes or (buffer 0) takes off the cursor of a lit output.
    fn cursor_set(&mut self, _cursor: Cursor) -> Result<(), ShowError> {
        Err(ShowError::Refused)
    }
    /// Moves a shown cursor.
    fn cursor_move(&mut self, _output: u32, _at: (u32, u32)) -> Result<(), ShowError> {
        Err(ShowError::Refused)
    }
    /// Replaces a lost card: the same one with a fresh driver, or another.
    /// `true`: the topology is the new card's, of a new generation, all
    /// of it is dark, and it knows no buffer.
    fn restart(&mut self) -> bool {
        false
    }
    /// A wake word came. `true`: there is a better screen than the one in
    /// use, and [`restart`](Backend::restart) changes to it. Asked only of
    /// a sound device.
    fn better(&mut self) -> bool {
        false
    }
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

/// A present on its way to an output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Flight {
    pub output: u32,
    pub buffer: u32,
    /// The server's number of it.
    pub sequence: u64,
}

/// A present that is over: when it was shown, or why not.
pub type Landing = (Flight, Result<u64, ShowError>);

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
    /// The modes of `live`, entry by entry: a hot-plug may take a mode
    /// off the list while the output still runs in it.
    lit: Vec<ModeInfo>,
    queue: VecDeque<Pending>,
    next_op: u64,
    /// At most one per output.
    flights: Vec<Flight>,
    /// What ended since the server last looked.
    landed: Vec<Landing>,
    /// Output → the buffer of its cursor.
    cursors: Vec<(u32, u32)>,
    lost: bool,
}

impl<B: Backend> Modeset<B> {
    pub fn new(backend: B) -> Self {
        Modeset {
            backend,
            config: 1,
            live: Vec::new(),
            lit: Vec::new(),
            queue: VecDeque::new(),
            next_op: 1,
            flights: Vec::new(),
            landed: Vec::new(),
            cursors: Vec::new(),
            lost: false,
        }
    }

    /// What the card shows now.
    pub fn live(&self) -> &[Active] {
        &self.live
    }

    /// The buffers on an output or on their way there (they may not be
    /// freed).
    pub fn on_scanout(&self, id: u32) -> bool {
        self.live.iter().any(|a| a.buffer == id)
            || self.flights.iter().any(|f| f.buffer == id)
            || self.cursors.iter().any(|c| c.1 == id)
    }

    // -----------------------------------------------------------------
    // Presents
    // -----------------------------------------------------------------

    /// Whether an output's present is still pending (`None`: any).
    pub fn pending(&self, output: Option<u32>) -> bool {
        self.flights.iter().any(|f| output.is_none_or(|o| o == f.output))
    }

    /// Starts a present on an output that has none pending. Its end, now
    /// or later, is a [`Landing`].
    pub fn present(&mut self, flight: Flight, image: &Image, rect: Rect) -> Result<(), ShowError> {
        match self.backend.present(flight.output, image, rect) {
            Ok(Flip::Pending) => self.flights.push(flight),
            Ok(Flip::Shown { time }) => self.land(flight, time),
            Err(why) => {
                if why == ShowError::Lost {
                    self.give_up();
                }
                return Err(why);
            }
        }
        Ok(())
    }

    /// Asks the card about the pending presents, or waits for them.
    pub fn poll_flights(&mut self, wait: bool) {
        for flight in core::mem::take(&mut self.flights) {
            // One answer may have cost the card: `give_up` has not seen
            // the flights taken here.
            let state = if self.lost { Err(ShowError::Lost) } else { self.backend.flip(flight.output, wait) };
            match state {
                Ok(Flip::Pending) => self.flights.push(flight),
                Ok(Flip::Shown { time }) => self.land(flight, time),
                Err(why) => {
                    self.landed.push((flight, Err(why)));
                    if why == ShowError::Lost && !self.lost {
                        self.give_up();
                    }
                }
            }
        }
    }

    fn land(&mut self, flight: Flight, time: u64) {
        if let Some(a) = self.live.iter_mut().find(|a| a.output == flight.output) {
            a.buffer = flight.buffer;
        }
        self.landed.push((flight, Ok(time)));
    }

    /// A present that needed no work of its own: the card already shows
    /// the image.
    pub fn landed_at_once(&mut self, flight: Flight) {
        self.landed.push((flight, Ok(0)));
    }

    /// The presents that ended since the last call.
    pub fn take_landed(&mut self) -> Vec<Landing> {
        core::mem::take(&mut self.landed)
    }

    // -----------------------------------------------------------------
    // Cursors
    // -----------------------------------------------------------------

    /// Shows, changes or takes off the cursor of a lit output.
    pub fn cursor_set(&mut self, cursor: Cursor) -> Result<(), ShowError> {
        let had = self.cursors.iter().any(|c| c.0 == cursor.output);
        if cursor.buffer == 0 && !had {
            return Ok(());
        }
        self.backend.cursor_set(cursor).inspect_err(|&why| {
            if why == ShowError::Lost {
                self.give_up();
            }
        })?;
        self.cursors.retain(|c| c.0 != cursor.output);
        if cursor.buffer != 0 {
            self.cursors.push((cursor.output, cursor.buffer));
        }
        Ok(())
    }

    /// Moves a shown cursor. `None`: the output has none.
    pub fn cursor_move(&mut self, output: u32, at: (u32, u32)) -> Option<Result<(), ShowError>> {
        self.cursors.iter().find(|c| c.0 == output)?;
        Some(self.backend.cursor_move(output, at).inspect_err(|&why| {
            if why == ShowError::Lost {
                self.give_up();
            }
        }))
    }

    /// The driver took the cursors off the outputs that went dark.
    fn forget_dark_cursors(&mut self) {
        let live = &self.live;
        self.cursors.retain(|c| live.iter().any(|a| a.output == c.0));
    }

    // -----------------------------------------------------------------
    // Configurations
    // -----------------------------------------------------------------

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
        let old: Vec<u32> = self.live.iter().map(|a| a.buffer).collect();
        match self.switch(owner, tx, buffers) {
            Ok(()) => {
                self.config += 1;
                let released = old.into_iter().filter(|&id| !self.on_scanout(id)).collect();
                Some(Event::CommitDone { op, config: self.config, released })
            }
            Err(Refusal::Lost) => Some(Event::DeviceLost { op }),
            Err(why) => Some(Event::CommitFailed { op, why }),
        }
    }

    /// Checks a configuration against the state as it is now and
    /// programs it.
    fn switch(&mut self, owner: u64, tx: Transaction, buffers: &dyn Buffers) -> Result<(), Refusal> {
        // A present on its way would land in the middle of the switch.
        self.poll_flights(true);
        self.validate(owner, &tx, buffers)?;
        self.backend.check(&tx.active)?;
        let topo = self.backend.topology();
        let lit: Vec<ModeInfo> = tx.active.iter().filter_map(|a| topo.mode(a.output, a.mode)).collect();
        match self.backend.apply(&tx.active) {
            Ok(()) => {
                (self.live, self.lit) = (tx.active, lit);
                self.forget_dark_cursors();
                Ok(())
            }
            Err(ApplyError::Untouched | ApplyError::RolledBack) => Err(Refusal::Resources),
            Err(ApplyError::Unrecoverable) => {
                self.give_up();
                Err(Refusal::Lost)
            }
        }
    }

    /// Whether the device was given up.
    pub fn is_lost(&self) -> bool {
        self.lost
    }

    /// Gives the device up: it shows nothing and takes nothing more.
    pub fn give_up(&mut self) {
        self.lost = true;
        self.live.clear();
        self.lit.clear();
        self.queue.clear();
        self.cursors.clear();
        for flight in core::mem::take(&mut self.flights) {
            self.landed.push((flight, Err(ShowError::Lost)));
        }
    }

    /// Puts another card in the place of a lost one. The configuration
    /// revision grows, as after any other change: whatever a client drew
    /// for the old card is stale.
    pub fn restart(&mut self) -> bool {
        if !self.lost || !self.backend.restart() {
            return false;
        }
        self.lost = false;
        self.config += 1;
        true
    }

    /// Changes to a better screen, if there is one: a [`restart`](Self::restart)
    /// without a loss.
    pub fn improve(&mut self) -> bool {
        if self.lost || !self.backend.better() {
            return false;
        }
        self.give_up();
        self.restart()
    }

    /// Looks at the monitors again.
    pub fn refresh(&mut self) {
        if !self.lost && self.backend.refresh() == Err(ShowError::Lost) {
            self.give_up();
        }
    }

    /// The output PRESENT means, with its mode: the first lit one, or
    /// the default route of a dark card.
    pub fn primary(&self) -> Option<(u32, ModeInfo)> {
        match self.live.first() {
            Some(a) => self.lit_mode(a.output).map(|m| (a.output, m)),
            None => self.backend.topology().default_route(),
        }
    }

    /// The mode a lit output runs in.
    pub fn lit_mode(&self, output: u32) -> Option<ModeInfo> {
        let at = self.live.iter().position(|a| a.output == output)?;
        self.lit.get(at).copied()
    }

    /// Lights the default route of a dark card with `buffer`, for a
    /// client that presents without a commit. The revision stays: the
    /// client drew for this very mode.
    pub fn light_default(&mut self, owner: u64, buffer: u32, buffers: &dyn Buffers) -> Result<(), Refusal> {
        let topo = self.backend.topology();
        let (output, mode) = topo.default_route().ok_or(Refusal::Disconnected)?;
        let tx = Transaction {
            generation: topo.generation,
            topology: topo.revision,
            config: self.config,
            active: alloc::vec![Active { output, mode: mode.id, buffer }],
        };
        self.switch(owner, tx, buffers)
    }

    /// Takes every buffer `gone` names off the outputs: its owner left.
    /// The outputs go dark, the others keep their picture.
    pub fn retire(&mut self, gone: &dyn Fn(u32) -> bool) {
        self.take_off(gone, None);
    }

    /// The owner of the buffers `gone` names lost the screen: its cursors
    /// go and its outputs go dark, but the first lit one keeps the picture
    /// until the next owner's first present, with no switch in between.
    pub fn hand_over(&mut self, gone: &dyn Fn(u32) -> bool) {
        let first = self.live.first().map(|a| a.output);
        self.take_off(gone, first);
    }

    fn take_off(&mut self, gone: &dyn Fn(u32) -> bool, keep: Option<u32>) {
        if self.flights.iter().any(|f| gone(f.buffer)) || self.live.iter().any(|a| gone(a.buffer)) {
            self.poll_flights(true);
        }
        let orphans: Vec<u32> = self.cursors.iter().filter(|c| gone(c.1)).map(|c| c.0).collect();
        for output in orphans {
            let off = Cursor { output, buffer: 0, hot: (0, 0), at: (0, 0) };
            if self.cursor_set(off).is_err() {
                // Nobody can tell when the card stops reading the image.
                self.give_up();
            }
        }
        let dark = |a: &Active| gone(a.buffer) && Some(a.output) != keep;
        if self.lost || !self.live.iter().any(dark) {
            return;
        }
        let (mut live, mut lit) = (Vec::new(), Vec::new());
        for (a, m) in self.live.iter().zip(&self.lit).filter(|(a, _)| !dark(a)) {
            live.push(*a);
            lit.push(*m);
        }
        // A monitor unplugged meanwhile can spoil the remaining set;
        // all dark is always possible on a sound card.
        let applied = self.backend.apply(&live).or_else(|why| match why {
            ApplyError::Unrecoverable => Err(why),
            _ => {
                live.clear();
                lit.clear();
                self.backend.apply(&[])
            }
        });
        match applied {
            Ok(()) => {
                (self.live, self.lit) = (live, lit);
                self.forget_dark_cursors();
                self.config += 1;
            }
            // Without the switch nobody can tell when the card stops
            // reading the buffer.
            Err(_) => self.give_up(),
        }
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
        fn traits(&self) -> Traits {
            Traits { copies: false, sync: true, vblank: false, cursor: false }
        }
        fn formats(&self) -> &[u64] {
            &[displayabi::DISPLAY_FORMAT_XRGB8888]
        }
        fn present(&mut self, _: u32, _: &Image, _: Rect) -> Result<Flip, ShowError> {
            Ok(Flip::Shown { time: 0 })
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
