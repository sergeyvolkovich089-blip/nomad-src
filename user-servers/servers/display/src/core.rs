//! The display state machine: buffers, budgets, roles, revisions and
//! PRESENT. It is generic over two seams: [`Memory`] (the kernel's
//! frames, mappings and caps) and [`Backend`] (the card that shows
//! pixels). The composition root instantiates it over the real kernel
//! and the boot framebuffer or a video card's driver; the tests use
//! fakes.
//!
//! The core never touches pixels. PRESENT validates the request, clips
//! the damage to the output and hands the backend the buffer.
//!
//! **Waiting.** A card may need a refresh or more to show an image. The
//! server does not wait with it: a PRESENT is answered when it is over
//! ([`Served::Later`], [`Display::take_answer`]), and a PRESENT_QUEUE's
//! owner gets a wake word.
//!
//! **Freeing.** A card reads the buffers by DMA, so a buffer dies in
//! order: the card lets go and confirms it, then the client's access is
//! revoked and the frames return to the pool. The kernel refuses to
//! take a frame the card still maps. Such frames wait in `stuck` and
//! are tried again later: they never go back while a device can read
//! them.
//!
//! **A lost card.** The clients' buffers outlive it. [`Display::restart`]
//! puts another card in its place, which to a client is a changed
//! monitor: it reads the outputs again and commits.

use crate::modeset::{
    Active, Backend, Buffers, Event, Flight, Image, ModeInfo, Modeset, Refusal, ShowError, Topology, Transaction,
};
use alloc::vec::Vec;
use displayabi::*;

/// The first VA of the buffer windows: the server's own view of every
/// live buffer, one slot each. Clear of the loader's fixed area
/// (`0x2_0000_0000..`), the session windows (`0x3_0000_0000..`) and
/// the heap (`0x7E00_0000_0000..`).
pub const BUFFER_VA_BASE: u64 = 0x0000_0010_0000_0000;
/// One slot's span: the identity budget, so any buffer that fits the
/// budget fits its slot, the rounded last piece included.
pub const SLOT_STRIDE: u64 = DISPLAY_BYTES_MAX;
/// The buffers the whole server holds at once.
pub const SLOTS: usize = 64;

/// A kernel refusal behind a seam (the code is diagnostic only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelError(pub u64);

/// The kernel's memory, as the server uses it. Frame words are the
/// server's own cap words (owned frames); client refs are fresh words
/// the reply moves away.
pub trait Memory {
    /// Draws an owned frame of `1 << order` pages.
    fn alloc(&mut self, order: u8) -> Result<u64, KernelError>;
    /// Maps the whole frame read-write at `va` in the server's space.
    fn map(&mut self, frame: u64, va: u64) -> Result<(), KernelError>;
    /// Unmaps `bytes` at `va` in the server's space.
    fn unmap(&mut self, va: u64, bytes: u64);
    /// A reference for a client: READ | WRITE | MAP, movable.
    fn mint_client(&mut self, frame: u64) -> Result<u64, KernelError>;
    /// A reference for a video card's driver: READ | MAP, movable.
    fn mint_card(&mut self, frame: u64) -> Result<u64, KernelError>;
    /// Sends one wake word into a client's lane, without waiting.
    /// `false`: the lane is dead.
    fn wake(&mut self, lane: u64) -> bool;
    /// The clock clients see: `TIME_NOW` ticks.
    fn now(&mut self) -> u64;
    /// Drops a cap this server holds but will not keep (a stray cap a
    /// request carried, a minted ref whose reply was refused).
    fn drop_cap(&mut self, cap: u64);
    /// Kills every reference and mapping of the frame and returns its
    /// pages to the pool. An error leaves the frame owned: a device
    /// still maps it.
    fn free(&mut self, frame: u64) -> Result<(), KernelError>;
    /// Copies the first `out.len()` bytes of the frame a client sent
    /// (a read-only look: map, copy, unmap). The cap stays the
    /// caller's to drop. `Err` when the frame is smaller or unmappable.
    fn read_frame(&mut self, cap: u64, out: &mut [u8]) -> Result<(), KernelError>;
}

/// One live buffer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Buffer {
    /// The id clients name it by: `slot | serial << 8`.
    pub id: u32,
    /// The identity that created it (the full connection badge).
    pub owner: u64,
    pub width: u32,
    pub height: u32,
    /// The row stride, in pixels.
    pub pitch: u32,
    pub format: u64,
    /// Every piece but the last holds `1 << piece_order` pages.
    pub piece_order: u8,
    /// The owned frames, in image order.
    pub pieces: Vec<u64>,
    /// The pages drawn for it (its budget charge).
    pub pages: u64,
    /// The card has access to it.
    pub attached: bool,
    /// The outputs show its format (a cursor's image is for them no
    /// picture, and another card may know other formats).
    pub screen: bool,
}

impl Buffer {
    fn slot(&self) -> usize {
        (self.id & 0xFF) as usize
    }

    /// The server's view of the image.
    pub fn va(&self) -> u64 {
        BUFFER_VA_BASE + self.slot() as u64 * SLOT_STRIDE
    }

    fn layout(&self) -> Layout {
        Layout { pitch: self.pitch, pieces: self.pieces.len() as u16, piece_order: self.piece_order }
    }

    fn bytes(&self) -> u64 {
        self.pages * 4096
    }

    fn whole(&self) -> Rect {
        Rect { x: 0, y: 0, w: self.width, h: self.height }
    }

    fn image(&self) -> Image {
        Image {
            id: self.id,
            va: self.va(),
            width: self.width,
            height: self.height,
            layout: self.layout(),
            format: self.format,
        }
    }
}

/// The role a badge carries: its low 32 bits are the brand tag. The
/// high bits tell apart the clients a broker minted the same brand for.
pub const fn role_of(badge: u64) -> u64 {
    badge & 0xFFFF_FFFF
}

/// Which of the masters a badge names: its high half.
pub const fn master_of(badge: u64) -> u64 {
    badge >> 32
}

/// The master that lends the screen and takes it back.
const KEEPER: u64 = 0;

/// Whether the badge carries the master role.
pub const fn is_master(badge: u64) -> bool {
    role_of(badge) == DISPLAY_MASTER_BRAND
}

/// A reply: the four data words (tag, status, r0, r1) and up to four
/// caps minted for it (moved to the caller).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer {
    pub data: [u64; 4],
    pub caps: [u64; 4],
}

impl Answer {
    fn status(tag: u64, status: u64) -> Self {
        Answer { data: [tag, status, 0, 0], caps: [VOID_CAP; 4] }
    }

    fn ok(tag: u64, r0: u64, r1: u64) -> Self {
        Answer { data: [tag, DISPLAY_OK, r0, r1], caps: [VOID_CAP; 4] }
    }
}

/// What a request gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Served {
    Now(Answer),
    /// The present of this number is on its way, and
    /// [`Display::take_answer`] has the answer when it is over.
    Later(u64),
}

/// A present the clients have not heard the end of.
struct Asked {
    sequence: u64,
    badge: u64,
    /// The PRESENT that waits for its answer, by tag. `None`: a
    /// PRESENT_QUEUE.
    tag: Option<u64>,
}

/// The latest finished present of an output.
struct Finished {
    output: u32,
    sequence: u64,
    /// A STATUS word.
    outcome: u64,
    time: u64,
}

/// The display server's state.
pub struct Display<M: Memory, B: Backend> {
    pub memory: M,
    /// The card, with the configuration and its revisions.
    pub card: Modeset<B>,
    /// The present sequence (every accepted PRESENT bumps it).
    pub sequence: u64,
    slots: Vec<Option<Buffer>>,
    serial: u32,
    /// The outcomes of the latest commits (operation → event).
    results: Vec<(u64, Event)>,
    /// Frames of dead buffers the kernel would not take back yet.
    stuck: Vec<u64>,
    subscribers: Vec<Subscriber>,
    asked: Vec<Asked>,
    finished: Vec<Finished>,
    /// The answers of the PRESENTs that are over, by number.
    answers: Vec<(u64, Answer)>,
    /// What the subscribers were last told: the generation and revision
    /// of the topology, and whether the card is lost.
    told: ((u32, u32), bool),
    /// The master the screen belongs to: the high half of its badge,
    /// zero for the keeper.
    holder: u64,
    /// The holder has spoken since the screen was given to it. Until then
    /// a master of the same badge that goes is its predecessor.
    came: bool,
}

/// An identity with a wake lane.
struct Subscriber {
    badge: u64,
    lane: u64,
    /// EVENT_* bits it has not asked for yet.
    events: u64,
    /// There is news of its own: a wake word is due.
    due: bool,
}

/// The newest commit outcomes kept for ATOMIC_STATUS.
const RESULTS_KEPT: usize = 16;

/// The server's buffers as the modeset sees them.
struct View<'a>(&'a [Option<Buffer>]);

impl Buffers for View<'_> {
    fn size_of(&self, owner: u64, id: u32) -> Option<(u32, u32)> {
        let b = self.0.get((id & 0xFF) as usize)?.as_ref()?;
        (b.id == id && b.owner == owner && b.screen).then_some((b.width, b.height))
    }
}

impl<M: Memory, B: Backend> Display<M, B> {
    pub fn new(memory: M, card: B) -> Self {
        let mut slots = Vec::new();
        slots.resize_with(SLOTS, || None);
        let told = (stamp(card.topology()), false);
        Display {
            memory,
            card: Modeset::new(card),
            sequence: 0,
            slots,
            serial: 0,
            results: Vec::new(),
            stuck: Vec::new(),
            subscribers: Vec::new(),
            asked: Vec::new(),
            finished: Vec::new(),
            answers: Vec::new(),
            told,
            holder: KEEPER,
            came: false,
        }
    }

    /// The driver's wake word: something about the card changed.
    pub fn card_event(&mut self) {
        self.card.refresh();
        if self.card.improve() {
            self.adopt();
        }
        self.announce();
    }

    /// The driver's other wake word, or a look after a silence: some
    /// pending present may be over, or the card may be gone.
    pub fn flip_event(&mut self) {
        self.card.poll_flights(false);
        self.announce();
    }

    /// Puts another card in the place of a lost one, if there is one. It
    /// may take seconds: whoever waits for an answer should have it.
    pub fn restart(&mut self) {
        if self.card.restart() {
            self.adopt();
            self.announce();
        }
    }

    /// Fits the buffers to the screen that has just taken over.
    fn adopt(&mut self) {
        let formats = self.card.backend.formats();
        for b in self.slots.iter_mut().flatten() {
            b.attached = false;
            b.screen = formats.contains(&b.format);
        }
        // The old driver is gone, and its mappings with it.
        self.reclaim();
    }

    /// Whether the card still has a present to finish.
    pub fn is_waiting(&self) -> bool {
        self.card.pending(None)
    }

    /// The answer of a PRESENT that said [`Served::Later`].
    pub fn take_answer(&mut self) -> Option<(u64, Answer)> {
        self.answers.pop()
    }

    /// Books the presents that are over.
    fn land(&mut self) {
        for (flight, shown) in self.card.take_landed() {
            let (outcome, time) = match shown {
                Ok(0) => (DISPLAY_OK, self.memory.now()),
                Ok(time) => (DISPLAY_OK, time),
                Err(why) => (show_status(why), self.memory.now()),
            };
            let done = Finished { output: flight.output, sequence: flight.sequence, outcome, time };
            match self.finished.iter_mut().find(|f| f.output == flight.output) {
                Some(f) => *f = done,
                None => self.finished.push(done),
            }
            let Some(at) = self.asked.iter().position(|a| a.sequence == flight.sequence) else { continue };
            let asked = self.asked.swap_remove(at);
            if let Some(tag) = asked.tag {
                let r0 = if outcome == DISPLAY_OK { flight.sequence } else { 0 };
                let answer = Answer { data: [tag, outcome, r0, 0], caps: [VOID_CAP; 4] };
                self.answers.push((flight.sequence, answer));
            } else if let Some(s) = self.subscribers.iter_mut().find(|s| s.badge == asked.badge) {
                s.events |= DISPLAY_EVENT_PRESENT;
                s.due = true;
            }
        }
    }

    /// Tells the subscribers what changed since they were last told.
    fn announce(&mut self) {
        self.land();
        let now = (stamp(self.card.backend.topology()), self.card.is_lost());
        let mut events = 0;
        if now.0 != self.told.0 {
            events |= DISPLAY_EVENT_HOTPLUG;
        }
        if now.1 && !self.told.1 {
            events |= DISPLAY_EVENT_DEVICE_LOST;
        }
        self.told = now;
        let memory = &mut self.memory;
        self.subscribers.retain_mut(|s| {
            s.events |= events;
            if !core::mem::take(&mut s.due) && events == 0 {
                return true;
            }
            let alive = memory.wake(s.lane);
            if !alive {
                memory.drop_cap(s.lane);
            }
            alive
        });
    }

    fn subscribe(&mut self, badge: u64, tag: u64, lane: u64) -> Answer {
        if lane == VOID_CAP {
            return Answer::status(tag, DISPLAY_E_BAD_ARG);
        }
        if let Some(s) = self.subscribers.iter_mut().find(|s| s.badge == badge) {
            let old = core::mem::replace(&mut s.lane, lane);
            self.memory.drop_cap(old);
        } else if self.subscribers.len() as u64 >= DISPLAY_SUBSCRIBERS_MAX {
            self.memory.drop_cap(lane);
            return Answer::status(tag, DISPLAY_E_LIMIT);
        } else {
            self.subscribers.push(Subscriber { badge, lane, events: 0, due: false });
        }
        Answer::ok(tag, 0, 0)
    }

    fn events(&mut self, badge: u64, tag: u64) -> Answer {
        let events = self
            .subscribers
            .iter_mut()
            .find(|s| s.badge == badge)
            .map_or(0, |s| core::mem::take(&mut s.events));
        let topo = self.card.backend.topology();
        Answer::ok(tag, events, topo.revision as u64 | (topo.generation as u64) << 32)
    }

    /// The live buffers (tests, diagnostics).
    pub fn buffers(&self) -> impl Iterator<Item = &Buffer> {
        self.slots.iter().flatten()
    }

    /// The frames that wait for a device to let go (tests, diagnostics).
    pub fn stuck(&self) -> usize {
        self.stuck.len()
    }

    /// Serves one request from `badge`. Every cap the request carried
    /// is dropped before the answer leaves.
    pub fn request(&mut self, badge: u64, data: [u64; 4], caps: [u64; 4]) -> Served {
        self.came |= is_master(badge) && master_of(badge) == self.holder;
        let served = match data {
            [DISPLAY_OP_PRESENT | DISPLAY_OP_PRESENT_OUTPUT, tag, ..] => {
                self.drop_caps(caps);
                self.present_and_answer(badge, tag, data)
            }
            _ => Served::Now(self.dispatch(badge, data, caps)),
        };
        // The request may have found the card changed or lost.
        self.announce();
        served
    }

    /// [`Display::request`] that waits for the card.
    pub fn serve(&mut self, badge: u64, data: [u64; 4], caps: [u64; 4]) -> Answer {
        match self.request(badge, data, caps) {
            Served::Now(answer) => answer,
            Served::Later(sequence) => {
                self.card.poll_flights(true);
                self.announce();
                let at = self.answers.iter().position(|(s, _)| *s == sequence);
                at.map_or(Answer::status(data[1], DISPLAY_E_DEVICE_LOST), |at| self.answers.swap_remove(at).1)
            }
        }
    }

    fn drop_caps(&mut self, caps: [u64; 4]) {
        for cap in caps.into_iter().filter(|&c| c != VOID_CAP) {
            self.memory.drop_cap(cap);
        }
    }

    fn dispatch(&mut self, badge: u64, data: [u64; 4], caps: [u64; 4]) -> Answer {
        let [op, tag, a, b] = data;
        // Cap 0 is the atomic operations' configuration frame, read
        // once and dropped, or the lane SUBSCRIBE keeps.
        let atomic = matches!(op, DISPLAY_OP_ATOMIC_TEST | DISPLAY_OP_ATOMIC_COMMIT);
        let frame = if atomic { caps[0] } else { VOID_CAP };
        for (i, cap) in caps.into_iter().enumerate() {
            if cap != VOID_CAP && !(i == 0 && (atomic || op == DISPLAY_OP_SUBSCRIBE)) {
                self.memory.drop_cap(cap);
            }
        }
        if atomic {
            let answer = self.atomic(badge, op, tag, a, b, frame);
            if frame != VOID_CAP {
                self.memory.drop_cap(frame);
            }
            return answer;
        }
        match op {
            DISPLAY_OP_SUBSCRIBE => self.subscribe(badge, tag, caps[0]),
            DISPLAY_OP_EVENTS => self.events(badge, tag),
            DISPLAY_OP_OUTPUT_INFO => self.output_info(tag, a),
            DISPLAY_OP_MODE_INFO => self.mode_info(tag, a, b),
            DISPLAY_OP_ATOMIC_STATUS => self.atomic_status(tag, a),
            DISPLAY_OP_GET_INFO => self.get_info(badge, tag),
            DISPLAY_OP_BUF_CREATE => self.buf_create(badge, tag, a, b),
            DISPLAY_OP_BUF_PIECES => self.buf_pieces(badge, tag, a, b),
            DISPLAY_OP_BUF_DESTROY => self.buf_destroy(badge, tag, a),
            DISPLAY_OP_PRESENT_QUEUE => match self.present(badge, None, data) {
                Ok(sequence) => Answer::ok(tag, sequence, 0),
                Err(status) => Answer::status(tag, status),
            },
            DISPLAY_OP_PRESENT_STATE => self.present_state(badge, tag, a),
            DISPLAY_OP_SCREEN_GIVE => self.screen_give(badge, tag, a),
            DISPLAY_OP_CURSOR_SET => self.cursor(badge, tag, Cursor::from_words(a, b), true),
            DISPLAY_OP_CURSOR_MOVE => {
                let output = u32::try_from(a).unwrap_or(0);
                self.cursor(badge, tag, Cursor { output, buffer: 0, hot: (0, 0), at: size_of_word(b) }, false)
            }
            _ => Answer::status(tag, DISPLAY_E_BAD_OPCODE),
        }
    }

    /// The identity's last connection is gone: its pictures leave the
    /// outputs and its buffers die.
    pub fn disconnected(&mut self, badge: u64) {
        if let Some(at) = self.subscribers.iter().position(|s| s.badge == badge) {
            let gone = self.subscribers.swap_remove(at);
            self.memory.drop_cap(gone.lane);
        }
        let ids: Vec<u32> = self.buffers().filter(|b| b.owner == badge).map(|b| b.id).collect();
        self.card.retire(&|id| ids.contains(&id));
        self.land();
        for id in ids {
            self.destroy(id);
        }
        // The screen of a master that is gone is the keeper's again. So is
        // anybody's when the keeper goes: its successor decides.
        let held = master_of(badge) == self.holder && self.came;
        if is_master(badge) && (held || master_of(badge) == KEEPER) {
            self.hand_screen(KEEPER);
        }
        self.announce();
    }

    /// Whether `badge` may change what the outputs show.
    fn may_show(&self, badge: u64) -> Result<(), u64> {
        if !is_master(badge) {
            return Err(DISPLAY_E_DENIED);
        }
        if master_of(badge) != self.holder {
            return Err(DISPLAY_E_NOT_HOLDER);
        }
        Ok(())
    }

    fn screen_give(&mut self, badge: u64, tag: u64, to: u64) -> Answer {
        let caller = master_of(badge);
        let allowed = caller == KEEPER || (caller == self.holder && to == KEEPER);
        if !is_master(badge) || !allowed {
            return Answer::status(tag, DISPLAY_E_DENIED);
        }
        if to > u32::MAX as u64 {
            return Answer::status(tag, DISPLAY_E_BAD_ARG);
        }
        self.hand_screen(to);
        Answer::ok(tag, 0, 0)
    }

    /// The screen goes to the master `to`; both sides are told.
    fn hand_screen(&mut self, to: u64) {
        self.came = false;
        if to == self.holder {
            return;
        }
        let from = core::mem::replace(&mut self.holder, to);
        let theirs = |badge: u64| is_master(badge) && master_of(badge) == from;
        let ids: Vec<u32> = self.buffers().filter(|b| theirs(b.owner)).map(|b| b.id).collect();
        self.card.hand_over(&|id| ids.contains(&id));
        self.land();
        for s in self.subscribers.iter_mut().filter(|s| is_master(s.badge)) {
            if master_of(s.badge) == from || master_of(s.badge) == to {
                s.events |= DISPLAY_EVENT_SCREEN;
                s.due = true;
            }
        }
    }

    fn get_info(&mut self, badge: u64, tag: u64) -> Answer {
        self.card.refresh();
        let traits = self.card.backend.traits();
        let mut features = 0;
        for (on, bit) in [
            (traits.sync, DISPLAY_FEATURE_PRESENT_SYNC),
            (is_master(badge), DISPLAY_FEATURE_MASTER),
            (self.may_show(badge).is_ok(), DISPLAY_FEATURE_SCREEN),
            (!traits.copies, DISPLAY_FEATURE_HARDWARE),
            (traits.vblank, DISPLAY_FEATURE_VBLANK),
            (traits.cursor, DISPLAY_FEATURE_CURSOR),
        ] {
            if on {
                features |= bit;
            }
        }
        // No monitor at all is a zero size.
        let (width, height) = self.card.primary().map_or((0, 0), |(_, m)| (m.width, m.height));
        let format = self.card.backend.formats().first().copied().unwrap_or(0);
        let word = ModeWord { width, height, format, features }.word();
        Answer::ok(tag, word, revision_word(self.card.backend.topology().generation, self.card.config))
    }

    fn buf_create(&mut self, badge: u64, tag: u64, size: u64, format: u64) -> Answer {
        let (width, height) = size_of_word(size);
        let max = DISPLAY_DIMENSION_MAX as u32;
        let cursor = format == DISPLAY_FORMAT_ARGB8888;
        if width == 0 || height == 0 || width > max || height > max || !(format_known(format) || cursor) {
            return Answer::status(tag, DISPLAY_E_BAD_ARG);
        }
        let shown = self.card.backend.formats().contains(&format);
        if !(shown || cursor && self.card.backend.traits().cursor) {
            return Answer::status(tag, DISPLAY_E_NOT_SUPPORTED);
        }
        self.reclaim();
        let pitch = (width as u64).next_multiple_of(DISPLAY_PITCH_ALIGN);
        let pages = (pitch * height as u64 * BYTES_PER_PIXEL).div_ceil(4096);
        // The budget: count and bytes per identity. The rounding of the
        // last piece is charged as well (it is drawn from the pool).
        let (held, held_bytes) = self
            .buffers()
            .filter(|b| b.owner == badge)
            .fold((0u64, 0u64), |(n, bytes), b| (n + 1, bytes + b.bytes()));
        if held >= DISPLAY_BUFFERS_MAX || held_bytes + pages_rounded(pages) * 4096 > DISPLAY_BYTES_MAX {
            return Answer::status(tag, DISPLAY_E_LIMIT);
        }
        let Some(slot) = self.slots.iter().position(Option::is_none) else {
            return Answer::status(tag, DISPLAY_E_NO_MEMORY);
        };
        let Some((piece_order, pieces)) = self.draw(pages) else {
            return Answer::status(tag, DISPLAY_E_NO_MEMORY);
        };
        self.serial = self.serial.wrapping_add(1) & 0x00FF_FFFF;
        let buffer = Buffer {
            id: slot as u32 | self.serial << 8,
            owner: badge,
            width,
            height,
            pitch: pitch as u32,
            format,
            piece_order,
            pages: pieces.iter().enumerate().map(|(i, _)| piece_pages(pages, piece_order, i)).sum(),
            pieces,
            attached: false,
            screen: shown,
        };
        // The server's own view: every piece at its fixed stride.
        let va = buffer.va();
        let stride = 4096u64 << piece_order;
        for (i, &frame) in buffer.pieces.iter().enumerate() {
            if self.memory.map(frame, va + i as u64 * stride).is_err() {
                self.memory.unmap(va, i as u64 * stride);
                self.free_all(buffer.pieces);
                return Answer::status(tag, DISPLAY_E_NO_MEMORY);
            }
        }
        let id = buffer.id;
        let layout = buffer.layout().word();
        self.slots[slot] = Some(buffer);
        match self.mint_pieces(id, 0) {
            Ok((_, caps)) => Answer { data: [tag, DISPLAY_OK, id as u64, layout], caps },
            Err(status) => {
                self.destroy(id);
                Answer::status(tag, status)
            }
        }
    }

    /// Draws the frames for `pages`: the largest piece order first,
    /// smaller ones on a fragmented pool. `None` when even the smallest
    /// order is refused (nothing stays drawn).
    fn draw(&mut self, pages: u64) -> Option<(u8, Vec<u64>)> {
        let top = order_for(pages).min(DISPLAY_PIECE_ORDER_MAX as u8);
        let floor = top.min(DISPLAY_PIECE_ORDER_MIN as u8);
        let mut order = top;
        loop {
            let count = pages.div_ceil(1 << order) as usize;
            let mut frames = Vec::with_capacity(count);
            let mut refused = false;
            for i in 0..count {
                match self.memory.alloc(order_for(piece_pages(pages, order, i))) {
                    Ok(frame) => frames.push(frame),
                    Err(_) => {
                        refused = true;
                        break;
                    }
                }
            }
            if !refused {
                return Some((order, frames));
            }
            self.free_all(frames);
            if order == floor {
                return None;
            }
            order -= 1;
        }
    }

    /// Mints client refs for up to four pieces from `first`.
    fn mint_pieces(&mut self, id: u32, first: usize) -> Result<(u64, [u64; 4]), u64> {
        let Some(buffer) = self.slots[(id & 0xFF) as usize].as_ref() else {
            return Err(DISPLAY_E_BAD_BUFFER);
        };
        let frames: Vec<u64> = buffer.pieces.iter().skip(first).take(4).copied().collect();
        let mut caps = [VOID_CAP; 4];
        for (i, frame) in frames.iter().enumerate() {
            match self.memory.mint_client(*frame) {
                Ok(cap) => caps[i] = cap,
                Err(_) => {
                    for &cap in &caps[..i] {
                        self.memory.drop_cap(cap);
                    }
                    return Err(DISPLAY_E_NO_MEMORY);
                }
            }
        }
        Ok((frames.len() as u64, caps))
    }

    /// The caller's buffer by id, or `None` (a stranger's id included).
    fn owned(&self, badge: u64, id: u64) -> Option<&Buffer> {
        let id = u32::try_from(id).ok()?;
        self.slots
            .get((id & 0xFF) as usize)?
            .as_ref()
            .filter(|b| b.id == id && b.owner == badge)
    }

    fn buf_pieces(&mut self, badge: u64, tag: u64, id: u64, first: u64) -> Answer {
        let Some(buffer) = self.owned(badge, id) else {
            return Answer::status(tag, DISPLAY_E_BAD_BUFFER);
        };
        if first >= buffer.pieces.len() as u64 {
            return Answer::status(tag, DISPLAY_E_BAD_ARG);
        }
        let id = buffer.id;
        match self.mint_pieces(id, first as usize) {
            Ok((count, caps)) => Answer { data: [tag, DISPLAY_OK, count, 0], caps },
            Err(status) => Answer::status(tag, status),
        }
    }

    fn buf_destroy(&mut self, badge: u64, tag: u64, id: u64) -> Answer {
        let Some(buffer) = self.owned(badge, id) else {
            return Answer::status(tag, DISPLAY_E_BAD_BUFFER);
        };
        let id = buffer.id;
        if self.card.on_scanout(id) {
            return Answer::status(tag, DISPLAY_E_BUSY);
        }
        self.destroy(id);
        Answer::ok(tag, 0, 0)
    }

    fn output_info(&mut self, tag: u64, index: u64) -> Answer {
        // A walk starts with a fresh look and stays on one snapshot.
        if index == 0 {
            self.card.refresh();
        }
        let topo = self.card.backend.topology();
        let Some(out) = usize::try_from(index).ok().and_then(|i| topo.outputs.get(i)) else {
            return Answer::status(tag, DISPLAY_E_BAD_ARG);
        };
        let word = out.id as u64 | (out.connected as u64) << 32 | (out.modes.len() as u64) << 40;
        Answer::ok(tag, word, topo.revision as u64 | (topo.generation as u64) << 32)
    }

    fn mode_info(&mut self, tag: u64, output: u64, index: u64) -> Answer {
        let mode = self
            .card
            .backend
            .topology()
            .outputs
            .iter()
            .find(|o| o.id as u64 == output)
            .and_then(|o| usize::try_from(index).ok().and_then(|i| o.modes.get(i)));
        match mode {
            Some(m) => Answer::ok(tag, m.id as u64 | (m.width as u64) << 32, m.height as u64 | (m.refresh_mhz as u64) << 32),
            None => Answer::status(tag, DISPLAY_E_BAD_ARG),
        }
    }

    /// ATOMIC_TEST / ATOMIC_COMMIT: read the configuration frame, hand
    /// it to the card's modeset, and (commit) run the accepted commit.
    fn atomic(&mut self, badge: u64, op: u64, tag: u64, revision: u64, config: u64, frame: u64) -> Answer {
        if op == DISPLAY_OP_ATOMIC_COMMIT && let Err(status) = self.may_show(badge) {
            return Answer::status(tag, status);
        }
        let mut raw = [0u8; AtomicFrame::LEN];
        if frame == VOID_CAP || self.memory.read_frame(frame, &mut raw).is_err() {
            return Answer::status(tag, DISPLAY_E_BAD_ARG);
        }
        let Some(cfg) = AtomicFrame::decode(&raw) else {
            return Answer::status(tag, DISPLAY_E_BAD_ARG);
        };
        let active = cfg
            .entries_used()
            .unwrap_or(&[])
            .iter()
            .map(|e| Active { output: e.output, mode: e.mode, buffer: e.buffer })
            .collect();
        let tx = Transaction {
            generation: (revision >> 32) as u32,
            topology: revision as u32,
            config: config as u32,
            active,
        };
        self.card.refresh();
        let refuse = |why| Answer::status(tag, refusal_status(why));
        if let Err(why) = self.card.test(badge, &tx, &View(&self.slots)) {
            return refuse(why);
        }
        if op == DISPLAY_OP_ATOMIC_TEST {
            return Answer::ok(tag, 0, 0);
        }
        for i in 0..tx.active.len() {
            if let Err(status) = self.attach(tx.active[i].buffer) {
                return Answer::status(tag, status);
            }
        }
        match self.card.commit(badge, tx, &View(&self.slots)) {
            Err(why) => refuse(why),
            Ok(operation) => {
                self.run_commits();
                Answer::ok(tag, operation, 0)
            }
        }
    }

    /// Programs the accepted commits in turn: this version runs the
    /// queue to its end before it answers.
    fn run_commits(&mut self) {
        while let Some(event) = self.card.step(&View(&self.slots)) {
            let (Event::CommitDone { op, .. } | Event::CommitFailed { op, .. } | Event::DeviceLost { op }) = event;
            if matches!(event, Event::CommitDone { .. }) {
                self.show_live();
            }
            if self.results.len() == RESULTS_KEPT {
                self.results.remove(0);
            }
            self.results.push((op, event));
        }
    }

    /// After a commit: a card shows the buffers by itself, a copying
    /// output still needs their pixels.
    fn show_live(&mut self) {
        let live: Vec<Active> = self.card.live().to_vec();
        self.sequence += live.len() as u64;
        if !self.card.backend.traits().copies {
            return;
        }
        for a in live {
            let Some(mode) = self.card.lit_mode(a.output) else { continue };
            let Some(buffer) = self.slots.iter().flatten().find(|b| b.id == a.buffer) else { continue };
            if let Some(visible) = screen(mode).intersect(buffer.whole()) {
                let _ = self.card.backend.present(a.output, &buffer.image(), visible);
            }
        }
    }

    /// Gives the card access to buffer `id`, once.
    fn attach(&mut self, id: u32) -> Result<(), u64> {
        let Some(buffer) = self.slots[(id & 0xFF) as usize].as_mut().filter(|b| b.id == id) else {
            return Err(DISPLAY_E_BAD_BUFFER);
        };
        if buffer.attached || self.card.backend.traits().copies {
            return Ok(());
        }
        let (memory, pieces) = (&mut self.memory, &buffer.pieces);
        let mut mint = |i: usize| pieces.get(i).and_then(|&frame| memory.mint_card(frame).ok());
        match self.card.backend.attach(&buffer.image(), &mut mint) {
            Ok(()) => {
                buffer.attached = true;
                Ok(())
            }
            Err(why) => Err(self.show_failed(why)),
        }
    }

    /// The status of a card's refusal; a lost card is given up.
    fn show_failed(&mut self, why: ShowError) -> u64 {
        if why == ShowError::Lost {
            self.card.give_up();
        }
        show_status(why)
    }

    fn atomic_status(&mut self, tag: u64, operation: u64) -> Answer {
        match self.results.iter().find(|(op, _)| *op == operation) {
            None => Answer::ok(tag, DISPLAY_OP_PENDING, 0),
            Some((_, Event::CommitDone { config, .. })) => Answer::ok(tag, DISPLAY_OP_DONE, *config as u64),
            Some((_, Event::CommitFailed { why, .. })) => Answer::ok(tag, DISPLAY_OP_FAILED, refusal_status(*why)),
            Some((_, Event::DeviceLost { .. })) => Answer::ok(tag, DISPLAY_OP_LOST, 0),
        }
    }

    /// Frees a buffer that is on no output: the card lets go first,
    /// then the server's view ends, then the frames go back.
    fn destroy(&mut self, id: u32) {
        let slot = (id & 0xFF) as usize;
        let Some(buffer) = self.slots[slot].take() else {
            return;
        };
        if buffer.attached && !self.card.is_lost() && self.card.backend.detach(id).is_err() {
            // A card that cannot say it let go may still be reading.
            self.card.give_up();
        }
        let stride = 4096u64 << buffer.piece_order;
        self.memory.unmap(buffer.va(), buffer.pieces.len() as u64 * stride);
        self.free_all(buffer.pieces);
        self.reclaim();
    }

    fn free_all(&mut self, frames: Vec<u64>) {
        for frame in frames {
            if self.memory.free(frame).is_err() {
                self.stuck.push(frame);
            }
        }
    }

    /// Tries the stuck frames again: a driver that died has lost its
    /// mappings by now.
    fn reclaim(&mut self) {
        let stuck = core::mem::take(&mut self.stuck);
        self.free_all(stuck);
    }

    /// PRESENT and PRESENT_OUTPUT: the answer is the completion.
    fn present_and_answer(&mut self, badge: u64, tag: u64, data: [u64; 4]) -> Served {
        let sequence = match self.present(badge, Some(tag), data) {
            Ok(sequence) => sequence,
            Err(status) => return Served::Now(Answer::status(tag, status)),
        };
        self.land();
        match self.answers.iter().position(|(s, _)| *s == sequence) {
            Some(at) => Served::Now(self.answers.swap_remove(at).1),
            None => Served::Later(sequence),
        }
    }

    /// Starts showing a buffer and returns the present's number. `tag`
    /// is the request that waits for the end, if one does.
    fn present(&mut self, badge: u64, tag: Option<u64>, data: [u64; 4]) -> Result<u64, u64> {
        let [op, _, target, place] = data;
        let (output, damage) = match op {
            DISPLAY_OP_PRESENT => (None, Rect::from_word(place)),
            _ => {
                let (output, damage) = place_of_word(place);
                (Some(output), damage)
            }
        };
        self.may_show(badge)?;
        if (target >> 32) as u32 != self.card.config {
            return Err(DISPLAY_E_STALE);
        }
        if self.card.is_lost() {
            return Err(DISPLAY_E_DEVICE_LOST);
        }
        let Some(buffer) = self.owned(badge, target & 0xFFFF_FFFF).filter(|b| b.screen) else {
            return Err(DISPLAY_E_BAD_BUFFER);
        };
        let (image, whole) = (buffer.image(), buffer.whole());
        // An empty rectangle is the whole buffer.
        let rect = if damage == (Rect { x: 0, y: 0, w: 0, h: 0 }) { whole } else { damage };
        if whole.intersect(rect) != Some(rect) {
            return Err(DISPLAY_E_BAD_ARG);
        }
        let route = match output {
            None => self.card.primary(),
            Some(o) => self.card.lit_mode(o).map(|m| (o, m)),
        };
        let (output, mode) = route.ok_or(DISPLAY_E_BAD_ARG)?;
        if self.card.pending(Some(output)) {
            return Err(DISPLAY_E_BUSY);
        }
        let flight = Flight { output, buffer: image.id, sequence: self.sequence + 1 };
        self.asked.push(Asked { sequence: flight.sequence, badge, tag });
        match self.show(badge, flight, &image, mode, rect) {
            Ok(()) => {
                self.sequence = flight.sequence;
                Ok(flight.sequence)
            }
            Err(status) => {
                self.asked.retain(|a| a.sequence != flight.sequence);
                Err(status)
            }
        }
    }

    fn show(&mut self, badge: u64, flight: Flight, image: &Image, mode: ModeInfo, rect: Rect) -> Result<(), u64> {
        let visible = screen(mode).intersect(rect);
        if self.card.backend.traits().copies {
            let Some(visible) = visible else {
                self.card.landed_at_once(flight);
                return Ok(());
            };
            return self.card.present(flight, image, visible).map_err(show_status);
        }
        // The card scans the buffer itself, so it must cover the mode.
        if image.width < mode.width || image.height < mode.height {
            return Err(DISPLAY_E_BAD_BUFFER);
        }
        self.attach(image.id)?;
        if self.card.live().is_empty() {
            self.card.light_default(badge, image.id, &View(&self.slots)).map_err(refusal_status)?;
            self.card.landed_at_once(flight);
            return Ok(());
        }
        // Damage past the mode's edge shows nothing, but the flip counts.
        let corner = Rect { x: 0, y: 0, w: 1, h: 1 };
        self.card.present(flight, image, visible.unwrap_or(corner)).map_err(show_status)
    }

    fn present_state(&mut self, badge: u64, tag: u64, output: u64) -> Answer {
        if !is_master(badge) {
            return Answer::status(tag, DISPLAY_E_DENIED);
        }
        if self.card.backend.topology().outputs.iter().all(|o| o.id as u64 != output) {
            return Answer::status(tag, DISPLAY_E_BAD_ARG);
        }
        // Whoever asks may have grown tired of waiting: the driver looks
        // whether the card still answers.
        self.card.poll_flights(false);
        self.land();
        match self.finished.iter().find(|f| f.output as u64 == output) {
            Some(f) => Answer::ok(tag, finished_word(f.sequence, f.outcome), f.time),
            None => Answer::ok(tag, 0, 0),
        }
    }

    /// CURSOR_SET (`set`) and CURSOR_MOVE.
    fn cursor(&mut self, badge: u64, tag: u64, cursor: Cursor, set: bool) -> Answer {
        if let Err(status) = self.may_show(badge) {
            return Answer::status(tag, status);
        }
        if self.card.is_lost() {
            return Answer::status(tag, DISPLAY_E_DEVICE_LOST);
        }
        if !self.card.backend.traits().cursor {
            return Answer::status(tag, DISPLAY_E_NOT_SUPPORTED);
        }
        let size = DISPLAY_CURSOR_SIZE as u32;
        let inside = self.card.lit_mode(cursor.output).is_some_and(|m| cursor.at.0 < m.width && cursor.at.1 < m.height);
        if !inside || cursor.hot.0 >= size || cursor.hot.1 >= size {
            return Answer::status(tag, DISPLAY_E_BAD_ARG);
        }
        if cursor.buffer != 0 {
            let fits = |b: &&Buffer| b.format == DISPLAY_FORMAT_ARGB8888 && (b.width, b.height) == (size, size);
            if self.owned(badge, cursor.buffer as u64).filter(fits).is_none() {
                return Answer::status(tag, DISPLAY_E_BAD_BUFFER);
            }
            if let Err(status) = self.attach(cursor.buffer) {
                return Answer::status(tag, status);
            }
        }
        let done = if set {
            self.card.cursor_set(cursor)
        } else {
            match self.card.cursor_move(cursor.output, cursor.at) {
                Some(done) => done,
                None => return Answer::status(tag, DISPLAY_E_BAD_ARG),
            }
        };
        match done {
            Ok(()) => Answer::ok(tag, 0, 0),
            Err(why) => Answer::status(tag, show_status(why)),
        }
    }
}

fn stamp(topology: &Topology) -> (u32, u32) {
    (topology.generation, topology.revision)
}

/// The status a card's refusal travels as.
fn show_status(why: ShowError) -> u64 {
    match why {
        ShowError::Refused => DISPLAY_E_NOT_SUPPORTED,
        ShowError::NoMemory => DISPLAY_E_NO_MEMORY,
        ShowError::Lost => DISPLAY_E_DEVICE_LOST,
    }
}

/// The whole picture of a mode.
fn screen(mode: ModeInfo) -> Rect {
    Rect { x: 0, y: 0, w: mode.width, h: mode.height }
}

/// The protocol status a refusal travels as.
fn refusal_status(why: Refusal) -> u64 {
    match why {
        Refusal::Stale => DISPLAY_E_STALE,
        Refusal::BadOutput | Refusal::BadMode | Refusal::Disconnected => DISPLAY_E_BAD_ARG,
        Refusal::BadBuffer => DISPLAY_E_BAD_BUFFER,
        Refusal::Resources => DISPLAY_E_NOT_SUPPORTED,
        Refusal::Busy => DISPLAY_E_BUSY,
        Refusal::Lost => DISPLAY_E_DEVICE_LOST,
    }
}

/// The smallest order whose frame holds `pages`.
pub fn order_for(pages: u64) -> u8 {
    pages.max(1).next_power_of_two().trailing_zeros() as u8
}

/// The pages of piece `i` of an image of `pages` cut at `order`: full
/// pieces, then the remainder rounded up to a power of two.
fn piece_pages(pages: u64, order: u8, i: usize) -> u64 {
    let full = 1u64 << order;
    let left = pages - (i as u64 * full).min(pages);
    if left >= full { full } else { left.max(1).next_power_of_two() }
}

/// The pages an image of `pages` draws at the largest piece order (the
/// budget check's charge; a smaller order never draws more).
fn pages_rounded(pages: u64) -> u64 {
    let order = order_for(pages).min(DISPLAY_PIECE_ORDER_MAX as u8);
    (0..pages.div_ceil(1 << order) as usize).map(|i| piece_pages(pages, order, i)).sum()
}
