//! The card: its monitors, the buffers srv-display lent it, and what
//! each scanout shows. The control queue and the DMA plane are seams.
//!
//! An image exists twice: in srv-display's frames, which the client
//! draws into, and in the device's own resource, which the scanout
//! shows. PRESENT copies the damage from the first to the second, so
//! the frames are free again when the present is over.
//!
//! PRESENT does not wait for the device. Its commands are one chain on
//! the control queue, and the output has a [`Flight`] until the chain is
//! through. Everything that changes outputs waits for the flights first.

use crate::wire;
use alloc::vec::Vec;
use displayabi::backend::*;
use displayabi::{
    Cursor, Layout, Rect, BYTES_PER_PIXEL, DISPLAY_CURSOR_SIZE, DISPLAY_DIMENSION_MAX, DISPLAY_PIECE_ORDER_MAX,
};

/// The card stopped answering: no later command can be trusted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dead;

/// The commands of one present: copy, move the scanout, repaint.
pub const CHAIN_MAX: usize = 3;

/// The device's queues. Commands take effect in the order they are
/// queued.
pub trait Control {
    /// Runs one command to its end and fills `response`.
    fn run(&mut self, command: &[u8], response: &mut [u8]) -> Result<(), Dead>;
    /// Queues up to [`CHAIN_MAX`] commands and returns at once. `slot`
    /// (below OUTPUTS_MAX) names the chain; its last one is through.
    fn start(&mut self, slot: usize, chain: &[Vec<u8>]) -> Result<(), Dead>;
    /// Whether a chain is through, waited for if `wait`: `Some(true)` if
    /// the device did all of it. A chain that takes too long is `Dead`.
    fn chain(&mut self, slot: usize, wait: bool) -> Result<Option<bool>, Dead>;
    /// Queues a cursor command, and waits until the device took it if
    /// `wait`.
    fn cursor(&mut self, command: &[u8], wait: bool) -> Result<(), Dead>;
    /// Whether there is a cursor queue.
    fn has_cursor(&self) -> bool;
    /// `TIME_NOW`.
    fn now(&mut self) -> u64;
    /// Whether the device reported a monitor change since the last ask.
    fn display_event(&mut self) -> bool;
    /// The longest command [`Control::run`] takes, in bytes.
    fn command_max(&self) -> usize;
}

/// The card's reads of the server's frames.
pub trait Dma {
    /// Maps a whole frame for reading: the device address and the
    /// mapping's handle.
    fn map(&mut self, frame: u64) -> Result<(u64, u64), u64>;
    /// Ends a mapping. `false`: it still stands.
    fn unmap(&mut self, map: u64) -> bool;
    /// Drops a frame reference.
    fn drop_cap(&mut self, frame: u64);
}

/// One monitor socket. The output id is the scanout number plus one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Socket {
    width: u32,
    height: u32,
    connected: bool,
}

/// A mode the card publishes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mode {
    pub id: u32,
    pub width: u32,
    pub height: u32,
}

/// A virtual monitor has no clock of its own; the rate is nominal.
pub const REFRESH_MHZ: u32 = 60_000;

/// The sizes offered besides the monitor's own.
const SIZES: [(u32, u32); 6] = [(1920, 1080), (1600, 900), (1280, 800), (1280, 720), (1024, 768), (800, 600)];

struct Piece {
    frame: u64,
    map: u64,
    addr: u64,
}

struct Buffer {
    /// srv-display's id, used as the device's resource id too.
    id: u32,
    width: u32,
    height: u32,
    layout: Layout,
    format: u32,
    pieces: Vec<Piece>,
    /// The device holds the resource.
    made: bool,
    /// The resource has all its memory: the buffer can be shown.
    ready: bool,
}

impl Buffer {
    fn bytes(&self) -> u64 {
        self.layout.pitch as u64 * self.height as u64 * BYTES_PER_PIXEL
    }

    fn whole(&self) -> Rect {
        Rect { x: 0, y: 0, w: self.width, h: self.height }
    }
}

/// What a scanout shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lit {
    pub output: u32,
    pub mode: u32,
    pub buffer: u32,
    width: u32,
    height: u32,
}

impl Lit {
    fn rect(&self) -> Rect {
        Rect { x: 0, y: 0, w: self.width, h: self.height }
    }
}

/// How far a present has come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flip {
    Pending,
    /// On the output since then (`TIME_NOW`).
    Done(u64),
}

/// A present whose chain is on the queue.
struct Flight {
    old: Lit,
    next: Lit,
}

/// The end of an output's last present: when, or the status it failed
/// with.
struct Landed {
    output: u32,
    end: Result<u64, u64>,
    /// The server knows, or was woken to ask.
    told: bool,
}

#[derive(Clone, Copy)]
struct Staged {
    output: u32,
    mode: u32,
    buffer: u32,
}

/// Why a command did not work.
enum Fault {
    /// The device refused it; the card is sound.
    Refused,
    Dead,
}

impl From<Dead> for Fault {
    fn from(_: Dead) -> Self {
        Fault::Dead
    }
}

pub struct Card<C: Control, D: Dma> {
    pub control: C,
    pub dma: D,
    sockets: Vec<Socket>,
    revision: u32,
    buffers: Vec<Buffer>,
    lit: Vec<Lit>,
    staged: Vec<Staged>,
    /// At most one per output.
    flights: Vec<Flight>,
    landed: Vec<Landed>,
    cursors: Vec<Cursor>,
    /// The queue's interrupt works. Without it nobody hears that a chain
    /// is through, and PRESENT waits for it.
    pub interrupts: bool,
    lost: bool,
}

impl<C: Control, D: Dma> Card<C, D> {
    /// Reads the monitors of a device with `scanouts` sockets.
    pub fn new(control: C, dma: D, scanouts: u32) -> Result<Self, Dead> {
        let mut card = Card {
            control,
            dma,
            sockets: Vec::new(),
            revision: 1,
            buffers: Vec::new(),
            lit: Vec::new(),
            staged: Vec::new(),
            flights: Vec::new(),
            landed: Vec::new(),
            cursors: Vec::new(),
            interrupts: true,
            lost: false,
        };
        let count = scanouts.min(DISPLAY_BACKEND_OUTPUTS_MAX as u32) as usize;
        card.sockets = card.read_sockets(count)?;
        Ok(card)
    }

    /// The topology revision, after a look at the monitors.
    pub fn refresh(&mut self) -> Result<u32, u64> {
        self.alive()?;
        if self.control.display_event() {
            match self.read_sockets(self.sockets.len()) {
                Ok(now) if now != self.sockets => {
                    self.sockets = now;
                    self.revision += 1;
                }
                Ok(_) => {}
                Err(Dead) => return Err(self.give_up()),
            }
        }
        Ok(self.revision)
    }

    /// The topology revision of the last look.
    pub fn revision(&self) -> u32 {
        self.revision
    }

    pub fn outputs(&self) -> usize {
        self.sockets.len()
    }

    /// Output `index`: its id and whether a monitor is there.
    pub fn output(&self, index: u64) -> Option<(u32, bool)> {
        let i = usize::try_from(index).ok()?;
        self.sockets.get(i).map(|s| (i as u32 + 1, s.connected))
    }

    /// The modes of an output, the monitor's own size first.
    pub fn modes(&self, output: u32) -> Vec<Mode> {
        let Some(socket) = self.socket(output).filter(|s| s.connected) else {
            return Vec::new();
        };
        let own = (socket.width, socket.height);
        core::iter::once(own)
            .chain(SIZES.into_iter().filter(|&s| s != own))
            // The id names the size, so it outlives a changed list.
            .map(|(width, height)| Mode { id: width << 16 | height, width, height })
            .collect()
    }

    pub fn lit(&self) -> &[Lit] {
        &self.lit
    }

    pub fn is_lost(&self) -> bool {
        self.lost
    }

    fn socket(&self, output: u32) -> Option<&Socket> {
        self.sockets.get((output as usize).checked_sub(1)?)
    }

    fn alive(&self) -> Result<(), u64> {
        if self.lost { Err(DISPLAY_BACKEND_E_LOST) } else { Ok(()) }
    }

    fn give_up(&mut self) -> u64 {
        self.lost = true;
        for f in core::mem::take(&mut self.flights) {
            self.landed.push(Landed { output: f.next.output, end: Err(DISPLAY_BACKEND_E_LOST), told: false });
        }
        DISPLAY_BACKEND_E_LOST
    }

    fn read_sockets(&mut self, count: usize) -> Result<Vec<Socket>, Dead> {
        let mut answer = [0u8; wire::DISPLAY_INFO];
        self.control.run(&wire::get_display_info(), &mut answer)?;
        if wire::response(&answer) != Some(wire::RESP_OK_DISPLAY_INFO) {
            return Err(Dead);
        }
        let max = DISPLAY_DIMENSION_MAX as u32;
        Ok((0..count)
            .filter_map(|i| wire::scanout(&answer, i))
            .map(|(width, height, on)| Socket {
                width,
                height,
                connected: on && (1..=max).contains(&width) && (1..=max).contains(&height),
            })
            .collect())
    }

    /// Runs a command that answers nothing but success.
    fn plain(&mut self, command: &[u8]) -> Result<(), Fault> {
        let mut answer = [0u8; wire::HEADER];
        self.control.run(command, &mut answer)?;
        if wire::response(&answer) == Some(wire::RESP_OK_NODATA) { Ok(()) } else { Err(Fault::Refused) }
    }

    /// The status of a fault: `refused` when the card is still sound.
    fn status(&mut self, fault: Fault, refused: u64) -> u64 {
        match fault {
            Fault::Refused => refused,
            Fault::Dead => self.give_up(),
        }
    }

    fn buffer(&self, id: u32) -> Option<&Buffer> {
        self.buffers.iter().find(|b| b.id == id)
    }

    // -----------------------------------------------------------------
    // Buffers
    // -----------------------------------------------------------------

    /// BUF_BEGIN: books the buffer. Its size, layout and format must
    /// make sense together before any frame is taken.
    pub fn begin(&mut self, id: u32, width: u32, height: u32, layout: Layout, format: u64) -> Result<(), u64> {
        self.alive()?;
        let max = DISPLAY_DIMENSION_MAX as u32;
        let Some(format) = wire::format_of(format) else {
            return Err(DISPLAY_BACKEND_E_BAD_ARG);
        };
        let sane = id != 0
            && self.buffer(id).is_none()
            && (1..=max).contains(&width)
            && (1..=max).contains(&height)
            && (width..=max).contains(&layout.pitch)
            && layout.piece_order as u64 <= DISPLAY_PIECE_ORDER_MAX;
        if !sane {
            return Err(DISPLAY_BACKEND_E_BAD_ARG);
        }
        let buffer = Buffer { id, width, height, layout, format, pieces: Vec::new(), made: false, ready: false };
        if layout.pieces as u64 != buffer.bytes().div_ceil(layout.piece_bytes()) {
            return Err(DISPLAY_BACKEND_E_BAD_ARG);
        }
        if wire::ATTACH_HEAD + layout.pieces as usize * wire::ATTACH_ENTRY > self.control.command_max() {
            return Err(DISPLAY_BACKEND_E_NO_MEMORY);
        }
        self.buffers.push(buffer);
        Ok(())
    }

    /// BUF_PIECES: maps the next frames, and with the last one gives the
    /// image to the device. The frames are this call's to keep or drop.
    /// A refusal drops the whole buffer.
    pub fn pieces(&mut self, id: u32, frames: &[u64]) -> Result<(), u64> {
        let at = self.buffers.iter().position(|b| b.id == id && !b.ready);
        let room = at.map_or(0, |i| self.buffers[i].layout.pieces as usize - self.buffers[i].pieces.len());
        let usable = match at {
            _ if self.lost => Err(DISPLAY_BACKEND_E_LOST),
            None => Err(DISPLAY_BACKEND_E_BAD_BUFFER),
            Some(_) if frames.is_empty() || frames.len() > room => Err(DISPLAY_BACKEND_E_BAD_ARG),
            Some(i) => Ok(i),
        };
        let at = match usable {
            Ok(at) => at,
            Err(status) => {
                for &frame in frames {
                    self.dma.drop_cap(frame);
                }
                if let Some(i) = at {
                    self.forget(i);
                }
                return Err(status);
            }
        };
        for (n, &frame) in frames.iter().enumerate() {
            match self.dma.map(frame) {
                Ok((addr, map)) => self.buffers[at].pieces.push(Piece { frame, map, addr }),
                Err(_) => {
                    for &rest in &frames[n..] {
                        self.dma.drop_cap(rest);
                    }
                    self.forget(at);
                    return Err(DISPLAY_BACKEND_E_NO_MEMORY);
                }
            }
        }
        if frames.len() == room {
            self.create(at)?;
        }
        Ok(())
    }

    /// Creates the device's resource over a complete set of pieces.
    fn create(&mut self, at: usize) -> Result<(), u64> {
        let b = &self.buffers[at];
        // The device walks the memory at the resource's own width, so
        // the resource is as wide as the rows are apart.
        let make = wire::create_2d(b.id, b.format, b.layout.pitch, b.height);
        let piece = b.layout.piece_bytes();
        let runs: Vec<(u64, u32)> = b
            .pieces
            .iter()
            .enumerate()
            .map(|(i, p)| (p.addr, (b.bytes() - i as u64 * piece).min(piece) as u32))
            .collect();
        let attach = wire::attach_backing(b.id, &runs);
        let result = self.plain(&make).and_then(|()| {
            self.buffers[at].made = true;
            self.plain(&attach)
        });
        match result {
            Ok(()) => {
                self.buffers[at].ready = true;
                Ok(())
            }
            Err(fault) => {
                let status = self.status(fault, DISPLAY_BACKEND_E_NO_MEMORY);
                self.forget(at);
                Err(status)
            }
        }
    }

    /// BUF_REMOVE: the device lets go first, then the mappings end.
    pub fn remove(&mut self, id: u32) -> Result<(), u64> {
        self.alive()?;
        let Some(at) = self.buffers.iter().position(|b| b.id == id) else {
            return Err(DISPLAY_BACKEND_E_BAD_BUFFER);
        };
        let shown = self.lit.iter().any(|l| l.buffer == id) || self.cursors.iter().any(|c| c.buffer == id);
        if shown || self.flights.iter().any(|f| f.next.buffer == id) {
            return Err(DISPLAY_BACKEND_E_BUSY);
        }
        if self.forget(at) { Ok(()) } else { Err(self.give_up()) }
    }

    /// Drops a buffer. When the device cannot confirm that it let go,
    /// the mappings stay on the books for as long as the driver lives:
    /// the kernel keeps their frames out of the pool. `false` then.
    fn forget(&mut self, at: usize) -> bool {
        if self.lost {
            return false;
        }
        let Buffer { id, made, ready, .. } = self.buffers[at];
        let detached = if ready { self.plain(&wire::detach_backing(id)) } else { Ok(()) };
        let released = detached.and_then(|()| if made { self.plain(&wire::unref(id)) } else { Ok(()) });
        if released.is_err() {
            self.lost = true;
            return false;
        }
        (self.buffers[at].made, self.buffers[at].ready) = (false, false);
        let dma = &mut self.dma;
        self.buffers[at].pieces.retain(|p| {
            let gone = dma.unmap(p.map);
            if gone {
                dma.drop_cap(p.frame);
            }
            !gone
        });
        if !self.buffers[at].pieces.is_empty() {
            return false;
        }
        self.buffers.swap_remove(at);
        true
    }

    // -----------------------------------------------------------------
    // Configurations
    // -----------------------------------------------------------------

    /// STAGE: the next output of the configuration (index 0 starts one).
    pub fn stage(&mut self, index: u64, output: u32, mode: u32, buffer: u32) -> Result<(), u64> {
        self.alive()?;
        if index == 0 {
            self.staged.clear();
        }
        if index != self.staged.len() as u64 || index >= DISPLAY_BACKEND_OUTPUTS_MAX {
            return Err(DISPLAY_BACKEND_E_BAD_ARG);
        }
        self.staged.push(Staged { output, mode, buffer });
        Ok(())
    }

    /// CHECK: whether the card can show the staged set.
    pub fn check(&mut self, count: u64) -> Result<(), u64> {
        self.plan(count).map(|_| ())
    }

    /// The staged set against the monitors, as scanouts to light.
    fn plan(&self, count: u64) -> Result<Vec<Lit>, u64> {
        self.alive()?;
        let staged = if count == 0 { &[][..] } else { &self.staged[..] };
        if count != staged.len() as u64 {
            return Err(DISPLAY_BACKEND_E_BAD_ARG);
        }
        let mut plan: Vec<Lit> = Vec::new();
        for s in staged {
            let connected = self.socket(s.output).is_some_and(|k| k.connected);
            if !connected || plan.iter().any(|l| l.output == s.output) {
                return Err(DISPLAY_BACKEND_E_BAD_OUTPUT);
            }
            let Some(mode) = self.modes(s.output).into_iter().find(|m| m.id == s.mode) else {
                return Err(DISPLAY_BACKEND_E_BAD_MODE);
            };
            plan.push(Lit { output: s.output, mode: s.mode, buffer: s.buffer, width: mode.width, height: mode.height });
        }
        Ok(plan)
    }

    /// Whether a ready buffer covers the scanout.
    fn covers(&self, l: &Lit) -> bool {
        self.buffer(l.buffer).is_some_and(|b| {
            b.ready && b.format != wire::CURSOR_FORMAT && b.width >= l.width && b.height >= l.height
        })
    }

    /// APPLY: the images go to the device first, the scanouts change
    /// after that, and the outputs left out go dark last.
    pub fn apply(&mut self, count: u64) -> Result<(), u64> {
        self.land(true);
        let plan = self.plan(count)?;
        if !plan.iter().all(|l| self.covers(l)) {
            return Err(DISPLAY_BACKEND_E_BAD_BUFFER);
        }
        for l in &plan {
            if let Err(fault) = self.upload(l.buffer, l.rect()) {
                return Err(self.status(fault, DISPLAY_BACKEND_E_UNTOUCHED));
            }
        }
        let before = core::mem::take(&mut self.lit);
        match self.switch(&before, &plan) {
            Ok(()) => {
                self.lit = plan;
                self.hide_dark_cursors()
            }
            Err(Fault::Dead) => Err(self.give_up()),
            Err(Fault::Refused) => match self.switch(&plan, &before) {
                Ok(()) => {
                    self.lit = before;
                    Err(DISPLAY_BACKEND_E_ROLLED_BACK)
                }
                Err(_) => Err(self.give_up()),
            },
        }
    }

    /// Moves the scanouts from one set to another.
    fn switch(&mut self, from: &[Lit], to: &[Lit]) -> Result<(), Fault> {
        for l in to {
            self.point(l)?;
        }
        for l in from.iter().filter(|l| !to.iter().any(|t| t.output == l.output)) {
            let off = Rect { x: 0, y: 0, w: 0, h: 0 };
            self.plain(&wire::set_scanout(l.output - 1, 0, off))?;
        }
        Ok(())
    }

    /// Points a scanout at its buffer and repaints it.
    fn point(&mut self, l: &Lit) -> Result<(), Fault> {
        self.plain(&wire::set_scanout(l.output - 1, l.buffer, l.rect()))?;
        self.plain(&wire::flush(l.buffer, l.rect()))
    }

    fn upload(&mut self, id: u32, rect: Rect) -> Result<(), Fault> {
        let pitch = self.buffer(id).map_or(0, |b| b.layout.pitch);
        self.plain(&wire::transfer(id, pitch, rect))
    }

    // -----------------------------------------------------------------
    // Presents
    // -----------------------------------------------------------------

    /// PRESENT: the damage of the shown buffer, or a flip to another
    /// one. A flip uploads the whole image: the device's copy of that
    /// buffer is as old as its last showing.
    pub fn present(&mut self, output: u32, id: u32, damage: Rect) -> Result<Flip, u64> {
        self.alive()?;
        let Some(&old) = self.lit.iter().find(|l| l.output == output) else {
            return Err(DISPLAY_BACKEND_E_BAD_OUTPUT);
        };
        if self.flights.iter().any(|f| f.next.output == output) {
            return Err(DISPLAY_BACKEND_E_BUSY);
        }
        let next = Lit { buffer: id, ..old };
        let Some(buffer) = self.buffer(id).filter(|_| self.covers(&next)) else {
            return Err(DISPLAY_BACKEND_E_BAD_BUFFER);
        };
        if damage.w == 0 || damage.h == 0 || buffer.whole().intersect(damage) != Some(damage) {
            return Err(DISPLAY_BACKEND_E_BAD_ARG);
        }
        let flip = id != old.buffer;
        let rect = if flip { next.rect() } else { damage };
        let mut chain = Vec::with_capacity(CHAIN_MAX);
        chain.push(wire::transfer(id, buffer.layout.pitch, rect));
        if flip {
            chain.push(wire::set_scanout(output - 1, id, next.rect()));
        }
        chain.push(wire::flush(id, rect));
        if self.control.start(slot(output), &chain).is_err() {
            return Err(self.give_up());
        }
        self.landed.retain(|l| l.output != output);
        self.flights.push(Flight { old, next });
        self.flip_state(output, !self.interrupts)
    }

    /// FLIP_STATE: how far the output's last present has come.
    pub fn flip_state(&mut self, output: u32, wait: bool) -> Result<Flip, u64> {
        self.land(wait);
        self.alive()?;
        if self.flights.iter().any(|f| f.next.output == output) {
            return Ok(Flip::Pending);
        }
        let landed = self.landed.iter_mut().find(|l| l.output == output).ok_or(DISPLAY_BACKEND_E_BAD_OUTPUT)?;
        landed.told = true;
        landed.end.map(Flip::Done)
    }

    /// Whether a present ended that the server has not heard of; it is
    /// about to.
    pub fn take_news(&mut self) -> bool {
        self.landed.iter_mut().fold(false, |news, l| news | !core::mem::replace(&mut l.told, true))
    }

    /// Books the chains that are through, or waits for all of them.
    pub fn land(&mut self, wait: bool) {
        for f in core::mem::take(&mut self.flights) {
            let end = if self.lost { Err(Dead) } else { self.control.chain(slot(f.next.output), wait) };
            let end = match end {
                Ok(None) => {
                    self.flights.push(f);
                    continue;
                }
                Ok(Some(true)) => {
                    if let Some(l) = self.lit.iter_mut().find(|l| l.output == f.next.output) {
                        *l = f.next;
                    }
                    Ok(self.control.now())
                }
                // A refused flip may have moved the scanout: put it back.
                Ok(Some(false)) if f.next != f.old => match self.point(&f.old) {
                    Ok(()) => Err(DISPLAY_BACKEND_E_ROLLED_BACK),
                    Err(_) => Err(self.give_up()),
                },
                Ok(Some(false)) => Err(DISPLAY_BACKEND_E_UNTOUCHED),
                Err(Dead) => Err(self.give_up()),
            };
            self.landed.push(Landed { output: f.next.output, end, told: false });
        }
    }

    // -----------------------------------------------------------------
    // Cursors
    // -----------------------------------------------------------------

    /// CURSOR_SET: the image goes to the device, then the cursor queue
    /// names it. The two queues know no common order, so each step is
    /// waited for.
    pub fn cursor_set(&mut self, c: Cursor) -> Result<(), u64> {
        self.alive()?;
        if !self.control.has_cursor() {
            return Err(DISPLAY_BACKEND_E_RESOURCES);
        }
        if !self.lit.iter().any(|l| l.output == c.output) {
            return Err(DISPLAY_BACKEND_E_BAD_OUTPUT);
        }
        if c.buffer != 0 {
            let size = DISPLAY_CURSOR_SIZE as u32;
            // The device takes a resource of exactly this size, and a
            // resource is as wide as its rows are apart.
            let fits = self.buffer(c.buffer).is_some_and(|b| {
                b.ready && b.format == wire::CURSOR_FORMAT && (b.width, b.height, b.layout.pitch) == (size, size, size)
            });
            if !fits || c.hot.0 >= size || c.hot.1 >= size {
                return Err(DISPLAY_BACKEND_E_BAD_BUFFER);
            }
            let whole = Rect { x: 0, y: 0, w: size, h: size };
            if let Err(fault) = self.upload(c.buffer, whole) {
                return Err(self.status(fault, DISPLAY_BACKEND_E_UNTOUCHED));
            }
        }
        if self.control.cursor(&wire::cursor(wire::UPDATE_CURSOR, c), true).is_err() {
            return Err(self.give_up());
        }
        self.cursors.retain(|k| k.output != c.output);
        if c.buffer != 0 {
            self.cursors.push(c);
        }
        Ok(())
    }

    /// CURSOR_MOVE.
    pub fn cursor_move(&mut self, output: u32, at: (u32, u32)) -> Result<(), u64> {
        self.alive()?;
        let c = self.cursors.iter_mut().find(|c| c.output == output).ok_or(DISPLAY_BACKEND_E_BAD_OUTPUT)?;
        c.at = at;
        match self.control.cursor(&wire::cursor(wire::MOVE_CURSOR, *c), false) {
            Ok(()) => Ok(()),
            Err(Dead) => Err(self.give_up()),
        }
    }

    /// Takes the cursors off the outputs that are not lit.
    fn hide_dark_cursors(&mut self) -> Result<(), u64> {
        let lit = &self.lit;
        let dark: Vec<Cursor> =
            self.cursors.iter().filter(|c| !lit.iter().any(|l| l.output == c.output)).copied().collect();
        for c in dark {
            if self.control.cursor(&wire::cursor(wire::UPDATE_CURSOR, Cursor { buffer: 0, ..c }), true).is_err() {
                return Err(self.give_up());
            }
            self.cursors.retain(|k| k.output != c.output);
        }
        Ok(())
    }

    /// The server is gone: every output dark, every buffer dropped.
    pub fn reset(&mut self) {
        self.staged.clear();
        self.land(true);
        self.landed.clear();
        if self.lost {
            return;
        }
        let lit = core::mem::take(&mut self.lit);
        if self.switch(&lit, &[]).is_err() || self.hide_dark_cursors().is_err() {
            self.lost = true;
            return;
        }
        for at in (0..self.buffers.len()).rev() {
            self.forget(at);
        }
    }
}

/// The chain of an output's presents.
fn slot(output: u32) -> usize {
    output as usize - 1
}
