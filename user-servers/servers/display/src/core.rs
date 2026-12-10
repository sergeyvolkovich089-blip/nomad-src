//! The display state machine: buffers, budgets, roles, revisions and
//! PRESENT. It is generic over two seams: [`Memory`] (the kernel's
//! frames, mappings and caps) and [`Scanout`] (the backend that puts
//! pixels on the output). The composition root instantiates it over
//! the real kernel and the boot framebuffer; the tests use fakes.
//!
//! The core never touches pixels. PRESENT validates the request, clips
//! the damage to the output and hands the backend one copy job in the
//! server's own view of the buffer.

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
    /// Drops a cap this server holds but will not keep (a stray cap a
    /// request carried, a minted ref whose reply was refused).
    fn drop_cap(&mut self, cap: u64);
    /// Kills every reference and mapping of the frame and returns its
    /// pages to the pool.
    fn free(&mut self, frame: u64);
}

/// The output's one mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mode {
    pub width: u32,
    pub height: u32,
    pub format: u64,
}

/// The backend that shows pixels.
pub trait Scanout {
    /// The current mode.
    fn mode(&self) -> Mode;
    /// Copies `rect` of the image at `src_va` (rows `src_pitch` bytes
    /// apart, 4 bytes per pixel) to the same place on the output. The
    /// caller guarantees the rectangle lies inside both the image and
    /// the mode. Returns when the pixels have reached the output.
    fn present(&mut self, src_va: u64, src_pitch: u64, rect: Rect);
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
}

/// The role a badge carries: its low 32 bits are the brand tag. The
/// high bits tell apart the clients a broker minted the same brand for.
pub const fn role_of(badge: u64) -> u64 {
    badge & 0xFFFF_FFFF
}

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

/// The display server's state.
pub struct Display<M: Memory, S: Scanout> {
    pub memory: M,
    pub scanout: S,
    /// The device instance generation (a restart or reset bumps it).
    pub generation: u32,
    /// The configuration revision (a modeset bumps it).
    pub config: u32,
    /// The present sequence (every accepted PRESENT bumps it).
    pub sequence: u64,
    slots: Vec<Option<Buffer>>,
    serial: u32,
}

impl<M: Memory, S: Scanout> Display<M, S> {
    pub fn new(memory: M, scanout: S, generation: u32) -> Self {
        let mut slots = Vec::new();
        slots.resize_with(SLOTS, || None);
        Display { memory, scanout, generation, config: 1, sequence: 0, slots, serial: 0 }
    }

    /// The live buffers (tests, diagnostics).
    pub fn buffers(&self) -> impl Iterator<Item = &Buffer> {
        self.slots.iter().flatten()
    }

    /// Serves one request from `badge`. Every cap the request carried
    /// is dropped: no operation of this version takes one.
    pub fn serve(&mut self, badge: u64, data: [u64; 4], caps: [u64; 4]) -> Answer {
        for cap in caps {
            if cap != VOID_CAP {
                self.memory.drop_cap(cap);
            }
        }
        let [op, tag, a, b] = data;
        match op {
            DISPLAY_OP_GET_INFO => self.get_info(badge, tag),
            DISPLAY_OP_BUF_CREATE => self.buf_create(badge, tag, a, b),
            DISPLAY_OP_BUF_PIECES => self.buf_pieces(badge, tag, a, b),
            DISPLAY_OP_BUF_DESTROY => self.buf_destroy(badge, tag, a),
            DISPLAY_OP_PRESENT => self.present(badge, tag, a, b),
            _ => Answer::status(tag, DISPLAY_E_BAD_OPCODE),
        }
    }

    /// The identity's last connection is gone: its buffers die.
    pub fn disconnected(&mut self, badge: u64) {
        let ids: Vec<u32> = self.buffers().filter(|b| b.owner == badge).map(|b| b.id).collect();
        for id in ids {
            self.destroy(id);
        }
    }

    fn get_info(&mut self, badge: u64, tag: u64) -> Answer {
        let mode = self.scanout.mode();
        let mut features = DISPLAY_FEATURE_PRESENT_SYNC;
        if is_master(badge) {
            features |= DISPLAY_FEATURE_MASTER;
        }
        let word = ModeWord { width: mode.width, height: mode.height, format: mode.format, features }.word();
        Answer::ok(tag, word, revision_word(self.generation, self.config))
    }

    fn buf_create(&mut self, badge: u64, tag: u64, size: u64, format: u64) -> Answer {
        let (width, height) = size_of_word(size);
        let max = DISPLAY_DIMENSION_MAX as u32;
        if width == 0 || height == 0 || width > max || height > max || !format_known(format) {
            return Answer::status(tag, DISPLAY_E_BAD_ARG);
        }
        if format != self.scanout.mode().format {
            return Answer::status(tag, DISPLAY_E_NOT_SUPPORTED);
        }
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
        };
        // The server's own view: every piece at its fixed stride.
        let va = buffer.va();
        let stride = 4096u64 << piece_order;
        for (i, &frame) in buffer.pieces.iter().enumerate() {
            if self.memory.map(frame, va + i as u64 * stride).is_err() {
                self.memory.unmap(va, i as u64 * stride);
                for &frame in &buffer.pieces {
                    self.memory.free(frame);
                }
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
            for frame in frames {
                self.memory.free(frame);
            }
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
        self.destroy(id);
        Answer::ok(tag, 0, 0)
    }

    /// Frees a buffer: the server's view first, then every client ref
    /// and mapping with the frames. The GOP backend copies, so no
    /// scanout holds the memory past its PRESENT.
    fn destroy(&mut self, id: u32) {
        let slot = (id & 0xFF) as usize;
        let Some(buffer) = self.slots[slot].take() else {
            return;
        };
        let stride = 4096u64 << buffer.piece_order;
        self.memory.unmap(buffer.va(), buffer.pieces.len() as u64 * stride);
        for frame in buffer.pieces {
            self.memory.free(frame);
        }
    }

    fn present(&mut self, badge: u64, tag: u64, target: u64, damage: u64) -> Answer {
        if !is_master(badge) {
            return Answer::status(tag, DISPLAY_E_DENIED);
        }
        if (target >> 32) as u32 != self.config {
            return Answer::status(tag, DISPLAY_E_STALE);
        }
        let Some(buffer) = self.owned(badge, target & 0xFFFF_FFFF) else {
            return Answer::status(tag, DISPLAY_E_BAD_BUFFER);
        };
        let whole = Rect { x: 0, y: 0, w: buffer.width, h: buffer.height };
        let rect = if damage == 0 { whole } else { Rect::from_word(damage) };
        if rect.w == 0 || rect.h == 0 || whole.intersect(rect) != Some(rect) {
            return Answer::status(tag, DISPLAY_E_BAD_ARG);
        }
        let mode = self.scanout.mode();
        let screen = Rect { x: 0, y: 0, w: mode.width, h: mode.height };
        let (va, pitch) = (buffer.va(), buffer.pitch as u64 * BYTES_PER_PIXEL);
        if let Some(visible) = screen.intersect(rect) {
            self.scanout.present(va, pitch, visible);
        }
        self.sequence += 1;
        Answer::ok(tag, self.sequence, 0)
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
