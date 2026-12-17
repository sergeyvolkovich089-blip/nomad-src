//! The boot-framebuffer backend (DISPLAY.md §2.3, GOP): the one mode
//! the firmware set, and PRESENT as a copy of the damaged rectangle
//! from the RAM buffer into the write-combined framebuffer.
//!
//! The copy is synchronous: the reply to PRESENT leaves after the last
//! row is written and the WC buffers are drained (`sfence`), so the
//! client may draw into the buffer again at once. There is no idle
//! timer: an output that nobody presents to costs nothing.

use crate::core::{Mode, Scanout};
use crate::modeset::{Active, ApplyError, Backend, ModeInfo, Output, Refusal, Topology};
use alloc::vec;
use displayabi::{Rect, BYTES_PER_PIXEL};

/// The framebuffer as the bootloader left it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Geometry {
    pub width: u32,
    pub height: u32,
    /// The row stride, in pixels.
    pub pitch: u32,
    /// The pixel format (the boot protocol's FB_FMT_* word, the same
    /// numbers as DISPLAY_FORMAT_*).
    pub format: u64,
}

impl Geometry {
    /// Reads the `ROLE_DISPLAY` tranche entry: `badge` carries the
    /// `RES_FB` flags (width at bits 16..32, pitch at 32..48, format at
    /// 48..56), `aux` the span's pages with the height above bit 32.
    /// `None` for a geometry that does not fit its own span.
    pub fn from_tranche(badge: u64, aux: u64) -> Option<Self> {
        let width = (badge >> 16 & 0xFFFF) as u32;
        let pitch = (badge >> 32 & 0xFFFF) as u32;
        let format = badge >> 48 & 0xFF;
        let height = (aux >> 32) as u32;
        let pages = aux & 0xFFFF_FFFF;
        let bytes = pitch as u64 * height as u64 * BYTES_PER_PIXEL;
        let ok = width != 0
            && height != 0
            && pitch >= width
            && displayabi::format_known(format)
            && bytes <= pages * 4096;
        ok.then_some(Geometry { width, height, pitch, format })
    }
}

/// The id of the one output and the one mode of a GOP card.
pub const GOP_OUTPUT: u32 = 1;
pub const GOP_MODE: u32 = 1;

/// The GOP card's modeset face: one connected output, one fixed mode
/// (the firmware's), no hot-plug. A configuration is valid when it is
/// empty or names that output in that mode; the scanout itself never
/// changes, so programming it cannot fail. (Showing the committed
/// buffer is the server's copy, not the card's.)
pub struct GopCard {
    topology: Topology,
}

impl GopCard {
    pub fn new(geometry: Geometry, generation: u32) -> Self {
        let mode = ModeInfo {
            id: GOP_MODE,
            width: geometry.width,
            height: geometry.height,
            // Nominal: the GOP has no clock of its own.
            refresh_mhz: 60_000,
        };
        GopCard {
            topology: Topology {
                generation,
                revision: 1,
                outputs: vec![Output { id: GOP_OUTPUT, connected: true, modes: vec![mode] }],
            },
        }
    }
}

impl Backend for GopCard {
    fn topology(&self) -> &Topology {
        &self.topology
    }

    fn check(&mut self, active: &[Active]) -> Result<(), Refusal> {
        match active {
            [] => Ok(()),
            [a] if a.output == GOP_OUTPUT && a.mode == GOP_MODE => Ok(()),
            _ => Err(Refusal::BadOutput),
        }
    }

    fn apply(&mut self, _active: &[Active]) -> Result<(), ApplyError> {
        Ok(())
    }
}

/// The framebuffer, mapped write-combined at `base` in this process.
pub struct Gop {
    pub geometry: Geometry,
    pub base: u64,
}

impl Scanout for Gop {
    fn mode(&self) -> Mode {
        Mode { width: self.geometry.width, height: self.geometry.height, format: self.geometry.format }
    }

    fn present(&mut self, src_va: u64, src_pitch: u64, rect: Rect) {
        let dst_pitch = self.geometry.pitch as u64 * BYTES_PER_PIXEL;
        // SAFETY: the core passes a rectangle inside both the buffer
        // (mapped at `src_va` for the buffer's life) and the mode; the
        // framebuffer stays mapped for the process's life.
        unsafe { blit(src_va as *const u8, src_pitch, self.base as *mut u8, dst_pitch, rect) };
        drain_write_combining();
    }
}

/// Copies `rect` between two images with 4-byte pixels, rows `src_pitch`
/// and `dst_pitch` bytes apart. A rectangle as wide as both images'
/// rows is one copy.
///
/// # Safety
///
/// Both images must cover `rect` at their pitches.
pub unsafe fn blit(src: *const u8, src_pitch: u64, dst: *mut u8, dst_pitch: u64, rect: Rect) {
    let row_bytes = rect.w as usize * BYTES_PER_PIXEL as usize;
    let x_off = rect.x as u64 * BYTES_PER_PIXEL;
    if src_pitch == dst_pitch && rect.x == 0 && row_bytes as u64 == src_pitch {
        let start = rect.y as u64 * src_pitch;
        // SAFETY: the caller's contract; contiguous rows.
        unsafe {
            core::ptr::copy_nonoverlapping(
                src.add(start as usize),
                dst.add(start as usize),
                row_bytes * rect.h as usize,
            )
        };
        return;
    }
    for y in rect.y as u64..(rect.y + rect.h) as u64 {
        // SAFETY: the caller's contract; one row inside both images.
        unsafe {
            core::ptr::copy_nonoverlapping(
                src.add((y * src_pitch + x_off) as usize),
                dst.add((y * dst_pitch + x_off) as usize),
                row_bytes,
            )
        };
    }
}

/// Makes the write-combined stores visible before PRESENT answers.
fn drain_write_combining() {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: `sfence` has no operands and no effect besides ordering.
    unsafe {
        core::arch::asm!("sfence", options(nostack, preserves_flags))
    };
}
