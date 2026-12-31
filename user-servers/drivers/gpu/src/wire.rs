//! The virtio-gpu 2D and cursor commands (virtio 1.3 §5.7.6),
//! little-endian bytes.

use alloc::vec::Vec;
use displayabi::{Cursor, Rect, DISPLAY_FORMAT_ARGB8888, DISPLAY_FORMAT_XBGR8888, DISPLAY_FORMAT_XRGB8888};

pub const GET_DISPLAY_INFO: u32 = 0x100;
pub const RESOURCE_CREATE_2D: u32 = 0x101;
pub const RESOURCE_UNREF: u32 = 0x102;
pub const SET_SCANOUT: u32 = 0x103;
pub const RESOURCE_FLUSH: u32 = 0x104;
pub const TRANSFER_TO_HOST_2D: u32 = 0x105;
pub const RESOURCE_ATTACH_BACKING: u32 = 0x106;
pub const RESOURCE_DETACH_BACKING: u32 = 0x107;
pub const UPDATE_CURSOR: u32 = 0x300;
pub const MOVE_CURSOR: u32 = 0x301;

pub const RESP_OK_NODATA: u32 = 0x1100;
pub const RESP_OK_DISPLAY_INFO: u32 = 0x1101;

/// The header of every command and response.
pub const HEADER: usize = 24;
/// The scanouts GET_DISPLAY_INFO always describes.
pub const SCANOUTS: usize = 16;
/// One scanout's record: a rectangle, `enabled`, `flags`.
const PMODE: usize = 24;
/// The GET_DISPLAY_INFO response.
pub const DISPLAY_INFO: usize = HEADER + SCANOUTS * PMODE;
/// RESOURCE_ATTACH_BACKING before its entries, and one entry.
pub const ATTACH_HEAD: usize = HEADER + 8;
pub const ATTACH_ENTRY: usize = 16;

/// A cursor queue command. The device answers none of them.
pub const CURSOR: usize = HEADER + 32;
/// The device's name of FORMAT_ARGB8888 (B8G8R8A8_UNORM).
pub const CURSOR_FORMAT: u32 = 1;

/// Asks the device to answer only when the command has taken effect.
const FLAG_FENCE: u32 = 1;

/// The device's name of a pixel format (`None`: the card cannot show it).
pub fn format_of(format: u64) -> Option<u32> {
    match format {
        DISPLAY_FORMAT_XRGB8888 => Some(2),   // B8G8R8X8_UNORM
        DISPLAY_FORMAT_XBGR8888 => Some(134), // R8G8B8X8_UNORM
        DISPLAY_FORMAT_ARGB8888 => Some(CURSOR_FORMAT),
        _ => None,
    }
}

/// A command under construction.
struct Command(Vec<u8>);

impl Command {
    fn new(kind: u32, room: usize) -> Self {
        Self::with_flags(kind, FLAG_FENCE, room)
    }

    fn with_flags(kind: u32, flags: u32, room: usize) -> Self {
        let mut c = Command(Vec::with_capacity(HEADER + room));
        // type, flags, fence_id, ctx_id, ring_idx and padding
        c.u32(kind).u32(flags).u64(0).u32(0).u32(0);
        c
    }

    fn u32(&mut self, v: u32) -> &mut Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }

    fn u64(&mut self, v: u64) -> &mut Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }

    fn rect(&mut self, r: Rect) -> &mut Self {
        self.u32(r.x).u32(r.y).u32(r.w).u32(r.h)
    }
}

pub fn get_display_info() -> Vec<u8> {
    Command::new(GET_DISPLAY_INFO, 0).0
}

pub fn create_2d(resource: u32, format: u32, width: u32, height: u32) -> Vec<u8> {
    let mut c = Command::new(RESOURCE_CREATE_2D, 16);
    c.u32(resource).u32(format).u32(width).u32(height);
    c.0
}

/// The image's memory: `(device address, bytes)` runs in image order.
pub fn attach_backing(resource: u32, runs: &[(u64, u32)]) -> Vec<u8> {
    let mut c = Command::new(RESOURCE_ATTACH_BACKING, 8 + runs.len() * ATTACH_ENTRY);
    c.u32(resource).u32(runs.len() as u32);
    for &(addr, len) in runs {
        c.u64(addr).u32(len).u32(0);
    }
    c.0
}

pub fn detach_backing(resource: u32) -> Vec<u8> {
    let mut c = Command::new(RESOURCE_DETACH_BACKING, 8);
    c.u32(resource).u32(0);
    c.0
}

pub fn unref(resource: u32) -> Vec<u8> {
    let mut c = Command::new(RESOURCE_UNREF, 8);
    c.u32(resource).u32(0);
    c.0
}

/// Resource 0 turns the scanout off.
pub fn set_scanout(scanout: u32, resource: u32, rect: Rect) -> Vec<u8> {
    let mut c = Command::new(SET_SCANOUT, 24);
    c.rect(rect).u32(scanout).u32(resource);
    c.0
}

/// Copies `rect` from the guest's image, rows `pitch` pixels apart, into
/// the device's. The offset is where the rectangle starts in the former.
pub fn transfer(resource: u32, pitch: u32, rect: Rect) -> Vec<u8> {
    let offset = (rect.y as u64 * pitch as u64 + rect.x as u64) * displayabi::BYTES_PER_PIXEL;
    let mut c = Command::new(TRANSFER_TO_HOST_2D, 32);
    c.rect(rect).u64(offset).u32(resource).u32(0);
    c.0
}

pub fn flush(resource: u32, rect: Rect) -> Vec<u8> {
    let mut c = Command::new(RESOURCE_FLUSH, 24);
    c.rect(rect).u32(resource).u32(0);
    c.0
}

/// UPDATE_CURSOR and MOVE_CURSOR. Both name the image: a move without
/// one hides the cursor. The device is told the image's corner, which
/// is left of or above the output when the hot spot is near its edge.
pub fn cursor(kind: u32, c: Cursor) -> Vec<u8> {
    let mut out = Command::with_flags(kind, 0, 32);
    let corner = (c.at.0.wrapping_sub(c.hot.0), c.at.1.wrapping_sub(c.hot.1));
    out.u32(c.output - 1).u32(corner.0).u32(corner.1).u32(0);
    out.u32(c.buffer).u32(c.hot.0).u32(c.hot.1).u32(0);
    out.0
}

fn word(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

/// The response's type word.
pub fn response(bytes: &[u8]) -> Option<u32> {
    word(bytes, 0)
}

/// Scanout `i` of a GET_DISPLAY_INFO response: its size and whether a
/// monitor is there.
pub fn scanout(bytes: &[u8], i: usize) -> Option<(u32, u32, bool)> {
    let at = HEADER + i * PMODE;
    Some((word(bytes, at + 8)?, word(bytes, at + 12)?, word(bytes, at + 16)? != 0))
}
