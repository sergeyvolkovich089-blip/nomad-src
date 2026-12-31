//! `wl_shm` on the compositor side: pools and buffers over frame caps.
//!
//! On Linux a pool is a file descriptor the compositor `mmap`s. On
//! nomad it is a frame cap (the `h` argument of `wl_shm.create_pool`).
//! The compositor maps it **pinned** ([`Link::map`]), so a client that
//! revokes or frees its frame while we read cannot fault the compositor:
//! the pages stay until the pool is closed.
//!
//! Sizes are never taken from the client alone. The pool's declared
//! size must fit the frame's real page count (asked of the kernel), and
//! every buffer must fit the declared size. Growing a pool
//! (`wl_shm_pool.resize`) is allowed up to the frame's real size: a
//! frame cannot grow, so a client that needs more memory makes a new
//! pool.

use crate::link::{Link, Mapped};
use nomad::caps::Cap;

/// The `wl_shm.error` codes.
pub mod error {
    pub const INVALID_FORMAT: u32 = 0;
    pub const INVALID_STRIDE: u32 = 1;
    pub const INVALID_FD: u32 = 2;
}

/// The `wl_shm.format` codes every compositor must accept.
pub const FORMAT_ARGB8888: u32 = 0;
pub const FORMAT_XRGB8888: u32 = 1;

/// Why a pool or buffer was refused; `code` is the `wl_shm.error`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShmError {
    pub code: u32,
    pub reason: &'static str,
}

const fn refuse(code: u32, reason: &'static str) -> ShmError {
    ShmError { code, reason }
}

/// A mapped pool.
#[derive(Debug)]
pub struct ShmPool {
    frame: Cap,
    mapped: Mapped,
    size: usize,
}

impl ShmPool {
    /// Maps the client's frame as a pool of `size` bytes. The frame cap
    /// is the pool's from now on (released by [`ShmPool::close`], or
    /// right here on a refusal).
    pub fn open(link: &mut dyn Link, frame: Cap, size: i32) -> Result<ShmPool, ShmError> {
        let opened = (|| {
            if size <= 0 {
                return Err(refuse(error::INVALID_FD, "invalid size"));
            }
            let pages = link.frame_pages(frame).map_err(|_| refuse(error::INVALID_FD, "not a frame"))?;
            if size as usize > pages * 4096 {
                return Err(refuse(error::INVALID_FD, "size exceeds the frame"));
            }
            let mapped = link.map(frame, pages, false).map_err(|_| refuse(error::INVALID_FD, "cannot map the frame"))?;
            Ok(ShmPool { frame, mapped, size: size as usize })
        })();
        if opened.is_err() {
            link.release(frame);
        }
        opened
    }

    /// `wl_shm_pool.resize`: pools only grow, and never past the frame.
    pub fn resize(&mut self, size: i32) -> Result<(), ShmError> {
        if size <= 0 || (size as usize) < self.size {
            return Err(refuse(error::INVALID_FD, "shrinking pool invalid"));
        }
        if size as usize > self.mapped.len {
            return Err(refuse(error::INVALID_FD, "size exceeds the frame"));
        }
        self.size = size as usize;
        Ok(())
    }

    /// The declared size.
    pub fn size(&self) -> usize {
        self.size
    }

    /// The pool's first byte in this process.
    pub fn data(&self) -> *mut u8 {
        self.mapped.base
    }

    /// Unmaps the pool and drops the frame cap.
    pub fn close(self, link: &mut dyn Link) {
        link.unmap(self.mapped);
        link.release(self.frame);
    }

    /// Checks a `wl_shm_pool.create_buffer` against this pool.
    pub fn check_buffer(&self, b: &ShmBuffer) -> Result<(), ShmError> {
        if b.width <= 0 || b.height <= 0 || b.stride <= 0 || b.offset < 0 {
            return Err(refuse(error::INVALID_STRIDE, "invalid width, height or stride"));
        }
        let min_stride = (b.width as i64) * bytes_per_pixel(b.format).ok_or(refuse(error::INVALID_FORMAT, "invalid format"))? as i64;
        if (b.stride as i64) < min_stride {
            return Err(refuse(error::INVALID_STRIDE, "invalid width, height or stride"));
        }
        let end = b.offset as i64 + b.stride as i64 * (b.height as i64 - 1) + min_stride;
        if end > self.size as i64 {
            return Err(refuse(error::INVALID_STRIDE, "invalid width, height or stride"));
        }
        Ok(())
    }
}

/// A buffer's geometry inside its pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShmBuffer {
    pub offset: i32,
    pub width: i32,
    pub height: i32,
    /// Bytes per row.
    pub stride: i32,
    pub format: u32,
}

/// The pixel size of the 32-bit formats this compositor side knows
/// (`argb8888`, `xrgb8888` and the fourcc 32-bit RGB orders).
pub fn bytes_per_pixel(format: u32) -> Option<u32> {
    const FOURCC_32: [&[u8; 4]; 8] = [b"AR24", b"XR24", b"AB24", b"XB24", b"RA24", b"RX24", b"BA24", b"BX24"];
    if format == FORMAT_ARGB8888 || format == FORMAT_XRGB8888 {
        return Some(4);
    }
    FOURCC_32.iter().any(|c| u32::from_le_bytes(**c) == format).then_some(4)
}
