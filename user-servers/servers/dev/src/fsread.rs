//! The manifest reads: a small FS client over the [`CallTransport`]
//! and [`KernelSeam`] seams — the same dialogue the link server's
//! `FsSource` speaks (one frame per `FS_READ` ride, drawn from a pool
//! and mapped into the caller's own window), grown the two ways Dev
//! needs: `FS_OPEN` (inline and `OPEN_BUF` paths — driver ELFs have
//! long names) and both READ reply shapes.
//!
//! The mode-1 zero-copy shape (the reply's caps[0] carries a read-only
//! sub-window cap instead of filling the frame) is consumed when the
//! window is page-aligned — `SYS_FRAME_INFO` + `SYS_MAP`, the L3
//! shape; an unaligned window refuses with [`FsError::Io`] (the
//! ConstFS format will pin file alignment — the sidecar and image
//! windows it grants will be page-granular, the loader's module-window
//! convention). The ride frame drawn for such a read is the documented
//! waste, the same coin the link server's L2 copy path spends.

use alloc::string::String;
use alloc::vec::Vec;

use crate::transport::{map_flags, CallTransport, KernelSeam};
use fs::{
    Reply, FS_E_BAD_HANDLE, FS_E_NAME_TOO_LONG, FS_E_NOT_FOUND, FS_OP_CLOSE, FS_OP_OPEN,
    FS_OP_OPEN_BUF, FS_OP_READ, FS_OP_READDIR, FS_OP_XGET, FS_PAGE_SIZE, VOID_CAP, FS_E_NOATTR,
};

/// The read window in Dev's own address space: disjoint from the link
/// server's image window (`0x0000_1000_…`), the disk server's frame
/// window (`0x0000_3000_…`) and the table page window below — the VA
/// ranges are per-server, collisions impossible by construction. The
/// window bumps forward per mapping and never rewinds (VA space is not
/// the scarce resource; simplicity is — the disk resolver's rule).
pub const FS_WINDOW: u64 = 0x0000_4000_0000_0000;

/// Writes `v` as the lowest `out.len()` hex digits (a boot-log line's
/// value word — small codes stay readable, `6` not `00000006`'s high
/// zero nibbles-only view).
pub fn hex_into(out: &mut [u8], v: u64) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let n = out.len();
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = DIGITS[((v >> ((n - 1 - i) * 4)) & 0xF) as usize];
    }
}

/// One plain 32-byte stage line on the log ring (the honest nomad v1
/// — `SYS_LOG` is a PORT.md gap, [`nomad::log`] is the in-process
/// voice).
pub fn stage_line(text: &[u8; 32]) {
    nomad::log::log(text);
}

/// One 32-byte stage line with an 8-digit hex word stamped at `at`.
pub fn hex_stage(text: &[u8; 32], v: u64, at: usize) {
    let mut line: [u8; 32] = *text;
    hex_into(&mut line[at..at + 8], v);
    nomad::log::log(&line);
}

/// The fork of a driver image that carries its driver manifest
/// (`<driver …>` XML): the manifest rides with the image through copy, rename and remove.
pub const DRIVER_FORK: &str = "nomad.driver";

/// Why an FS dialogue refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsError {
    NotFound,
    BadHandle,
    NameTooLong,
    /// The backing failed, spoke a shape the client does not consume,
    /// or the kernel refused a draw/map.
    Io,
    /// Dev's own memory ran out (a frame draw).
    NoMemory,
}

/// The FS client. Owns the transports and the authorities they need
/// (Dev's own proc and pool caps); the FS endpoint cap itself is a
/// *per-call* argument — Dev's own session and a `DEV_LOAD` caller's
/// session are the same dialogue with different caps (the brand rides
/// the cap, the session rule is the FS's).
pub struct FsClient<C: CallTransport, K: KernelSeam> {
    pub calls: C,
    pub kernel: K,
    proc: u64,
    pool: u64,
    window: u64,
    tag: u64,
}

impl<C: CallTransport, K: KernelSeam> FsClient<C, K> {
    /// Composes over the transports with Dev's own authorities.
    pub fn new(calls: C, kernel: K, own_proc: u64, own_pool: u64) -> Self {
        Self { calls, kernel, proc: own_proc, pool: own_pool, window: FS_WINDOW, tag: 0 }
    }

    /// Re-seats the window base (tests: host memory).
    pub fn set_window(&mut self, base: u64) {
        self.window = base;
    }

    /// Claims the next window page.
    fn take_window(&mut self) -> u64 {
        let virt = self.window;
        self.window += FS_PAGE_SIZE;
        virt
    }

    /// One CALL with the tag discipline: the tag is taken from the
    /// client's monotone counter, stamped into `data[1]` (the
    /// protocol's second slot), and the reply must echo it — or the
    /// dialogue is corrupt.
    fn call(&mut self, fs_cap: u64, mut data: [u64; 4], caps: [u64; 4]) -> Result<Reply, FsError> {
        let tag = self.tag;
        self.tag += 1;
        data[1] = tag;
        let (raw, rdata, rcaps) = self.calls.call(fs_cap, data, caps);
        if raw != 0 {
            // The log ring is the only channel — the raw CALL refusal
            // (transport-level: bad cap, wrong brand) must reach it.
            let mut line: [u8; 32] = *b"dev: fs raw err=XXXXXXXX........";
            hex_into(&mut line[16..24], raw);
            nomad::log::log(&line);
            return Err(FsError::Io);
        }
        let reply = Reply::decode(&rdata, &rcaps);
        if reply.tag != tag {
            let mut line: [u8; 32] = *b"dev: fs tag want got=XXXXXXXX...";
            hex_into(&mut line[20..28], reply.tag);
            nomad::log::log(&line);
            return Err(FsError::Io);
        }
        Ok(reply)
    }

    /// `FS_OPEN` by path — inline when it fits the two path slots,
    /// `FS_OPEN_BUF` (the path in a drawn frame) when it does not.
    /// Returns `(handle, size)`.
    pub fn open(&mut self, fs_cap: u64, path: &str) -> Result<(u64, u64), FsError> {
        let bytes = path.as_bytes();
        if bytes.len() + 1 > FS_PAGE_SIZE as usize {
            // No frame holds the path — the honest refusal.
            return Err(FsError::NameTooLong);
        }
        match fs::encode_path(path) {
            Some(slots) => {
                let reply =
                    self.call(fs_cap, [FS_OP_OPEN, 0, slots[0], slots[1]], [VOID_CAP; 4])?;
                self.open_reply(reply)
            }
            None => {
                // The long-path ride: one frame, the NUL-terminated
                // path written through the window, one CALL.
                let frame =
                    self.kernel.pool_alloc(self.pool, 0).map_err(|_| FsError::NoMemory)?;
                let virt = self.take_window();
                if self
                    .kernel
                    .map(self.proc, virt, 1,
                        map_flags::READ | map_flags::WRITE, frame)
                    .is_err()
                {
                    return Err(FsError::Io);
                }
                // SAFETY: the window page covers exactly the frame
                // just mapped, valid until the unmap below; the path
                // fits (checked above) and the NUL rides its end.
                unsafe {
                    core::ptr::copy_nonoverlapping(bytes.as_ptr(), virt as *mut u8, bytes.len());
                    core::ptr::write_volatile((virt + bytes.len() as u64) as *mut u8, 0);
                }
                let reply = self.call(
                    fs_cap,
                    [FS_OP_OPEN_BUF, 0, 0, 0],
                    [frame, VOID_CAP, VOID_CAP, VOID_CAP],
                );
                let _ = self.kernel.unmap(self.proc, virt, 1);
                self.open_reply(reply?)
            }
        }
    }

    fn open_reply(&mut self, reply: Reply) -> Result<(u64, u64), FsError> {
        match reply.status {
            fs::FS_OK => Ok((reply.result0, reply.result1)),
            FS_E_NOT_FOUND => Err(FsError::NotFound),
            FS_E_BAD_HANDLE => Err(FsError::BadHandle),
            FS_E_NAME_TOO_LONG => Err(FsError::NameTooLong),
            other => {
                hex_stage(b"dev: fs open status=XXXXXXXX....", other, 20);
                Err(FsError::Io)
            }
        }
    }

    /// `FS_READ` the whole file into a Vec — page rides until a short
    /// read, both reply shapes consumed (the frame the FS filled; the
    /// page-aligned sub-window the FS handed back).
    pub fn read_all(&mut self, fs_cap: u64, handle: u64) -> Result<Vec<u8>, FsError> {
        let mut out = Vec::new();
        let mut offset = 0u64;
        loop {
            let frame =
                self.kernel.pool_alloc(self.pool, 0).map_err(|_| FsError::NoMemory)?;
            let virt = self.take_window();
            if self
                .kernel
                .map(self.proc, virt, 1,
                    map_flags::READ | map_flags::WRITE, frame)
                .is_err()
            {
                hex_stage(b"dev: fs ride map va=XXXXXXXX....", virt >> 16, 20);
                return Err(FsError::Io);
            }
            let reply = self.call(
                fs_cap,
                [FS_OP_READ, 0, handle, offset],
                [frame, VOID_CAP, VOID_CAP, VOID_CAP],
            );
            let reply = match reply {
                Ok(reply) => reply,
                Err(e) => {
                    let _ = self.kernel.unmap(self.proc, virt, 1);
                    return Err(e);
                }
            };
            let status = reply.status;
            let n = reply.result0;
            if status != fs::FS_OK {
                let _ = self.kernel.unmap(self.proc, virt, 1);
                hex_stage(b"dev: fs read status=XXXXXXXX....", status, 20);
                return Err(match status {
                    FS_E_NOT_FOUND => FsError::NotFound,
                    FS_E_BAD_HANDLE => FsError::BadHandle,
                    _ => FsError::Io,
                });
            }
            if n > FS_PAGE_SIZE {
                let _ = self.kernel.unmap(self.proc, virt, 1);
                return Err(FsError::Io);
            }
            if reply.window_cap != VOID_CAP {
                // The mode-1 shape: release the ride frame first, then
                // map the granted window over the same page — the FS
                // capped exactly this read's range into it.
                let _ = self.kernel.unmap(self.proc, virt, 1);
                // One READ moves at most one page: without the kernel's
                // geometry answer (the Real seam's CAP_INFO gap) the
                // sub-window is that one page.
                let wpages = self.kernel.frame_info(reply.window_cap).unwrap_or(1);
                if wpages == 0 {
                    return Err(FsError::Io);
                }
                if self
                    .kernel
                    .map(self.proc, virt, wpages, map_flags::READ, reply.window_cap)
                    .is_err()
                {
                    hex_stage(b"dev: fs window map cap=XXXXXXXX.", reply.window_cap, 23);
                    return Err(FsError::Io);
                }
                // SAFETY: the window covers the mapped sub-window's
                // pages; the file's `n` bytes sit at its head.
                let chunk =
                    unsafe { core::slice::from_raw_parts(virt as *const u8, n as usize) };
                out.extend_from_slice(chunk);
                let _ = self.kernel.unmap(self.proc, virt, wpages);
            } else {
                // SAFETY: the frame the FS filled — the window covers
                // exactly it.
                let chunk =
                    unsafe { core::slice::from_raw_parts(virt as *const u8, n as usize) };
                out.extend_from_slice(chunk);
                let _ = self.kernel.unmap(self.proc, virt, 1);
            }
            offset += n;
            if n < FS_PAGE_SIZE {
                return Ok(out);
            }
        }
    }

    /// `FS_CLOSE` — best-effort by the caller's choice (a handle that
    /// outlives the read is the caller's leak, not an error path).
    pub fn close(&mut self, fs_cap: u64, handle: u64) -> Result<(), FsError> {
        let reply = self.call(fs_cap, [FS_OP_CLOSE, 0, handle, 0], [VOID_CAP; 4])?;
        match reply.status {
            fs::FS_OK | FS_E_BAD_HANDLE => Ok(()),
            _ => Err(FsError::Io),
        }
    }

    /// `FS_READ` the whole file **through one ride frame** — the
    /// streaming hasher's transport (the spawn's image-pin check):
    /// the frame is drawn and mapped once, every page reads into it,
    /// `consume` sees the file in order, the mapping goes away at the
    /// end. One frame per *file* instead of one per *page* — the pool
    /// has no free, and a 90 KiB image must not cost 23 permanent
    /// pages to verify. Both reply shapes are consumed
    /// ([`FsClient::read_all`]'s discipline).
    pub fn hash_file(
        &mut self,
        fs_cap: u64,
        handle: u64,
        consume: &mut dyn FnMut(&[u8]),
    ) -> Result<(), FsError> {
        let frame =
            self.kernel.pool_alloc(self.pool, 0).map_err(|_| FsError::NoMemory)?;
        let virt = self.take_window();
        if self
            .kernel
            .map(self.proc, virt, 1,
                map_flags::READ | map_flags::WRITE, frame)
            .is_err()
        {
            return Err(FsError::Io);
        }
        let streamed = self.hash_streamed(fs_cap, handle, frame, virt, consume);
        let _ = self.kernel.unmap(self.proc, virt, 1);
        streamed
    }

    /// Reads the whole file at `path` into a fresh RAM frame (order
    /// rounded up from its size) and returns `(frame cap, byte length,
    /// SHA-256)` — the staging of one firmware file. The frame stays
    /// Dev's, read-write mapped only for the copy; a file over `max`
    /// bytes, an empty one or any failure frees the frame again and
    /// answers the error. The digest is the caller's to compare with
    /// the pin: a frame holding the wrong bytes must never be granted.
    pub fn load_into_frame(
        &mut self,
        fs_cap: u64,
        path: &str,
        max: u64,
    ) -> Result<(u64, u64, [u8; 32]), FsError> {
        use sha2::{Digest, Sha256};
        let (handle, size) = self.open(fs_cap, path)?;
        if size == 0 || size > max {
            let _ = self.close(fs_cap, handle);
            return Err(FsError::Io);
        }
        let pages = size.div_ceil(FS_PAGE_SIZE);
        let order = pages.next_power_of_two().trailing_zeros() as u64;
        let span = 1u64 << order;
        let frame = match self.kernel.pool_alloc(self.pool, order) {
            Ok(frame) => frame,
            Err(_) => {
                let _ = self.close(fs_cap, handle);
                return Err(FsError::NoMemory);
            }
        };
        // The destination window: `span` pages from the bump (the same
        // never-rewind rule `take_window` keeps — Dev's VA is plenty).
        let dst = self.window;
        self.window += span * FS_PAGE_SIZE;
        if self
            .kernel
            .map(self.proc, dst, span, map_flags::READ | map_flags::WRITE, frame)
            .is_err()
        {
            let _ = self.close(fs_cap, handle);
            self.kernel.cap_drop(frame);
            return Err(FsError::Io);
        }
        let mut hasher = Sha256::new();
        let mut at = 0u64;
        let streamed = self.hash_file(fs_cap, handle, &mut |chunk| {
            let room = size.saturating_sub(at) as usize;
            let take = chunk.len().min(room);
            // SAFETY: `dst` maps `span` pages >= `size`; `at + take`
            // never passes `size`.
            unsafe {
                core::ptr::copy_nonoverlapping(chunk.as_ptr(), (dst + at) as *mut u8, take);
            }
            hasher.update(&chunk[..take]);
            at += take as u64;
        });
        let _ = self.kernel.unmap(self.proc, dst, span);
        let _ = self.close(fs_cap, handle);
        match streamed {
            Ok(()) if at == size => Ok((frame, size, hasher.finalize().into())),
            other => {
                self.kernel.cap_drop(frame);
                Err(other.err().unwrap_or(FsError::Io))
            }
        }
    }

    /// The stream loop: page-by-page `FS_READ` into the one window,
    /// both reply shapes, the ride frame's mapping restored after a
    /// mode-1 page grants its own window.
    fn hash_streamed(
        &mut self,
        fs_cap: u64,
        handle: u64,
        frame: u64,
        virt: u64,
        consume: &mut dyn FnMut(&[u8]),
    ) -> Result<(), FsError> {
        let mut offset = 0u64;
        loop {
            let reply = self.call(
                fs_cap,
                [FS_OP_READ, 0, handle, offset],
                [frame, VOID_CAP, VOID_CAP, VOID_CAP],
            )?;
            let status = reply.status;
            let n = reply.result0;
            if status != fs::FS_OK {
                return Err(match status {
                    FS_E_NOT_FOUND => FsError::NotFound,
                    FS_E_BAD_HANDLE => FsError::BadHandle,
                    _ => FsError::Io,
                });
            }
            if n > FS_PAGE_SIZE {
                return Err(FsError::Io);
            }
            if reply.window_cap != VOID_CAP {
                // The mode-1 shape: the granted window replaces ours
                // for this page; ours comes back after (the next page
                // reads into the ride frame again).
                let _ = self.kernel.unmap(self.proc, virt, 1);
                // One READ moves at most one page: without the kernel's
                // geometry answer (the Real seam's CAP_INFO gap) the
                // sub-window is that one page.
                let wpages = self.kernel.frame_info(reply.window_cap).unwrap_or(1);
                if wpages == 0 {
                    return Err(FsError::Io);
                }
                self.kernel
                    .map(self.proc, virt, wpages, map_flags::READ, reply.window_cap)
                    .map_err(|_| FsError::Io)?;
                // SAFETY: the window covers the mapped sub-window's
                // pages; this read's `n` bytes sit at its head.
                let chunk =
                    unsafe { core::slice::from_raw_parts(virt as *const u8, n as usize) };
                consume(chunk);
                let _ = self.kernel.unmap(self.proc, virt, wpages);
                self.kernel
                    .map(self.proc, virt, 1,
                        map_flags::READ | map_flags::WRITE, frame)
                    .map_err(|_| FsError::Io)?;
            } else {
                // SAFETY: the frame the FS filled — the window covers
                // exactly the ride frame.
                let chunk =
                    unsafe { core::slice::from_raw_parts(virt as *const u8, n as usize) };
                consume(chunk);
            }
            offset += n;
            if n < FS_PAGE_SIZE {
                return Ok(());
            }
        }
    }

    /// Open, read, close — the manifest byte source.
    pub fn read_file(&mut self, fs_cap: u64, path: &str) -> Result<Vec<u8>, FsError> {
        let (handle, _size) = self.open(fs_cap, path)?;
        let bytes = self.read_all(fs_cap, handle);
        let _ = self.close(fs_cap, handle);
        bytes
    }

    /// `XGET` of the named fork of an open file: one frame carries the
    /// name in and the value back. `NotFound` when the file carries no
    /// such fork.
    pub fn read_fork(&mut self, fs_cap: u64, handle: u64, name: &str) -> Result<Vec<u8>, FsError> {
        if name.len() + 1 > FS_PAGE_SIZE as usize {
            return Err(FsError::NameTooLong);
        }
        let frame = self.kernel.pool_alloc(self.pool, 0).map_err(|_| FsError::NoMemory)?;
        let virt = self.take_window();
        if self.kernel.map(self.proc, virt, 1, map_flags::READ | map_flags::WRITE, frame).is_err() {
            return Err(FsError::Io);
        }
        // SAFETY: the window page covers the frame just mapped, valid
        // until the unmap below; the name fits (checked above).
        unsafe {
            core::ptr::copy_nonoverlapping(name.as_ptr(), virt as *mut u8, name.len());
            core::ptr::write_volatile((virt + name.len() as u64) as *mut u8, 0);
        }
        let reply = self.call(fs_cap, [FS_OP_XGET, 0, handle, 0], [frame, VOID_CAP, VOID_CAP, VOID_CAP]);
        let out = match reply {
            Ok(r) if r.status == fs::FS_OK && r.result0 <= FS_PAGE_SIZE => {
                // SAFETY: the FS wrote `result0` bytes at the frame's head.
                Ok(unsafe { core::slice::from_raw_parts(virt as *const u8, r.result0 as usize) }.to_vec())
            }
            Ok(r) if r.status == FS_E_NOATTR || r.status == FS_E_NOT_FOUND => Err(FsError::NotFound),
            Ok(r) if r.status == FS_E_BAD_HANDLE => Err(FsError::BadHandle),
            Ok(_) => Err(FsError::Io),
            Err(e) => Err(e),
        };
        let _ = self.kernel.unmap(self.proc, virt, 1);
        out
    }

    /// The driver manifest of the image at `path` (its [`DRIVER_FORK`]);
    /// `NotFound` — the file is no driver.
    pub fn read_manifest(&mut self, fs_cap: u64, path: &str) -> Result<Vec<u8>, FsError> {
        let (handle, _size) = self.open(fs_cap, path)?;
        let bytes = self.read_fork(fs_cap, handle, DRIVER_FORK);
        let _ = self.close(fs_cap, handle);
        bytes
    }

    /// The names of the files in directory `path`.
    pub fn list(&mut self, fs_cap: u64, path: &str) -> Result<Vec<String>, FsError> {
        let (handle, _size) = self.open(fs_cap, path)?;
        let names = self.list_open(fs_cap, handle);
        let _ = self.close(fs_cap, handle);
        names
    }

    fn list_open(&mut self, fs_cap: u64, handle: u64) -> Result<Vec<String>, FsError> {
        let frame = self.kernel.pool_alloc(self.pool, 0).map_err(|_| FsError::NoMemory)?;
        let virt = self.take_window();
        if self.kernel.map(self.proc, virt, 1, map_flags::READ | map_flags::WRITE, frame).is_err() {
            return Err(FsError::Io);
        }
        let mut names = Vec::new();
        let mut cookie = 0;
        let out = loop {
            let reply = match self.call(
                fs_cap,
                [FS_OP_READDIR, 0, handle, cookie],
                [frame, VOID_CAP, VOID_CAP, VOID_CAP],
            ) {
                Ok(r) if r.status == fs::FS_OK && r.result0 <= FS_PAGE_SIZE => r,
                Ok(_) => break Err(FsError::Io),
                Err(e) => break Err(e),
            };
            // SAFETY: the FS wrote `result0` bytes into the frame mapped
            // at the window.
            let mut bytes = unsafe { core::slice::from_raw_parts(virt as *const u8, reply.result0 as usize) };
            while let Some((stat, next)) = fs::Stat::decode(bytes) {
                if stat.kind == fs::FS_KIND_FILE {
                    names.push(String::from(stat.name));
                }
                bytes = &bytes[next..];
            }
            if reply.result0 == 0 || reply.result1 == fs::FS_READDIR_END {
                break Ok(names);
            }
            cookie = reply.result1;
        };
        let _ = self.kernel.unmap(self.proc, virt, 1);
        out
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::transport::fake::{Call as KCall, FakeCalls, FakeKernel};
    use alloc::vec;

    const FS: u64 = 11;
    const PAGE: u64 = FS_PAGE_SIZE;

    /// Host memory standing in for the read window: two pages, the
    /// tests stamp them the way the FS would fill the frames.
    struct WindowMem {
        buf: Vec<u8>,
    }

    impl WindowMem {
        fn new(pages: usize) -> Self {
            Self { buf: vec![0u8; pages * PAGE as usize] }
        }

        fn base(&self) -> u64 {
            self.buf.as_ptr() as u64
        }

        fn stamp(&mut self, page: usize, bytes: &[u8]) {
            let at = page * PAGE as usize;
            self.buf[at..at + bytes.len()].copy_from_slice(bytes);
        }
    }

    /// The re-stamping transport: every FS_READ reply copies the right
    /// page of the file into the window the way a real FS fills the
    /// ride frame — a multi-page stream reads *different* bytes at
    /// the same VA, and a static fake would hash one page thrice.
    struct RestampCalls {
        replies: std::vec::Vec<(u64, [u64; 4], [u64; 4])>,
        at: usize,
        window: u64,
        file: std::vec::Vec<u8>,
        calls: std::vec::Vec<(u64, [u64; 4], [u64; 4])>,
    }

    impl RestampCalls {
        fn reply(&mut self, status: u64, r0: u64, r1: u64) {
            self.replies.push((0, [0, status, r0, r1], [VOID_CAP, u64::MAX, u64::MAX, u64::MAX]));
        }
    }

    impl CallTransport for RestampCalls {
        fn call(&mut self, ep: u64, data: [u64; 4], caps: [u64; 4])
            -> (u64, [u64; 4], [u64; 4]) {
            self.calls.push((ep, data, caps));
            let mut reply = self.replies[self.at];
            self.at += 1;
            reply.1[0] = data[1]; // the tag discipline: echo the caller's
            if data[0] == fs::FS_OP_READ {
                let offset = data[3] as usize;
                let n = reply.1[2] as usize;
                let n = n.min(self.file.len() - offset);
                // SAFETY: the window points at the test's host buffer
                // (page-aligned, alive for the call); the copy stays
                // inside the page the ride frame maps.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        self.file[offset..].as_ptr(),
                        self.window as *mut u8,
                        n,
                    );
                }
            }
            reply
        }
    }

    /// The streaming hash transport: one ride frame, page-by-page, the
    /// true digest — a 2.5-page file through three FS_READ round
    /// trips, one draw for the whole file.
    #[test]
    fn hash_file_streams_one_frame_for_any_size() {
        use sha2::Digest as _;
        let mem = WindowMem::new(4);
        let file: std::vec::Vec<u8> =
            (0..(2 * PAGE as usize + 2048)).map(|i| (i % 251) as u8).collect();

        // The stream takes the window's first page (no open here —
        // the handle is given, hash_file streams it).
        let stream_window = mem.base();
        let mut calls = RestampCalls {
            replies: std::vec::Vec::new(),
            at: 0,
            window: stream_window,
            file: file.clone(),
            calls: std::vec::Vec::new(),
        };
        // The three reads: two full pages and the short tail.
        calls.reply(fs::FS_OK, PAGE, 0);
        calls.reply(fs::FS_OK, PAGE, 0);
        calls.reply(fs::FS_OK, 2048, 0);

        let kernel = FakeKernel::new();
        let mut client = FsClient::new(calls, kernel, 0x50, 0x888);
        client.set_window(mem.base());

        let mut hasher = sha2::Sha256::new();
        let streamed = client.hash_file(FS, 5, &mut |chunk| hasher.update(chunk));
        assert!(streamed.is_ok());
        let digest: [u8; 32] = hasher.finalize().into();
        let mut expect = sha2::Sha256::new();
        expect.update(&file);
        let expected: [u8; 32] = expect.finalize().into();
        assert_eq!(digest, expected, "the stream hashed exactly the file, page after page");

        // One draw for the whole file — never one per page (the pool
        // has no free; a per-page shape would spend three permanent
        // frames on this file alone).
        let draws = client
            .kernel
            .calls
            .iter()
            .filter(|c| matches!(c, KCall::PoolAlloc { .. }))
            .count();
        assert_eq!(draws, 1, "one ride frame for a 2.5-page file");
    }


    /// The firmware staging: open, stream into a rounded-up RAM frame
    /// while hashing, the frame's bytes exactly the file's, the digest
    /// the true one, one frame drawn for the destination.
    #[test]
    fn load_into_frame_copies_and_hashes_the_whole_file() {
        use sha2::Digest as _;
        let mem = WindowMem::new(5);
        let file: std::vec::Vec<u8> =
            (0..(PAGE as usize + 2048)).map(|i| (i * 7 % 253) as u8).collect();
        // dst takes pages 0..2 (a 1.5-page file → order 1), the stream
        // window is page 2 of the host buffer.
        let mut calls = RestampCalls {
            replies: std::vec::Vec::new(),
            at: 0,
            window: mem.base() + 2 * PAGE,
            file: file.clone(),
            calls: std::vec::Vec::new(),
        };
        calls.reply(fs::FS_OK, 5, file.len() as u64); // OPEN: handle, size
        calls.reply(fs::FS_OK, PAGE, 0);
        calls.reply(fs::FS_OK, 2048, 0);
        calls.reply(fs::FS_OK, 0, 0); // CLOSE
        let mut client = FsClient::new(calls, FakeKernel::new(), 0x50, 0x888);
        client.set_window(mem.base());
        let (frame, len, digest) = client
            .load_into_frame(FS, "/d.fw/blob", 1 << 20)
            .expect("stages");
        assert_ne!(frame, 0);
        assert_eq!(len, file.len() as u64);
        let mut expect = sha2::Sha256::new();
        expect.update(&file);
        assert_eq!(digest, <[u8; 32]>::from(expect.finalize()));
        assert_eq!(&mem.buf[..file.len()], &file[..], "the frame holds the file");
        let order1 = client
            .kernel
            .calls
            .iter()
            .any(|c| matches!(c, KCall::PoolAlloc { order: 1, .. }));
        assert!(order1, "two pages for a 1.5-page file");
    }

    #[test]
    fn load_into_frame_refuses_empty_and_oversized_files() {
        for size in [0u64, (1 << 20) + 1] {
            let mut calls = FakeCalls::new();
            calls.reply(fs::FS_OK, 5, size, VOID_CAP); // OPEN
            calls.reply(fs::FS_OK, 0, 0, VOID_CAP); // CLOSE
            let mut client = FsClient::new(calls, FakeKernel::new(), 0x50, 0x888);
            assert_eq!(
                client.load_into_frame(FS, "/d.fw/blob", 1 << 20),
                Err(FsError::Io)
            );
            assert!(
                !client.kernel.calls.iter().any(|c| matches!(c, KCall::PoolAlloc { .. })),
                "nothing drawn for a file that cannot be staged"
            );
        }
    }

    #[test]
    fn the_inline_open_rides_the_two_path_slots() {
        let mut calls = FakeCalls::new();
        calls.reply(fs::FS_OK, 7, 0x300, VOID_CAP);
        let mem = WindowMem::new(1);
        let mut c = FsClient::new(calls, FakeKernel::new(), 0x777, 0x888);
        c.set_window(mem.base());
        let (h, size) = c.open(FS, "/drv/vblk.mf").expect("opens");
        assert_eq!((h, size), (7, 0x300));
        let (cap, data, _) = &c.calls.calls[0];
        assert_eq!(*cap, FS, "the caller's FS cap");
        assert_eq!(data[0], FS_OP_OPEN);
        let mut buf = [0u8; 16];
        assert_eq!(fs::decode_path(data[2], data[3], &mut buf).unwrap(), "/drv/vblk.mf");
    }

    #[test]
    fn the_long_path_rides_a_frame() {
        // 18 bytes: past the inline slots, into OPEN_BUF.
        let path = "/drv/virtio_blk.mf";
        let mut calls = FakeCalls::new();
        calls.reply(fs::FS_OK, 9, 128, VOID_CAP);
        let mem = WindowMem::new(1);
        let mut c = FsClient::new(calls, FakeKernel::new(), 0x777, 0x888);
        c.set_window(mem.base());
        let (h, _) = c.open(FS, path).expect("opens");
        assert_eq!(h, 9);
        let (cap, data, rcaps) = &c.calls.calls[0];
        assert_eq!(*cap, FS);
        assert_eq!(data[0], FS_OP_OPEN_BUF);
        assert_ne!(*rcaps, [0; 4], "the path frame rode caps[0]");
        // The path frame was mapped, and unmapped after the call.
        assert_eq!(
            c.kernel.calls.iter().filter(|k| matches!(k, KCall::Map { .. })).count(),
            1
        );
        assert!(c.kernel.calls.iter().any(|k| matches!(k, KCall::Unmap { .. })));
    }

    #[test]
    fn a_path_no_frame_holds_refuses() {
        let mem = WindowMem::new(1);
        let mut c = FsClient::new(FakeCalls::new(), FakeKernel::new(), 0x777, 0x888);
        c.set_window(mem.base());
        let long = "/".repeat(5000);
        assert_eq!(c.open(FS, &long), Err(FsError::NameTooLong));
    }

    #[test]
    fn the_read_rides_pages_until_a_short_one() {
        let mut calls = FakeCalls::new();
        calls.reply(fs::FS_OK, PAGE, 0, VOID_CAP);
        calls.reply(fs::FS_OK, 100, 0, VOID_CAP);
        let mut mem = WindowMem::new(2);
        let mut c = FsClient::new(calls, FakeKernel::new(), 0x777, 0x888);
        c.set_window(mem.base());
        mem.stamp(0, &[0xAA; PAGE as usize]);
        mem.stamp(1, &[0xBB; 100]);
        let bytes = c.read_all(FS, 7).expect("reads");
        assert_eq!(bytes.len(), PAGE as usize + 100);
        assert!(bytes[..PAGE as usize].iter().all(|&b| b == 0xAA));
        assert!(bytes[PAGE as usize..].iter().all(|&b| b == 0xBB));
        // The dialogue: two reads at offsets 0 and PAGE, one frame per
        // ride, each unmapped after.
        let datas: Vec<[u64; 4]> = c.calls.calls.iter().map(|(_, d, _)| *d).collect();
        assert_eq!(datas[0], [FS_OP_READ, 0, 7, 0]);
        assert_eq!(datas[1], [FS_OP_READ, 1, 7, PAGE]);
        assert_eq!(
            c.kernel.calls.iter().filter(|k| matches!(k, KCall::Map { .. })).count(),
            2,
            "one mapping per ride, windows bumped"
        );
        assert_eq!(
            c.kernel.calls.iter().filter(|k| matches!(k, KCall::Unmap { .. })).count(),
            2
        );
    }

    #[test]
    fn the_mode1_window_shape_is_consumed_when_page_aligned() {
        let mut calls = FakeCalls::new();
        // A short read answered as a window cap (cap id 0x4242): the
        // granted range covers exactly this read's bytes, `n < PAGE`
        // ends the ride.
        calls.reply(fs::FS_OK, 100, 0, 0x4242);
        let mut mem = WindowMem::new(1);
        let mut c = FsClient::new(calls, FakeKernel::new(), 0x777, 0x888);
        c.set_window(mem.base());
        mem.stamp(0, &[0xCC; 100]);
        let bytes = c.read_all(FS, 7).expect("the zero-copy shape reads");
        assert_eq!(bytes.len(), 100);
        assert!(bytes.iter().all(|&b| b == 0xCC));
        // The geometry of the window cap was asked, the window was
        // mapped READ (a read-only frame maps read-only anyway),
        // and both mappings were released.
        assert!(
            c.kernel
                .calls
                .iter()
                .any(|k| matches!(k, KCall::FrameInfo { frame: 0x4242 })),
            "the window cap's geometry was asked"
        );
        let maps: Vec<(u64, u64)> = c
            .kernel
            .calls
            .iter()
            .filter_map(|k| match k {
                KCall::Map { flags, frame, .. } => Some((*flags, *frame)),
                _ => None,
            })
            .collect();
        assert_eq!(
            maps,
            alloc::vec![
                (map_flags::READ | map_flags::WRITE, 0x7001),
                (map_flags::READ, 0x4242),
            ],
            "the ride frame RW, the window RO — and the ride released first"
        );
        assert_eq!(
            c.kernel.calls.iter().filter(|k| matches!(k, KCall::Unmap { .. })).count(),
            2
        );
    }

    #[test]
    fn the_statuses_map_and_a_drained_script_fails() {
        let mut calls = FakeCalls::new();
        calls.reply(FS_E_NOT_FOUND, 0, 0, VOID_CAP);
        let mem = WindowMem::new(1);
        let mut c = FsClient::new(calls, FakeKernel::new(), 0x777, 0x888);
        c.set_window(mem.base());
        assert_eq!(c.read_all(FS, 7), Err(FsError::NotFound));

        let mut calls = FakeCalls::new();
        calls.reply(FS_E_BAD_HANDLE, 0, 0, VOID_CAP);
        let mut c = FsClient::new(calls, FakeKernel::new(), 0x777, 0x888);
        c.set_window(mem.base());
        assert_eq!(c.read_all(FS, 7), Err(FsError::BadHandle));

        // A drained script: the raw failure word.
        let mut c = FsClient::new(FakeCalls::new(), FakeKernel::new(), 0x777, 0x888);
        c.set_window(mem.base());
        assert_eq!(c.read_all(FS, 7), Err(FsError::Io));
    }
}
