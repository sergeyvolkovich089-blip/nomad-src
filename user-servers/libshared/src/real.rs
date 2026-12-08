//! The real adapters — thin, seam-bound, host-dialogue-tested over
//! the transport fakes (the QEMU path lights them up for real).
//!
//! * [`FsSharedSource`] — the FS client: `OPEN` (inline path, falling
//!   back to `OPEN_BUF` through a persistent one-page buffer for longer
//!   paths) → `READ_WINDOW` → the conveyed window maps in the process's
//!   private window (docs/fs-abi-v2.md §6 — zero-copy on the module
//!   backing, a materialized snapshot on RamFs; the client cannot
//!   tell). One object at a time; `release` unmaps and closes; the
//!   path buffer returns to the pool at the source's death (unmap +
//!   destroy). **Geometry rides the protocol** (PORT.md's kernel-gap
//!   answer): the READ_WINDOW reply's `result0` is the window's own
//!   length — the one source of truth — and the mapping's coverage is
//!   the kernel's own `MEM_MAP` range check (a lying window refuses
//!   at the map on the fake, faults at first touch past its range on
//!   the target — never a silent guess).
//! * [`SysSharedMemory`] — the placement verbs over the typed kernel
//!   seam: `MEM_ALLOC` draws, a one-page scratch window fills (zero +
//!   bytes — the BSS discipline), `MEM_MAP` lands the final W^X page,
//!   `MEM_UNMAP` tears the mapping down, `CAP_DESTROY_OWNED` destroys
//!   the frame (revoke everywhere, allocator, pool refund — the free
//!   verb after the unmap, the close path's order).

use crate::memory::{SharedMemory, SHARED_PAGE};
use crate::source::SharedSource;
use crate::transport::{FsTransport, KernelTransport};
use crate::SharedError;

use alloc::vec::Vec;

use fs::{
    Reply, VOID_CAP, FS_E_BAD_HANDLE, FS_E_NOT_FOUND, FS_OK, FS_OP_CLOSE, FS_OP_OPEN,
    FS_OP_OPEN_BUF, FS_OP_IMAGE_WINDOW,
};

/// Where the OPEN_BUF path buffer lives in the process's space — one
/// page below the file window (which grows up from
/// [`FILE_WINDOW_BASE`]).
pub const PATH_BUF_BASE: u64 = 0x0000_4000_0000_0000;
/// Where the current object's file window maps.
pub const FILE_WINDOW_BASE: u64 = 0x0000_4000_0001_0000;

/// The FS-protocol source: reads with the process's **own** service
/// cap (the badge is the session — a library never widens authority it
/// does not hold), one object mapped at a time.
pub struct FsSharedSource<F: FsTransport, K: KernelTransport> {
    pub(crate) fs: F,
    pub(crate) kernel: K,
    /// The process's own FS service cap.
    fs_cap: u64,
    window: u64,
    scratch: u64,
    /// The persistent OPEN_BUF buffer: drawn once, mapped once, reused
    /// across every load (the release-per-load must NOT spend it — the
    /// drawn-once invariant the host dialogue pins); returned at the
    /// source's death — Drop unmaps and destroys the frame (the free
    /// verb; one page per source, per source freed).
    buf: Option<u64>, // the frame cap (the placement key on this seam)
    /// The current object's window, if one mapped: (window cap, pages).
    mapped: Option<(u64, u64)>,
    /// The current object's handle (even an empty file's).
    handle: Option<u64>,
    total: u64,
    tag: u64,
}

impl<F: FsTransport, K: KernelTransport> FsSharedSource<F, K> {
    /// Composes over the transports. `fs_cap` is the process's own FS
    /// service cap; the path buffer and the file window map in the
    /// process's own space (the seam's own AS authority — the
    /// composition root's endowment).
    pub fn new(fs: F, kernel: K, fs_cap: u64) -> Self {
        Self {
            fs,
            kernel,
            fs_cap,
            window: FILE_WINDOW_BASE,
            scratch: PATH_BUF_BASE,
            buf: None,
            mapped: None,
            handle: None,
            total: 0,
            tag: 0,
        }
    }

    /// Re-seats the window and scratch bases (tests: host memory; the
    /// kernel never sees this — pure userspace VA bookkeeping).
    pub fn set_bases(&mut self, window: u64, scratch: u64) {
        self.window = window;
        self.scratch = scratch;
    }

    /// Unmaps the current object's window and closes its handle
    /// (best-effort by SRV.Link's release discipline); the path buffer
    /// stays for the source's lifetime (Drop frees it — the final
    /// release).
    ///
    /// The READ_WINDOW window cap is **never** destroyed here — its
    /// frame slot in any ledger is the `0` sentinel: the pages are
    /// sub-window mints over the ConstFS module frames (or a RamFs
    /// snapshot the FS itself funded), the loader's immutable asset —
    /// the client holds a read-only reference, whose destroy the
    /// kernel would refuse (`ReadOnlyCapability`) even if asked. The
    /// reference dies with the FS session's close.
    pub fn release(&mut self) {
        if let Some((cap, pages)) = self.mapped.take() {
            let _ = self.kernel.unmap(self.window, pages);
            let _ = self.kernel.close_ref(cap);
        }
        if let Some(handle) = self.handle.take() {
            let tag = self.tag;
            self.tag += 1;
            let (raw, _, _) = self.fs.call(
                self.fs_cap,
                [FS_OP_CLOSE, tag, handle, 0],
                [VOID_CAP, VOID_CAP, VOID_CAP, VOID_CAP],
            );
            let _ = raw; // best-effort: a dead session's close is noise
        }
        self.total = 0;
    }

    /// One CALL, tag-echo-checked, mapped onto the source's refusals.
    fn call_fs(&mut self, data: [u64; 4], caps: [u64; 4]) -> Result<Reply, SharedError> {
        let tag = self.tag;
        self.tag += 1;
        let (raw, rdata, rcaps) = self.fs.call(self.fs_cap, data, caps);
        if raw != 0 {
            return Err(SharedError::Io);
        }
        let reply = Reply::decode(&rdata, &rcaps);
        if reply.tag != tag {
            return Err(SharedError::Io);
        }
        Ok(reply)
    }

    /// `OPEN`/`OPEN_BUF` → the file's handle (the path plane: inline
    /// while it fits, the buffer frame for longer paths).
    fn open(&mut self, path: &str) -> Result<u64, SharedError> {
        if let Some(pair) = fs::encode_path(path) {
            let reply = self.call_fs(
                [FS_OP_OPEN, self.tag, pair[0], pair[1]],
                [VOID_CAP, VOID_CAP, VOID_CAP, VOID_CAP],
            )?;
            return self.open_reply(reply);
        }
        // The long-path plane: the persistent buffer frame.
        let frame = self.path_buf()?;
        // SAFETY: the buffer page is mapped RW at `scratch` (below) and
        // the path is far shorter than a page; the write stays inside.
        unsafe {
            let p = self.scratch as *mut u8;
            core::ptr::write_bytes(p, 0, SHARED_PAGE as usize);
            core::ptr::copy_nonoverlapping(path.as_ptr(), p, path.len());
        }
        let reply = self.call_fs(
            [FS_OP_OPEN_BUF, self.tag, 0, 0],
            [frame, VOID_CAP, VOID_CAP, VOID_CAP],
        )?;
        self.open_reply(reply)
    }

    fn open_reply(&mut self, reply: Reply) -> Result<u64, SharedError> {
        match reply.status {
            FS_OK => Ok(reply.result0),
            FS_E_NOT_FOUND => Err(SharedError::NotFound),
            FS_E_BAD_HANDLE => Err(SharedError::Io),
            _ => Err(SharedError::Io),
        }
    }

    /// Draws (once) and maps (once) the OPEN_BUF path buffer.
    fn path_buf(&mut self) -> Result<u64, SharedError> {
        if let Some(frame) = self.buf {
            return Ok(frame);
        }
        let (frame, key) = self.kernel.draw().map_err(|_| SharedError::Resources)?;
        self.kernel
            .map(frame, key, self.scratch, 1, true)
            .map_err(|_| SharedError::Resources)?;
        self.buf = Some(frame);
        Ok(frame)
    }

    /// `READ_WINDOW` at offset 0 → `(window_len, window cap)`; the
    /// zero-window form (an empty file) answers `(0, VOID_CAP)`.
    fn read_window(&mut self, handle: u64) -> Result<(u64, u64, u64), SharedError> {
        let reply = self.call_fs(
            [FS_OP_IMAGE_WINDOW, self.tag, handle, 0],
            [VOID_CAP, VOID_CAP, VOID_CAP, VOID_CAP],
        )?;
        match reply.status {
            FS_OK => Ok((reply.result0, reply.window_cap, reply.result1)),
            FS_E_BAD_HANDLE => Err(SharedError::Io),
            _ => Err(SharedError::Io),
        }
    }

    /// Maps the conveyed window read-only at the file window; the
    /// vouched page span is the reply's own length rounded up (the
    /// protocol's geometry — PORT.md's kernel-gap answer).
    fn map_window(&mut self, cap: u64, pages: u64) -> Result<(), SharedError> {
        self.kernel
            .map(cap, cap, self.window, pages, false)
            .map_err(|_| SharedError::Io)?;
        Ok(())
    }
}

impl<F: FsTransport, K: KernelTransport> SharedSource for FsSharedSource<F, K> {
    fn shares_file_pages(&self) -> bool { true }

    fn image_cap(&self) -> Option<u64> {
        self.mapped.map(|(cap, _)| cap)
    }

    fn shared_page(&mut self, offset: u64, prefix: u64, len: u64, execute: bool) -> Result<u64, SharedError> {
        let handle = self.handle.ok_or(SharedError::Io)?;
        if self.mapped.is_none() || offset.checked_add(len).is_none_or(|end| end > self.total) {
            return Err(SharedError::Bounds);
        }
        let arg = fs::cache_page_arg(offset, prefix, len, execute).ok_or(SharedError::Bounds)?;
        let reply = self.call_fs([fs::FS_OP_CACHE_PAGE, self.tag, handle, arg], [VOID_CAP; 4])?;
        let cap = reply.window_cap;
        if reply.status != FS_OK || reply.result0 != len || reply.result1 != 1 || cap == VOID_CAP {
            if cap != VOID_CAP {
                let _ = self.kernel.close_ref(cap);
            }
            return Err(SharedError::Io);
        }
        let expected = unsafe {
            core::slice::from_raw_parts((self.window + offset) as *const u8, len as usize)
        };
        // The per-page grant can observe a newer file version than the parser's
        // snapshot. Compare the exact segment bytes before installing it.
        let scratch = self.scratch + SHARED_PAGE;
        if self.kernel.map(cap, cap, scratch, 1, false).is_err() {
            let _ = self.kernel.close_ref(cap);
            return Err(SharedError::Resources);
        }
        let actual = unsafe { core::slice::from_raw_parts(scratch as *const u8, SHARED_PAGE as usize) };
        let start = prefix as usize;
        let end = start + len as usize;
        let matches = &actual[start..end] == expected
            && actual[..start].iter().chain(&actual[end..]).all(|&byte| byte == 0);
        let unmap = self.kernel.unmap(scratch, 1);
        if !matches || unmap.is_err() {
            let _ = self.kernel.close_ref(cap);
            return Err(SharedError::Io);
        }
        Ok(cap)
    }

    fn bytes(&mut self, path: &str) -> Result<&[u8], SharedError> {
        self.release();
        let handle = self.open(path)?;
        self.handle = Some(handle);
        let (len, cap, mapped_pages) = self.read_window(handle)?;
        if cap == VOID_CAP || len == 0 {
            if cap != VOID_CAP {
                let _ = self.kernel.close_ref(cap);
            }
            if len != 0 {
                return Err(SharedError::Io);
            }
            self.total = 0;
            // An empty file: an empty view (the parse refuses it as a
            // Format downstream — honest either way).
            return Ok(unsafe { core::slice::from_raw_parts(self.window as *const u8, 0) });
        }
        // The window must cover the bytes it claims, page-exactly —
        // the reply's own length is the vouch (a lying window refuses
        // at the map: the fake's coverage gate on the host, the
        // kernel's range check past a short mapping on the target).
        let pages = if mapped_pages == 0 { len.div_ceil(SHARED_PAGE) } else { mapped_pages };
        if pages < len.div_ceil(SHARED_PAGE) || self.map_window(cap, pages).is_err() {
            let _ = self.kernel.close_ref(cap);
            return Err(SharedError::Io);
        }
        self.mapped = Some((cap, pages));
        self.total = len;
        Ok(unsafe { core::slice::from_raw_parts(self.window as *const u8, len as usize) })
    }
}

impl<F: FsTransport, K: KernelTransport> FsSharedSource<F, K> {
    /// The path buffer's death — the source's final release: unmap the
    /// scratch mapping, then destroy the frame (the free verb's order;
    /// the pool refunds the page-equivalent). Both best-effort: a Drop
    /// never fails, and a source that never drew a long path frees
    /// nothing. (Drop's body, factored out — the tests call it directly.)
    fn free_path_buf(&mut self) {
        if let Some(frame) = self.buf.take() {
            let _ = self.kernel.unmap(self.scratch, 1);
            let _ = self.kernel.destroy(frame);
        }
    }
}

impl<F: FsTransport, K: KernelTransport> Drop for FsSharedSource<F, K> {
    fn drop(&mut self) {
        self.release();
        self.free_path_buf();
    }
}

/// The placement verbs over the typed kernel seam, with the one-page
/// scratch window every fill passes through (zero + bytes — the BSS
/// discipline; a recycled frame never leaks yesterday's data into a
/// BSS page).
///
/// The placement **key** (the old `phys` word): the seam's key is the
/// drawn frame's own handle; the adapter keeps the frame → final-VA
/// ledger the unmap verb needs (nomad keys mappings by VA, the old
/// kernel by phys — the ledger is the translation).
pub struct SysSharedMemory<K: KernelTransport> {
    pub(crate) kernel: K,
    scratch: u64,
    /// The placed pages' final VAs, in placement order (the unmap
    /// verb's translation: key → VA).
    placed: Vec<(u64, u64)>,
}

impl<K: KernelTransport> SysSharedMemory<K> {
    /// Composes over the kernel transport. `scratch` is **one page of
    /// the process's own space** the caller must reserve for the
    /// source's lifetime — every placed page passes through it.
    pub fn new(kernel: K, scratch: u64) -> Self {
        Self { kernel, scratch, placed: Vec::new() }
    }

    /// Re-seats the scratch base (tests: host memory).
    pub fn set_scratch(&mut self, scratch: u64) {
        self.scratch = scratch;
    }
}

impl<K: KernelTransport> SharedMemory for SysSharedMemory<K> {
    fn draw(&mut self) -> Result<(u64, u64), SharedError> {
        let (frame, key) = self.kernel.draw().map_err(|_| SharedError::Resources)?;
        Ok((frame, key))
    }

    fn place(
        &mut self,
        frame: u64,
        key: u64,
        virt: u64,
        flags: u64,
        src: &[u8],
    ) -> Result<(), SharedError> {
        if src.len() > SHARED_PAGE as usize {
            return Err(SharedError::Resources);
        }
        // 1. The frame maps at the scratch, RW for the fill.
        self.kernel
            .map(frame, key, self.scratch, 1, true)
            .map_err(|_| SharedError::Resources)?;
        // SAFETY: the scratch page is mapped RW by the call above (the
        // caller reserved it for this source's lifetime); zero + copy
        // stays inside one page.
        unsafe {
            let p = self.scratch as *mut u8;
            core::ptr::write_bytes(p, 0, SHARED_PAGE as usize);
            core::ptr::copy_nonoverlapping(src.as_ptr(), p, src.len());
        }
        // 2. The scratch mapping lifts; the final W^X mapping lands
        //    (the old flags word's WRITE bit decides the writable
        //    side — the seam's vocabulary).
        self.kernel
            .unmap(self.scratch, 1)
            .map_err(|_| SharedError::Resources)?;
        self.kernel
            .map_page(frame, key, virt, flags)
            .map_err(|_| SharedError::Resources)?;
        self.placed.push((key, virt));
        Ok(())
    }

    fn patch(&mut self, virt: u64, value: u64) -> Result<(), SharedError> {
        // SAFETY: the core only patches pages it placed through this
        // seam (targets pre-refused outside the object's RW segment) —
        // the page at `virt` is mapped writable by `place`.
        unsafe {
            core::ptr::write_unaligned(virt as *mut u64, value.to_le());
        }
        Ok(())
    }

    fn map_shared(&mut self, cap: u64, virt: u64, flags: u64) -> Result<(), SharedError> {
        if flags & crate::memory::WRITE_FLAG != 0 {
            let _ = self.kernel.close_ref(cap);
            return Err(SharedError::Resources);
        }
        let mapped = self.kernel.map_page(cap, virt, virt, flags);
        let closed = self.kernel.close_ref(cap);
        mapped.map_err(|_| SharedError::Resources)?;
        if closed.is_err() {
            let _ = self.kernel.unmap(virt, 1);
            return Err(SharedError::Resources);
        }
        self.placed.push((virt, virt));
        Ok(())
    }

    fn map_shared_run(&mut self, cap: u64, first: u64, pages: u64, virt: u64, flags: u64) -> Result<(), SharedError> {
        if flags & crate::memory::WRITE_FLAG != 0 {
            return Err(SharedError::Resources);
        }
        self.kernel.map_run(cap, first, pages, virt, flags).map_err(|_| SharedError::Resources)?;
        // One ledger row per page: `unmap` takes pages one at a time.
        for i in 0..pages {
            let va = virt + i * SHARED_PAGE;
            self.placed.push((va, va));
        }
        Ok(())
    }

    fn protect_readonly(&mut self, virt: u64, len: u64) -> Result<(), SharedError> {
        self.kernel.protect_readonly(virt, len).map_err(|_| SharedError::Resources)
    }

    fn unmap(&mut self, key: u64) -> Result<(), SharedError> {
        // The key → final-VA translation (the ledger's answer; an
        // unknown key is the caller's bug — the mock's own refusal
        // shape).
        let Some(at) = self.placed.iter().position(|(k, _)| *k == key) else {
            return Err(SharedError::Resources);
        };
        let (_, virt) = self.placed.remove(at);
        self.kernel.unmap(virt, 1).map_err(|_| SharedError::Resources)
    }

    fn free(&mut self, frame: u64, _key: u64) -> Result<(), SharedError> {
        // The destroy is by cap id alone; the `key` rides the trait's
        // signature for the ledger symmetry — the mock's assertion
        // ledger and any seam that keys frames by the old phys word.
        self.kernel.destroy(frame).map_err(|_| SharedError::Resources)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::transport::fake::{FakeFs, FakeKernel, KCall};
    use std::prelude::rust_2024::*;

    /// A host buffer standing in for a mapped page: the test re-seats
    /// the adapter's VA on it and stamps it the way the kernel-side
    /// mapping would have.
    struct HostPage {
        buf: Vec<u8>,
        base: u64,
    }

    impl HostPage {
        fn new() -> Self {
            let buf = vec![0u8; SHARED_PAGE as usize * 2];
            let base = buf.as_ptr() as u64;
            Self { buf, base }
        }
    }

    #[test]
    fn the_short_path_dialogue_opens_reads_a_window_and_views_it() {
        let mut mem = HostPage::new();
        // The "file": three pages of stamp.
        mem.buf[0..4].copy_from_slice(b"\x7fELF");
        let mut fs = FakeFs::new();
        fs.reply(FS_OK, 7, 0, VOID_CAP); // OPEN: handle 7
        fs.reply(FS_OK, 0x1234, 0, 0x4242); // READ_WINDOW: the window cap
        let mut kernel = FakeKernel::new();
        kernel.declare_window(0x4242, 2);
        let mut src = FsSharedSource::new(fs, kernel, 11);
        src.set_bases(mem.base, mem.base + 0x1000);

        let bytes = src.bytes("/lib/x.so").expect("the dialogue completes");
        assert_eq!(bytes.len(), 0x1234);
        assert_eq!(&bytes[0..4], b"\x7fELF");

        // The OPEN went out inline (the path fits 15 bytes + NUL).
        let (_, data, _) = &src.fs.calls[0];
        assert_eq!(data[0], FS_OP_OPEN);
        let mut expect = [0u8; 16];
        expect[..10].copy_from_slice(b"/lib/x.so\0");
        assert_eq!(
            (data[2].to_le_bytes(), data[3].to_le_bytes()),
            (expect[..8].try_into().unwrap(), expect[8..].try_into().unwrap()),
            "the inline path rides the data words"
        );
        // The window mapped read-only at the window VA (the vouched
        // span = the reply's own length rounded up: 0x1234 → 2 pages).
        let maps: Vec<(u64, u64, u64, bool)> = src
            .kernel
            .calls
            .iter()
            .filter_map(|k| match k {
                KCall::Map { frame, va, pages, writable } => Some((*frame, *va, *pages, *writable)),
                _ => None,
            })
            .collect();
        assert_eq!(maps, vec![(0x4242, mem.base, 2, false)]);

        // Release: the window unmaps by its VA and pages, the handle
        // closes.
        src.release();
        let unmaps: Vec<(u64, u64)> = src
            .kernel
            .calls
            .iter()
            .filter_map(|k| match k {
                KCall::Unmap { va, pages } => Some((*va, *pages)),
                _ => None,
            })
            .collect();
        assert_eq!(unmaps, vec![(mem.base, 2)]);
        let (_, close, _) = &src.fs.calls[2];
        assert_eq!(*close, [FS_OP_CLOSE, 2, 7, 0]);
    }

    #[test]
    fn a_long_path_rides_the_buffer_frame_once() {
        let mem = HostPage::new();
        let mut fs = FakeFs::new();
        fs.reply(FS_OK, 9, 64, VOID_CAP); // OPEN_BUF
        fs.reply(FS_OK, 64, 0, 0x4242); // READ_WINDOW
        let mut kernel = FakeKernel::new();
        kernel.declare_window(0x4242, 1);
        let mut src = FsSharedSource::new(fs, kernel, 11);
        src.set_bases(mem.base, mem.base + 0x1000);

        let path = "/lib/a-rather-long-library-name.so"; // 34 bytes: past inline
        src.bytes(path).expect("the buffer-frame plane loads");
        // The path was written through the scratch (the host page).
        let scratch = &mem.buf[0x1000..0x1000 + path.len() + 1];
        assert_eq!(&scratch[..path.len()], path.as_bytes());
        assert_eq!(scratch[path.len()], 0, "NUL-terminated");
        // The OPEN_BUF call carried the buffer frame in caps[0].
        let (cap, data, caps) = &src.fs.calls[0];
        assert_eq!(*cap, 11);
        assert_eq!(*data, [FS_OP_OPEN_BUF, 0, 0, 0]);
        assert_eq!(caps[0], 0x5000, "the first draw's frame");
        // The buffer frame drew exactly once — mapped RW at the scratch
        // (the draw is calls[0], the scratch map calls[1]).
        let draws = src.kernel.calls.iter().filter(|k| matches!(k, KCall::Draw)).count();
        assert_eq!(draws, 1);
        assert_eq!(
            src.kernel.calls[1],
            KCall::Map { frame: 0x5000, va: mem.base + 0x1000, pages: 1, writable: true }
        );
        // A second long-path open reuses the frame: no second draw.
        // (The scripted replies account for release()'s CLOSE too.)
        let mut fs2 = FakeFs::new();
        fs2.reply(FS_OK, 0, 0, VOID_CAP); // release's CLOSE
        fs2.reply(FS_OK, 9, 8, VOID_CAP); // OPEN_BUF
        fs2.reply(FS_OK, 8, 0, 0x4242); // READ_WINDOW
        src.fs = fs2;
        src.bytes("/lib/another-long-library-name.so").expect("loads");
        assert_eq!(
            src.kernel.calls.iter().filter(|k| matches!(k, KCall::Draw)).count(),
            1,
            "the buffer frame is drawn once for the source's lifetime"
        );
    }

    #[test]
    fn the_refusals_map_and_the_release_is_best_effort() {
        // NOT_FOUND travels; a failed raw word travels; a tag mismatch
        // travels; an empty file answers an empty view.
        let mem = HostPage::new();
        let mut fs = FakeFs::new();
        fs.reply(FS_E_NOT_FOUND, 0, 0, VOID_CAP);
        let kernel = FakeKernel::new();
        let mut src = FsSharedSource::new(fs, kernel, 11);
        src.set_bases(mem.base, mem.base + 0x1000);
        assert_eq!(src.bytes("/lib/absent.so"), Err(SharedError::NotFound));

        let mut fs = FakeFs::new();
        fs.raw(0x100, [0; 4], [VOID_CAP; 4]); // the invocation itself failed
        let kernel = FakeKernel::new();
        let mut src = FsSharedSource::new(fs, kernel, 11);
        src.set_bases(mem.base, mem.base + 0x1000);
        assert_eq!(src.bytes("/lib/x.so"), Err(SharedError::Io));

        let mut fs = FakeFs::new();
        fs.raw(0, [0xFFFF, FS_OK, 7, 8], [VOID_CAP; 4]); // the tag did not echo
        let kernel = FakeKernel::new();
        let mut src = FsSharedSource::new(fs, kernel, 11);
        src.set_bases(mem.base, mem.base + 0x1000);
        assert_eq!(src.bytes("/lib/x.so"), Err(SharedError::Io));

        // The empty file: window_len 0, no cap — an empty view.
        let mut fs = FakeFs::new();
        fs.reply(FS_OK, 7, 0, VOID_CAP);
        fs.reply(FS_OK, 0, 0, VOID_CAP);
        let kernel = FakeKernel::new();
        let mut src = FsSharedSource::new(fs, kernel, 11);
        src.set_bases(mem.base, mem.base + 0x1000);
        assert_eq!(src.bytes("/lib/empty.so").map(|b| b.len()), Ok(0));
    }

    #[test]
    fn a_window_that_lies_about_its_coverage_refuses() {
        let mem = HostPage::new();
        let mut fs = FakeFs::new();
        fs.reply(FS_OK, 7, 0, VOID_CAP);
        // window_len says 3 pages of bytes; the conveyed range covers 1.
        fs.reply(FS_OK, 3 * SHARED_PAGE, 0, 0x4242);
        let mut kernel = FakeKernel::new();
        kernel.declare_window(0x4242, 1);
        let mut src = FsSharedSource::new(fs, kernel, 11);
        src.set_bases(mem.base, mem.base + 0x1000);
        assert_eq!(src.bytes("/lib/liar.so"), Err(SharedError::Io));
        // A window that vouches nothing (geometry 0) refuses likewise:
        // any nonzero length asks at least one page.
        let mut fs = FakeFs::new();
        fs.reply(FS_OK, 7, 0, VOID_CAP);
        fs.reply(FS_OK, 0x100, 0, 0x4243);
        let mut kernel = FakeKernel::new();
        kernel.declare_window(0x4243, 0);
        let mut src = FsSharedSource::new(fs, kernel, 11);
        src.set_bases(mem.base, mem.base + 0x1000);
        assert_eq!(src.bytes("/lib/void.so"), Err(SharedError::Io));
    }

    #[test]
    fn the_memory_adapters_dance_scratch_fill_map() {
        let scratch_page = HostPage::new();
        let target = HostPage::new();
        let kernel = FakeKernel::new();
        let mut mem = SysSharedMemory::new(kernel, scratch_page.base);
        let (frame, key) = mem.draw().expect("draws");
        assert_eq!((frame, key), (0x5000, 0x5000), "the frame is its own key");

        let rx_flags: u64 = 1 | 4 | 8; // READ|EXECUTE|USER (the old bits)
        mem.place(frame, key, target.base, rx_flags, &[0xAA, 0xBB]).expect("places");

        // The bytes passed through the scratch (zeroed, then the head).
        assert_eq!(&scratch_page.buf[..4], &[0xAA, 0xBB, 0, 0]);
        // The dance: MAP scratch RW → UNMAP → MAP final read-only, in
        // order (the old flags word's WRITE bit is absent — the final
        // mapping is read-only).
        let seq: Vec<KCall> = mem.kernel.calls.clone();
        assert_eq!(
            seq,
            vec![
                KCall::Draw,
                KCall::Map { frame: 0x5000, va: scratch_page.base, pages: 1, writable: true },
                KCall::Unmap { va: scratch_page.base, pages: 1 },
                KCall::Map { frame: 0x5000, va: target.base, pages: 1, writable: false },
            ],
            "scratch-fill-final, one frame's mapping at a time"
        );

        // The patch verb writes through the final VA (the host page
        // stands in for the placement).
        mem.patch(target.base + 0x10, 0x1234).expect("patches");
        assert_eq!(&target.buf[0x10..0x18], &0x1234u64.to_le_bytes());
        // The unmap verb speaks by the placement key — translated to
        // the final VA the ledger recorded.
        SharedMemory::unmap(&mut mem, key).expect("unmaps");
        assert_eq!(
            mem.kernel.calls.last().unwrap(),
            &KCall::Unmap { va: target.base, pages: 1 }
        );
    }

    #[test]
    fn the_memory_adapter_refuses_when_the_kernel_does() {
        let scratch_page = HostPage::new();
        let mut kernel = FakeKernel::new();
        kernel.fail_maps();
        let mut mem = SysSharedMemory::new(kernel, scratch_page.base);
        let (frame, key) = mem.draw().expect("draws");
        let rw_flags: u64 = 1 | 2 | 8;
        assert_eq!(
            mem.place(frame, key, 0x2000, rw_flags, &[1]),
            Err(SharedError::Resources),
            "a refused MAP is a refused placement"
        );
        // The draw refusal likewise.
        let mut kernel = FakeKernel::new();
        kernel.fail_draws();
        let mut mem = SysSharedMemory::new(kernel, scratch_page.base);
        assert_eq!(mem.draw(), Err(SharedError::Resources));
    }

    #[test]
    fn the_free_verb_destroys_by_frame_cap_after_its_unmap() {
        let scratch_page = HostPage::new();
        let target = HostPage::new();
        let kernel = FakeKernel::new();
        let mut mem = SysSharedMemory::new(kernel, scratch_page.base);
        let (frame, key) = mem.draw().expect("draws");
        // The placement first (the unmap verb speaks by the placement
        // key — translated to the final VA the ledger recorded).
        mem.place(frame, key, target.base, 1 | 2 | 8, &[]).expect("places");
        // The discipline's order: the mapping lifts first, the frame
        // dies second.
        SharedMemory::unmap(&mut mem, key).expect("unmaps");
        // A second unmap of the retired key refuses — the ledger's own
        // honest gate.
        assert_eq!(SharedMemory::unmap(&mut mem, key), Err(SharedError::Resources));
        mem.free(frame, key).expect("frees");
        assert_eq!(
            mem.kernel.calls.last().unwrap(),
            &KCall::Destroy { frame },
            "the destroy rides the drawn frame's own cap"
        );
        // The kernel's refusal is the seam's refusal (Resources).
        let scratch_page = HostPage::new();
        let mut kernel = FakeKernel::new();
        kernel.fail_destroys();
        let mut mem = SysSharedMemory::new(kernel, scratch_page.base);
        assert_eq!(mem.free(frame, key), Err(SharedError::Resources));
    }

    #[test]
    fn the_source_drops_its_path_buffer_unmap_then_destroy() {
        let mem = HostPage::new();
        let mut fs = FakeFs::new();
        fs.reply(FS_OK, 9, 64, VOID_CAP); // OPEN_BUF
        fs.reply(FS_OK, 64, 0, 0x4242); // READ_WINDOW
        let mut kernel = FakeKernel::new();
        kernel.declare_window(0x4242, 1);
        let mut src = FsSharedSource::new(fs, kernel, 11);
        src.set_bases(mem.base, mem.base + 0x1000);
        src.bytes("/lib/a-rather-long-library-name.so").expect("the buffer-frame plane loads");

        // Release-per-load did NOT spend the buffer: no destroy yet.
        assert!(
            src.kernel.calls.iter().all(|k| !matches!(k, KCall::Destroy { .. })),
            "release() keeps the drawn-once buffer alive"
        );

        // The source's death is the buffer's: unmap the scratch mapping,
        // then destroy the frame — the free verb's order, best-effort.
        let buf_frame = 0x5000; // the fake's first draw
        src.free_path_buf(); // Drop's body, run directly
        let calls = &src.kernel.calls;
        let (unmap, destroy) = (&calls[calls.len() - 2], &calls[calls.len() - 1]);
        assert_eq!(
            *unmap,
            KCall::Unmap { va: mem.base + 0x1000, pages: 1 },
            "the buffer's mapping lifts first"
        );
        assert_eq!(
            *destroy,
            KCall::Destroy { frame: buf_frame },
            "then the frame dies (the drawn cap)"
        );
    }
}
