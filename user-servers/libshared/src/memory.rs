//! The [`SharedMemory`] seam: the placement's unit — one page at a
//! time, drawn from the caller's pool, filled, mapped with its final
//! W^X kind, patched through the final mapping, unmapped on close.
//!
//! The real adapter ([`crate::SysSharedMemory`]) drives the kernel
//! funnel (`SYS_POOL_ALLOC`/`SYS_MAP`/`SYS_UNMAP`, and
//! `SYS_FRAME_DESTROY` — the close path's frame destroy) with a
//! one-page scratch window for the fills — the same dual-install dance
//! the kernel-side spawn path and SRV.Init's spawner use. The host
//! mock ([`TestMemory`]) materializes the same contract over plain
//! memory, flag-checking every patch (a relocation into a non-writable
//! page is the core's refusal to make, the mock's to catch if it
//! slips).

use crate::SharedError;
use alloc::vec::Vec;

/// The page every placement quantizes to (mirrors
/// `linkabi::LINK_PAGE_SIZE` / `boot_protocol::BOOT_PAGE_SIZE`).
pub const SHARED_PAGE: u64 = 4096;

/// The placement's effects, one method per kernel verb the open/close
/// paths drive — so host tests pin the exact geometry, and the
/// composition root's real impl wraps the funnel.
pub trait SharedMemory {
    /// Draws one zeroed frame from the caller's pool: `(frame cap, phys)`.
    fn draw(&mut self) -> Result<(u64, u64), SharedError>;

    /// Fills the frame's head with `src` (≤ one page; the tail stays
    /// zero — the BSS discipline) and maps it at `virt` with the
    /// segment's final W^X `flags`. An empty `src` maps a zero page.
    fn place(
        &mut self,
        frame: u64,
        phys: u64,
        virt: u64,
        flags: u64,
        src: &[u8],
    ) -> Result<(), SharedError>;

    /// Map a borrowed immutable page. Consumes the reference on every outcome.
    fn map_shared(&mut self, _cap: u64, _virt: u64, _flags: u64) -> Result<(), SharedError> {
        Err(SharedError::Resources)
    }

    /// Maps `pages` pages of `cap`'s window from page `first` at `virt`
    /// (whole segment pages straight from the shared file snapshot; the
    /// cap stays the caller's). Unsupported by default.
    fn map_shared_run(&mut self, _cap: u64, _first: u64, _pages: u64, _virt: u64, _flags: u64) -> Result<(), SharedError> {
        Err(SharedError::Resources)
    }

    /// Writes `value` (little-endian u64) at the mapped, writable `virt`
    /// — the relocation plane. The core has already refused targets
    /// outside the object's RW segment; a seam that cannot honor the
    /// write refuses.
    fn patch(&mut self, virt: u64, value: u64) -> Result<(), SharedError>;

    /// Remove write access from an already mapped range.
    fn protect_readonly(&mut self, virt: u64, len: u64) -> Result<(), SharedError>;

    /// Removes the mapping backed by `phys` from the caller's space
    /// (the `SYS_UNMAP` shape). Address-space hygiene only — the frame
    /// itself dies with [`free`](Self::free).
    fn unmap(&mut self, phys: u64) -> Result<(), SharedError>;

    /// Destroys the frame capability (`SYS_FRAME_DESTROY`): the kernel
    /// revokes every capability to the frame in every task space (the
    /// read-only sub-window mints included), returns the physical
    /// frames to the allocator and refunds the owning pool. The
    /// discipline is **unmap-then-free, in that order** — `unmap` is
    /// the caller's separate verb, and a destroy past a live mapping
    /// leaves it unmapped-or-dangling by the kernel's revoke
    /// discipline, never the caller's to count on. `frame = 0` never
    /// reaches here: that is the shared-file-page sentinel (frames this
    /// env did not draw — the FS cache keeps them).
    fn free(&mut self, frame: u64, phys: u64) -> Result<(), SharedError>;
}

/// The host mock: pages as `(virt, phys, flags, bytes)` records; draws
/// hand out monotonic frame caps and phys numbers. `patch` enforces the
/// W^X invariant (a write into a page without the WRITE bit refuses
/// with [`SharedError::Resources`]) — what the kernel would turn into a
/// keeper fault, the mock turns into a test failure. `free` records
/// the destroyed `(frame, phys)` pairs — the release discipline's
/// assertion ledger (the kernel side of the verb is revoke + refund).
pub struct TestMemory {
    pages: Vec<Page>,
    freed: Vec<(u64, u64)>,
    next_phys: u64,
    next_frame: u64,
    draws: u64,
}

struct Page {
    virt: u64,
    phys: u64,
    flags: u64,
    bytes: [u8; SHARED_PAGE as usize],
}

impl TestMemory {
    pub fn new() -> Self {
        Self {
            pages: Vec::new(),
            freed: Vec::new(),
            next_phys: 0x10_0000,
            next_frame: 0x5000,
            draws: 0,
        }
    }

    /// The placed pages' geometry, in placement order: `(virt, flags)`.
    pub fn placed(&self) -> Vec<(u64, u64)> {
        self.pages.iter().map(|p| (p.virt, p.flags)).collect()
    }

    /// Every placed page's phys, in placement order — the close path's
    /// unmap ledger expectation.
    pub fn phys_ledger(&self) -> Vec<u64> {
        self.pages.iter().map(|p| p.phys).collect()
    }

    /// Reads 8 little-endian bytes at `virt` (relocation verification).
    pub fn read_u64(&self, virt: u64) -> Option<u64> {
        let page = self.pages.iter().find(|p| covers(p, virt, 8))?;
        let off = (virt - page.virt) as usize;
        Some(u64::from_le_bytes(page.bytes[off..off + 8].try_into().unwrap()))
    }

    /// The whole mapped span as `(virt, flags, bytes)` snapshots — the
    /// byte-exact placement checks.
    pub fn snapshot(&self, virt: u64, len: u64) -> Option<(u64, u64, Vec<u8>)> {
        let page = self.pages.iter().find(|p| covers(p, virt, len))?;
        let off = (virt - page.virt) as usize;
        Some((page.virt, page.flags, page.bytes[off..off + len as usize].to_vec()))
    }

    /// How many frames were drawn.
    pub fn draws(&self) -> u64 {
        self.draws
    }

    /// The destroyed `(frame, phys)` pairs, in free order — the release
    /// discipline's ledger (dlclose must answer one pair per env-drawn
    /// page, placement-reversed).
    pub fn freed(&self) -> Vec<(u64, u64)> {
        self.freed.clone()
    }
}

fn covers(page: &Page, virt: u64, len: u64) -> bool {
    virt >= page.virt && virt.checked_add(len).is_some_and(|end| end <= page.virt + SHARED_PAGE)
}

impl SharedMemory for TestMemory {
    fn draw(&mut self) -> Result<(u64, u64), SharedError> {
        self.draws += 1;
        let frame = self.next_frame;
        self.next_frame += 1;
        let phys = self.next_phys;
        self.next_phys += SHARED_PAGE;
        Ok((frame, phys))
    }

    fn place(
        &mut self,
        _frame: u64,
        phys: u64,
        virt: u64,
        flags: u64,
        src: &[u8],
    ) -> Result<(), SharedError> {
        if src.len() > SHARED_PAGE as usize || virt % SHARED_PAGE != 0 {
            return Err(SharedError::Resources);
        }
        if self.pages.iter().any(|p| p.virt == virt) {
            // The placement's own invariant: one mapping per VA — a
            // second placement at the same address is a core bug, the
            // mock catches it.
            return Err(SharedError::Resources);
        }
        let mut bytes = [0u8; SHARED_PAGE as usize];
        bytes[..src.len()].copy_from_slice(src);
        self.pages.push(Page { virt, phys, flags, bytes });
        Ok(())
    }

    fn patch(&mut self, virt: u64, value: u64) -> Result<(), SharedError> {
        let idx = self
            .pages
            .iter()
            .position(|p| covers(p, virt, 8))
            .ok_or(SharedError::Resources)?;
        if self.pages[idx].flags & WRITE_FLAG == 0 {
            // The W^X invariant: the core refused read-only targets
            // before asking; a slipped one fails here.
            return Err(SharedError::Resources);
        }
        let off = (virt - self.pages[idx].virt) as usize;
        self.pages[idx].bytes[off..off + 8].copy_from_slice(&value.to_le_bytes());
        Ok(())
    }

    fn protect_readonly(&mut self, virt: u64, len: u64) -> Result<(), SharedError> {
        let end = virt.checked_add(len).ok_or(SharedError::Resources)?;
        for va in (virt..end).step_by(SHARED_PAGE as usize) {
            let page = self.pages.iter_mut().find(|p| p.virt == va)
                .ok_or(SharedError::Resources)?;
            page.flags = 1 | 8;
        }
        Ok(())
    }

    fn unmap(&mut self, phys: u64) -> Result<(), SharedError> {
        let before = self.pages.len();
        self.pages.retain(|p| p.phys != phys);
        if self.pages.len() == before {
            // Nothing carried that phys — a double unmap or a foreign page.
            return Err(SharedError::Resources);
        }
        Ok(())
    }

    fn free(&mut self, frame: u64, phys: u64) -> Result<(), SharedError> {
        // Symmetric with the kernel verb: record the destroy. No
        // refusal — the teardown path is best-effort and must not
        // wedge (the pairs themselves are the tests' evidence).
        self.freed.push((frame, phys));
        Ok(())
    }
}

/// The mapping word's write flag (the old kernel's `map_flags::WRITE`
/// bit, restated for both sides of the seam — the Real adapter's W^X
/// translation and the mock's W^X enforcement — so this module stays
/// funnel-free, the seam's whole point).
pub const WRITE_FLAG: u64 = 1 << 1;

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::prelude::rust_2024::*;

    const RX: u64 = 1 | 4 | 8; // READ|EXECUTE|USER (the real bits)
    const RW: u64 = 1 | 2 | 8;

    #[test]
    fn place_copies_the_head_and_zeroes_the_tail() {
        let mut m = TestMemory::new();
        let (frame, phys) = m.draw().expect("draws");
        m.place(frame, phys, 0x2000, RW, &[0xAA, 0xBB]).expect("places");
        let (virt, flags, bytes) = m.snapshot(0x2000, 8).expect("mapped");
        assert_eq!((virt, flags), (0x2000, RW));
        assert_eq!(&bytes[..2], &[0xAA, 0xBB]);
        assert!(bytes[2..].iter().all(|&b| b == 0), "the tail is zero (BSS discipline)");
    }

    #[test]
    fn an_empty_src_maps_a_zero_page() {
        let mut m = TestMemory::new();
        let (frame, phys) = m.draw().expect("draws");
        m.place(frame, phys, 0x2000, RW, &[]).expect("places");
        let (_, _, bytes) = m.snapshot(0x2000, SHARED_PAGE).expect("mapped");
        assert!(bytes.iter().all(|&b| b == 0));
    }

    #[test]
    fn patch_writes_only_writable_pages() {
        let mut m = TestMemory::new();
        let (f1, p1) = m.draw().expect("draws");
        let (f2, p2) = m.draw().expect("draws");
        m.place(f1, p1, 0x2000, RX, &[1]).expect("places");
        m.place(f2, p2, 0x3000, RW, &[2]).expect("places");
        assert_eq!(
            m.patch(0x3000, 0xDEAD_BEEF),
            Ok(()),
            "an RW page takes the relocation"
        );
        assert_eq!(m.read_u64(0x3000), Some(0xDEAD_BEEF));
        assert_eq!(m.patch(0x2008, 1), Err(SharedError::Resources), "an RX page refuses");
        assert_eq!(m.patch(0x9999, 1), Err(SharedError::Resources), "an unmapped VA refuses");
    }

    #[test]
    fn a_second_placement_at_the_same_va_refuses() {
        let mut m = TestMemory::new();
        let (f1, p1) = m.draw().expect("draws");
        let (f2, p2) = m.draw().expect("draws");
        m.place(f1, p1, 0x2000, RW, &[]).expect("first");
        assert_eq!(m.place(f2, p2, 0x2000, RW, &[]), Err(SharedError::Resources));
    }

    #[test]
    fn unmap_removes_exactly_the_page_behind_the_phys() {
        let mut m = TestMemory::new();
        let (f1, p1) = m.draw().expect("draws");
        let (f2, p2) = m.draw().expect("draws");
        m.place(f1, p1, 0x2000, RW, &[]).expect("places");
        m.place(f2, p2, 0x3000, RW, &[]).expect("places");
        assert_eq!(m.unmap(p1), Ok(()));
        assert!(m.snapshot(0x2000, 8).is_none());
        assert!(m.snapshot(0x3000, 8).is_some());
        // A second unmap of the same phys: nothing carries it.
        assert_eq!(m.unmap(p1), Err(SharedError::Resources));
    }

    #[test]
    fn free_records_the_destroyed_pairs_unmap_then_free() {
        let mut m = TestMemory::new();
        let (f1, p1) = m.draw().expect("draws");
        let (f2, p2) = m.draw().expect("draws");
        m.place(f1, p1, 0x2000, RW, &[]).expect("places");
        m.place(f2, p2, 0x3000, RW, &[]).expect("places");
        // The discipline's order: unmap first, then the frame destroy.
        m.unmap(p1).expect("unmaps");
        m.free(f1, p1).expect("frees");
        assert_eq!(m.freed(), vec![(f1, p1)]);
        // The second page's pair, same order; the ledger keeps both.
        m.unmap(p2).expect("unmaps");
        m.free(f2, p2).expect("frees");
        assert_eq!(m.freed(), vec![(f1, p1), (f2, p2)]);
    }
}
