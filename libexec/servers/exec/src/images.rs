//! A kept program ([`srv_exec::cache`]) in memory: frames of the manager's
//! own, seen whole in one window of its space and lent page by page to the
//! processes that run it.
//!
//! Nobody else ever writes these pages. The manager copies the file into
//! them out of the area it shares with the file server, takes its own right
//! to write away and only then hashes them. A process gets them mapped
//! through a reference without `WRITE`, and `MEM_PROTECT` goes by the
//! reference's rights: a program that could write its own code would write
//! everybody's.

use alloc::rc::Rc;
use alloc::vec::Vec;

use nomad::abi::code;
use nomad::cap::{CapHandle, CapKind, Rights};
use nomad::caps::Cap;
use nomad::{mem, SysResult};
use srv_exec::cache::{self, WINDOWS};

const PAGE: usize = 4096;
/// Where the windows are, one after another.
const BASE: usize = 0x0000_6C00_0000_0000;
/// The largest frame: 2 MiB, one entry of the page tables. And the smallest
/// but for a file's end: each costs capabilities here and a record in every
/// process that maps it. Memory in smaller pieces than 64 KiB is for programs
/// that are not kept.
const ORDER: usize = 9;
const LEAST: usize = 4;

struct Piece {
    /// Its first page in the file.
    first: usize,
    pages: usize,
    frame: CapHandle,
    /// What children map it through: to read, and to run.
    read: CapHandle,
    run: CapHandle,
}

impl Drop for Piece {
    fn drop(&mut self) {
        // The references first: an owned capability with live ones stays.
        // Pages still mapped by a process on its way out go with it.
        for lent in [self.read, self.run] {
            let _ = nomad::cap::cap_destroy(lent);
        }
        let _ = nomad::cap::cap_destroy_owned(self.frame);
    }
}

pub struct Image {
    aspace: Cap,
    va: usize,
    bytes: usize,
    pieces: Vec<Piece>,
}

impl Image {
    /// Room for a file of `bytes` in `window`. The caller fills it and
    /// [`Self::seal`]s it.
    pub fn new(aspace: Cap, window: usize, span: usize, bytes: usize) -> Result<Self, u64> {
        assert!(window < WINDOWS && bytes <= span);
        let mut image = Self { aspace, va: BASE + window * span, bytes, pieces: Vec::new() };
        let pages = bytes.div_ceil(PAGE);
        let mut most = ORDER;
        let mut first = 0;
        while first < pages {
            let order = cache::next_order(pages - first, most);
            match image.add(first, order) {
                Ok(()) => first += 1 << order,
                // Fragmented memory has no big blocks: smaller ones do.
                Err(_) if order > LEAST => most = order - 1,
                Err(e) => return Err(e),
            }
        }
        Ok(image)
    }

    fn add(&mut self, first: usize, order: usize) -> Result<(), u64> {
        let none = |_| linkabi::LINK_E_RESOURCES;
        let frame = CapHandle(ok(mem::mem_alloc_kind(nomad::window::pool(), CapKind::Ref, order)).map_err(none)?);
        let lend = |rights: Rights| ok(nomad::cap::cap_mint(frame, CapKind::Owned, rights.union(Rights::MAP), 0)).map(CapHandle);
        let read = lend(Rights::READ);
        let run = lend(Rights::READ.union(Rights::EXEC));
        let (Ok(read), Ok(run)) = (read, run) else {
            for lent in [read, run].into_iter().flatten() {
                let _ = nomad::cap::cap_destroy(lent);
            }
            let _ = nomad::cap::cap_destroy_owned(frame);
            return Err(linkabi::LINK_E_RESOURCES);
        };
        let piece = Piece { first, pages: 1 << order, frame, read, run };
        let rights = Rights::READ.union(Rights::WRITE);
        ok(mem::mem_map(frame, CapKind::Owned, self.aspace.handle(), self.aspace.kind(), self.va + first * PAGE, rights))
            .map_err(none)?;
        self.pieces.push(piece);
        Ok(())
    }

    pub fn va(&self) -> usize {
        self.va
    }

    pub fn len(&self) -> usize {
        self.bytes
    }

    /// The file is in: from here on nobody writes it, this server included.
    pub fn seal(&mut self) -> Result<(), u64> {
        let end = self.bytes.next_multiple_of(PAGE);
        // SAFETY: the window is mapped that far, and only this image's.
        // Pages come from the pool as they were left there.
        unsafe { core::ptr::write_bytes((self.va + self.bytes) as *mut u8, 0, end - self.bytes) };
        ok(mem::mem_protect_kind(self.aspace.handle(), self.aspace.kind(), self.va, end, Rights::READ))
            .map(drop)
            .map_err(|_| linkabi::LINK_E_RESOURCES)
    }

    pub fn bytes(&self) -> &[u8] {
        // SAFETY: mapped whole by `new`, for as long as the image lives.
        unsafe { core::slice::from_raw_parts(self.va as *const u8, self.bytes) }
    }

    /// The pages of `run` in `space`. `over`: some of those places may be
    /// taken already, and what is there stays.
    fn lend(&self, space: CapHandle, run: &Run, over: bool) -> Result<(), u64> {
        let (from, end) = (run.at / PAGE, (run.at + run.len) / PAGE);
        for piece in &self.pieces {
            let (lo, hi) = (from.max(piece.first), end.min(piece.first + piece.pages));
            if lo >= hi {
                continue;
            }
            let (lent, rights) = match run.code {
                true => (piece.run, Rights::READ.union(Rights::EXEC)),
                false => (piece.read, Rights::READ),
            };
            // Pinned: what a process runs never goes from under it.
            let map = |page: usize, pages: usize| {
                let va = run.va as usize + (page - from) * PAGE;
                mem::mem_map_range_pinned(lent, CapKind::Ref, space, CapKind::Owned, va, rights, page - piece.first, pages)
            };
            match map(lo, hi - lo) {
                SysResult::Ok(_) => {}
                SysResult::Err(code::MAP_ALREADY_MAPPED) if over => {
                    for page in lo..hi {
                        if let SysResult::Err(e) = map(page, 1)
                            && e != code::MAP_ALREADY_MAPPED
                        {
                            return Err(e as u64);
                        }
                    }
                }
                SysResult::Err(e) => return Err(e as u64),
            }
        }
        Ok(())
    }
}

impl Drop for Image {
    fn drop(&mut self) {
        for piece in &self.pieces {
            let va = self.va + piece.first * PAGE;
            let _ = mem::mem_unmap_kind(self.aspace.handle(), self.aspace.kind(), va, piece.pages * PAGE);
        }
    }
}

/// Whole pages of a program's file, `at` bytes into it, and where a process
/// has them.
struct Run {
    at: usize,
    len: usize,
    va: u64,
    code: bool,
}

/// What a process has of a kept program. While it lives, so does this: the
/// program is not let go, and a fork gets the same pages.
#[derive(Clone)]
pub struct Lent {
    image: Rc<Image>,
    runs: Rc<Vec<Run>>,
}

impl Lent {
    pub fn new(image: Rc<Image>) -> Self {
        Self { image, runs: Rc::new(Vec::new()) }
    }

    /// Maps `len` bytes of the file from `at` into `space`, whole pages.
    pub fn add(&mut self, space: CapHandle, at: usize, len: usize, va: u64, code: bool) -> Result<(), u64> {
        let run = Run { at, len, va, code };
        self.image.lend(space, &run, false).map_err(|_| linkabi::LINK_E_RESOURCES)?;
        Rc::get_mut(&mut self.runs).expect("nobody forked it yet").push(run);
        Ok(())
    }

    /// The same pages for a fork's `space`. Its anonymous memory is there
    /// already, and wins where the parent had put it over the program.
    pub fn again(&self, space: CapHandle) -> Result<Self, u64> {
        for run in self.runs.iter() {
            self.image.lend(space, run, true)?;
        }
        Ok(self.clone())
    }
}

fn ok(result: SysResult) -> Result<usize, u32> {
    match result {
        SysResult::Ok(word) => Ok(word),
        SysResult::Err(code) => Err(code),
    }
}
