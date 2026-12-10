//! Host tests of the display core over fake memory and a fake output.

extern crate std;

use crate::core::*;
use crate::gop::{blit, Geometry};
use displayabi::*;
use std::collections::{BTreeMap, BTreeSet};
use std::vec;
use std::vec::Vec;

/// The kernel's frames, maps and refs as books.
#[derive(Default)]
struct FakeMemory {
    next: u64,
    /// Owned frames alive: word → order.
    frames: BTreeMap<u64, u8>,
    /// Refs alive: word → frame.
    refs: BTreeMap<u64, u64>,
    /// Server mappings: va → frame.
    maps: BTreeMap<u64, u64>,
    /// Draws past this many pages are refused.
    pool_pages: u64,
    /// Orders above this are refused (a fragmented pool).
    max_order: u8,
    dropped: BTreeSet<u64>,
}

impl FakeMemory {
    fn new() -> Self {
        FakeMemory { next: 0x100, pool_pages: 1 << 20, max_order: 10, ..Default::default() }
    }

    fn drawn_pages(&self) -> u64 {
        self.frames.values().map(|o| 1u64 << o).sum()
    }
}

impl Memory for FakeMemory {
    fn alloc(&mut self, order: u8) -> Result<u64, KernelError> {
        if order > self.max_order || self.drawn_pages() + (1 << order) > self.pool_pages {
            return Err(KernelError(1));
        }
        self.next += 1;
        self.frames.insert(self.next, order);
        Ok(self.next)
    }

    fn map(&mut self, frame: u64, va: u64) -> Result<(), KernelError> {
        assert!(self.frames.contains_key(&frame), "maps a live frame");
        assert_eq!(va % 4096, 0);
        self.maps.insert(va, frame);
        Ok(())
    }

    fn unmap(&mut self, va: u64, bytes: u64) {
        self.maps.retain(|&at, _| at < va || at >= va + bytes);
    }

    fn mint_client(&mut self, frame: u64) -> Result<u64, KernelError> {
        assert!(self.frames.contains_key(&frame));
        self.next += 1;
        self.refs.insert(self.next, frame);
        Ok(self.next)
    }

    fn drop_cap(&mut self, cap: u64) {
        self.refs.remove(&cap);
        self.dropped.insert(cap);
    }

    fn free(&mut self, frame: u64) {
        assert!(self.frames.remove(&frame).is_some(), "frees a live frame once");
        assert!(!self.maps.values().any(|&f| f == frame), "the server view is gone first");
        self.refs.retain(|_, &mut f| f != frame);
    }
}

#[derive(Default)]
struct FakeOutput {
    mode: Option<Mode>,
    presents: Vec<(u64, u64, Rect)>,
}

impl Scanout for FakeOutput {
    fn mode(&self) -> Mode {
        self.mode.unwrap()
    }

    fn present(&mut self, src_va: u64, src_pitch: u64, rect: Rect) {
        let mode = self.mode.unwrap();
        assert!(rect.x + rect.w <= mode.width && rect.y + rect.h <= mode.height, "clipped to the mode");
        self.presents.push((src_va, src_pitch, rect));
    }
}

const MASTER: u64 = DISPLAY_MASTER_BRAND;
const CLIENT: u64 = DISPLAY_SERVICE_BRAND | 7 << 32;
const OTHER: u64 = DISPLAY_SERVICE_BRAND | 8 << 32;

fn display() -> Display<FakeMemory, FakeOutput> {
    let output = FakeOutput {
        mode: Some(Mode { width: 1920, height: 1080, format: DISPLAY_FORMAT_XRGB8888 }),
        presents: Vec::new(),
    };
    Display::new(FakeMemory::new(), output, 3)
}

fn create(d: &mut Display<FakeMemory, FakeOutput>, badge: u64, w: u32, h: u32) -> Answer {
    d.serve(badge, [DISPLAY_OP_BUF_CREATE, 1, size_word(w, h), DISPLAY_FORMAT_XRGB8888], [VOID_CAP; 4])
}

fn present(d: &mut Display<FakeMemory, FakeOutput>, badge: u64, id: u64, damage: u64) -> Answer {
    let target = id | (d.config as u64) << 32;
    d.serve(badge, [DISPLAY_OP_PRESENT, 2, target, damage], [VOID_CAP; 4])
}

#[test]
fn get_info_reports_the_mode_the_role_and_the_revisions() {
    let mut d = display();
    let a = d.serve(MASTER, [DISPLAY_OP_GET_INFO, 9, 0, 0], [VOID_CAP; 4]);
    assert_eq!(a.data[..2], [9, DISPLAY_OK]);
    let mode = ModeWord::from_word(a.data[2]);
    assert_eq!((mode.width, mode.height, mode.format), (1920, 1080, DISPLAY_FORMAT_XRGB8888));
    assert_eq!(mode.features, DISPLAY_FEATURE_PRESENT_SYNC | DISPLAY_FEATURE_MASTER);
    assert_eq!(a.data[3], revision_word(3, 1));
    let a = d.serve(CLIENT, [DISPLAY_OP_GET_INFO, 9, 0, 0], [VOID_CAP; 4]);
    assert_eq!(ModeWord::from_word(a.data[2]).features, DISPLAY_FEATURE_PRESENT_SYNC);
}

#[test]
fn a_full_hd_buffer_is_four_two_mebibyte_pieces() {
    let mut d = display();
    let a = create(&mut d, MASTER, 1920, 1080);
    assert_eq!(a.data[1], DISPLAY_OK);
    let layout = Layout::from_word(a.data[3]);
    // 1920 * 1080 * 4 = 8100 KiB = 2025 pages: three full pieces and a
    // last one of 489 pages, rounded to 512.
    assert_eq!(layout, Layout { pitch: 1920, pieces: 4, piece_order: 9 });
    assert!(a.caps.iter().all(|&c| c != VOID_CAP), "all four pieces ride the reply");
    assert_eq!(d.memory.refs.len(), 4);
    let buffer = d.buffers().next().unwrap().clone();
    assert_eq!(buffer.pages, 2048);
    // The server's view: the pieces back to back at the piece stride.
    let vas: Vec<u64> = d.memory.maps.keys().copied().collect();
    assert_eq!(vas, (0..4).map(|i| buffer.va() + i * (2 << 20)).collect::<Vec<_>>());
}

#[test]
fn pitch_is_aligned_and_small_buffers_are_one_small_piece() {
    let mut d = display();
    let a = create(&mut d, CLIENT, 33, 33);
    let layout = Layout::from_word(a.data[3]);
    // 48 * 33 * 4 = 6336 bytes: two pages, one order-1 frame.
    assert_eq!(layout, Layout { pitch: 48, pieces: 1, piece_order: 1 });
    assert_eq!(a.caps[1..], [VOID_CAP; 3]);
}

#[test]
fn a_fragmented_pool_gets_smaller_pieces() {
    let mut d = display();
    d.memory.max_order = 6;
    let a = create(&mut d, MASTER, 1920, 1080);
    assert_eq!(a.data[1], DISPLAY_OK);
    let layout = Layout::from_word(a.data[3]);
    assert_eq!(layout.piece_order, 6);
    assert_eq!(layout.pieces as u64, 2025u64.div_ceil(64));
    // The failed larger tries left nothing drawn.
    let buffer = d.buffers().next().unwrap();
    assert_eq!(d.memory.drawn_pages(), buffer.pages);
    // BUF_PIECES hands out the rest, four at a time.
    let id = a.data[2];
    let a = d.serve(MASTER, [DISPLAY_OP_BUF_PIECES, 4, id, 28], [VOID_CAP; 4]);
    assert_eq!(a.data[..3], [4, DISPLAY_OK, 4]);
    let a = d.serve(MASTER, [DISPLAY_OP_BUF_PIECES, 4, id, 32], [VOID_CAP; 4]);
    assert_eq!(a.data[1], DISPLAY_E_BAD_ARG, "32 pieces: past the end is refused");
}

#[test]
fn bad_sizes_and_formats_are_refused() {
    let mut d = display();
    assert_eq!(create(&mut d, CLIENT, 0, 10).data[1], DISPLAY_E_BAD_ARG);
    assert_eq!(create(&mut d, CLIENT, 8193, 10).data[1], DISPLAY_E_BAD_ARG);
    let a = d.serve(CLIENT, [DISPLAY_OP_BUF_CREATE, 1, size_word(8, 8), 77], [VOID_CAP; 4]);
    assert_eq!(a.data[1], DISPLAY_E_BAD_ARG);
    let a = d.serve(CLIENT, [DISPLAY_OP_BUF_CREATE, 1, size_word(8, 8), DISPLAY_FORMAT_XBGR8888], [VOID_CAP; 4]);
    assert_eq!(a.data[1], DISPLAY_E_NOT_SUPPORTED, "the GOP backend shows its own format only");
    assert_eq!(d.memory.drawn_pages(), 0);
}

#[test]
fn the_budget_is_per_identity() {
    let mut d = display();
    // 4096 x 4096 x 4 = 64 MiB: two fit the 128 MiB budget, a third
    // does not; another identity still gets its own.
    assert_eq!(create(&mut d, CLIENT, 4096, 4096).data[1], DISPLAY_OK);
    assert_eq!(create(&mut d, CLIENT, 4096, 4096).data[1], DISPLAY_OK);
    assert_eq!(create(&mut d, CLIENT, 16, 16).data[1], DISPLAY_E_LIMIT);
    assert_eq!(create(&mut d, OTHER, 16, 16).data[1], DISPLAY_OK);
    let mut d = display();
    for _ in 0..DISPLAY_BUFFERS_MAX {
        assert_eq!(create(&mut d, CLIENT, 16, 16).data[1], DISPLAY_OK);
    }
    assert_eq!(create(&mut d, CLIENT, 16, 16).data[1], DISPLAY_E_LIMIT);
}

#[test]
fn an_empty_pool_rolls_back() {
    let mut d = display();
    d.memory.pool_pages = 1000;
    assert_eq!(create(&mut d, MASTER, 1920, 1080).data[1], DISPLAY_E_NO_MEMORY);
    assert_eq!(d.memory.drawn_pages(), 0);
    assert!(d.memory.maps.is_empty());
    assert_eq!(d.buffers().count(), 0);
}

#[test]
fn present_copies_the_clipped_damage() {
    let mut d = display();
    let id = create(&mut d, MASTER, 2000, 1000).data[2];
    let va = d.buffers().next().unwrap().va();
    let a = present(&mut d, MASTER, id, 0);
    assert_eq!(a.data[..3], [2, DISPLAY_OK, 1]);
    // The whole buffer, cut at the mode's right edge.
    assert_eq!(d.scanout.presents, vec![(va, 2000 * 4, Rect { x: 0, y: 0, w: 1920, h: 1000 })]);
    let damage = Rect { x: 10, y: 20, w: 30, h: 40 };
    assert_eq!(present(&mut d, MASTER, id, damage.word()).data[2], 2);
    assert_eq!(d.scanout.presents[1].2, damage);
    // Damage wholly off screen: accepted, nothing to copy.
    let off = Rect { x: 1950, y: 0, w: 10, h: 10 };
    assert_eq!(present(&mut d, MASTER, id, off.word()).data[1], DISPLAY_OK);
    assert_eq!(d.scanout.presents.len(), 2);
}

#[test]
fn present_checks_role_revision_owner_and_bounds() {
    let mut d = display();
    let id = create(&mut d, MASTER, 64, 64).data[2];
    let client_id = create(&mut d, CLIENT, 64, 64).data[2];
    assert_eq!(present(&mut d, CLIENT, client_id, 0).data[1], DISPLAY_E_DENIED);
    assert_eq!(present(&mut d, MASTER, client_id, 0).data[1], DISPLAY_E_BAD_BUFFER, "not the master's buffer");
    let stale = id | 2 << 32;
    let a = d.serve(MASTER, [DISPLAY_OP_PRESENT, 1, stale, 0], [VOID_CAP; 4]);
    assert_eq!(a.data[1], DISPLAY_E_STALE);
    let outside = Rect { x: 60, y: 0, w: 8, h: 8 };
    assert_eq!(present(&mut d, MASTER, id, outside.word()).data[1], DISPLAY_E_BAD_ARG);
    let empty = Rect { x: 1, y: 1, w: 0, h: 3 };
    assert_eq!(present(&mut d, MASTER, id, empty.word()).data[1], DISPLAY_E_BAD_ARG);
    assert!(d.scanout.presents.is_empty());
    assert_eq!(d.sequence, 0);
}

#[test]
fn a_stranger_cannot_touch_a_buffer() {
    let mut d = display();
    let id = create(&mut d, CLIENT, 64, 64).data[2];
    let a = d.serve(OTHER, [DISPLAY_OP_BUF_DESTROY, 1, id, 0], [VOID_CAP; 4]);
    assert_eq!(a.data[1], DISPLAY_E_BAD_BUFFER);
    let a = d.serve(OTHER, [DISPLAY_OP_BUF_PIECES, 1, id, 0], [VOID_CAP; 4]);
    assert_eq!(a.data[1], DISPLAY_E_BAD_BUFFER);
    assert_eq!(d.buffers().count(), 1);
}

#[test]
fn destroy_revokes_everything_and_a_reused_slot_gets_a_new_id() {
    let mut d = display();
    let id = create(&mut d, CLIENT, 1920, 1080).data[2];
    let a = d.serve(CLIENT, [DISPLAY_OP_BUF_DESTROY, 5, id, 0], [VOID_CAP; 4]);
    assert_eq!(a.data[..2], [5, DISPLAY_OK]);
    assert!(d.memory.frames.is_empty() && d.memory.refs.is_empty() && d.memory.maps.is_empty());
    let again = create(&mut d, CLIENT, 16, 16).data[2];
    assert_eq!(again & 0xFF, id & 0xFF, "the slot is reused");
    assert_ne!(again, id, "the old id stays dead");
    let a = d.serve(CLIENT, [DISPLAY_OP_BUF_DESTROY, 5, id, 0], [VOID_CAP; 4]);
    assert_eq!(a.data[1], DISPLAY_E_BAD_BUFFER);
}

#[test]
fn a_gone_identity_frees_its_buffers_only() {
    let mut d = display();
    create(&mut d, CLIENT, 100, 100);
    create(&mut d, CLIENT, 100, 100);
    create(&mut d, OTHER, 100, 100);
    d.disconnected(CLIENT);
    assert_eq!(d.buffers().count(), 1);
    assert_eq!(d.buffers().next().unwrap().owner, OTHER);
    assert_eq!(d.memory.frames.len(), 1);
}

#[test]
fn stray_caps_and_unknown_opcodes() {
    let mut d = display();
    let a = d.serve(CLIENT, [99, 4, 0, 0], [0x77, VOID_CAP, VOID_CAP, VOID_CAP]);
    assert_eq!(a.data[..2], [4, DISPLAY_E_BAD_OPCODE]);
    assert!(d.memory.dropped.contains(&0x77), "the stray cap is dropped");
}

#[test]
fn the_tranche_geometry_is_checked_against_its_span() {
    let badge = 1280 << 16 | 1296 << 32 | 1 << 48;
    let pages = (1296u64 * 800 * 4).div_ceil(4096);
    let g = Geometry::from_tranche(badge, pages | 800 << 32).unwrap();
    assert_eq!(g, Geometry { width: 1280, height: 800, pitch: 1296, format: 1 });
    assert!(Geometry::from_tranche(badge, (pages - 1) | 800 << 32).is_none(), "taller than its span");
    assert!(Geometry::from_tranche(1280 << 16 | 1000 << 32 | 1 << 48, pages | 800 << 32).is_none());
}

#[test]
fn blit_honours_both_pitches() {
    // A 6x4 source (pitch 8 px) into a 10x5 target (pitch 12 px).
    let src: Vec<u32> = (0..8 * 4).collect();
    let mut dst = vec![0u32; 12 * 5];
    let rect = Rect { x: 1, y: 2, w: 3, h: 2 };
    unsafe { blit(src.as_ptr().cast(), 8 * 4, dst.as_mut_ptr().cast(), 12 * 4, rect) };
    for y in 0..5 {
        for x in 0..12 {
            let inside = (1..4).contains(&x) && (2..4).contains(&y);
            let want = if inside { (y * 8 + x) as u32 } else { 0 };
            assert_eq!(dst[y * 12 + x], want, "pixel {x},{y}");
        }
    }
    // Equal pitches, full rows: one run.
    let mut dst = vec![0u32; 8 * 4];
    unsafe { blit(src.as_ptr().cast(), 32, dst.as_mut_ptr().cast(), 32, Rect { x: 0, y: 1, w: 8, h: 2 }) };
    assert_eq!(dst[8..24], src[8..24]);
    assert!(dst[..8].iter().chain(&dst[24..]).all(|&p| p == 0));
}
