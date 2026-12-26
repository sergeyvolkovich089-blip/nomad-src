//! Host tests of the display core over fake memory and a fake output.

extern crate std;

use crate::core::*;
use crate::gop::{blit, Geometry};
use crate::modeset::{Active, ApplyError, Backend, Flip, Image, ModeInfo, Output, Refusal, ShowError, Topology, Traits};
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
    /// Wake words sent: lane by lane.
    wakes: Vec<u64>,
    clock: u64,
    dead_lanes: BTreeSet<u64>,
    /// The references minted for a card's driver: cap → frame.
    card_refs: std::rc::Rc<std::cell::RefCell<BTreeMap<u64, u64>>>,
    /// Frames a device maps: the kernel will not take them back.
    device_maps: std::rc::Rc<std::cell::RefCell<BTreeSet<u64>>>,
    /// Frames a client sent: cap → bytes (the atomic configurations).
    sent: BTreeMap<u64, Vec<u8>>,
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

    fn wake(&mut self, lane: u64) -> bool {
        assert!(!self.dropped.contains(&lane), "a dropped lane is never used");
        self.wakes.push(lane);
        !self.dead_lanes.contains(&lane)
    }

    fn now(&mut self) -> u64 {
        self.clock += 1;
        self.clock
    }

    fn mint_card(&mut self, frame: u64) -> Result<u64, KernelError> {
        self.mint_client(frame).inspect(|&cap| {
            self.card_refs.borrow_mut().insert(cap, frame);
        })
    }

    fn drop_cap(&mut self, cap: u64) {
        self.refs.remove(&cap);
        self.dropped.insert(cap);
    }

    fn read_frame(&mut self, cap: u64, out: &mut [u8]) -> Result<(), KernelError> {
        let bytes = self.sent.get(&cap).ok_or(KernelError(2))?;
        if bytes.len() < out.len() {
            return Err(KernelError(3));
        }
        out.copy_from_slice(&bytes[..out.len()]);
        Ok(())
    }

    fn free(&mut self, frame: u64) -> Result<(), KernelError> {
        if self.device_maps.borrow().contains(&frame) {
            return Err(KernelError(4));
        }
        assert!(self.frames.remove(&frame).is_some(), "frees a live frame once");
        assert!(!self.maps.values().any(|&f| f == frame), "the server view is gone first");
        self.refs.retain(|_, &mut f| f != frame);
        Ok(())
    }
}

/// A copying output of one mode, as the GOP is.
struct FakeOutput {
    topology: Topology,
    presents: Vec<(u64, u64, Rect)>,
}

impl Backend for FakeOutput {
    fn topology(&self) -> &Topology {
        &self.topology
    }

    fn traits(&self) -> Traits {
        Traits { copies: true, sync: true, vblank: false, cursor: false }
    }

    fn formats(&self) -> &[u64] {
        &[DISPLAY_FORMAT_XRGB8888]
    }

    fn check(&mut self, _: &[Active]) -> Result<(), Refusal> {
        Ok(())
    }

    fn apply(&mut self, _: &[Active]) -> Result<(), ApplyError> {
        Ok(())
    }

    fn present(&mut self, output: u32, image: &Image, rect: Rect) -> Result<Flip, ShowError> {
        let mode = self.topology.outputs.iter().find(|o| o.id == output).unwrap().modes[0];
        assert!(rect.x + rect.w <= mode.width && rect.y + rect.h <= mode.height, "clipped to the mode");
        self.presents.push((image.va, image.layout.pitch as u64 * 4, rect));
        Ok(Flip::Shown { time: 0 })
    }
}

const MASTER: u64 = DISPLAY_MASTER_BRAND;
/// The master the keeper (MASTER) lends the screen to.
const DESKTOP: u64 = DISPLAY_MASTER_BRAND | 1 << 32;
const CLIENT: u64 = DISPLAY_SERVICE_BRAND | 7 << 32;
const OTHER: u64 = DISPLAY_SERVICE_BRAND | 8 << 32;

fn display() -> Display<FakeMemory, FakeOutput> {
    let mode = ModeInfo { id: 1, width: 1920, height: 1080, refresh_mhz: 60_000 };
    let outputs = vec![Output { id: 1, connected: true, modes: vec![mode] }];
    let topology = Topology { generation: 3, revision: 1, outputs };
    Display::new(FakeMemory::new(), FakeOutput { topology, presents: Vec::new() })
}

fn create<B: Backend>(d: &mut Display<FakeMemory, B>, badge: u64, w: u32, h: u32) -> Answer {
    d.serve(badge, [DISPLAY_OP_BUF_CREATE, 1, size_word(w, h), DISPLAY_FORMAT_XRGB8888], [VOID_CAP; 4])
}

fn present<B: Backend>(d: &mut Display<FakeMemory, B>, badge: u64, id: u64, damage: u64) -> Answer {
    let target = id | (d.card.config as u64) << 32;
    d.serve(badge, [DISPLAY_OP_PRESENT, 2, target, damage], [VOID_CAP; 4])
}

#[test]
fn one_master_at_a_time_shows() {
    let mut d = display();
    let give = |d: &mut Display<FakeMemory, FakeOutput>, badge, to| {
        d.serve(badge, [DISPLAY_OP_SCREEN_GIVE, 1, to, 0], [VOID_CAP; 4]).data[1]
    };
    let holds = |d: &mut Display<FakeMemory, FakeOutput>, badge| {
        let info = d.serve(badge, [DISPLAY_OP_GET_INFO, 1, 0, 0], [VOID_CAP; 4]);
        ModeWord::from_word(info.data[2]).features & DISPLAY_FEATURE_SCREEN != 0
    };
    let events = |d: &mut Display<FakeMemory, FakeOutput>, badge| {
        d.serve(badge, [DISPLAY_OP_EVENTS, 1, 0, 0], [VOID_CAP; 4]).data[2]
    };
    for (badge, lane) in [(MASTER, 0x51), (DESKTOP, 0x52), (CLIENT, 0x53)] {
        d.serve(badge, [DISPLAY_OP_SUBSCRIBE, 1, 0, 0], [lane, VOID_CAP, VOID_CAP, VOID_CAP]);
    }
    let login = create(&mut d, MASTER, 1920, 1080).data[2];
    let desk = create(&mut d, DESKTOP, 1920, 1080).data[2];

    // The keeper's at first; the desktop cannot take it, only be given it.
    assert_eq!((holds(&mut d, MASTER), holds(&mut d, DESKTOP)), (true, false));
    assert_eq!(present(&mut d, DESKTOP, desk, 0).data[1], DISPLAY_E_NOT_HOLDER);
    assert_eq!(give(&mut d, DESKTOP, 1), DISPLAY_E_DENIED);
    assert_eq!(give(&mut d, DESKTOP, 0), DISPLAY_E_DENIED, "it has nothing to return");
    assert_eq!(give(&mut d, CLIENT, 0), DISPLAY_E_DENIED);
    assert_eq!(give(&mut d, MASTER, 1 << 32), DISPLAY_E_BAD_ARG);
    assert!(d.memory.wakes.is_empty());

    assert_eq!(give(&mut d, MASTER, 1), DISPLAY_OK);
    assert_eq!(d.memory.wakes, [0x51, 0x52], "the two it is about");
    assert_eq!((events(&mut d, MASTER), events(&mut d, DESKTOP)), (DISPLAY_EVENT_SCREEN, DISPLAY_EVENT_SCREEN));
    assert_eq!((holds(&mut d, MASTER), holds(&mut d, DESKTOP)), (false, true));
    assert_eq!(present(&mut d, DESKTOP, desk, 0).data[1], DISPLAY_OK);
    assert_eq!(present(&mut d, MASTER, login, 0).data[1], DISPLAY_E_NOT_HOLDER);
    assert_eq!(present(&mut d, CLIENT, login, 0).data[1], DISPLAY_E_DENIED);
    assert_eq!(give(&mut d, DESKTOP, 2), DISPLAY_E_DENIED, "it may not pass it on");

    // Locked: the desktop lives, and draws for nobody.
    assert_eq!(give(&mut d, MASTER, 0), DISPLAY_OK);
    assert_eq!(present(&mut d, DESKTOP, desk, 0).data[1], DISPLAY_E_NOT_HOLDER);
    assert_eq!(present(&mut d, MASTER, login, 0).data[1], DISPLAY_OK);
    assert_eq!(give(&mut d, MASTER, 1), DISPLAY_OK);
    // The holder may return it, and returns it by going.
    assert_eq!(give(&mut d, DESKTOP, 0), DISPLAY_OK);
    assert!(holds(&mut d, MASTER));
    give(&mut d, MASTER, 1);
    events(&mut d, MASTER);
    assert_eq!(present(&mut d, DESKTOP, desk, 0).data[1], DISPLAY_OK);
    d.disconnected(DESKTOP);
    assert_eq!((holds(&mut d, MASTER), events(&mut d, MASTER)), (true, DISPLAY_EVENT_SCREEN));
    // Without a keeper nobody shows until the next one says who.
    give(&mut d, MASTER, 1);
    let desk = create(&mut d, DESKTOP, 1920, 1080).data[2];
    d.disconnected(MASTER);
    assert_eq!(present(&mut d, DESKTOP, desk, 0).data[1], DISPLAY_E_NOT_HOLDER);
}

/// The keeper gives the screen first and starts the desktop then. The death
/// of the last desktop, noticed only now, must not take it from the new one.
#[test]
fn a_dead_predecessor_takes_its_buffers_and_not_the_screen() {
    let mut d = display();
    let give = |d: &mut Display<FakeMemory, FakeOutput>, to| {
        assert_eq!(d.serve(MASTER, [DISPLAY_OP_SCREEN_GIVE, 1, to, 0], [VOID_CAP; 4]).data[1], DISPLAY_OK);
    };
    give(&mut d, 1);
    let old = create(&mut d, DESKTOP, 1920, 1080).data[2];
    assert_eq!(present(&mut d, DESKTOP, old, 0).data[1], DISPLAY_OK);
    // It is killed, and the server does not know.
    give(&mut d, 0);
    give(&mut d, 1);
    d.disconnected(DESKTOP);
    assert_eq!(d.buffers().count(), 0, "the last picture is gone");
    assert_eq!(present(&mut d, DESKTOP, old, 0).data[1], DISPLAY_E_BAD_BUFFER);
    let new = create(&mut d, DESKTOP, 1920, 1080).data[2];
    assert_eq!(present(&mut d, DESKTOP, new, 0).data[1], DISPLAY_OK, "the screen is the new one's");
}

#[test]
fn get_info_reports_the_mode_the_role_and_the_revisions() {
    let mut d = display();
    let a = d.serve(MASTER, [DISPLAY_OP_GET_INFO, 9, 0, 0], [VOID_CAP; 4]);
    assert_eq!(a.data[..2], [9, DISPLAY_OK]);
    let mode = ModeWord::from_word(a.data[2]);
    assert_eq!((mode.width, mode.height, mode.format), (1920, 1080, DISPLAY_FORMAT_XRGB8888));
    assert_eq!(mode.features, DISPLAY_FEATURE_PRESENT_SYNC | DISPLAY_FEATURE_MASTER | DISPLAY_FEATURE_SCREEN);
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
    assert_eq!(d.card.backend.presents, vec![(va, 2000 * 4, Rect { x: 0, y: 0, w: 1920, h: 1000 })]);
    let damage = Rect { x: 10, y: 20, w: 30, h: 40 };
    assert_eq!(present(&mut d, MASTER, id, damage.word()).data[2], 2);
    assert_eq!(d.card.backend.presents[1].2, damage);
    // Damage wholly off screen: accepted, nothing to copy.
    let off = Rect { x: 1950, y: 0, w: 10, h: 10 };
    assert_eq!(present(&mut d, MASTER, id, off.word()).data[1], DISPLAY_OK);
    assert_eq!(d.card.backend.presents.len(), 2);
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
    assert!(d.card.backend.presents.is_empty());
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

// ---------------------------------------------------------------------
// Stage 2 over the wire: topology, ATOMIC_TEST / COMMIT / STATUS
// ---------------------------------------------------------------------

mod atomic {
    use super::*;
    struct Card {
        topo: Topology,
        fail: bool,
    }

    impl Backend for Card {
        fn topology(&self) -> &Topology {
            &self.topo
        }
        fn traits(&self) -> Traits {
            Traits { copies: false, sync: true, vblank: false, cursor: false }
        }
        fn formats(&self) -> &[u64] {
            &[DISPLAY_FORMAT_XRGB8888]
        }
        fn check(&mut self, active: &[Active]) -> Result<(), Refusal> {
            // One 1080p output fits; two do not.
            if active.len() > 1 { Err(Refusal::Resources) } else { Ok(()) }
        }
        fn apply(&mut self, _: &[Active]) -> Result<(), ApplyError> {
            if self.fail { Err(ApplyError::Unrecoverable) } else { Ok(()) }
        }
        fn present(&mut self, _: u32, _: &Image, _: Rect) -> Result<Flip, ShowError> {
            Ok(Flip::Shown { time: 0 })
        }
    }

    fn with_card(fail: bool) -> Display<FakeMemory, Card> {
        let out = |id| Output {
            id,
            connected: true,
            modes: vec![ModeInfo { id: 10 + id, width: 1920, height: 1080, refresh_mhz: 60_000 }],
        };
        let topo = Topology { generation: 3, revision: 5, outputs: vec![out(1), out(2)] };
        Display::new(FakeMemory::new(), Card { topo, fail })
    }

    /// Sends `entries` as a configuration frame; returns the cap word.
    pub fn send<B: Backend>(d: &mut Display<FakeMemory, B>, cap: u64, entries: &[(u32, u32, u32)]) -> u64 {
        let mut frame = AtomicFrame::ZERO;
        frame.count = entries.len() as u32;
        for (i, &(output, mode, buffer)) in entries.iter().enumerate() {
            frame.entries[i] = AtomicEntry { output, mode, buffer };
        }
        let mut bytes = vec![0u8; AtomicFrame::LEN];
        frame.encode_into(&mut bytes).unwrap();
        d.memory.sent.insert(cap, bytes);
        cap
    }

    pub fn call<B: Backend>(d: &mut Display<FakeMemory, B>, badge: u64, op: u64, cap: u64, rev: u64, cfg: u64) -> Answer {
        d.serve(badge, [op, 1, rev, cfg], [cap, VOID_CAP, VOID_CAP, VOID_CAP])
    }

    pub const REV: u64 = 5 | 3 << 32;

    /// The GOP card, its copies recorded instead of done: the fake
    /// memory backs no buffer.
    struct Shown {
        gop: crate::gop::Gop,
        presents: Vec<Rect>,
    }

    impl Backend for Shown {
        fn topology(&self) -> &Topology {
            self.gop.topology()
        }
        fn traits(&self) -> Traits {
            self.gop.traits()
        }
        fn formats(&self) -> &[u64] {
            self.gop.formats()
        }
        fn check(&mut self, active: &[Active]) -> Result<(), Refusal> {
            self.gop.check(active)
        }
        fn apply(&mut self, active: &[Active]) -> Result<(), ApplyError> {
            self.gop.apply(active)
        }
        fn present(&mut self, _: u32, _: &Image, rect: Rect) -> Result<Flip, ShowError> {
            self.presents.push(rect);
            Ok(Flip::Shown { time: 0 })
        }
    }

    #[test]
    fn the_gop_card_shows_a_committed_buffer_and_nothing_else() {
        // The boot framebuffer as plain memory.
        use crate::gop::{Gop, GOP_MODE, GOP_OUTPUT};
        let geometry = Geometry { width: 8, height: 4, pitch: 16, format: DISPLAY_FORMAT_XRGB8888 };
        let screen = vec![0u32; 16 * 4];
        let card = Gop::new(geometry, screen.as_ptr() as u64, 3);
        let mut d = Display::new(FakeMemory::new(), Shown { gop: card, presents: Vec::new() });
        let rev = 1 | 3 << 32;
        let o = d.serve(CLIENT, [DISPLAY_OP_OUTPUT_INFO, 1, 0, 0], [VOID_CAP; 4]);
        assert_eq!((o.data[2], o.data[3]), (GOP_OUTPUT as u64 | 1 << 32 | 1 << 40, rev));
        let id = create(&mut d, MASTER, 8, 4).data[2] as u32;
        let cap = send(&mut d, 0x930, &[(GOP_OUTPUT, GOP_MODE, id)]);
        let c = call(&mut d, MASTER, DISPLAY_OP_ATOMIC_COMMIT, cap, rev, 1);
        assert_eq!(c.data[1], DISPLAY_OK);
        assert_eq!(d.card.backend.presents.len(), 1, "the commit put the buffer on the output");
        assert_eq!(d.card.backend.presents[0], Rect { x: 0, y: 0, w: 8, h: 4 });
        // A second output, or a mode the GOP does not have, is refused.
        let bad = send(&mut d, 0x931, &[(2, GOP_MODE, id)]);
        assert_eq!(call(&mut d, MASTER, DISPLAY_OP_ATOMIC_TEST, bad, 1 | 3 << 32, 2).data[1], DISPLAY_E_BAD_ARG);
        let bad = send(&mut d, 0x932, &[(GOP_OUTPUT, 7, id)]);
        assert_eq!(call(&mut d, MASTER, DISPLAY_OP_ATOMIC_TEST, bad, 1 | 3 << 32, 2).data[1], DISPLAY_E_BAD_ARG);
    }

    #[test]
    fn the_topology_is_walked_by_index_and_mode() {
        let mut d = with_card(false);
        let a = d.serve(CLIENT, [DISPLAY_OP_OUTPUT_INFO, 1, 1, 0], [VOID_CAP; 4]);
        assert_eq!((a.data[1], a.data[2], a.data[3]), (DISPLAY_OK, 2 | 1 << 32 | 1 << 40, REV));
        let past = d.serve(CLIENT, [DISPLAY_OP_OUTPUT_INFO, 1, 2, 0], [VOID_CAP; 4]);
        assert_eq!(past.data[1], DISPLAY_E_BAD_ARG);
        let m = d.serve(CLIENT, [DISPLAY_OP_MODE_INFO, 1, 2, 0], [VOID_CAP; 4]);
        assert_eq!((m.data[2], m.data[3]), (12 | 1920 << 32, 1080 | 60_000 << 32));
        let bad = d.serve(CLIENT, [DISPLAY_OP_MODE_INFO, 1, 2, 1], [VOID_CAP; 4]);
        assert_eq!(bad.data[1], DISPLAY_E_BAD_ARG);
    }

    #[test]
    fn test_commit_and_status_through_the_wire() {
        let mut d = with_card(false);
        let id = create(&mut d, MASTER, 1920, 1080).data[2];
        let cap = send(&mut d, 0x900, &[(1, 11, id as u32)]);
        // Anyone may test; a client's commit is denied; the master's goes through.
        assert_eq!(call(&mut d, CLIENT, DISPLAY_OP_ATOMIC_TEST, cap, REV, 1).data[1], DISPLAY_E_BAD_BUFFER, "not the client's");
        assert_eq!(call(&mut d, MASTER, DISPLAY_OP_ATOMIC_TEST, cap, REV, 1).data[1], DISPLAY_OK);
        assert_eq!(call(&mut d, CLIENT, DISPLAY_OP_ATOMIC_COMMIT, cap, REV, 1).data[1], DISPLAY_E_DENIED);
        let c = call(&mut d, MASTER, DISPLAY_OP_ATOMIC_COMMIT, cap, REV, 1);
        assert_eq!(c.data[1], DISPLAY_OK);
        let st = d.serve(MASTER, [DISPLAY_OP_ATOMIC_STATUS, 1, c.data[2], 0], [VOID_CAP; 4]);
        assert_eq!((st.data[2], st.data[3]), (DISPLAY_OP_DONE, 2));
        assert_eq!(d.card.config, 2, "PRESENT follows the new revision");
        // The cap the request carried was consumed.
        assert!(d.memory.dropped.contains(&cap));
        // The shown buffer cannot be destroyed until the output moves off it.
        let busy = d.serve(MASTER, [DISPLAY_OP_BUF_DESTROY, 1, id, 0], [VOID_CAP; 4]);
        assert_eq!(busy.data[1], DISPLAY_E_BUSY);
        let off = send(&mut d, 0x901, &[]);
        assert_eq!(call(&mut d, MASTER, DISPLAY_OP_ATOMIC_COMMIT, off, REV, 2).data[1], DISPLAY_OK);
        assert_eq!(d.serve(MASTER, [DISPLAY_OP_BUF_DESTROY, 1, id, 0], [VOID_CAP; 4]).data[1], DISPLAY_OK);
    }

    #[test]
    fn refusals_travel_as_statuses_and_a_lost_device_as_a_state() {
        let mut d = with_card(false);
        let id = create(&mut d, MASTER, 1920, 1080).data[2] as u32;
        let two = send(&mut d, 0x910, &[(1, 11, id), (2, 12, id)]);
        assert_eq!(call(&mut d, MASTER, DISPLAY_OP_ATOMIC_TEST, two, REV, 1).data[1], DISPLAY_E_NOT_SUPPORTED, "together they do not fit");
        let one = send(&mut d, 0x911, &[(1, 11, id)]);
        assert_eq!(call(&mut d, MASTER, DISPLAY_OP_ATOMIC_TEST, one, REV + 1, 1).data[1], DISPLAY_E_STALE);
        assert_eq!(call(&mut d, MASTER, DISPLAY_OP_ATOMIC_TEST, VOID_CAP, REV, 1).data[1], DISPLAY_E_BAD_ARG, "no frame");
        let unknown = d.serve(MASTER, [DISPLAY_OP_ATOMIC_STATUS, 1, 99, 0], [VOID_CAP; 4]);
        assert_eq!(unknown.data[2], DISPLAY_OP_PENDING);
        // An unrecoverable apply: the commit is accepted, the state says lost.
        let mut lost = with_card(true);
        let id = create(&mut lost, MASTER, 1920, 1080).data[2] as u32;
        let cap = send(&mut lost, 0x920, &[(1, 11, id)]);
        let c = call(&mut lost, MASTER, DISPLAY_OP_ATOMIC_COMMIT, cap, REV, 1);
        let st = lost.serve(MASTER, [DISPLAY_OP_ATOMIC_STATUS, 1, c.data[2], 0], [VOID_CAP; 4]);
        assert_eq!(st.data[2], DISPLAY_OP_LOST);
    }
}

mod card;
