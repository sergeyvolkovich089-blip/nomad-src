//! The whole hardware path on the host: this server, the virtio-gpu
//! driver's card behind its protocol, and a model of the device that
//! holds pixels and checks every command the way the host does.

use super::atomic::send;
use super::*;
use crate::remote::{Link, LinkDown, Remote};
use drv_gpu::card::{Card, Control, Dead, Dma};
use std::cell::RefCell;
use std::rc::Rc;

const PIECE_PIXELS: usize = (2 << 20) / 4;

struct Resource {
    width: u32,
    height: u32,
    /// (device address, bytes)
    backing: Vec<(u64, u32)>,
    pixels: Vec<u32>,
}

/// The device and the guest memory it reads.
#[derive(Default)]
struct Device {
    monitors: Vec<(u32, u32, bool)>,
    event: bool,
    resources: BTreeMap<u32, Resource>,
    /// scanout → (resource, width, height)
    scanouts: BTreeMap<u32, (u32, u32, u32)>,
    /// Guest frames: frame → pixels.
    ram: BTreeMap<u64, Vec<u32>>,
    maps: Rc<RefCell<BTreeSet<u64>>>,
    refs: Rc<RefCell<BTreeMap<u64, u64>>>,
    /// Commands seen, by type.
    log: Vec<u32>,
    /// Refuse the next command of this type.
    refuse: Option<u32>,
    silent: bool,
    /// Queued chains wait in `held` until something makes the device work.
    hold: bool,
    held: Vec<(usize, Vec<Vec<u8>>)>,
    /// The chains that are through: slot → all of it was done.
    through: BTreeMap<usize, bool>,
    /// The driver's patience with a silent device is over.
    overdue: bool,
    /// scanout → (resource, the image's corner, hot spot)
    cursors: BTreeMap<u32, (u32, (i32, i32), (u32, u32))>,
    clock: u64,
}

const ADDR_SHIFT: u32 = 32;

impl Device {
    /// Reads guest pixels at `offset` bytes of a resource's backing.
    fn guest(&self, backing: &[(u64, u32)], mut offset: u64, out: &mut [u32]) {
        let mut done = 0;
        for &(addr, len) in backing {
            if offset >= len as u64 {
                offset -= len as u64;
                continue;
            }
            let frame = addr >> ADDR_SHIFT;
            assert!(self.maps.borrow().contains(&frame), "the device reads mapped frames only");
            let from = ((addr & 0xFFFF_FFFF) + offset) as usize / 4;
            let n = ((len as u64 - offset) as usize / 4).min(out.len() - done);
            let blank = vec![0; PIECE_PIXELS];
            let ram = self.ram.get(&frame).unwrap_or(&blank);
            out[done..done + n].copy_from_slice(&ram[from..from + n]);
            done += n;
            offset = 0;
            if done == out.len() {
                return;
            }
        }
        panic!("a transfer past the backing");
    }

    fn run(&mut self, c: &[u8], answer: &mut [u8]) {
        let w = |i: usize| u32::from_le_bytes(c[i..i + 4].try_into().unwrap());
        let q = |i: usize| u64::from_le_bytes(c[i..i + 8].try_into().unwrap());
        let kind = w(0);
        self.log.push(kind);
        let mut reply = 0x1100u32;
        if self.refuse == Some(kind) {
            self.refuse = None;
            answer[..4].copy_from_slice(&0x1200u32.to_le_bytes());
            return;
        }
        match kind {
            0x100 => {
                reply = 0x1101;
                for (i, &(width, height, on)) in self.monitors.iter().enumerate() {
                    let at = 24 + i * 24;
                    answer[at + 8..at + 12].copy_from_slice(&width.to_le_bytes());
                    answer[at + 12..at + 16].copy_from_slice(&height.to_le_bytes());
                    answer[at + 16..at + 20].copy_from_slice(&(on as u32).to_le_bytes());
                }
            }
            0x101 => {
                assert!(w(28) == 2 || (w(28), w(32), w(36)) == (1, 64, 64), "B8G8R8X8, or a cursor");
                let (width, height) = (w(32), w(36));
                let pixels = vec![0xDEAD; (width * height) as usize];
                let old = self.resources.insert(w(24), Resource { width, height, backing: Vec::new(), pixels });
                assert!(old.is_none(), "a resource id is used once at a time");
            }
            0x102 => {
                self.resources.remove(&w(24)).expect("unref of a live resource");
                assert!(self.cursors.values().all(|c| c.0 != w(24)), "a shown cursor keeps its image");
                self.scanouts.retain(|_, s| s.0 != w(24));
            }
            0x103 => {
                let (width, height, scanout, id) = (w(32), w(36), w(40), w(44));
                assert!((scanout as usize) < self.monitors.len());
                if id == 0 {
                    self.scanouts.remove(&scanout);
                } else {
                    let r = &self.resources[&id];
                    assert!(width <= r.width && height <= r.height);
                    self.scanouts.insert(scanout, (id, width, height));
                }
            }
            0x104 => assert!(self.resources.contains_key(&w(40))),
            0x105 => {
                let (x, y, width, height, offset, id) = (w(24), w(28), w(32), w(36), q(40), w(48));
                let r = self.resources.remove(&id).expect("a live resource");
                assert!(x + width <= r.width && y + height <= r.height);
                let mut r = r;
                for row in 0..height {
                    let mut line = vec![0; width as usize];
                    self.guest(&r.backing, offset + row as u64 * r.width as u64 * 4, &mut line);
                    let at = ((y + row) * r.width + x) as usize;
                    r.pixels[at..at + width as usize].copy_from_slice(&line);
                }
                self.resources.insert(id, r);
            }
            0x106 => {
                let runs = (0..w(28) as usize).map(|i| (q(32 + i * 16), w(40 + i * 16))).collect();
                self.resources.get_mut(&w(24)).unwrap().backing = runs;
            }
            0x107 => {
                let r = self.resources.get_mut(&w(24)).unwrap();
                assert!(!r.backing.is_empty(), "the host refuses a detach without memory");
                r.backing.clear();
            }
            other => panic!("unknown command {other:#x}"),
        }
        answer[..4].copy_from_slice(&reply.to_le_bytes());
    }

    /// Works through the queued chains, in order.
    fn work(&mut self) {
        for (slot, chain) in core::mem::take(&mut self.held) {
            let mut good = true;
            for command in chain {
                let mut answer = [0u8; 24];
                self.run(&command, &mut answer);
                good &= answer[..4] == 0x1100u32.to_le_bytes();
            }
            self.through.insert(slot, good);
        }
    }

    fn cursor(&mut self, c: &[u8]) {
        let w = |i: usize| u32::from_le_bytes(c[i..i + 4].try_into().unwrap());
        assert_eq!((c.len(), w(4)), (56, 0), "the whole command, no fence");
        let (scanout, at, id, hot) = (w(24), (w(28) as i32, w(32) as i32), w(40), (w(44), w(48)));
        assert!((scanout as usize) < self.monitors.len());
        match w(0) {
            0x300 if id == 0 => _ = self.cursors.remove(&scanout),
            0x300 => {
                assert!(self.resources[&id].pixels[0] != 0xDEAD, "the image was copied before");
                self.cursors.insert(scanout, (id, at, hot));
            }
            0x301 => {
                let shown = self.cursors.get_mut(&scanout).expect("moves a shown cursor");
                assert_eq!(shown.0, id, "a move without the image hides it");
                shown.1 = at;
            }
            other => panic!("unknown cursor command {other:#x}"),
        }
    }

    /// The pixel a monitor shows (`None`: it is dark).
    fn pixel(&self, scanout: u32, x: u32, y: u32) -> Option<u32> {
        let (id, width, height) = *self.scanouts.get(&scanout)?;
        assert!(x < width && y < height);
        let r = &self.resources[&id];
        Some(r.pixels[(y * r.width + x) as usize])
    }
}

type Shared = Rc<RefCell<Device>>;

struct Queue(Shared);

impl Control for Queue {
    fn run(&mut self, command: &[u8], response: &mut [u8]) -> Result<(), Dead> {
        let mut device = self.0.borrow_mut();
        if device.silent {
            return Err(Dead);
        }
        // One queue: what was queued before comes first.
        device.work();
        device.run(command, response);
        Ok(())
    }
    fn start(&mut self, slot: usize, chain: &[Vec<u8>]) -> Result<(), Dead> {
        let mut device = self.0.borrow_mut();
        assert!(chain.len() <= drv_gpu::card::CHAIN_MAX && slot < device.monitors.len());
        assert!(device.held.iter().all(|h| h.0 != slot), "one chain per output");
        device.through.remove(&slot);
        device.held.push((slot, chain.to_vec()));
        if !device.hold && !device.silent {
            device.work();
        }
        Ok(())
    }
    fn chain(&mut self, slot: usize, wait: bool) -> Result<Option<bool>, Dead> {
        let mut device = self.0.borrow_mut();
        if wait && !device.silent {
            device.work();
        }
        match device.through.get(&slot) {
            Some(&good) => Ok(Some(good)),
            None if wait || device.overdue => Err(Dead),
            None => Ok(None),
        }
    }
    fn cursor(&mut self, command: &[u8], _: bool) -> Result<(), Dead> {
        let mut device = self.0.borrow_mut();
        if device.silent {
            return Err(Dead);
        }
        device.cursor(command);
        Ok(())
    }
    fn has_cursor(&self) -> bool {
        true
    }
    fn now(&mut self) -> u64 {
        let mut device = self.0.borrow_mut();
        device.clock += 1;
        1000 + device.clock
    }
    fn display_event(&mut self) -> bool {
        core::mem::take(&mut self.0.borrow_mut().event)
    }
    fn command_max(&self) -> usize {
        9 * 4096
    }
}

struct Domain(Shared);

impl Dma for Domain {
    fn map(&mut self, cap: u64) -> Result<(u64, u64), u64> {
        let device = self.0.borrow();
        let frame = device.refs.borrow()[&cap];
        assert!(device.maps.borrow_mut().insert(frame), "the kernel refuses a second map");
        Ok((frame << ADDR_SHIFT, frame))
    }
    fn unmap(&mut self, map: u64) -> bool {
        self.0.borrow().maps.borrow_mut().remove(&map)
    }
    fn drop_cap(&mut self, _: u64) {}
}

/// The driver at the other end of the session.
struct Driver(Rc<RefCell<Card<Queue, Domain>>>);

impl Link for Driver {
    fn call(&mut self, data: [u64; 4], caps: [u64; 4]) -> Result<[u64; 4], LinkDown> {
        Ok(drv_gpu::serve::serve(&mut self.0.borrow_mut(), data, caps))
    }
    fn drop_cap(&mut self, _: u64) {}
}

type Server = Display<FakeMemory, Remote<Driver>>;

struct Stand {
    d: Server,
    device: Shared,
    card: Rc<RefCell<Card<Queue, Domain>>>,
}

const GENERATION: u32 = 3;
/// The monitor's own size is the first mode; its id names the size.
const fn mode_id(w: u32, h: u32) -> u32 {
    w << 16 | h
}

fn stand(monitors: &[(u32, u32, bool)]) -> Stand {
    let memory = FakeMemory::new();
    let device = Rc::new(RefCell::new(Device {
        monitors: monitors.to_vec(),
        maps: memory.device_maps.clone(),
        refs: memory.card_refs.clone(),
        ..Default::default()
    }));
    let card = Card::new(Queue(device.clone()), Domain(device.clone()), monitors.len() as u32).unwrap();
    let card = Rc::new(RefCell::new(card));
    let mut remote = Remote::new(Driver(card.clone()), GENERATION).ok().unwrap();
    // The driver's handler keeps the lane; `serve` alone does not know it.
    remote.wakes = true;
    Stand { d: Display::new(memory, remote), device, card }
}

impl Stand {
    fn buffer(&mut self, badge: u64, w: u32, h: u32) -> u64 {
        let a = create(&mut self.d, badge, w, h);
        assert_eq!(a.data[1], DISPLAY_OK);
        a.data[2]
    }

    /// Draws one pixel the way a client does: through the pieces.
    fn draw(&mut self, id: u64, x: u32, y: u32, colour: u32) {
        let b = self.d.buffers().find(|b| b.id as u64 == id).unwrap();
        let at = (y * b.pitch + x) as usize;
        let per = (4096usize << b.piece_order) / 4;
        let mut device = self.device.borrow_mut();
        device.ram.entry(b.pieces[at / per]).or_insert_with(|| vec![0; PIECE_PIXELS])[at % per] = colour;
    }

    fn pixel(&self, scanout: u32, x: u32, y: u32) -> Option<u32> {
        self.device.borrow().pixel(scanout, x, y)
    }

    fn commit(&mut self, entries: &[(u32, u32, u32)]) -> Answer {
        let cap = send(&mut self.d, 0xA000, entries);
        let revision = self.d.card.backend.topology().revision as u64 | (GENERATION as u64) << 32;
        let config = self.d.card.config as u64;
        self.d.serve(MASTER, [DISPLAY_OP_ATOMIC_COMMIT, 1, revision, config], [cap, VOID_CAP, VOID_CAP, VOID_CAP])
    }

    fn destroy(&mut self, id: u64) -> u64 {
        self.d.serve(MASTER, [DISPLAY_OP_BUF_DESTROY, 1, id, 0], [VOID_CAP; 4]).data[1]
    }

    fn mapped(&self) -> usize {
        self.d.memory.device_maps.borrow().len()
    }
}

/// The driver's side of the wake lane.
#[derive(Default)]
struct Wakes {
    lane: Option<u64>,
    sent: Vec<u64>,
    acked: Vec<u64>,
}

impl drv_gpu::serve::Waker for Wakes {
    fn set(&mut self, lane: u64) {
        self.lane = (lane != VOID_CAP).then_some(lane);
    }
    fn wake(&mut self, word: u64) {
        if self.lane.is_some() {
            self.sent.push(word);
        }
    }
    fn ack(&mut self, line: u64) {
        self.acked.push(line);
    }
}

#[test]
fn the_driver_wakes_the_server_only_for_a_real_change() {
    use displayabi::backend::*;
    use nomad::server::{Handler, Reply};
    let s = stand(&[(1280, 800, true)]);
    let mut card = s.card.borrow_mut();
    let mut h = drv_gpu::serve::CardHandler { card: &mut card, waker: Wakes::default(), queue_line: Some(4) };
    let set = |cap| ([DISPLAY_BACKEND_OP_SET_WAKE, 5, 0, 0], [cap, VOID_CAP, VOID_CAP, VOID_CAP]);
    let (data, caps) = set(VOID_CAP);
    assert_eq!(h.request(0, data, caps), Reply::ok([5, DISPLAY_BACKEND_E_BAD_ARG, 0, 0]));
    let (data, caps) = set(0x77);
    assert_eq!(h.request(0, data, caps), Reply::ok([5, DISPLAY_BACKEND_OK, 0, 0]));
    // Served, acknowledged, nothing new: the server sleeps on.
    h.irq(9);
    s.device.borrow_mut().event = true;
    h.irq(9);
    assert_eq!((h.waker.sent.len(), h.waker.acked.len()), (0, 2));
    s.device.borrow_mut().monitors[0] = (1024, 768, true);
    s.device.borrow_mut().event = true;
    h.irq(9);
    assert_eq!(h.waker.sent, [DISPLAY_BACKEND_WAKE_LINE]);
    // A card that dies under the look is news as well.
    s.device.borrow_mut().silent = true;
    s.device.borrow_mut().event = true;
    h.irq(9);
    assert_eq!(h.waker.sent, [DISPLAY_BACKEND_WAKE_LINE; 2]);
    h.connection_closed(1, 2);
    assert_eq!(h.waker.lane, None);
}

#[test]
fn subscribers_learn_of_monitors_and_of_a_lost_card_once() {
    let mut s = stand(&[(1280, 800, true)]);
    let ask = |s: &mut Stand, badge, op, cap| s.d.serve(badge, [op, 1, 0, 0], [cap, VOID_CAP, VOID_CAP, VOID_CAP]).data;
    assert_eq!(ask(&mut s, CLIENT, DISPLAY_OP_SUBSCRIBE, VOID_CAP)[1], DISPLAY_E_BAD_ARG);
    assert_eq!(ask(&mut s, MASTER, DISPLAY_OP_SUBSCRIBE, 0x51)[1], DISPLAY_OK);
    assert_eq!(ask(&mut s, CLIENT, DISPLAY_OP_SUBSCRIBE, 0x52)[1], DISPLAY_OK);
    s.d.card_event();
    assert!(s.d.memory.wakes.is_empty(), "nothing changed, nobody wakes");
    let replug = |s: &Stand, w, h| {
        s.device.borrow_mut().monitors[0] = (w, h, true);
        s.device.borrow_mut().event = true;
    };
    replug(&s, 1024, 768);
    s.d.card_event();
    s.d.card_event();
    assert_eq!(s.d.memory.wakes, [0x51, 0x52]);
    let revision = 2 | (GENERATION as u64) << 32;
    assert_eq!(ask(&mut s, MASTER, DISPLAY_OP_EVENTS, VOID_CAP)[2..], [DISPLAY_EVENT_HOTPLUG, revision]);
    assert_eq!(ask(&mut s, MASTER, DISPLAY_OP_EVENTS, VOID_CAP)[2], 0, "told once");
    assert_eq!(ask(&mut s, OTHER, DISPLAY_OP_EVENTS, VOID_CAP)[2], 0, "not subscribed");
    // Another client's question finds the change: the others hear of it.
    replug(&s, 800, 600);
    s.d.memory.dead_lanes.insert(0x52);
    ask(&mut s, OTHER, DISPLAY_OP_GET_INFO, VOID_CAP);
    assert_eq!(s.d.memory.wakes[2..], [0x51, 0x52]);
    assert!(s.d.memory.dropped.contains(&0x52), "a dead lane is let go");
    // A new lane replaces the old one, and the pending event stays.
    assert_eq!(ask(&mut s, MASTER, DISPLAY_OP_SUBSCRIBE, 0x53)[1], DISPLAY_OK);
    assert!(s.d.memory.dropped.contains(&0x51));
    s.device.borrow_mut().silent = true;
    s.device.borrow_mut().event = true;
    s.d.card_event();
    s.d.card_event();
    assert_eq!(s.d.memory.wakes[4..], [0x53]);
    assert_eq!(
        ask(&mut s, MASTER, DISPLAY_OP_EVENTS, VOID_CAP)[2],
        DISPLAY_EVENT_HOTPLUG | DISPLAY_EVENT_DEVICE_LOST
    );
    s.d.disconnected(MASTER);
    assert!(s.d.memory.dropped.contains(&0x53));
    // Too many identities.
    for i in 0..DISPLAY_SUBSCRIBERS_MAX {
        assert_eq!(ask(&mut s, CLIENT | i << 40, DISPLAY_OP_SUBSCRIBE, 0x100 + i)[1], DISPLAY_OK);
    }
    assert_eq!(ask(&mut s, OTHER | 99 << 40, DISPLAY_OP_SUBSCRIBE, 0x200)[1], DISPLAY_E_LIMIT);
    assert!(s.d.memory.dropped.contains(&0x200));
}

#[test]
fn a_present_lights_the_monitor_with_the_clients_pixels() {
    let mut s = stand(&[(1366, 768, true)]);
    let info = s.d.serve(MASTER, [DISPLAY_OP_GET_INFO, 1, 0, 0], [VOID_CAP; 4]);
    let mode = ModeWord::from_word(info.data[2]);
    assert_eq!((mode.width, mode.height), (1366, 768), "the monitor's own size");
    assert_eq!(mode.features, DISPLAY_FEATURE_PRESENT_SYNC | DISPLAY_FEATURE_MASTER | DISPLAY_FEATURE_SCREEN
        | DISPLAY_FEATURE_HARDWARE | DISPLAY_FEATURE_CURSOR);
    // 1376 pixels a row: the pitch is not the width, and the image
    // spans three pieces.
    let id = s.buffer(MASTER, 1366, 768);
    s.draw(id, 0, 0, 1);
    s.draw(id, 1365, 400, 2);
    s.draw(id, 7, 767, 3);
    assert_eq!(s.mapped(), 0, "an unshown buffer is none of the card's business");
    assert_eq!(present(&mut s.d, MASTER, id, 0).data[1], DISPLAY_OK);
    assert_eq!([s.pixel(0, 0, 0), s.pixel(0, 1365, 400), s.pixel(0, 7, 767)], [Some(1), Some(2), Some(3)]);
    assert_eq!(s.d.card.config, 1, "the client's revision still holds");
}

#[test]
fn damage_is_copied_alone_and_a_flip_brings_the_whole_image() {
    let mut s = stand(&[(1280, 800, true)]);
    let (a, b) = (s.buffer(MASTER, 1280, 800), s.buffer(MASTER, 1280, 800));
    assert_eq!(present(&mut s.d, MASTER, a, 0).data[1], DISPLAY_OK);
    s.draw(a, 100, 700, 5);
    s.draw(a, 5, 5, 6);
    let damage = Rect { x: 96, y: 690, w: 32, h: 32 };
    s.device.borrow_mut().log.clear();
    assert_eq!(present(&mut s.d, MASTER, a, damage.word()).data[1], DISPLAY_OK);
    assert_eq!(s.device.borrow().log, [0x105, 0x104], "one copy, one flush");
    assert_eq!((s.pixel(0, 100, 700), s.pixel(0, 5, 5)), (Some(5), Some(0)));
    // The other buffer: the damage names a corner, the flip needs it all.
    s.draw(b, 640, 400, 7);
    assert_eq!(present(&mut s.d, MASTER, b, damage.word()).data[1], DISPLAY_OK);
    assert_eq!((s.pixel(0, 640, 400), s.pixel(0, 100, 700)), (Some(7), Some(0)));
}

#[test]
fn a_shown_buffer_stays_and_a_released_one_leaves_no_trace() {
    let mut s = stand(&[(1280, 800, true)]);
    let (a, b) = (s.buffer(MASTER, 1280, 800), s.buffer(MASTER, 1280, 800));
    present(&mut s.d, MASTER, a, 0);
    assert_eq!(s.destroy(a), DISPLAY_E_BUSY, "on the output");
    present(&mut s.d, MASTER, b, 0);
    assert_eq!(s.destroy(a), DISPLAY_OK, "the flip took it off");
    assert_eq!(s.device.borrow().resources.len(), 1);
    assert_eq!(s.mapped(), s.d.memory.frames.len(), "only the shown buffer's frames are left, and mapped");
    // The owner goes: dark, unmapped, freed, and the revision moves on.
    s.d.disconnected(MASTER);
    assert_eq!(s.pixel(0, 0, 0), None);
    assert!(s.device.borrow().resources.is_empty() && s.d.memory.frames.is_empty());
    assert_eq!((s.mapped(), s.d.stuck(), s.d.card.config), (0, 0, 2));
    // The next master starts from scratch.
    let c = s.buffer(MASTER, 1280, 800);
    assert_eq!(present(&mut s.d, MASTER, c, 0).data[1], DISPLAY_OK);
}

#[test]
fn two_monitors_take_their_own_buffers_and_modes() {
    let mut s = stand(&[(1280, 800, true), (1024, 768, true), (800, 600, false)]);
    let (a, b, c) = (s.buffer(MASTER, 1280, 800), s.buffer(MASTER, 1280, 720), s.buffer(MASTER, 1280, 720));
    s.draw(a, 1, 1, 11);
    s.draw(b, 1, 1, 12);
    s.draw(c, 1, 1, 13);
    // Monitor 2 in a mode that is not its own size.
    let answer = s.commit(&[(1, mode_id(1280, 800), a as u32), (2, mode_id(1280, 720), b as u32)]);
    assert_eq!(answer.data[1], DISPLAY_OK);
    assert_eq!((s.pixel(0, 1, 1), s.pixel(1, 1, 1)), (Some(11), Some(12)));
    // A flip on the second leaves the first alone.
    let target = target_word(c as u32, s.d.card.config);
    let whole = Rect { x: 0, y: 0, w: 0, h: 0 };
    let flip = |output| [DISPLAY_OP_PRESENT_OUTPUT, 1, target, place_word(output, whole)];
    assert_eq!(s.d.serve(MASTER, flip(2), [VOID_CAP; 4]).data[1], DISPLAY_OK);
    assert_eq!((s.pixel(0, 1, 1), s.pixel(1, 1, 1)), (Some(11), Some(13)));
    assert_eq!(s.d.serve(MASTER, flip(3), [VOID_CAP; 4]).data[1], DISPLAY_E_BAD_ARG, "not lit");
    assert_eq!(s.d.serve(CLIENT, flip(2), [VOID_CAP; 4]).data[1], DISPLAY_E_DENIED);
    // No monitor there.
    assert_eq!(s.commit(&[(3, mode_id(800, 600), a as u32)]).data[1], DISPLAY_E_BAD_ARG);
    // The second left out goes dark.
    assert_eq!(s.commit(&[(1, mode_id(1280, 800), a as u32)]).data[1], DISPLAY_OK);
    assert_eq!((s.pixel(0, 1, 1), s.pixel(1, 1, 1)), (Some(11), None));
}

#[test]
fn a_plugged_monitor_makes_the_old_snapshot_stale() {
    let mut s = stand(&[(1280, 800, true), (0, 0, false)]);
    let id = s.buffer(MASTER, 1280, 800);
    present(&mut s.d, MASTER, id, 0);
    {
        let mut device = s.device.borrow_mut();
        device.monitors = vec![(1440, 900, true), (1024, 768, true)];
        device.event = true;
    }
    // The commit was built for revision 1; the card is at 2 by now.
    assert_eq!(s.commit(&[(1, mode_id(1280, 800), id as u32)]).data[1], DISPLAY_E_STALE);
    let second = s.d.serve(CLIENT, [DISPLAY_OP_OUTPUT_INFO, 1, 1, 0], [VOID_CAP; 4]);
    assert_eq!((second.data[2] >> 32 & 1, second.data[3] as u32), (1, 2));
    // What is lit stays usable until the master decides.
    assert_eq!(present(&mut s.d, MASTER, id, 0).data[1], DISPLAY_OK);
    assert_eq!(s.commit(&[(1, mode_id(1280, 800), id as u32)]).data[1], DISPLAY_OK);
}

#[test]
fn an_unplugged_monitor_does_not_cost_the_card() {
    let mut s = stand(&[(1280, 800, true), (1024, 768, true)]);
    let (a, b) = (s.buffer(MASTER, 1280, 800), s.buffer(MASTER, 1024, 768));
    assert_eq!(s.commit(&[(1, mode_id(1280, 800), a as u32), (2, mode_id(1024, 768), b as u32)]).data[1], DISPLAY_OK);
    s.device.borrow_mut().monitors[0].2 = false;
    s.device.borrow_mut().event = true;
    s.d.serve(CLIENT, [DISPLAY_OP_OUTPUT_INFO, 1, 0, 0], [VOID_CAP; 4]);
    s.d.disconnected(MASTER);
    assert!(!s.d.card.is_lost());
    assert_eq!((s.mapped(), s.d.memory.frames.len()), (0, 0));
}

#[test]
fn a_refused_command_keeps_the_old_picture() {
    let mut s = stand(&[(1280, 800, true)]);
    let (a, b) = (s.buffer(MASTER, 1280, 800), s.buffer(MASTER, 1280, 800));
    s.draw(a, 3, 3, 21);
    present(&mut s.d, MASTER, a, 0);
    s.device.borrow_mut().refuse = Some(0x103);
    assert_eq!(present(&mut s.d, MASTER, b, 0).data[1], DISPLAY_E_NOT_SUPPORTED);
    assert_eq!(s.pixel(0, 3, 3), Some(21));
    assert_eq!((s.destroy(a), s.destroy(b)), (DISPLAY_E_BUSY, DISPLAY_OK));
    // Memory the host does not have: the buffer stays the client's, the
    // card stays sound and nothing stays mapped for it.
    let c = s.buffer(MASTER, 1280, 800);
    let before = s.mapped();
    for command in [0x101, 0x106] {
        s.device.borrow_mut().refuse = Some(command);
        assert_eq!(present(&mut s.d, MASTER, c, 0).data[1], DISPLAY_E_NO_MEMORY);
        assert_eq!((s.mapped(), s.d.card.is_lost()), (before, false));
    }
    assert_eq!(present(&mut s.d, MASTER, c, 0).data[1], DISPLAY_OK, "a retry works");
    // A buffer smaller than the mode cannot be scanned out.
    let small = s.buffer(MASTER, 640, 480);
    assert_eq!(present(&mut s.d, MASTER, small, 0).data[1], DISPLAY_E_BAD_BUFFER);
}

#[test]
fn a_silent_card_is_lost_and_keeps_its_frames_until_the_driver_dies() {
    let mut s = stand(&[(1280, 800, true)]);
    let id = s.buffer(MASTER, 1280, 800);
    present(&mut s.d, MASTER, id, 0);
    s.device.borrow_mut().silent = true;
    assert_eq!(present(&mut s.d, MASTER, id, 0).data[1], DISPLAY_E_DEVICE_LOST);
    assert!(s.card.borrow().is_lost() && s.d.card.is_lost());
    assert_eq!(s.commit(&[]).data[1], DISPLAY_E_DEVICE_LOST);
    // The card may still read the frames: none goes back to the pool.
    s.d.disconnected(MASTER);
    let held = s.d.memory.frames.len();
    assert!(held > 0);
    assert_eq!(s.d.stuck(), held);
    // The kernel ends a dead driver's mappings; the next freeing finds out.
    s.d.memory.device_maps.borrow_mut().clear();
    let next = s.buffer(CLIENT, 16, 16);
    assert_eq!((s.d.stuck(), s.d.memory.frames.len()), (0, 1));
    assert_ne!(next, id);
}

#[test]
fn a_restarted_server_finds_a_clean_card() {
    use nomad::server::Handler;
    let mut s = stand(&[(1280, 800, true)]);
    let id = s.buffer(MASTER, 1280, 800);
    present(&mut s.d, MASTER, id, 0);
    // The server dies without a goodbye; the next one's connection
    // replaces its own.
    let waker = Wakes::default();
    drv_gpu::serve::CardHandler { card: &mut s.card.borrow_mut(), waker, queue_line: None }.connection_closed(1, 2);
    assert_eq!((s.mapped(), s.pixel(0, 0, 0)), (0, None));
    s.d = Display::new(FakeMemory::new(), Remote::new(Driver(s.card.clone()), GENERATION + 1).ok().unwrap());
    s.device.borrow_mut().maps = s.d.memory.device_maps.clone();
    s.device.borrow_mut().refs = s.d.memory.card_refs.clone();
    // The same buffer id as the dead server's.
    assert_eq!(s.buffer(MASTER, 1280, 800), id);
    assert_eq!(present(&mut s.d, MASTER, id, 0).data[1], DISPLAY_OK);
}

#[test]
fn the_driver_refuses_what_the_server_would_never_send() {
    use displayabi::backend::*;
    let s = stand(&[(1280, 800, true)]);
    let mut card = s.card.borrow_mut();
    let mut call = |op, a, b| drv_gpu::serve::serve(&mut card, [op, 9, a, b], [VOID_CAP; 4]);
    let good = Layout { pitch: 1280, pieces: 2, piece_order: 9 };
    let begin = |id: u64, w: u64, h: u64| id | w << 32 | h << 48;
    let xrgb = DISPLAY_FORMAT_XRGB8888 << 56;
    for (a, b) in [
        (begin(0, 1280, 800), good.word() | xrgb),
        (begin(1, 1281, 800), good.word() | xrgb),
        (begin(1, 1280, 9000), good.word() | xrgb),
        (begin(1, 1280, 800), good.word() | 9 << 56),
        (begin(1, 1280, 800), Layout { pieces: 1, ..good }.word() | xrgb),
        (begin(1, 1280, 800), Layout { piece_order: 60, ..good }.word() | xrgb),
    ] {
        assert_eq!(call(DISPLAY_BACKEND_OP_BUF_BEGIN, a, b), [9, DISPLAY_BACKEND_E_BAD_ARG, 0, 0]);
    }
    assert_eq!(call(DISPLAY_BACKEND_OP_BUF_BEGIN, begin(1, 1280, 800), good.word() | xrgb)[1], DISPLAY_BACKEND_OK);
    assert_eq!(call(DISPLAY_BACKEND_OP_BUF_PIECES, 1, 1)[1], DISPLAY_BACKEND_E_BAD_ARG, "a count without caps");
    // An incomplete buffer cannot be shown.
    call(DISPLAY_BACKEND_OP_STAGE, 1 | (mode_id(1280, 800) as u64) << 32, 1);
    assert_eq!(call(DISPLAY_BACKEND_OP_CHECK, 1, 0)[1], DISPLAY_BACKEND_OK, "the route is fine");
    assert_eq!(call(DISPLAY_BACKEND_OP_APPLY, 1, 0)[1], DISPLAY_BACKEND_E_BAD_BUFFER);
    assert_eq!(call(DISPLAY_BACKEND_OP_APPLY, 2, 0)[1], DISPLAY_BACKEND_E_BAD_ARG, "more than was staged");
    assert_eq!(call(DISPLAY_BACKEND_OP_BUF_REMOVE, 1, 0)[1], DISPLAY_BACKEND_OK);
    assert_eq!(call(DISPLAY_BACKEND_OP_BUF_REMOVE, 1, 0)[1], DISPLAY_BACKEND_E_BAD_BUFFER);
    assert_eq!(call(99, 0, 0)[1], DISPLAY_BACKEND_E_BAD_OPCODE);
}

// ---------------------------------------------------------------------
// Presents that do not wait
// ---------------------------------------------------------------------

const NONE: [u64; 4] = [VOID_CAP; 4];

impl Stand {
    fn ask(&mut self, badge: u64, op: u64, a: u64, b: u64) -> [u64; 4] {
        self.d.serve(badge, [op, 1, a, b], NONE).data
    }

    /// PRESENT_QUEUE of a whole buffer: the status and the number.
    fn queue(&mut self, output: u32, id: u64) -> (u64, u64) {
        let target = target_word(id as u32, self.d.card.config);
        let r = self.ask(MASTER, DISPLAY_OP_PRESENT_QUEUE, target, (output as u64) << 56);
        (r[1], r[2])
    }

    /// PRESENT_STATE: the number and the outcome.
    fn state(&mut self, output: u32) -> (u64, u64) {
        let r = self.ask(MASTER, DISPLAY_OP_PRESENT_STATE, output as u64, 0);
        assert_eq!(r[1], DISPLAY_OK);
        assert_eq!(r[2] == 0, r[3] == 0, "a finished present has its time");
        finished_of_word(r[2])
    }

    fn hold(&self, on: bool) {
        self.device.borrow_mut().hold = on;
    }

    /// The device works through its queue and the driver's word reaches
    /// the server.
    fn work(&mut self) {
        self.device.borrow_mut().work();
        self.d.flip_event();
    }

    /// Two buffers of the first monitor's size, `a` shown; the device
    /// takes its time from now on.
    fn two(&mut self) -> (u64, u64) {
        let (a, b) = (self.buffer(MASTER, 1280, 800), self.buffer(MASTER, 1280, 800));
        self.draw(a, 3, 3, 1);
        self.draw(b, 3, 3, 2);
        assert_eq!(present(&mut self.d, MASTER, a, 0).data[1], DISPLAY_OK);
        self.ask(MASTER, DISPLAY_OP_EVENTS, 0, 0);
        self.hold(true);
        (a, b)
    }
}

#[test]
fn a_queued_present_answers_first_and_reports_its_end() {
    let mut s = stand(&[(1280, 800, true)]);
    assert_eq!(s.queue(1, 1), (DISPLAY_E_BAD_BUFFER, 0));
    let (a, b) = s.two();
    for (badge, lane) in [(MASTER, 0x51), (CLIENT, 0x52)] {
        s.d.serve(badge, [DISPLAY_OP_SUBSCRIBE, 1, 0, 0], [lane, VOID_CAP, VOID_CAP, VOID_CAP]);
    }
    assert_eq!(s.queue(1, b), (DISPLAY_OK, 2));
    assert!(s.d.is_waiting());
    assert_eq!((s.pixel(0, 3, 3), s.state(1)), (Some(1), (1, DISPLAY_OK)), "the old image, the old present");
    // One at a time, and neither buffer may go.
    assert_eq!(s.queue(1, a), (DISPLAY_E_BUSY, 0));
    assert_eq!(present(&mut s.d, MASTER, a, 0).data[1], DISPLAY_E_BUSY);
    assert_eq!((s.destroy(a), s.destroy(b)), (DISPLAY_E_BUSY, DISPLAY_E_BUSY));
    s.d.flip_event();
    assert!(s.d.memory.wakes.is_empty(), "a word before the end wakes nobody");
    // Others are served meanwhile.
    assert_eq!(s.ask(CLIENT, DISPLAY_OP_GET_INFO, 0, 0)[1], DISPLAY_OK);
    s.work();
    assert_eq!((s.pixel(0, 3, 3), s.state(1)), (Some(2), (2, DISPLAY_OK)));
    assert_eq!(s.d.memory.wakes, [0x51], "only the one who asked");
    assert_eq!(s.ask(MASTER, DISPLAY_OP_EVENTS, 0, 0)[2], DISPLAY_EVENT_PRESENT);
    assert_eq!(s.ask(CLIENT, DISPLAY_OP_EVENTS, 0, 0)[2], 0);
    assert_eq!((s.destroy(a), s.destroy(b)), (DISPLAY_OK, DISPLAY_E_BUSY));
    assert!(!s.d.is_waiting());
    // A device faster than the answer: the word comes all the same.
    s.hold(false);
    assert_eq!((s.queue(1, b), s.state(1)), ((DISPLAY_OK, 3), (3, DISPLAY_OK)));
    assert_eq!(s.d.memory.wakes, [0x51, 0x51]);
    // Who may do what.
    let target = target_word(b as u32, s.d.card.config);
    assert_eq!(s.ask(CLIENT, DISPLAY_OP_PRESENT_QUEUE, target, 1 << 56)[1], DISPLAY_E_DENIED);
    assert_eq!(s.ask(CLIENT, DISPLAY_OP_PRESENT_STATE, 1, 0)[1], DISPLAY_E_DENIED);
    assert_eq!(s.ask(MASTER, DISPLAY_OP_PRESENT_STATE, 9, 0)[1], DISPLAY_E_BAD_ARG);
    assert_eq!(s.queue(2, b).0, DISPLAY_E_BAD_ARG, "no such output");
}

#[test]
fn a_waiting_present_is_answered_when_the_image_is_there() {
    use crate::serve::DisplayHandler;
    use nomad::server::{Handler, Reply, ReplyToken};
    let mut s = stand(&[(1280, 800, true)]);
    let (a, b) = s.two();
    let target = target_word(b as u32, s.d.card.config);
    let mut h = DisplayHandler::new(&mut s.d);
    let ask = |h: &mut DisplayHandler<_, _>, conn, badge, data| h.request_token(ReplyToken::for_test(conn, 1), badge, data, NONE);
    assert_eq!(ask(&mut h, 7, MASTER, [DISPLAY_OP_PRESENT, 77, target, 0]), Reply::Deferred);
    assert!(h.take_completed().is_none());
    // The server answers someone else, and the same buffer again.
    let info = ask(&mut h, 8, CLIENT, [DISPLAY_OP_GET_INFO, 78, 0, 0]);
    assert!(matches!(info, Reply::Sync { data: [78, DISPLAY_OK, ..], .. }));
    let again = ask(&mut h, 9, MASTER, [DISPLAY_OP_PRESENT, 79, target, 0]);
    assert_eq!(again, Reply::ok([79, DISPLAY_E_BUSY, 0, 0]));
    s.device.borrow_mut().work();
    h.irq(displayabi::backend::DISPLAY_BACKEND_WAKE_FLIP);
    let (token, reply) = h.take_completed().unwrap();
    assert_eq!((token.conn(), reply), (7, Reply::ok([77, DISPLAY_OK, 2, 0])));
    assert!(h.take_completed().is_none());
    // The client goes while its present is on the way: the server waits
    // for the card, and the answer finds nobody.
    let target = target_word(a as u32, h.display.card.config);
    assert_eq!(ask(&mut h, 7, MASTER, [DISPLAY_OP_PRESENT, 80, target, 0]), Reply::Deferred);
    h.disconnected(MASTER);
    assert_eq!(h.take_completed().map(|(t, _)| t.conn()), Some(7));
    assert_eq!((s.mapped(), s.d.memory.frames.len(), s.d.is_waiting()), (0, 0, false));
}

#[test]
fn whatever_changes_the_outputs_waits_for_the_presents() {
    let mut s = stand(&[(1280, 800, true), (1024, 768, true)]);
    let (a, b) = s.two();
    let c = s.buffer(MASTER, 1024, 768);
    s.draw(c, 3, 3, 3);
    assert_eq!(s.queue(1, b).0, DISPLAY_OK);
    // A commit in the middle: the present lands, then the outputs change.
    assert_eq!(s.commit(&[(1, mode_id(1280, 800), a as u32), (2, mode_id(1024, 768), c as u32)]).data[1], DISPLAY_OK);
    assert_eq!(s.state(1), (2, DISPLAY_OK));
    assert_eq!((s.pixel(0, 3, 3), s.pixel(1, 3, 3)), (Some(1), Some(3)));
    assert_eq!(s.destroy(b), DISPLAY_OK, "the present's buffer is off the output");
    // Two outputs at once, each with its own number.
    let (first, second) = (s.queue(1, a), s.queue(2, c));
    assert_eq!(second.1, first.1 + 1);
    // A command that is waited for passes the pending ones: a monitor
    // changed, and the driver reads the sockets.
    s.device.borrow_mut().monitors[1] = (800, 600, true);
    s.device.borrow_mut().event = true;
    assert_eq!(s.ask(MASTER, DISPLAY_OP_OUTPUT_INFO, 1, 0)[1], DISPLAY_OK);
    s.ask(MASTER, DISPLAY_OP_OUTPUT_INFO, 0, 0);
    assert_eq!((s.state(1).0, s.state(2).0), (first.1, second.1), "the same queue finished them");
    // The master leaves in the middle of a present.
    assert_eq!(s.queue(1, a).0, DISPLAY_OK);
    s.d.disconnected(MASTER);
    assert_eq!((s.pixel(0, 3, 3), s.pixel(1, 3, 3)), (None, None));
    assert_eq!((s.mapped(), s.d.memory.frames.len(), s.d.card.is_lost()), (0, 0, false));
}

#[test]
fn a_queued_present_that_fails_leaves_the_old_image() {
    for command in [0x105, 0x103, 0x104] {
        let mut s = stand(&[(1280, 800, true)]);
        let (a, b) = s.two();
        assert_eq!(s.queue(1, b).0, DISPLAY_OK);
        s.device.borrow_mut().refuse = Some(command);
        s.work();
        assert_eq!(s.state(1), (2, DISPLAY_E_NOT_SUPPORTED), "command {command:#x}");
        assert_eq!(s.pixel(0, 3, 3), Some(1));
        assert_eq!((s.destroy(a), s.destroy(b)), (DISPLAY_E_BUSY, DISPLAY_OK));
        assert!(!s.d.card.is_lost());
        s.hold(false);
        s.draw(a, 3, 3, 4);
        assert_eq!((s.queue(1, a).0, s.pixel(0, 3, 3)), (DISPLAY_OK, Some(4)), "and the output works on");
    }
}

#[test]
fn a_card_that_falls_silent_ends_every_wait() {
    use crate::serve::DisplayHandler;
    use nomad::server::{Handler, Reply, ReplyToken};
    let mut s = stand(&[(1280, 800, true), (1024, 768, true)]);
    let (a, _) = s.two();
    let c = s.buffer(MASTER, 1024, 768);
    assert_eq!(s.commit(&[(1, mode_id(1280, 800), a as u32), (2, mode_id(1024, 768), c as u32)]).data[1], DISPLAY_OK);
    s.d.serve(MASTER, [DISPLAY_OP_SUBSCRIBE, 1, 0, 0], [0x51, VOID_CAP, VOID_CAP, VOID_CAP]);
    s.device.borrow_mut().silent = true;
    assert_eq!(s.queue(2, c).0, DISPLAY_OK);
    let target = target_word(a as u32, s.d.card.config);
    let mut h = DisplayHandler::new(&mut s.d);
    let deferred = h.request_token(ReplyToken::for_test(7, 1), MASTER, [DISPLAY_OP_PRESENT, 77, target, 0], NONE);
    assert_eq!(deferred, Reply::Deferred);
    // The server's own look, before and after the driver's patience ends.
    h.display.flip_event();
    assert!(h.display.is_waiting() && h.take_completed().is_none());
    s.device.borrow_mut().overdue = true;
    h.display.flip_event();
    assert_eq!(h.take_completed().map(|(_, r)| r), Some(Reply::ok([77, DISPLAY_E_DEVICE_LOST, 0, 0])));
    assert!(!h.display.is_waiting());
    assert_eq!(s.d.memory.wakes, [0x51], "one word for both events");
    assert_eq!(s.ask(MASTER, DISPLAY_OP_EVENTS, 0, 0)[2], DISPLAY_EVENT_DEVICE_LOST | DISPLAY_EVENT_PRESENT);
    assert_eq!((s.state(1).1, s.state(2).1), (DISPLAY_E_DEVICE_LOST, DISPLAY_E_DEVICE_LOST));
    assert_eq!(s.queue(1, a).0, DISPLAY_E_DEVICE_LOST);
}

#[test]
fn the_driver_says_once_that_a_present_is_over() {
    use displayabi::backend::*;
    use nomad::server::{Handler, Reply};
    let mut s = stand(&[(1280, 800, true)]);
    let (_, b) = s.two();
    let mut card = s.card.borrow_mut();
    let waker = Wakes { lane: Some(1), ..Default::default() };
    let mut h = drv_gpu::serve::CardHandler { card: &mut card, waker, queue_line: Some(4) };
    let ask = |h: &mut drv_gpu::serve::CardHandler<_, _, _>, op, a, b| h.request(0, [op, 1, a, b], NONE);
    let shown = h.card.lit()[0].buffer as u64;
    let flip = |id: u64| id | 1 << 32;
    let corner = Rect { x: 0, y: 0, w: 8, h: 8 }.word();
    let pending = Reply::ok([1, DISPLAY_BACKEND_OK, DISPLAY_BACKEND_FLIP_PENDING, 0]);
    assert_eq!(ask(&mut h, DISPLAY_BACKEND_OP_PRESENT, flip(shown), corner), pending);
    assert_eq!(ask(&mut h, DISPLAY_BACKEND_OP_FLIP_STATE, 1, 0), pending);
    assert_eq!(ask(&mut h, DISPLAY_BACKEND_OP_PRESENT, flip(shown), corner), Reply::ok([1, DISPLAY_BACKEND_E_BUSY, 0, 0]));
    assert_eq!(ask(&mut h, DISPLAY_BACKEND_OP_BUF_REMOVE, shown, 0), Reply::ok([1, DISPLAY_BACKEND_E_BUSY, 0, 0]));
    h.irq(4);
    assert!(h.waker.sent.is_empty(), "an answer to another command");
    s.device.borrow_mut().work();
    h.irq(4);
    h.irq(4);
    assert_eq!((&h.waker.sent[..], &h.waker.acked[..]), (&[DISPLAY_BACKEND_WAKE_FLIP][..], &[4, 4, 4][..]));
    // The answer stays, for a server that lost the word.
    for _ in 0..2 {
        let Reply::Sync { data: [_, DISPLAY_BACKEND_OK, DISPLAY_BACKEND_FLIP_DONE, time], .. } =
            ask(&mut h, DISPLAY_BACKEND_OP_FLIP_STATE, 1, 0)
        else {
            panic!("over")
        };
        assert!(time > 1000);
    }
    assert_eq!(ask(&mut h, DISPLAY_BACKEND_OP_FLIP_STATE, 2, 0), Reply::ok([1, DISPLAY_BACKEND_E_BAD_OUTPUT, 0, 0]));
    // Without the interrupt the present itself waits.
    h.card.interrupts = false;
    let Reply::Sync { data: [_, status, state, _], .. } = ask(&mut h, DISPLAY_BACKEND_OP_PRESENT, flip(shown), corner) else {
        panic!("answers")
    };
    assert_eq!((status, state), (DISPLAY_BACKEND_OK, DISPLAY_BACKEND_FLIP_DONE));
    // The server goes in the middle of a present.
    h.card.interrupts = true;
    assert_eq!(ask(&mut h, DISPLAY_BACKEND_OP_PRESENT, flip(shown), corner), pending);
    h.connection_closed(1, 2);
    assert!(h.card.lit().is_empty() && !h.card.is_lost());
    drop(card);
    assert!(s.device.borrow().resources.is_empty(), "{b} was never on the card");
}

// ---------------------------------------------------------------------
// Cursors
// ---------------------------------------------------------------------

impl Stand {
    fn cursor_buffer(&mut self, badge: u64, w: u32, h: u32) -> u64 {
        let a = self.d.serve(badge, [DISPLAY_OP_BUF_CREATE, 1, size_word(w, h), DISPLAY_FORMAT_ARGB8888], NONE);
        assert_eq!(a.data[1], DISPLAY_OK);
        a.data[2]
    }

    fn cursor(&mut self, badge: u64, output: u32, buffer: u64, hot: (u32, u32), at: (u32, u32)) -> u64 {
        let (a, b) = Cursor { output, buffer: buffer as u32, hot, at }.words();
        self.ask(badge, DISPLAY_OP_CURSOR_SET, a, b)[1]
    }

    fn shown_cursor(&self, scanout: u32) -> Option<(u32, (i32, i32), (u32, u32))> {
        self.device.borrow().cursors.get(&scanout).copied()
    }
}

#[test]
fn a_cursor_moves_without_a_present() {
    let mut s = stand(&[(1280, 800, true), (1024, 768, true)]);
    let arrow = s.cursor_buffer(MASTER, 64, 64);
    s.draw(arrow, 5, 6, 0xFF11_2233);
    assert_eq!(s.cursor(MASTER, 1, arrow, (0, 0), (0, 0)), DISPLAY_E_BAD_ARG, "a dark output");
    let screen = s.buffer(MASTER, 1280, 800);
    present(&mut s.d, MASTER, screen, 0);
    s.device.borrow_mut().log.clear();
    assert_eq!(s.cursor(MASTER, 1, arrow, (5, 6), (1279, 799)), DISPLAY_OK);
    assert_eq!(s.shown_cursor(0), Some((arrow as u32, (1274, 793), (5, 6))), "the hot spot lies on the position");
    assert_eq!(s.device.borrow().resources[&(arrow as u32)].pixels[6 * 64 + 5], 0xFF11_2233);
    let before = s.device.borrow().log.len();
    assert_eq!(s.ask(MASTER, DISPLAY_OP_CURSOR_MOVE, 1, 0)[1], DISPLAY_OK);
    assert_eq!(s.shown_cursor(0), Some((arrow as u32, (-5, -6), (5, 6))), "partly outside");
    assert_eq!(s.ask(MASTER, DISPLAY_OP_CURSOR_MOVE, 1, size_word(40, 50))[1], DISPLAY_OK);
    assert_eq!(s.shown_cursor(0), Some((arrow as u32, (35, 44), (5, 6))));
    assert_eq!(s.device.borrow().log.len(), before, "nothing went through the control queue");
    // Drawn again and set again: the device has the new image.
    s.draw(arrow, 5, 6, 0xFF44_5566);
    assert_eq!(s.cursor(MASTER, 1, arrow, (5, 6), (40, 50)), DISPLAY_OK);
    assert_eq!(s.device.borrow().resources[&(arrow as u32)].pixels[6 * 64 + 5], 0xFF44_5566);
    // The image is held while it is shown.
    assert_eq!(s.destroy(arrow), DISPLAY_E_BUSY);
    assert_eq!(s.cursor(MASTER, 1, 0, (0, 0), (0, 0)), DISPLAY_OK);
    assert_eq!((s.shown_cursor(0), s.destroy(arrow)), (None, DISPLAY_OK));
    assert_eq!(s.ask(MASTER, DISPLAY_OP_CURSOR_MOVE, 1, 0)[1], DISPLAY_E_BAD_ARG, "no cursor to move");
    assert_eq!(s.cursor(MASTER, 1, 0, (0, 0), (0, 0)), DISPLAY_OK, "off twice is off");
}

#[test]
fn a_cursor_is_refused_what_it_cannot_be() {
    let mut s = stand(&[(1280, 800, true)]);
    let screen = s.buffer(MASTER, 1280, 800);
    present(&mut s.d, MASTER, screen, 0);
    let arrow = s.cursor_buffer(MASTER, 64, 64);
    let (wide, plain) = (s.cursor_buffer(MASTER, 128, 64), s.buffer(MASTER, 64, 64));
    let theirs = s.cursor_buffer(CLIENT, 64, 64);
    for (id, hot, at, why) in [
        (wide, (0, 0), (0, 0), DISPLAY_E_BAD_BUFFER),
        (plain, (0, 0), (0, 0), DISPLAY_E_BAD_BUFFER),
        (theirs, (0, 0), (0, 0), DISPLAY_E_BAD_BUFFER),
        (arrow, (64, 0), (0, 0), DISPLAY_E_BAD_ARG),
        (arrow, (0, 0), (1280, 0), DISPLAY_E_BAD_ARG),
        (arrow, (0, 0), (0, 800), DISPLAY_E_BAD_ARG),
    ] {
        assert_eq!(s.cursor(MASTER, 1, id, hot, at), why);
    }
    assert_eq!(s.cursor(CLIENT, 1, theirs, (0, 0), (0, 0)), DISPLAY_E_DENIED);
    assert_eq!(s.ask(CLIENT, DISPLAY_OP_CURSOR_MOVE, 1, 0)[1], DISPLAY_E_DENIED);
    // A cursor image is no screen.
    let big = s.cursor_buffer(MASTER, 1280, 800);
    assert_eq!(present(&mut s.d, MASTER, big, 0).data[1], DISPLAY_E_BAD_BUFFER);
    assert_eq!(s.commit(&[(1, mode_id(1280, 800), big as u32)]).data[1], DISPLAY_E_BAD_BUFFER);
    // The boot framebuffer has none at all.
    let mut gop = display();
    let r = gop.serve(MASTER, [DISPLAY_OP_BUF_CREATE, 1, size_word(64, 64), DISPLAY_FORMAT_ARGB8888], NONE);
    assert_eq!(r.data[1], DISPLAY_E_NOT_SUPPORTED);
    assert_eq!(gop.serve(MASTER, [DISPLAY_OP_CURSOR_MOVE, 1, 1, 0], NONE).data[1], DISPLAY_E_NOT_SUPPORTED);
}

/// The screen is taken from a master with two monitors and a cursor: the
/// first keeps its picture until the new holder's present and is not
/// switched, the second must not go on showing it.
#[test]
fn a_taken_screen_shows_nothing_more_of_its_old_holder() {
    let mut s = stand(&[(1280, 800, true), (1024, 768, true)]);
    let (a, b) = (s.buffer(DESKTOP, 1280, 800), s.buffer(DESKTOP, 1024, 768));
    let arrow = s.cursor_buffer(DESKTOP, 64, 64);
    let login = s.buffer(MASTER, 1280, 800);
    for (id, colour) in [(a, 11), (b, 12), (login, 13)] {
        s.draw(id, 1, 1, colour);
    }
    assert_eq!(s.ask(MASTER, DISPLAY_OP_SCREEN_GIVE, 1, 0)[1], DISPLAY_OK);
    let cap = send(&mut s.d, 0xA000, &[(1, mode_id(1280, 800), a as u32), (2, mode_id(1024, 768), b as u32)]);
    let revision = s.d.card.backend.topology().revision as u64 | (GENERATION as u64) << 32;
    let config = s.d.card.config as u64;
    let commit = [DISPLAY_OP_ATOMIC_COMMIT, 1, revision, config];
    assert_eq!(s.d.serve(DESKTOP, commit, [cap, VOID_CAP, VOID_CAP, VOID_CAP]).data[1], DISPLAY_OK);
    assert_eq!(s.cursor(DESKTOP, 1, arrow, (0, 0), (9, 9)), DISPLAY_OK);
    assert_eq!((s.pixel(0, 1, 1), s.pixel(1, 1, 1)), (Some(11), Some(12)));

    assert_eq!(s.ask(MASTER, DISPLAY_OP_SCREEN_GIVE, 0, 0)[1], DISPLAY_OK);
    assert_eq!((s.pixel(0, 1, 1), s.pixel(1, 1, 1)), (Some(11), None));
    assert_eq!(s.shown_cursor(0), None);
    assert_eq!(s.cursor(DESKTOP, 1, arrow, (0, 0), (9, 9)), DISPLAY_E_NOT_HOLDER);
    assert_eq!(s.ask(DESKTOP, DISPLAY_OP_CURSOR_MOVE, 1, 0)[1], DISPLAY_E_NOT_HOLDER);
    s.device.borrow_mut().log.clear();
    assert_eq!(present(&mut s.d, MASTER, login, 0).data[1], DISPLAY_OK);
    assert_eq!(s.pixel(0, 1, 1), Some(13));
    assert!(s.d.card.lit_mode(2).is_none());
    // The desktop's old buffers are its own again, and off the outputs.
    let destroy = |s: &mut Stand, id| s.ask(DESKTOP, DISPLAY_OP_BUF_DESTROY, id, 0)[1];
    assert_eq!((destroy(&mut s, a), destroy(&mut s, b)), (DISPLAY_OK, DISPLAY_OK));
}

#[test]
fn a_dark_output_and_a_gone_owner_lose_the_cursor() {
    let mut s = stand(&[(1280, 800, true), (1024, 768, true)]);
    let (a, b) = (s.buffer(MASTER, 1280, 800), s.buffer(MASTER, 1024, 768));
    let arrow = s.cursor_buffer(MASTER, 64, 64);
    let one = (1, mode_id(1280, 800), a as u32);
    assert_eq!(s.commit(&[one, (2, mode_id(1024, 768), b as u32)]).data[1], DISPLAY_OK);
    for output in [1, 2] {
        assert_eq!(s.cursor(MASTER, output, arrow, (0, 0), (9, 9)), DISPLAY_OK);
    }
    assert_eq!(s.commit(&[one]).data[1], DISPLAY_OK);
    assert_eq!((s.shown_cursor(0).is_some(), s.shown_cursor(1)), (true, None));
    assert_eq!(s.cursor(MASTER, 1, 0, (0, 0), (0, 0)), DISPLAY_OK);
    assert_eq!(s.destroy(arrow), DISPLAY_OK, "the dark output does not hold it");
    let arrow = s.cursor_buffer(MASTER, 64, 64);
    assert_eq!(s.cursor(MASTER, 1, arrow, (0, 0), (9, 9)), DISPLAY_OK);
    // The device's model checks that the image outlives its cursor.
    s.d.disconnected(MASTER);
    assert_eq!((s.shown_cursor(0), s.mapped(), s.d.memory.frames.len()), (None, 0, 0));
    assert!(s.device.borrow().resources.is_empty() && !s.d.card.is_lost());
}

#[test]
fn a_present_into_the_boot_framebuffer_is_over_at_once() {
    let mut d = display();
    let id = create(&mut d, MASTER, 1920, 1080).data[2];
    d.serve(MASTER, [DISPLAY_OP_SUBSCRIBE, 1, 0, 0], [0x51, VOID_CAP, VOID_CAP, VOID_CAP]);
    let target = target_word(id as u32, d.card.config);
    assert_eq!(d.serve(MASTER, [DISPLAY_OP_PRESENT, 1, target, 0], NONE).data, [1, DISPLAY_OK, 1, 0]);
    let queue = [DISPLAY_OP_PRESENT_QUEUE, 1, target, 1 << 56];
    assert_eq!(d.serve(MASTER, queue, NONE).data[1], DISPLAY_E_BAD_ARG, "nothing is lit yet");
    let cap = send(&mut d, 0xA000, &[(1, 1, id as u32)]);
    let commit = [DISPLAY_OP_ATOMIC_COMMIT, 1, 1 | 3 << 32, d.card.config as u64];
    assert_eq!(d.serve(MASTER, commit, [cap, VOID_CAP, VOID_CAP, VOID_CAP]).data[1], DISPLAY_OK);
    let queue = [DISPLAY_OP_PRESENT_QUEUE, 1, target_word(id as u32, d.card.config), 1 << 56];
    let sequence = d.serve(MASTER, queue, NONE).data[2];
    assert_eq!((d.memory.wakes.len(), d.is_waiting()), (1, false));
    let state = d.serve(MASTER, [DISPLAY_OP_PRESENT_STATE, 1, 1, 0], NONE).data;
    assert_eq!(finished_of_word(state[2]), (sequence, DISPLAY_OK));
    assert!(state[3] != 0);
}

/// A driver whose card has a refresh of its own.
struct Refreshing(Driver);

impl Link for Refreshing {
    fn call(&mut self, data: [u64; 4], caps: [u64; 4]) -> Result<[u64; 4], LinkDown> {
        use displayabi::backend::{DISPLAY_BACKEND_FLAG_VBLANK, DISPLAY_BACKEND_OP_CARD_INFO};
        let mut r = self.0.call(data, caps)?;
        if data[0] == DISPLAY_BACKEND_OP_CARD_INFO {
            r[2] |= DISPLAY_BACKEND_FLAG_VBLANK << 8;
        }
        Ok(r)
    }
    fn drop_cap(&mut self, _: u64) {}
}

#[test]
fn only_a_card_with_a_refresh_promises_one() {
    let mut s = stand(&[(1280, 800, true)]);
    let features = |r: [u64; 4]| ModeWord::from_word(r[2]).features;
    let info = [DISPLAY_OP_GET_INFO, 1, 0, 0];
    let ours = features(s.d.serve(MASTER, info, NONE).data);
    assert_eq!(ours & (DISPLAY_FEATURE_VBLANK | DISPLAY_FEATURE_CURSOR), DISPLAY_FEATURE_CURSOR);
    let remote = Remote::new(Refreshing(Driver(s.card.clone())), GENERATION).ok().unwrap();
    let mut d = Display::new(FakeMemory::new(), remote);
    assert_eq!(features(d.serve(MASTER, info, NONE).data), ours | DISPLAY_FEATURE_VBLANK);
}

// ---------------------------------------------------------------------
// A lost card and what replaces it
// ---------------------------------------------------------------------

use crate::gop::{Geometry, Gop};
use crate::screen::{Cards, Screen, RESTARTS_MAX, RESTARTS_WINDOW_MS};
use std::cell::Cell;

/// The session with a driver that may die.
struct Cable {
    driver: Driver,
    device: Shared,
    cut: Rc<Cell<bool>>,
}

impl Link for Cable {
    fn call(&mut self, data: [u64; 4], caps: [u64; 4]) -> Result<[u64; 4], LinkDown> {
        if self.cut.get() { Err(LinkDown) } else { self.driver.call(data, caps) }
    }
    fn drop_cap(&mut self, _: u64) {}
}

/// srv-dev's side: the devices its next claims bring up.
#[derive(Default)]
struct Bench {
    next: Vec<Shared>,
    /// The generations asked for.
    opened: Vec<u32>,
    retired: usize,
    now: u64,
    cut: Rc<Cell<bool>>,
}

struct BenchCards(Rc<RefCell<Bench>>);

impl Cards for BenchCards {
    type Link = Cable;
    fn open(&mut self, generation: u32) -> Option<Remote<Cable>> {
        let mut bench = self.0.borrow_mut();
        bench.opened.push(generation);
        let device = bench.next.pop()?;
        let outputs = device.borrow().monitors.len() as u32;
        let card = Card::new(Queue(device.clone()), Domain(device.clone()), outputs).unwrap();
        bench.cut = Rc::default();
        let driver = Driver(Rc::new(RefCell::new(card)));
        let mut remote = Remote::new(Cable { driver, device, cut: bench.cut.clone() }, generation).ok()?;
        remote.wakes = true;
        Some(remote)
    }
    fn retire(&mut self, link: Cable) {
        self.0.borrow_mut().retired += 1;
        // The driver's DMA mappings die with it.
        link.device.borrow_mut().maps.borrow_mut().clear();
    }
    fn now_ms(&mut self) -> u64 {
        self.0.borrow().now
    }
}

struct Room {
    d: Display<FakeMemory, Screen<BenchCards>>,
    bench: Rc<RefCell<Bench>>,
    devices: Vec<Shared>,
}

/// A server whose claims bring up a card per entry of `cards`, in order,
/// and none after them.
fn room(cards: &[&[(u32, u32, bool)]]) -> Room {
    let memory = FakeMemory::new();
    let devices: Vec<Shared> = cards
        .iter()
        .map(|monitors| {
            Rc::new(RefCell::new(Device {
                monitors: monitors.to_vec(),
                maps: memory.device_maps.clone(),
                refs: memory.card_refs.clone(),
                ..Default::default()
            }))
        })
        .collect();
    let bench = Rc::new(RefCell::new(Bench { next: devices.iter().rev().cloned().collect(), ..Default::default() }));
    // Nobody draws into it here: the buffers have no memory of their own.
    let geometry = Geometry { width: 1920, height: 1080, pitch: 1920, format: DISPLAY_FORMAT_XRGB8888 };
    let screen = Screen::new(BenchCards(bench.clone()), Gop::new(geometry, 0, GENERATION));
    Room { d: Display::new(memory, screen), bench, devices }
}

impl Room {
    fn ask(&mut self, op: u64, a: u64, b: u64) -> [u64; 4] {
        self.d.serve(MASTER, [op, 1, a, b], NONE).data
    }

    /// PRESENT for the configuration the client last read.
    fn present(&mut self, id: u64, config: u32) -> u64 {
        self.ask(DISPLAY_OP_PRESENT, target_word(id as u32, config), 0)[1]
    }

    fn subscribe(&mut self) {
        self.d.serve(MASTER, [DISPLAY_OP_SUBSCRIBE, 1, 0, 0], [0x51, VOID_CAP, VOID_CAP, VOID_CAP]);
    }

    /// EVENTS: the bits and the generation.
    fn events(&mut self) -> (u64, u32) {
        let r = self.ask(DISPLAY_OP_EVENTS, 0, 0);
        (r[2], (r[3] >> 32) as u32)
    }

    fn features(&mut self) -> u64 {
        ModeWord::from_word(self.ask(DISPLAY_OP_GET_INFO, 0, 0)[2]).features
    }
}

#[test]
fn a_crashed_driver_comes_back_and_the_buffers_live() {
    let screen: &[_] = &[(1280, 800, true)];
    let mut r = room(&[screen, screen]);
    r.subscribe();
    let a = create(&mut r.d, MASTER, 1280, 800).data[2];
    let b = create(&mut r.d, MASTER, 1280, 800).data[2];
    let old = r.d.card.config;
    assert_eq!(r.present(a, old), DISPLAY_OK);
    r.events();
    // The driver dies while nobody draws, and srv-dev's word comes.
    r.bench.borrow().cut.set(true);
    r.d.card_event();
    assert_eq!(r.events(), (DISPLAY_EVENT_DEVICE_LOST, GENERATION));
    assert_eq!(r.present(a, old), DISPLAY_E_DEVICE_LOST);
    // Destroyed now, its frames wait for the driver's end.
    assert_eq!(r.ask(DISPLAY_OP_BUF_DESTROY, a, 0)[1], DISPLAY_OK);
    assert!(r.d.stuck() > 0);
    r.d.restart();
    assert_eq!((r.d.stuck(), r.bench.borrow().retired, r.d.card.is_lost()), (0, 1, false));
    assert_eq!(r.events(), (DISPLAY_EVENT_HOTPLUG, GENERATION + 1), "the revision alone is the same");
    assert_eq!(r.d.memory.wakes, [0x51, 0x51]);
    // What was drawn for the old card is stale; the buffer is not.
    let new = r.d.card.config;
    assert_eq!((r.present(b, old), r.present(b, new)), (DISPLAY_E_STALE, DISPLAY_OK));
    assert_eq!(r.devices[1].borrow().pixel(0, 0, 0), Some(0));
    assert_eq!(r.ask(DISPLAY_OP_BUF_DESTROY, b, 0)[1], DISPLAY_E_BUSY, "shown by the new card");
    // A buffer the new card has never seen dies like any other.
    let c = create(&mut r.d, MASTER, 64, 64).data[2];
    assert_eq!(r.ask(DISPLAY_OP_BUF_DESTROY, c, 0)[1], DISPLAY_OK);
    r.d.disconnected(MASTER);
    assert_eq!((r.d.memory.frames.len(), r.d.card.is_lost()), (0, false));
    r.d.restart();
    assert_eq!(r.bench.borrow().retired, 1, "a sound card stays");
}

#[test]
fn an_attached_buffer_is_attached_again_after_a_silent_card() {
    let screen: &[_] = &[(1280, 800, true)];
    let mut r = room(&[screen, screen]);
    let a = create(&mut r.d, MASTER, 1280, 800).data[2];
    let config = r.d.card.config;
    assert_eq!(r.present(a, config), DISPLAY_OK);
    r.devices[0].borrow_mut().silent = true;
    r.subscribe();
    assert_eq!(r.present(a, config), DISPLAY_E_DEVICE_LOST);
    r.d.restart();
    // Both bits, for a client that looks only now.
    assert_eq!(r.events().0, DISPLAY_EVENT_DEVICE_LOST | DISPLAY_EVENT_HOTPLUG);
    // The buffer was on the old card: off the new one without a word.
    assert_eq!(r.ask(DISPLAY_OP_BUF_DESTROY, a, 0)[1], DISPLAY_OK);
    assert!(!r.d.card.is_lost(), "the new card is not asked about a buffer it does not know");
    let b = create(&mut r.d, MASTER, 1280, 800).data[2];
    let config = r.d.card.config;
    let frame = send(&mut r.d, 0xA000, &[(1, mode_id(1280, 800), b as u32)]);
    let topo = r.d.card.backend.topology();
    let revision = topo.revision as u64 | (topo.generation as u64) << 32;
    let commit = |r: &mut Room, revision| {
        r.d.serve(MASTER, [DISPLAY_OP_ATOMIC_COMMIT, 1, revision, config as u64], [frame, VOID_CAP, VOID_CAP, VOID_CAP]).data[1]
    };
    assert_eq!(commit(&mut r, revision - (1 << 32)), DISPLAY_E_STALE, "the old generation");
    let frame = send(&mut r.d, 0xA001, &[(1, mode_id(1280, 800), b as u32)]);
    let again = r.d.serve(MASTER, [DISPLAY_OP_ATOMIC_COMMIT, 1, revision, config as u64], [frame, VOID_CAP, VOID_CAP, VOID_CAP]);
    assert_eq!(again.data[1], DISPLAY_OK);
    assert_eq!(r.devices[1].borrow().scanouts.len(), 1);
}

#[test]
fn without_a_card_the_framebuffer_takes_over() {
    let mut r = room(&[&[(1920, 1080, true)]]);
    assert_eq!(r.features() & (DISPLAY_FEATURE_HARDWARE | DISPLAY_FEATURE_CURSOR), DISPLAY_FEATURE_HARDWARE | DISPLAY_FEATURE_CURSOR);
    r.subscribe();
    let same = create(&mut r.d, MASTER, 1920, 1080).data[2];
    let other = r.d.serve(MASTER, [DISPLAY_OP_BUF_CREATE, 1, size_word(1920, 1080), DISPLAY_FORMAT_XBGR8888], NONE).data[2];
    let arrow = r.d.serve(MASTER, [DISPLAY_OP_BUF_CREATE, 1, size_word(64, 64), DISPLAY_FORMAT_ARGB8888], NONE).data[2];
    r.bench.borrow().cut.set(true);
    r.d.card_event();
    r.d.restart();
    assert!(!r.d.card.is_lost() && !r.d.card.backend.has_card());
    assert_eq!(r.events(), (DISPLAY_EVENT_DEVICE_LOST | DISPLAY_EVENT_HOTPLUG, GENERATION + 1));
    assert_eq!(r.features() & (DISPLAY_FEATURE_HARDWARE | DISPLAY_FEATURE_CURSOR), 0);
    let config = r.d.card.config;
    // The framebuffer has one format.
    assert_eq!(r.present(other, config), DISPLAY_E_BAD_BUFFER);
    assert_eq!(r.present(arrow, config), DISPLAY_E_BAD_BUFFER);
    let revision = 1 | ((GENERATION + 1) as u64) << 32;
    for (id, status) in [(other, DISPLAY_E_BAD_BUFFER), (same, DISPLAY_OK)] {
        let frame = send(&mut r.d, 0xA000, &[(1, 1, id as u32)]);
        let test = [DISPLAY_OP_ATOMIC_TEST, 1, revision, config as u64];
        assert_eq!(r.d.serve(MASTER, test, [frame, VOID_CAP, VOID_CAP, VOID_CAP]).data[1], status);
    }
    for id in [same, other, arrow] {
        assert_eq!(r.ask(DISPLAY_OP_BUF_DESTROY, id, 0)[1], DISPLAY_OK);
    }
    assert_eq!(r.d.memory.frames.len(), 0);
    r.d.restart();
    assert_eq!(r.bench.borrow().opened, [GENERATION, GENERATION + 1], "the framebuffer is never lost");
}

#[test]
fn a_card_lost_again_and_again_is_left_alone() {
    let screen: &[_] = &[(1280, 800, true)];
    let mut r = room(&[screen; RESTARTS_MAX + 4]);
    let lose = |r: &mut Room, at: u64| {
        r.bench.borrow_mut().now = at;
        r.bench.borrow().cut.set(true);
        r.d.card_event();
        r.d.restart();
        r.d.card.backend.has_card()
    };
    // Rare losses are forgiven for good.
    assert!(lose(&mut r, 0) && lose(&mut r, 1000));
    for i in 0..RESTARTS_MAX as u64 {
        assert!(lose(&mut r, 2 * RESTARTS_WINDOW_MS + i), "loss {i} of a new window");
    }
    let opened = r.bench.borrow().opened.len();
    assert!(!lose(&mut r, 2 * RESTARTS_WINDOW_MS + 100));
    let bench = r.bench.borrow();
    assert_eq!((bench.opened.len(), bench.retired), (opened, RESTARTS_MAX + 3), "stopped, and not started again");
}

#[test]
fn a_monitor_plugged_in_later_brings_the_card_into_use() {
    let mut r = room(&[&[(1280, 800, false)]]);
    assert!(!r.d.card.backend.has_card(), "nobody would see what it shows");
    r.subscribe();
    let a = create(&mut r.d, MASTER, 1920, 1080).data[2];
    let old = r.d.card.config;
    // A word about something else: nothing changes, nobody is woken.
    r.d.card_event();
    assert_eq!((r.d.memory.wakes.len(), r.d.card.config, r.d.card.backend.has_card()), (0, old, false));

    r.devices[0].borrow_mut().monitors[0].2 = true;
    r.devices[0].borrow_mut().event = true;
    r.d.card_event();
    assert!(r.d.card.backend.has_card() && !r.d.card.is_lost() && r.d.card.live().is_empty());
    assert_eq!(r.events(), (DISPLAY_EVENT_HOTPLUG, GENERATION + 1), "nothing was lost");
    assert_ne!(r.features() & DISPLAY_FEATURE_HARDWARE, 0);
    // The buffer drawn for the framebuffer is good for the card.
    let new = r.d.card.config;
    assert_eq!((r.present(a, old), r.present(a, new)), (DISPLAY_E_STALE, DISPLAY_OK));
    assert_eq!(r.devices[0].borrow().scanouts.len(), 1);
    // From here on it is a card like any other.
    r.bench.borrow().cut.set(true);
    r.d.card_event();
    r.d.restart();
    assert_eq!(r.events(), (DISPLAY_EVENT_DEVICE_LOST | DISPLAY_EVENT_HOTPLUG, GENERATION + 2));
    let bench = r.bench.borrow();
    assert_eq!((&bench.opened[..], bench.retired), (&[GENERATION, GENERATION + 2][..], 1));
}

#[test]
fn a_waiting_card_that_is_lost_makes_room_for_the_next() {
    let dark: &[_] = &[(1280, 800, false)];
    let mut r = room(&[dark, dark, &[(1280, 800, true)]]);
    r.subscribe();
    let lose = |r: &mut Room| {
        r.bench.borrow().cut.set(true);
        r.d.card_event();
        (r.d.card.backend.has_card(), r.bench.borrow().retired)
    };
    assert_eq!(lose(&mut r), (false, 1));
    assert_eq!(r.events(), (0, GENERATION), "the clients draw into the framebuffer and need not know");
    assert_eq!(lose(&mut r), (true, 2));
    assert_eq!(r.events(), (DISPLAY_EVENT_HOTPLUG, GENERATION + 1));
    // It is given up like one in use.
    let mut r = room(&[dark; RESTARTS_MAX + 4]);
    for _ in 0..RESTARTS_MAX + 3 {
        lose(&mut r);
    }
    let bench = r.bench.borrow();
    assert_eq!((bench.opened.len(), bench.retired), (RESTARTS_MAX + 1, RESTARTS_MAX + 1));
}

#[test]
fn the_loss_reaches_a_waiting_present_before_the_restart() {
    use crate::serve::DisplayHandler;
    use nomad::server::{Handler, Reply, ReplyToken};
    let screen: &[_] = &[(1280, 800, true)];
    let mut r = room(&[screen, screen]);
    let a = create(&mut r.d, MASTER, 1280, 800).data[2];
    let config = r.d.card.config;
    assert_eq!(r.present(a, config), DISPLAY_OK);
    r.devices[0].borrow_mut().hold = true;
    let mut h = DisplayHandler::new(&mut r.d);
    let present = [DISPLAY_OP_PRESENT, 77, target_word(a as u32, config), 0];
    assert_eq!(h.request_token(ReplyToken::for_test(7, 1), MASTER, present, NONE), Reply::Deferred);
    r.bench.borrow().cut.set(true);
    h.irq(devabi::DEV_SUB_LINE);
    assert!(h.display.card.is_lost());
    assert_eq!(h.take_completed().map(|(_, r)| r), Some(Reply::ok([77, DISPLAY_E_DEVICE_LOST, 0, 0])));
    h.display.restart();
    assert!(h.take_completed().is_none() && !h.display.is_waiting());
}
