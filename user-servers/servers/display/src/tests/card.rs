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
                assert_eq!(w(28), 2, "B8G8R8X8");
                let (width, height) = (w(32), w(36));
                let pixels = vec![0xDEAD; (width * height) as usize];
                let old = self.resources.insert(w(24), Resource { width, height, backing: Vec::new(), pixels });
                assert!(old.is_none(), "a resource id is used once at a time");
            }
            0x102 => {
                self.resources.remove(&w(24)).expect("unref of a live resource");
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
        device.run(command, response);
        Ok(())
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
    let remote = Remote::new(Driver(card.clone()), GENERATION).ok().unwrap();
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
    sent: u32,
    acked: Vec<u64>,
}

impl drv_gpu::serve::Waker for Wakes {
    fn set(&mut self, lane: u64) {
        self.lane = (lane != VOID_CAP).then_some(lane);
    }
    fn wake(&mut self) {
        self.sent += self.lane.is_some() as u32;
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
    let mut h = drv_gpu::serve::CardHandler { card: &mut card, waker: Wakes::default() };
    let set = |cap| ([DISPLAY_BACKEND_OP_SET_WAKE, 5, 0, 0], [cap, VOID_CAP, VOID_CAP, VOID_CAP]);
    let (data, caps) = set(VOID_CAP);
    assert_eq!(h.request(0, data, caps), Reply::ok([5, DISPLAY_BACKEND_E_BAD_ARG, 0, 0]));
    let (data, caps) = set(0x77);
    assert_eq!(h.request(0, data, caps), Reply::ok([5, DISPLAY_BACKEND_OK, 0, 0]));
    // Served, acknowledged, nothing new: the server sleeps on.
    h.irq(9);
    s.device.borrow_mut().event = true;
    h.irq(9);
    assert_eq!((h.waker.sent, h.waker.acked.len()), (0, 2));
    s.device.borrow_mut().monitors[0] = (1024, 768, true);
    s.device.borrow_mut().event = true;
    h.irq(9);
    assert_eq!(h.waker.sent, 1);
    // A card that dies under the look is news as well.
    s.device.borrow_mut().silent = true;
    s.device.borrow_mut().event = true;
    h.irq(9);
    assert_eq!(h.waker.sent, 2);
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
    assert_eq!(mode.features, DISPLAY_FEATURE_PRESENT_SYNC | DISPLAY_FEATURE_MASTER | DISPLAY_FEATURE_HARDWARE);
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
    drv_gpu::serve::CardHandler { card: &mut s.card.borrow_mut(), waker }.connection_closed(1, 2);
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
