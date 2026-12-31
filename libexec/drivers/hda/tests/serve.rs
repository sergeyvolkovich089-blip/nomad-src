//! The driver's half of `audio_backend`.

mod common;

use audioabi::backend::*;
use common::{Model, OUT};
use drv_hda::codec::{Jack, Route};
use drv_hda::controller::Controller;
use drv_hda::serve::{Card, Host};
use std::cell::RefCell;
use std::rc::Rc;

#[derive(Default)]
struct Seen {
    mapped: Option<u64>,
    dropped: Vec<u64>,
    lane: Option<u64>,
    words: Vec<u64>,
    acks: u32,
    refuse: bool,
}

struct Kernel(Rc<RefCell<Seen>>);

impl Host for Kernel {
    fn map(&mut self, frame: u64) -> Option<u64> {
        let mut seen = self.0.borrow_mut();
        assert_eq!(seen.mapped, None, "one buffer at a time");
        if seen.refuse {
            seen.dropped.push(frame);
            return None;
        }
        seen.mapped = Some(frame);
        Some(0x20_0000)
    }
    fn unmap(&mut self) {
        let frame = self.0.borrow_mut().mapped.take().expect("a buffer to let go");
        self.0.borrow_mut().dropped.push(frame);
    }
    fn drop_cap(&mut self, cap: u64) {
        self.0.borrow_mut().dropped.push(cap);
    }
    fn set_wake(&mut self, lane: u64) {
        self.0.borrow_mut().lane = Some(lane).filter(|&l| l != VOID_CAP);
    }
    fn wake(&mut self, word: u64) {
        self.0.borrow_mut().words.push(word);
    }
    fn ack(&mut self, _line: u64) {
        self.0.borrow_mut().acks += 1;
    }
}

const PERIOD: u64 = 1920;
const NONE: [u64; 4] = [VOID_CAP; 4];

fn one(cap: u64) -> [u64; 4] {
    [cap, VOID_CAP, VOID_CAP, VOID_CAP]
}

fn card() -> (Rc<RefCell<Seen>>, Card<Model, Kernel>) {
    let seen = Rc::new(RefCell::new(Seen::default()));
    let route = |jack| Route { jack, steps: vec![(2, 0)] };
    let routes = [route(Jack::LineOut), route(Jack::Headphone)];
    let controller = Controller::start(Model::new()).unwrap();
    (seen.clone(), Card::new(controller, Kernel(seen), &routes, 0x10EC_0887))
}

#[test]
fn a_server_plays_and_leaves() {
    let (seen, mut card) = card();
    let info = card.serve([AUDIO_BACKEND_OP_CARD_INFO, 7, 0, 0], NONE);
    assert_eq!(info, [7, AUDIO_BACKEND_OK, AUDIO_BACKEND_JACK_LINE_OUT | AUDIO_BACKEND_JACK_HEADPHONE, 0x10EC_0887]);
    assert_eq!(card.serve([AUDIO_BACKEND_OP_FILL, 0, PERIOD, 0], NONE)[1], AUDIO_BACKEND_E_NO_BUFFER);
    assert_eq!(card.serve([AUDIO_BACKEND_OP_SET_WAKE, 0, 0, 0], one(50))[1], AUDIO_BACKEND_OK);
    assert_eq!(card.serve([AUDIO_BACKEND_OP_BUFFER, 0, PERIOD, 4], one(60))[1], AUDIO_BACKEND_OK);
    assert_eq!(card.serve([AUDIO_BACKEND_OP_FILL, 0, 2 * PERIOD, 0], NONE), [0, AUDIO_BACKEND_OK, 0, 1]);

    card.bus().advance(PERIOD as u32);
    card.interrupt(41);
    assert_eq!((seen.borrow().words.as_slice(), seen.borrow().acks), ([AUDIO_BACKEND_WAKE_PERIOD].as_slice(), 1));
    assert_eq!(card.serve([AUDIO_BACKEND_OP_FILL, 0, PERIOD, 0], NONE)[1], AUDIO_BACKEND_E_BAD_ARG, "backwards");

    card.reset();
    assert_eq!(card.bus().regs[OUT] & 2, 0, "silence");
    let seen = seen.borrow();
    assert_eq!((seen.mapped, seen.lane, seen.dropped.as_slice()), (None, None, [60].as_slice()));
}

#[test]
fn a_new_buffer_replaces_the_old_one() {
    let (seen, mut card) = card();
    for frame in [60, 61] {
        assert_eq!(card.serve([AUDIO_BACKEND_OP_BUFFER, 0, PERIOD, 4], one(frame))[1], AUDIO_BACKEND_OK);
    }
    assert_eq!((seen.borrow().mapped, seen.borrow().dropped.as_slice()), (Some(61), [60].as_slice()));
}

#[test]
fn nothing_refused_is_kept() {
    let (seen, mut card) = card();
    let refused = |card: &mut Card<Model, Kernel>, data, caps| card.serve(data, caps)[1];
    let (bad, op) = (AUDIO_BACKEND_E_BAD_ARG, AUDIO_BACKEND_OP_BUFFER);
    assert_eq!(refused(&mut card, [op, 0, 1000, 4], one(60)), bad);
    assert_eq!(refused(&mut card, [op, 0, 1 << 40, 4], one(61)), bad);
    assert_eq!(refused(&mut card, [op, 0, PERIOD, 4], NONE), bad);
    assert_eq!(refused(&mut card, [99, 0, 0, 0], [62, 63, VOID_CAP, VOID_CAP]), AUDIO_BACKEND_E_BAD_OPCODE);
    assert_eq!(refused(&mut card, [AUDIO_BACKEND_OP_FILL, 0, 0, 0], one(64)), AUDIO_BACKEND_E_NO_BUFFER);
    seen.borrow_mut().refuse = true;
    assert_eq!(refused(&mut card, [op, 0, PERIOD, 4], one(65)), AUDIO_BACKEND_E_NO_MEMORY);
    assert_eq!((seen.borrow().mapped, seen.borrow().dropped.as_slice()), (None, [60, 61, 62, 63, 64, 65].as_slice()));
}

#[test]
fn an_interrupt_without_a_stream_is_acknowledged() {
    let (seen, mut card) = card();
    card.interrupt(41);
    assert_eq!((seen.borrow().acks, seen.borrow().words.len()), (1, 0));
}
