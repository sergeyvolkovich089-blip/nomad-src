//! The controller against a small model of one.

use drv_hda::codec::{Link, Silent};
use drv_hda::controller::{Bus, Controller, FORMAT, MEMORY, TAG};

const INPUTS: usize = 4;
const OUT: usize = 0x80 + INPUTS * 0x20;
const BASE: u64 = 0xFFF0_0000;

struct Model {
    regs: Vec<u8>,
    memory: Vec<u32>,
    /// Answers verbs with their own low bits, unless it is mute.
    mute: bool,
    /// Sends an unsolicited response before the first answer.
    chatter: bool,
    /// The responses since the flag was last cleared: QEMU's ring waits.
    waiting: bool,
}

impl Model {
    fn new() -> Self {
        let mut m = Model { regs: vec![0; 0x200], memory: vec![0; MEMORY / 4], mute: false, chatter: false, waiting: false };
        m.put(0x00, 2, 4 << 12 | (INPUTS as u32) << 8 | 1);
        m.regs[0x4E] = 0x72;
        m.regs[0x5E] = 0x72;
        m
    }

    fn get(&self, at: usize, bytes: usize) -> u32 {
        (0..bytes).fold(0, |v, i| v | (self.regs[at + i] as u32) << (i * 8))
    }

    fn put(&mut self, at: usize, bytes: usize, value: u32) {
        for i in 0..bytes {
            self.regs[at + i] = (value >> (i * 8)) as u8;
        }
    }

    fn respond(&mut self, answer: u32, from: u32) {
        let at = (self.get(0x58, 2) + 1) % 256;
        self.memory[(2048 + at as usize * 8) / 4] = answer;
        self.memory[(2048 + at as usize * 8) / 4 + 1] = from;
        self.put(0x58, 2, at);
    }

    /// The command ring, one entry at a time.
    fn run_commands(&mut self) {
        while !self.waiting && !self.mute && self.get(0x4A, 2) != self.get(0x48, 2) {
            assert_eq!((self.regs[0x4C] & 2, self.regs[0x5C] & 2), (2, 2), "both rings run");
            let at = (self.get(0x4A, 2) + 1) % 256;
            let word = self.memory[at as usize];
            self.put(0x4A, 2, at);
            if std::mem::take(&mut self.chatter) {
                self.respond(0xBAD, 1 << 4);
            }
            self.respond(word & 0xFFFF, word >> 28);
            self.regs[0x5D] |= 1;
            self.waiting = true;
        }
    }

    /// The device plays `bytes` more and reports every period's end.
    fn advance(&mut self, bytes: u32) {
        assert_eq!(self.regs[OUT] & 2, 2, "the stream runs");
        let size = self.get(OUT + 8, 4);
        self.put(OUT + 4, 4, (self.get(OUT + 4, 4) + bytes) % size);
        self.regs[OUT + 3] |= 1 << 2;
        self.put(0x24, 4, 1 << 31 | 1 << INPUTS);
    }
}

impl Bus for Model {
    fn r8(&self, at: usize) -> u8 {
        self.regs[at]
    }
    fn r16(&self, at: usize) -> u16 {
        self.get(at, 2) as u16
    }
    fn r32(&self, at: usize) -> u32 {
        self.get(at, 4)
    }
    fn w8(&mut self, at: usize, value: u8) {
        match at {
            0x5D => {
                self.regs[at] &= !value;
                self.waiting = false;
                self.run_commands();
            }
            _ if at == OUT + 3 => {
                self.regs[at] &= !value;
                self.put(0x24, 4, 0);
            }
            _ => self.regs[at] = value,
        }
    }
    fn w16(&mut self, at: usize, value: u16) {
        match at {
            0x0E => self.regs[at] &= !(value as u8),
            0x58 => self.put(at, 2, 0),
            _ => self.put(at, 2, value as u32),
        }
        if at == 0x48 {
            self.run_commands();
        }
    }
    fn w32(&mut self, at: usize, value: u32) {
        if at == 0x08 && value & 1 != 0 && self.get(8, 4) & 1 == 0 {
            // Out of reset: codec 0 reports.
            self.put(0x0E, 2, 1);
        }
        self.put(at, 4, value);
    }
    fn load(&self, at: usize) -> u32 {
        self.memory[at / 4]
    }
    fn store(&mut self, at: usize, value: u32) {
        self.memory[at / 4] = value;
    }
    fn address(&self) -> u64 {
        BASE
    }
    fn rest(&mut self, _micros: u32) {}
}

const PERIOD: u32 = 1920;

#[test]
fn it_starts_and_finds_its_codec() {
    let c = Controller::start(Model::new()).unwrap();
    assert_eq!(c.codecs, 1);
    assert_eq!(c.bus.r32(0x08) & 1, 1, "out of reset");
    assert_eq!(c.bus.r32(0x20), 1 << 31 | 1 << INPUTS, "only the first output interrupts");
    assert_eq!((c.bus.r32(0x40), c.bus.r32(0x50)), (BASE as u32, BASE as u32 + 2048));
}

#[test]
fn verbs_come_back_in_order_past_the_ring_s_end() {
    let mut c = Controller::start(Model::new()).unwrap();
    c.bus.chatter = true;
    for i in 0..600 {
        assert_eq!(c.verb(0, 2, 0xF_0000 | i), Ok(i), "verb {i}");
    }
    c.bus.mute = true;
    assert_eq!(c.verb(0, 2, 1), Err(Silent));
}

#[test]
fn a_card_that_is_gone_does_not_start() {
    let mut gone = Model::new();
    gone.regs.fill(0xFF);
    assert_eq!(Controller::start(gone).err(), Some(Silent));
}

#[test]
fn the_first_output_stream_gets_the_buffer() {
    let mut c = Controller::start(Model::new()).unwrap();
    c.play(0x10_0000, PERIOD, 4).unwrap();
    let entries: Vec<u32> = c.bus.memory[1024..1024 + 16].to_vec();
    for (n, e) in entries.chunks(4).enumerate() {
        assert_eq!(e, [0x10_0000 + n as u32 * PERIOD, 0, PERIOD, 1]);
    }
    assert_eq!((c.bus.r32(OUT + 8), c.bus.r16(OUT + 0xC), c.bus.r16(OUT + 0x12)), (4 * PERIOD, 3, FORMAT));
    assert_eq!(c.bus.r8(OUT + 2) >> 4, TAG);
    assert_eq!(c.bus.r8(OUT) & 2, 0, "nothing to play yet");
}

#[test]
fn a_buffer_the_device_cannot_play_is_refused() {
    let mut c = Controller::start(Model::new()).unwrap();
    for (at, period, periods) in [(0x40, PERIOD, 4), (0x1000, 1000, 4), (0x1000, 0, 4), (0x1000, PERIOD, 1), (0x1000, PERIOD, 257)] {
        assert!(c.play(at, period, periods).is_err(), "{at:#x} {period} {periods}");
    }
    let mut narrow = Model::new();
    narrow.regs[0] &= !1;
    let mut c = Controller::start(narrow).unwrap();
    assert!(c.play(0xFFFF_F000, PERIOD, 4).is_err(), "past 4 GiB");
}

#[test]
fn the_stream_plays_what_is_there_and_stops() {
    let mut c = Controller::start(Model::new()).unwrap();
    let mut p = c.play(0x10_0000, PERIOD, 4).unwrap();
    assert!(p.fill(&mut c, PERIOD as u64 / 2));
    assert!(!p.is_running(), "less than a period");
    assert!(p.fill(&mut c, 3 * PERIOD as u64));
    assert!(p.is_running());

    c.bus.advance(PERIOD);
    assert!(p.interrupt(&mut c));
    c.bus.advance(PERIOD);
    assert!(p.interrupt(&mut c));
    assert_eq!((p.played(), p.is_running()), (2 * PERIOD as u64, true), "one full period is left");
    // Nobody fills any more.
    c.bus.advance(PERIOD);
    assert!(p.interrupt(&mut c));
    assert!(!p.is_running());
    assert_eq!(c.bus.r8(OUT) & 2, 0);

    // It goes on where it stopped, across the buffer's end.
    assert!(p.fill(&mut c, 6 * PERIOD as u64));
    c.bus.advance(2 * PERIOD);
    assert!(p.interrupt(&mut c));
    assert_eq!(p.played(), 5 * PERIOD as u64);
}

#[test]
fn a_filler_cannot_go_back_or_overtake_the_buffer() {
    let mut c = Controller::start(Model::new()).unwrap();
    let mut p = c.play(0x10_0000, PERIOD, 4).unwrap();
    assert!(!p.fill(&mut c, 4 * PERIOD as u64 + 1));
    assert!(p.fill(&mut c, 4 * PERIOD as u64));
    assert!(!p.fill(&mut c, 3 * PERIOD as u64));
    assert!(!p.fill(&mut c, u64::MAX));
}

#[test]
fn an_interrupt_of_another_stream_is_not_ours() {
    let mut c = Controller::start(Model::new()).unwrap();
    let mut p = c.play(0x10_0000, PERIOD, 4).unwrap();
    c.bus.put(0x24, 4, 1 << 31 | 1);
    assert!(!p.interrupt(&mut c));
}
