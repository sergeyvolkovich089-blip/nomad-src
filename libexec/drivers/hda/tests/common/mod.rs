//! A small model of the controller.
#![allow(dead_code)]

use drv_hda::controller::{Bus, MEMORY};

pub const INPUTS: usize = 4;
pub const OUT: usize = 0x80 + INPUTS * 0x20;
pub const BASE: u64 = 0xFFF0_0000;

pub struct Model {
    pub regs: Vec<u8>,
    pub memory: Vec<u32>,
    /// Answers verbs with their own low bits, unless it is mute.
    pub mute: bool,
    /// Sends an unsolicited response before the first answer.
    pub chatter: bool,
    /// The responses since the flag was last cleared: QEMU's ring waits.
    waiting: bool,
}

impl Model {
    pub fn new() -> Self {
        let mut m = Model { regs: vec![0; 0x200], memory: vec![0; MEMORY / 4], mute: false, chatter: false, waiting: false };
        m.put(0x00, 2, 4 << 12 | (INPUTS as u32) << 8 | 1);
        m.regs[0x4E] = 0x72;
        m.regs[0x5E] = 0x72;
        m
    }

    fn get(&self, at: usize, bytes: usize) -> u32 {
        (0..bytes).fold(0, |v, i| v | (self.regs[at + i] as u32) << (i * 8))
    }

    pub fn put(&mut self, at: usize, bytes: usize, value: u32) {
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

    /// Where in memory the device reads now, by its list.
    pub fn reads_at(&self) -> u64 {
        let list = ((self.get(OUT + 0x18, 4) as u64 | (self.get(OUT + 0x1C, 4) as u64) << 32) - BASE) as usize / 4;
        let mut left = self.get(OUT + 4, 4);
        for e in self.memory[list..].chunks(4).take(self.get(OUT + 0xC, 2) as usize + 1) {
            if left < e[2] {
                return (e[0] as u64 | (e[1] as u64) << 32) + left as u64;
            }
            left -= e[2];
        }
        panic!("outside its list");
    }

    /// The device plays `bytes` more and reports every period's end.
    pub fn advance(&mut self, bytes: u32) {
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
            _ if at == OUT => {
                if value & 1 != 0 {
                    // The reset takes the whole stream along.
                    self.regs[OUT..OUT + 0x20].fill(0);
                }
                if value & 2 != 0 && self.regs[OUT] & 2 == 0 {
                    // QEMU starts over with every run; hardware goes on.
                    self.put(OUT + 4, 4, 0);
                }
                self.regs[OUT] = value;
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
