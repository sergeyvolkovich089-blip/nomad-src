//! The controller (HD Audio 1.0a, chapters 3 and 4): its reset, the two
//! rings that carry verbs, and one output stream.
//!
//! The stream plays a cyclic buffer for ever, whether or not anybody
//! still fills it. So whoever fills it says how far ([`Player::fill`]),
//! and the stream stops at the first period interrupt that finds the
//! sound used up. A dead mixer means silence, not its last hundredth of
//! a second over and over.

use crate::codec::{Link, Silent};

/// The hardware: registers, the memory it shares with the driver, time.
pub trait Bus {
    fn r8(&self, at: usize) -> u8;
    fn r16(&self, at: usize) -> u16;
    fn r32(&self, at: usize) -> u32;
    fn w8(&mut self, at: usize, value: u8);
    fn w16(&mut self, at: usize, value: u16);
    fn w32(&mut self, at: usize, value: u32);
    /// The shared memory: [`MEMORY`] bytes, page aligned.
    fn load(&self, at: usize) -> u32;
    fn store(&mut self, at: usize, value: u32);
    /// Where the device sees the shared memory.
    fn address(&self) -> u64;
    /// Lets at least `micros` microseconds pass.
    fn rest(&mut self, micros: u32);
}

/// The shared memory the driver needs.
pub const MEMORY: usize = 8192;
const COMMANDS: usize = 0;
const RESPONSES: usize = 2048;
const PERIODS: usize = 4096;
/// The entries one page of the period list holds.
pub const PERIODS_MAX: usize = 256;

mod reg {
    pub const GCAP: usize = 0x00;
    pub const GCTL: usize = 0x08;
    pub const WAKEEN: usize = 0x0C;
    pub const STATESTS: usize = 0x0E;
    pub const INTCTL: usize = 0x20;
    pub const INTSTS: usize = 0x24;
    pub const CORBLBASE: usize = 0x40;
    pub const CORBUBASE: usize = 0x44;
    pub const CORBWP: usize = 0x48;
    pub const CORBRP: usize = 0x4A;
    pub const CORBCTL: usize = 0x4C;
    pub const CORBSIZE: usize = 0x4E;
    pub const RIRBLBASE: usize = 0x50;
    pub const RIRBUBASE: usize = 0x54;
    pub const RIRBWP: usize = 0x58;
    pub const RINTCNT: usize = 0x5A;
    pub const RIRBCTL: usize = 0x5C;
    pub const RIRBSTS: usize = 0x5D;
    pub const RIRBSIZE: usize = 0x5E;
    pub const DPLBASE: usize = 0x70;
    /// The first stream; each takes 0x20 bytes.
    pub const STREAMS: usize = 0x80;
    pub const STREAM: usize = 0x20;
    pub const CTL: usize = 0x00;
    pub const CTL_TAG: usize = 0x02;
    pub const STS: usize = 0x03;
    pub const LPIB: usize = 0x04;
    pub const CBL: usize = 0x08;
    pub const LVI: usize = 0x0C;
    pub const FMT: usize = 0x12;
    pub const BDPL: usize = 0x18;
    pub const BDPU: usize = 0x1C;
}

const OUT_OF_RESET: u32 = 1;
const RING_RUN: u8 = 1 << 1;
const RING_INTERRUPT: u8 = 1;
const POINTER_RESET: u16 = 1 << 15;
const GLOBAL_INTERRUPT: u32 = 1 << 31;
/// An answer the codec sent without a question.
const UNSOLICITED: u32 = 1 << 4;

const STREAM_RESET: u8 = 1;
const RUN: u8 = 1 << 1;
/// Interrupts: a period is over, a FIFO or a descriptor error.
const STREAM_INTERRUPTS: u8 = 0b111 << 2;
const PERIOD_OVER: u8 = 1 << 2;
const STREAM_EVENTS: u8 = 0b111 << 2;

/// The stream's tag on the link. Zero means "none" to a converter.
pub const TAG: u8 = 1;

/// 48 kHz, 16 bits, two channels: the one format the server plays, and
/// one every codec knows.
pub const FORMAT: u16 = 1 << 4 | 1;
pub const FRAME_BYTES: u32 = 4;

/// A buffer the stream cannot play.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadBuffer;

pub struct Controller<B: Bus> {
    pub bus: B,
    /// The registers of the first output stream, and its interrupt bit.
    output: usize,
    output_bit: u32,
    wide: bool,
    ring: Ring,
    /// The codecs that answered the reset, one bit each.
    pub codecs: u16,
}

#[derive(Clone, Copy)]
struct Ring {
    commands: u16,
    responses: u16,
    /// The last response read.
    read: u16,
}

impl<B: Bus> Controller<B> {
    /// Resets the controller and starts the command rings.
    pub fn start(mut bus: B) -> Result<Self, Silent> {
        let gcap = bus.r16(reg::GCAP);
        let count = |shift: u32, mask: u16| (gcap >> shift & mask) as usize;
        let (inputs, outputs, both) = (count(8, 0xF), count(12, 0xF), count(3, 0x1F));
        if gcap == 0xFFFF || outputs == 0 {
            return Err(Silent);
        }
        for n in 0..inputs + outputs + both {
            bus.w8(reg::STREAMS + n * reg::STREAM + reg::CTL, 0);
        }
        bus.w8(reg::CORBCTL, 0);
        bus.w8(reg::RIRBCTL, 0);
        bus.w32(reg::DPLBASE, 0);
        reset(&mut bus, false)?;
        bus.rest(100);
        reset(&mut bus, true)?;
        // The codecs have 521 µs to report.
        bus.rest(1000);
        let codecs = bus.r16(reg::STATESTS) & 0x7FFF;
        bus.w16(reg::STATESTS, codecs);
        bus.w16(reg::WAKEEN, 0);

        let mut controller = Controller {
            bus,
            output: reg::STREAMS + inputs * reg::STREAM,
            output_bit: 1 << inputs,
            wide: gcap & 1 != 0,
            ring: Ring { commands: 0, responses: 0, read: 0 },
            codecs,
        };
        controller.start_rings()?;
        controller.bus.w32(reg::INTCTL, GLOBAL_INTERRUPT | controller.output_bit);
        Ok(controller)
    }

    fn start_rings(&mut self) -> Result<(), Silent> {
        let base = self.bus.address();
        if !self.reaches(base + MEMORY as u64) {
            return Err(Silent);
        }
        let commands = choose_size(&mut self.bus, reg::CORBSIZE);
        let responses = choose_size(&mut self.bus, reg::RIRBSIZE);
        let bus = &mut self.bus;
        write_address(bus, reg::CORBLBASE, reg::CORBUBASE, base + COMMANDS as u64);
        write_address(bus, reg::RIRBLBASE, reg::RIRBUBASE, base + RESPONSES as u64);
        // The read pointer's reset bit must be seen set, then clear. Some
        // controllers never show it: their pointer is at zero anyway.
        bus.w16(reg::CORBRP, POINTER_RESET);
        until(bus, 1000, |b| b.r16(reg::CORBRP) & POINTER_RESET != 0);
        bus.w16(reg::CORBRP, 0);
        until(bus, 1000, |b| b.r16(reg::CORBRP) & POINTER_RESET == 0);
        bus.w16(reg::CORBWP, 0);
        bus.w16(reg::RIRBWP, POINTER_RESET);
        // One response to an interrupt. Nobody takes it: the flag alone
        // is of interest, and QEMU stops the ring until it is cleared.
        bus.w16(reg::RINTCNT, 1);
        bus.w8(reg::RIRBCTL, RING_RUN | RING_INTERRUPT);
        bus.w8(reg::CORBCTL, RING_RUN);
        self.ring = Ring { commands, responses, read: 0 };
        Ok(())
    }

    /// Whether the device can address everything below `end`.
    fn reaches(&self, end: u64) -> bool {
        self.wide || end <= 1 << 32
    }

    /// Stops everything: the stream, the rings, the link.
    pub fn stop(&mut self) {
        self.bus.w32(reg::INTCTL, 0);
        self.bus.w8(self.output + reg::CTL, 0);
        self.bus.w8(reg::CORBCTL, 0);
        self.bus.w8(reg::RIRBCTL, 0);
        let _ = reset(&mut self.bus, false);
    }

    /// Prepares the stream over a cyclic buffer of `periods` periods of
    /// `period` bytes at the device address `buffer`.
    pub fn play(&mut self, buffer: u64, period: u32, periods: u32) -> Result<Player, BadBuffer> {
        let fits = buffer % 128 == 0
            && period != 0
            && period % 128 == 0
            && (2..=PERIODS_MAX as u32).contains(&periods)
            && period.checked_mul(periods).and_then(|b| buffer.checked_add(b as u64)).is_some_and(|end| self.reaches(end));
        if !fits {
            return Err(BadBuffer);
        }
        Ok(Player { buffer, period, periods, offset: 0, played: 0, filled: 0, running: false })
    }

    /// Starts the stream at the period `first` of the buffer. The device
    /// begins at the head of its list whatever it did before: whether a
    /// stopped stream goes on or starts over differs between controllers,
    /// so it is always reset, and the list turned.
    fn begin(&mut self, buffer: u64, period: u32, periods: u32, first: u32) {
        let output = self.output;
        self.bus.w8(output + reg::CTL, 0);
        until(&mut self.bus, 1000, |b| b.r8(output + reg::CTL) & RUN == 0);
        self.bus.w8(output + reg::CTL, STREAM_RESET);
        until(&mut self.bus, 1000, |b| b.r8(output + reg::CTL) & STREAM_RESET != 0);
        self.bus.w8(output + reg::CTL, 0);
        until(&mut self.bus, 1000, |b| b.r8(output + reg::CTL) & STREAM_RESET == 0);
        for n in 0..periods {
            let (at, to) = (PERIODS + n as usize * 16, buffer + ((first + n) % periods) as u64 * period as u64);
            self.bus.store(at, to as u32);
            self.bus.store(at + 4, (to >> 32) as u32);
            self.bus.store(at + 8, period);
            self.bus.store(at + 12, 1);
        }
        let list = self.bus.address() + PERIODS as u64;
        write_address(&mut self.bus, output + reg::BDPL, output + reg::BDPU, list);
        self.bus.w32(output + reg::CBL, period * periods);
        self.bus.w16(output + reg::LVI, periods as u16 - 1);
        self.bus.w16(output + reg::FMT, FORMAT);
        self.bus.w8(output + reg::CTL_TAG, TAG << 4);
        self.bus.w8(output + reg::STS, STREAM_EVENTS);
        self.bus.w8(output + reg::CTL, RUN | STREAM_INTERRUPTS);
    }
}

/// The state of the playing stream. Positions are bytes since the
/// buffer was opened; the buffer holds the last `bytes` of them.
#[derive(Clone, Copy, Debug)]
pub struct Player {
    buffer: u64,
    period: u32,
    periods: u32,
    /// How far into its list the device was last seen.
    offset: u32,
    played: u64,
    filled: u64,
    running: bool,
}

impl Player {
    pub fn played(&self) -> u64 {
        self.played
    }

    pub fn is_running(&self) -> bool {
        self.running
    }

    fn bytes(&self) -> u32 {
        self.period * self.periods
    }

    /// The sound is there up to `position`. The stream starts, or goes on:
    /// with the next whole period, a rest of the last one is dropped.
    /// `false`: a position from the past, or further than the buffer
    /// reaches.
    pub fn fill<B: Bus>(&mut self, controller: &mut Controller<B>, position: u64) -> bool {
        self.look(controller);
        if position < self.filled || position > self.played + self.bytes() as u64 {
            return false;
        }
        self.filled = position;
        if !self.running {
            let period = self.period as u64;
            let next = self.played.div_ceil(period);
            // Below one period the next interrupt would stop it again.
            if self.filled >= (next + 1) * period {
                self.played = next * period;
                self.offset = 0;
                self.running = true;
                controller.begin(self.buffer, self.period, self.periods, (next % self.periods as u64) as u32);
            }
        }
        true
    }

    /// Reads the device's position. Must be called more often than the
    /// buffer goes round; every period interrupt does.
    pub fn look<B: Bus>(&mut self, controller: &Controller<B>) {
        if !self.running {
            return;
        }
        let now = controller.bus.r32(controller.output + reg::LPIB);
        let bytes = self.bytes();
        // A position outside the buffer: a controller that has gone, or
        // one that wraps late.
        let now = if now < bytes { now } else { 0 };
        let step = (now + bytes - self.offset) % bytes;
        // Nearly a whole round since the last period: it went back a
        // little instead, and the next look will tell.
        if step <= bytes / 4 * 3 {
            self.played += step as u64;
            self.offset = now;
        }
    }

    /// Serves an interrupt. `true`: a period of the stream is over.
    /// Without a full period of sound left the stream stops, where a
    /// later [`Player::fill`] goes on.
    pub fn interrupt<B: Bus>(&mut self, controller: &mut Controller<B>) -> bool {
        let at = controller.output;
        if controller.bus.r32(reg::INTSTS) & controller.output_bit == 0 {
            return false;
        }
        let events = controller.bus.r8(at + reg::STS);
        controller.bus.w8(at + reg::STS, events & STREAM_EVENTS);
        self.look(controller);
        if self.running && self.filled < self.played + self.period as u64 {
            self.pause(controller);
        }
        events & PERIOD_OVER != 0
    }

    /// Stops the stream where it is.
    pub fn pause<B: Bus>(&mut self, controller: &mut Controller<B>) {
        let at = controller.output;
        controller.bus.w8(at + reg::CTL, 0);
        until(&mut controller.bus, 1000, |b| b.r8(at + reg::CTL) & RUN == 0);
        self.look(controller);
        self.running = false;
    }
}

impl<B: Bus> Link for Controller<B> {
    fn verb(&mut self, codec: u8, node: u8, verb: u32) -> Result<u32, Silent> {
        /// 10 µs apart: a codec answers within a frame or two of the
        /// link, 21 µs each.
        const LOOKS: u32 = 5000;
        let next = (self.bus.r16(reg::CORBWP) + 1) % self.ring.commands;
        let word = (codec as u32) << 28 | (node as u32) << 20 | verb & 0xF_FFFF;
        self.bus.store(COMMANDS + next as usize * 4, word);
        self.bus.w16(reg::CORBWP, next);
        for _ in 0..LOOKS {
            while self.bus.r16(reg::RIRBWP) % self.ring.responses != self.ring.read {
                self.ring.read = (self.ring.read + 1) % self.ring.responses;
                let at = RESPONSES + self.ring.read as usize * 8;
                let (answer, from) = (self.bus.load(at), self.bus.load(at + 4));
                // The flag before the next look: it holds the ring in QEMU.
                self.bus.w8(reg::RIRBSTS, 0b101);
                if from & UNSOLICITED == 0 && from & 0xF == codec as u32 {
                    return Ok(answer);
                }
            }
            self.bus.rest(10);
        }
        Err(Silent)
    }

    fn rest(&mut self, micros: u32) {
        self.bus.rest(micros);
    }
}

fn write_address<B: Bus>(bus: &mut B, low: usize, high: usize, address: u64) {
    bus.w32(low, address as u32);
    bus.w32(high, (address >> 32) as u32);
}

/// Puts the link into reset (`false`) or takes it out.
fn reset<B: Bus>(bus: &mut B, out: bool) -> Result<(), Silent> {
    let now = bus.r32(reg::GCTL) & !OUT_OF_RESET;
    bus.w32(reg::GCTL, now | out as u32);
    if until(bus, 10_000, |b| b.r32(reg::GCTL) & OUT_OF_RESET == out as u32) { Ok(()) } else { Err(Silent) }
}

/// Takes the longest ring the controller has.
fn choose_size<B: Bus>(bus: &mut B, at: usize) -> u16 {
    let word = bus.r8(at);
    let (code, entries) = match word >> 4 {
        can if can & 0b100 != 0 => (2, 256),
        can if can & 0b010 != 0 => (1, 16),
        can if can & 0b001 != 0 => (0, 2),
        // It names none: the one it has is set already.
        _ => (word & 0b11, [2, 16, 256, 256][(word & 0b11) as usize]),
    };
    bus.w8(at, word & !0b11 | code);
    entries
}

/// Looks up to `looks` times, 10 µs apart.
fn until<B: Bus>(bus: &mut B, looks: u32, done: impl Fn(&B) -> bool) -> bool {
    for _ in 0..looks {
        if done(bus) {
            return true;
        }
        bus.rest(10);
    }
    done(bus)
}
