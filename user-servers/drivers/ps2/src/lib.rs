//! DRV.PS2 — the i8042 keyboard port as a source of the input class
//! (INPUT.md §7.2).
//!
//! Two pieces, both host-tested over a scripted controller:
//!
//! * [`Controller`] — the bring-up over the [`Ports`] seam (data port
//!   `0x60`, command/status port `0x64`): both ports off, the output
//!   buffer drained, IRQs and **translation off** in the config byte
//!   (the decoder speaks set 2, never the controller's set-1
//!   translation), the controller's self-test, the keyboard reset,
//!   scancode set 2, scanning on, IRQ1 on when the line is granted;
//! * [`Keyboard`] — the device: the descriptor's elements (one key per
//!   usage [`inputabi::ps2::usages`] names, three LED outputs), the
//!   byte → change step over [`inputabi::ps2::Decoder`], the LED mask
//!   for `SET_OUTPUT`.
//!
//! The keyboard's command responses (ACK, RESEND, BAT...) share the
//! byte stream with the scancodes. None of them is a set-2 code, so
//! the device step drops them wherever they land — the LED command's
//! ACKs arrive through the IRQ path long after the write.
#![no_std]

use inputabi::ps2::{self, Decoder, Step};
use inputabi::{usage, Element, INPUT_KIND_KEY, INPUT_KIND_OUTPUT};

/// The two port windows of the controller.
pub trait Ports {
    /// The status register (`0x64` read).
    fn status(&mut self) -> u8;
    /// The data port (`0x60` read).
    fn read(&mut self) -> u8;
    /// The command register (`0x64` write).
    fn command(&mut self, byte: u8);
    /// The data port (`0x60` write).
    fn write(&mut self, byte: u8);
}

/// Status: output buffer full (a byte waits at `0x60`).
pub const STATUS_OBF: u8 = 1 << 0;
/// Status: input buffer full (the controller has not taken our byte).
pub const STATUS_IBF: u8 = 1 << 1;
/// Status: the byte came from the second (aux) port.
pub const STATUS_AUX: u8 = 1 << 5;

const CMD_READ_CONFIG: u8 = 0x20;
const CMD_WRITE_CONFIG: u8 = 0x60;
const CMD_DISABLE_AUX: u8 = 0xA7;
const CMD_SELF_TEST: u8 = 0xAA;
const CMD_DISABLE_KBD: u8 = 0xAD;
const CMD_ENABLE_KBD: u8 = 0xAE;

const CFG_IRQ_KBD: u8 = 1 << 0;
const CFG_IRQ_AUX: u8 = 1 << 1;
const CFG_TRANSLATE: u8 = 1 << 6;
/// Config bit 4: the keyboard port's clock is off (0xAD sets it, 0xAE
/// clears it — a config saved in between must not turn it back off).
pub const CFG_KBD_DISABLED: u8 = 0x10;
/// Config bit 5: the aux port's clock is off.
pub const CFG_AUX_DISABLED: u8 = 0x20;

const SELF_TEST_OK: u8 = 0x55;

const KBD_SET_LEDS: u8 = 0xED;
const KBD_SCANCODE_SET: u8 = 0xF0;
const KBD_ENABLE: u8 = 0xF4;
const KBD_RESET: u8 = 0xFF;

/// Status polls before a wait gives up. Each poll is a port read (a
/// syscall on the target, ~1 µs); the keyboard's self-test after a
/// reset may take hundreds of milliseconds on real hardware.
pub const SPIN: u32 = 200_000;
const SPIN_RESET: u32 = 2_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The controller never took a byte, or never answered.
    Timeout,
    /// The controller's self-test answered this instead of 0x55.
    SelfTest(u8),
    /// The keyboard refused a command (no ACK after the retries).
    Refused(u8),
}

/// What the bring-up found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BringUp {
    /// The keyboard answered its reset with a passed self-test.
    pub keyboard: bool,
    /// The config byte left in the controller.
    pub config: u8,
}

pub struct Controller<P: Ports> {
    pub ports: P,
}

impl<P: Ports> Controller<P> {
    pub fn new(ports: P) -> Self {
        Controller { ports }
    }

    fn wait_write(&mut self) -> Result<(), Error> {
        for _ in 0..SPIN {
            if self.ports.status() & STATUS_IBF == 0 {
                return Ok(());
            }
        }
        Err(Error::Timeout)
    }

    fn wait_read(&mut self, spin: u32) -> Result<u8, Error> {
        for _ in 0..spin {
            let status = self.ports.status();
            if status == 0xFF {
                return Err(Error::Timeout);
            }
            if status & STATUS_OBF != 0 {
                let byte = self.ports.read();
                if status & STATUS_AUX == 0 {
                    return Ok(byte);
                }
            }
        }
        Err(Error::Timeout)
    }

    fn command(&mut self, byte: u8) -> Result<(), Error> {
        self.wait_write()?;
        self.ports.command(byte);
        Ok(())
    }

    /// Writes a byte to the keyboard (the data port) without waiting
    /// for its answer: the LED path, where the ACK arrives by IRQ.
    pub fn send(&mut self, byte: u8) -> Result<(), Error> {
        self.wait_write()?;
        self.ports.write(byte);
        Ok(())
    }

    /// Drops whatever waits in the output buffer (bounded).
    pub fn flush(&mut self) {
        for _ in 0..64 {
            let status = self.ports.status();
            if status == 0xFF || status & STATUS_OBF == 0 {
                return;
            }
            let _ = self.ports.read();
        }
    }

    fn read_config(&mut self) -> Result<u8, Error> {
        self.command(CMD_READ_CONFIG)?;
        self.wait_read(SPIN)
    }

    fn write_config(&mut self, config: u8) -> Result<(), Error> {
        self.command(CMD_WRITE_CONFIG)?;
        self.send(config)
    }

    /// One keyboard command answered by ACK (a RESEND retries, twice;
    /// up to a few stray scancodes/BAT bytes before ACK are skipped).
    fn keyboard(&mut self, byte: u8) -> Result<(), Error> {
        for _ in 0..3 {
            self.send(byte)?;
            let mut resending = false;
            for _ in 0..8 {
                match self.wait_read(SPIN)? {
                    ps2::resp::ACK => return Ok(()),
                    ps2::resp::RESEND => {
                        resending = true;
                        break;
                    }
                    _ => continue,
                }
            }
            if !resending {
                return Err(Error::Refused(byte));
            }
        }
        Err(Error::Refused(byte))
    }

    /// The whole bring-up. `irq`: the line is granted — the config's
    /// keyboard IRQ bit goes on at the end; without it the driver polls.
    pub fn bring_up(&mut self, irq: bool) -> Result<BringUp, Error> {
        self.command(CMD_DISABLE_KBD)?;
        self.command(CMD_DISABLE_AUX)?;
        self.flush();

        // Read after 0xAD/0xA7: both port-off bits are set. The keyboard's
        // is cleared here (0xAE below turns the port on, and every later
        // config write must keep it on); the aux port stays off.
        let mut config = (self.read_config()? & !(CFG_IRQ_KBD | CFG_IRQ_AUX | CFG_TRANSLATE | CFG_KBD_DISABLED))
            | CFG_AUX_DISABLED;
        self.write_config(config)?;

        self.command(CMD_SELF_TEST)?;
        match self.wait_read(SPIN)? {
            SELF_TEST_OK => {}
            other => return Err(Error::SelfTest(other)),
        }
        // Some controllers reset their config on the self-test.
        self.write_config(config)?;
        self.command(CMD_ENABLE_KBD)?;
        self.flush();

        // The keyboard: reset (ACK, then the BAT verdict), set 2, scan.
        let mut keyboard = false;
        if self.keyboard(KBD_RESET).is_ok() {
            keyboard = matches!(self.wait_read(SPIN_RESET), Ok(ps2::resp::BAT_OK));
        }
        self.keyboard(KBD_SCANCODE_SET)?;
        self.keyboard(2)?;
        self.keyboard(KBD_ENABLE)?;

        if irq {
            config |= CFG_IRQ_KBD;
            self.write_config(config)?;
        }
        self.flush();
        Ok(BringUp { keyboard, config })
    }

    /// Enables keyboard IRQ1 in the controller config byte (called after
    /// `IRQ_BIND` so no edge is lost before the handler is armed).
    pub fn enable_irq(&mut self) -> Result<u8, Error> {
        let config = (self.read_config()?
            & !(CFG_IRQ_AUX | CFG_TRANSLATE | CFG_KBD_DISABLED))
            | CFG_AUX_DISABLED
            | CFG_IRQ_KBD;
        self.write_config(config)?;
        self.flush();
        Ok(config)
    }

    /// Re-initializes the keyboard after an unexpected hot-reset (`BAT_OK`):
    /// restores scancode set 2 and re-enables scanning.
    pub fn rearm_keyboard(&mut self) -> Result<(), Error> {
        self.keyboard(KBD_SCANCODE_SET)?;
        self.keyboard(2)?;
        self.keyboard(KBD_ENABLE)
    }

    /// The next keyboard byte, if one waits (aux bytes are dropped;
    /// bounded so a stuck `STATUS_AUX` or floating `0xFF` bus never hangs).
    pub fn poll(&mut self) -> Option<u8> {
        for _ in 0..64 {
            let status = self.ports.status();
            if status == 0xFF || status & STATUS_OBF == 0 {
                return None;
            }
            let byte = self.ports.read();
            if status & STATUS_AUX == 0 {
                return Some(byte);
            }
        }
        None
    }

    /// Sends the LED mask ([`Keyboard::output`]'s answer) synchronously.
    /// Prefer [`LedState`] on the IRQ-driven runtime path so `0xED` and
    /// `mask` are handshaked with `ACK` without blocking or wedging.
    pub fn set_leds(&mut self, mask: u8) -> Result<(), Error> {
        self.send(KBD_SET_LEDS)?;
        self.send(mask)
    }
}

/// Non-blocking handshake state machine for `KBD_SET_LEDS` (`0xED` → `ACK`
/// → `mask` → `ACK`). Never blocks waiting for the keyboard and times out
/// cleanly on ticks so a missing ACK cannot wedge scanning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LedState {
    phase: LedPhase,
    pending: Option<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum LedPhase {
    #[default]
    Idle,
    WaitCmdAck { mask: u8, retries: u8, ticks: u8 },
    WaitDataAck { mask: u8, retries: u8, ticks: u8 },
}

impl LedState {
    pub const fn new() -> Self {
        Self { phase: LedPhase::Idle, pending: None }
    }

    /// Queues a new LED mask. Starts the `0xED` handshake immediately if idle.
    pub fn request<P: Ports>(&mut self, ctl: &mut Controller<P>, mask: u8) {
        match self.phase {
            LedPhase::Idle => {
                if ctl.send(KBD_SET_LEDS).is_ok() {
                    self.phase = LedPhase::WaitCmdAck { mask, retries: 0, ticks: 0 };
                }
            }
            _ => {
                self.pending = Some(mask);
            }
        }
    }

    /// Feeds an incoming keyboard byte. Returns `true` if the byte was an
    /// `ACK`/`RESEND` consumed by an in-flight LED handshake.
    pub fn on_byte<P: Ports>(&mut self, ctl: &mut Controller<P>, byte: u8) -> bool {
        match self.phase {
            LedPhase::Idle => false,
            LedPhase::WaitCmdAck { mask, retries, .. } => match byte {
                ps2::resp::ACK => {
                    if ctl.send(mask).is_ok() {
                        self.phase = LedPhase::WaitDataAck { mask, retries: 0, ticks: 0 };
                    } else {
                        self.finish(ctl);
                    }
                    true
                }
                ps2::resp::RESEND => {
                    if retries < 2 && ctl.send(KBD_SET_LEDS).is_ok() {
                        self.phase = LedPhase::WaitCmdAck { mask, retries: retries + 1, ticks: 0 };
                    } else {
                        self.finish(ctl);
                    }
                    true
                }
                _ => false,
            },
            LedPhase::WaitDataAck { mask, retries, .. } => match byte {
                ps2::resp::ACK => {
                    self.finish(ctl);
                    true
                }
                ps2::resp::RESEND => {
                    if retries < 2 && ctl.send(mask).is_ok() {
                        self.phase = LedPhase::WaitDataAck { mask, retries: retries + 1, ticks: 0 };
                    } else {
                        self.finish(ctl);
                    }
                    true
                }
                _ => false,
            },
        }
    }

    /// Periodic tick (~100 ms): abandons a stalled handshake after 5 ticks.
    pub fn on_tick<P: Ports>(&mut self, ctl: &mut Controller<P>) {
        match &mut self.phase {
            LedPhase::Idle => {}
            LedPhase::WaitCmdAck { ticks, .. } | LedPhase::WaitDataAck { ticks, .. } => {
                *ticks = ticks.saturating_add(1);
                if *ticks >= 5 {
                    self.finish(ctl);
                }
            }
        }
    }

    fn finish<P: Ports>(&mut self, ctl: &mut Controller<P>) {
        self.phase = LedPhase::Idle;
        if let Some(next) = self.pending.take() {
            self.request(ctl, next);
        }
    }
}

/// The keys of the descriptor plus the three LEDs.
pub const ELEMENTS_MAX: usize = 160;

/// One change the device reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// A key: the element index, its usage, 1 pressed / 0 released.
    Key { element: u16, usage: u32, value: i32 },
    /// The keyboard overran: the next record carries SYNC_LOST.
    Overrun,
    /// The keyboard sent `BAT_OK` (`0xAA`) unexpectedly (hot-reset/glitch):
    /// caller should re-arm scancode set 2, scanning, and LEDs.
    Reset,
}

pub struct Keyboard {
    decoder: Decoder,
    elements: [Element; ELEMENTS_MAX],
    count: usize,
    /// The LED element indices: num, caps, scroll.
    leds: [u16; 3],
    led_mask: u8,
}

impl Default for Keyboard {
    fn default() -> Self {
        Self::new()
    }
}

impl Keyboard {
    pub fn new() -> Self {
        let mut elements = [Element::ZERO; ELEMENTS_MAX];
        let mut count = 0usize;
        for u in ps2::usages() {
            if count + 3 == ELEMENTS_MAX {
                break;
            }
            elements[count] = Element { usage: u, kind: INPUT_KIND_KEY as u32, min: 0, max: 1, ..Element::ZERO };
            count += 1;
        }
        let mut leds = [0u16; 3];
        for (i, u) in [usage::led::NUM_LOCK, usage::led::CAPS_LOCK, usage::led::SCROLL_LOCK].into_iter().enumerate() {
            elements[count] = Element { usage: u, kind: INPUT_KIND_OUTPUT as u32, min: 0, max: 1, ..Element::ZERO };
            leds[i] = count as u16;
            count += 1;
        }
        Keyboard { decoder: Decoder::new(), elements, count, leds, led_mask: 0 }
    }

    /// The descriptor's elements.
    pub fn elements(&self) -> &[Element] {
        &self.elements[..self.count]
    }

    fn element_of(&self, usage: u32) -> Option<u16> {
        self.elements()
            .iter()
            .position(|e| e.usage == usage && e.kind == INPUT_KIND_KEY as u32)
            .map(|i| i as u16)
    }

    /// One byte from the controller.
    pub fn feed(&mut self, byte: u8) -> Option<Change> {
        use ps2::resp::*;
        match byte {
            BAT_OK => {
                self.decoder = Decoder::new();
                return Some(Change::Reset);
            }
            ERROR | BAT_FAIL | 0xFD => {
                self.decoder = Decoder::new();
                return Some(Change::Overrun);
            }
            ACK | RESEND | ECHO => return None,
            _ => {}
        }
        match self.decoder.feed(byte)? {
            Step::Overrun => {
                self.decoder = Decoder::new();
                Some(Change::Overrun)
            }
            Step::Key { usage, down } => {
                let element = self.element_of(usage)?;
                Some(Change::Key { element, usage, value: down as i32 })
            }
        }
    }

    /// Current LED bitmask (for re-syncing after a keyboard reset).
    pub fn led_mask(&self) -> u8 {
        self.led_mask
    }

    /// `SET_OUTPUT` on an element: the new LED mask to send (the
    /// keyboard's `ED` byte: bit 0 scroll, 1 num, 2 caps), or `None`
    /// when the element is no LED or nothing changed.
    pub fn output(&mut self, element: u16, value: i32) -> Option<u8> {
        let bit = match self.leds.iter().position(|&e| e == element)? {
            0 => 1 << 1, // num
            1 => 1 << 2, // caps
            _ => 1 << 0, // scroll
        };
        let mask = if value != 0 { self.led_mask | bit } else { self.led_mask & !bit };
        if mask == self.led_mask {
            return None;
        }
        self.led_mask = mask;
        Some(mask)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::collections::VecDeque;
    use std::vec::Vec;

    /// A scripted i8042 with a keyboard behind it.
    #[derive(Default)]
    struct Fake {
        out: VecDeque<u8>,
        config: u8,
        expect_config: bool,
        commands: Vec<u8>,
        to_keyboard: Vec<u8>,
        expect_set: bool,
    }

    impl Ports for Fake {
        fn status(&mut self) -> u8 {
            if self.out.is_empty() { 0 } else { STATUS_OBF }
        }
        fn read(&mut self) -> u8 {
            self.out.pop_front().unwrap_or(0)
        }
        fn command(&mut self, byte: u8) {
            self.commands.push(byte);
            match byte {
                CMD_READ_CONFIG => self.out.push_back(self.config),
                CMD_WRITE_CONFIG => self.expect_config = true,
                CMD_SELF_TEST => self.out.push_back(SELF_TEST_OK),
                _ => {}
            }
        }
        fn write(&mut self, byte: u8) {
            if self.expect_config {
                self.expect_config = false;
                self.config = byte;
                return;
            }
            self.to_keyboard.push(byte);
            if self.expect_set {
                self.expect_set = false;
                self.out.push_back(ps2::resp::ACK);
                return;
            }
            match byte {
                KBD_RESET => {
                    self.out.push_back(ps2::resp::ACK);
                    self.out.push_back(ps2::resp::BAT_OK);
                }
                KBD_SCANCODE_SET | KBD_SET_LEDS => {
                    self.expect_set = true;
                    self.out.push_back(ps2::resp::ACK);
                }
                _ => self.out.push_back(ps2::resp::ACK),
            }
        }
    }

    #[test]
    fn bring_up_turns_translation_off_and_irq_on() {
        let fake = Fake { config: CFG_TRANSLATE | CFG_IRQ_KBD | CFG_IRQ_AUX | CFG_KBD_DISABLED | 0x04, ..Fake::default() };
        let mut c = Controller::new(fake);
        let up = c.bring_up(true).unwrap();
        assert!(up.keyboard);
        assert_eq!(c.ports.config & CFG_TRANSLATE, 0);
        assert_eq!(c.ports.config & CFG_IRQ_AUX, 0);
        assert_ne!(c.ports.config & CFG_IRQ_KBD, 0);
        assert_ne!(c.ports.config & 0x04, 0, "the system flag is kept");
        assert_eq!(c.ports.config & CFG_KBD_DISABLED, 0, "the keyboard port stays on");
        assert_ne!(c.ports.config & CFG_AUX_DISABLED, 0, "the aux port stays off");
        assert_eq!(c.ports.to_keyboard, [KBD_RESET, KBD_SCANCODE_SET, 2, KBD_ENABLE]);
        assert_eq!(c.ports.commands[..2], [CMD_DISABLE_KBD, CMD_DISABLE_AUX]);
    }

    #[test]
    fn bring_up_without_a_line_leaves_irq_off() {
        let mut c = Controller::new(Fake::default());
        let up = c.bring_up(false).unwrap();
        assert_eq!(up.config & CFG_IRQ_KBD, 0);
    }

    #[test]
    fn a_failed_self_test_is_an_error() {
        struct Bad(Fake);
        impl Ports for Bad {
            fn status(&mut self) -> u8 { self.0.status() }
            fn read(&mut self) -> u8 { self.0.read() }
            fn command(&mut self, b: u8) {
                if b == CMD_SELF_TEST { self.0.out.push_back(0xFC) } else { self.0.command(b) }
            }
            fn write(&mut self, b: u8) { self.0.write(b) }
        }
        let mut c = Controller::new(Bad(Fake::default()));
        assert_eq!(c.bring_up(true), Err(Error::SelfTest(0xFC)));
    }

    #[test]
    fn the_keyboard_maps_set_2_to_elements_and_drops_acks() {
        let mut k = Keyboard::new();
        assert_eq!(k.feed(ps2::resp::ACK), None);
        let Some(Change::Key { element, usage, value }) = k.feed(0x1C) else { panic!() };
        assert_eq!((usage, value), (usage::key::A, 1));
        assert_eq!(k.elements()[element as usize].usage, usage::key::A);
        assert_eq!(k.feed(0xF0), None);
        assert!(matches!(k.feed(0x1C), Some(Change::Key { value: 0, .. })));
        assert_eq!(k.feed(0x00), Some(Change::Overrun));
        let leds = k.elements().iter().filter(|e| e.kind == INPUT_KIND_OUTPUT as u32).count();
        assert_eq!(leds, 3);
    }

    #[test]
    fn leds_follow_output_and_skip_no_change() {
        let mut k = Keyboard::new();
        let caps = k.elements().iter().position(|e| e.usage == usage::led::CAPS_LOCK).unwrap() as u16;
        assert_eq!(k.output(caps, 1), Some(1 << 2));
        assert_eq!(k.output(caps, 1), None);
        assert_eq!(k.output(caps, 0), Some(0));
        assert_eq!(k.output(0, 1), None, "a key is no LED");
    }

    #[test]
    fn poll_skips_aux_bytes() {
        struct Aux(VecDeque<(u8, u8)>);
        impl Ports for Aux {
            fn status(&mut self) -> u8 { self.0.front().map_or(0, |&(s, _)| s) }
            fn read(&mut self) -> u8 { self.0.pop_front().map_or(0, |(_, b)| b) }
            fn command(&mut self, _: u8) {}
            fn write(&mut self, _: u8) {}
        }
        let mut c = Controller::new(Aux(VecDeque::from([(STATUS_OBF | STATUS_AUX, 9), (STATUS_OBF, 0x1C)])));
        assert_eq!(c.poll(), Some(0x1C));
        assert_eq!(c.poll(), None);
    }

    #[test]
    fn poll_bails_on_floating_bus_and_stuck_aux() {
        struct Stuck(u8);
        impl Ports for Stuck {
            fn status(&mut self) -> u8 { self.0 }
            fn read(&mut self) -> u8 { 0xFF }
            fn command(&mut self, _: u8) {}
            fn write(&mut self, _: u8) {}
        }
        assert_eq!(Controller::new(Stuck(0xFF)).poll(), None);
        assert_eq!(Controller::new(Stuck(STATUS_OBF | STATUS_AUX)).poll(), None);
    }

    #[test]
    fn led_state_handshakes_ack_coalesces_and_times_out() {
        let mut c = Controller::new(Fake::default());
        let mut leds = LedState::new();
        leds.request(&mut c, 0x04);
        assert_eq!(c.ports.to_keyboard, [KBD_SET_LEDS]);
        // Coalesce a second LED change while waiting for ACK.
        leds.request(&mut c, 0x06);
        assert_eq!(c.ports.to_keyboard, [KBD_SET_LEDS]);
        // ACK for 0xED -> sends 0x04.
        assert!(leds.on_byte(&mut c, ps2::resp::ACK));
        assert_eq!(c.ports.to_keyboard, [KBD_SET_LEDS, 0x04]);
        // ACK for 0x04 -> immediately starts queued 0x06.
        assert!(leds.on_byte(&mut c, ps2::resp::ACK));
        assert_eq!(c.ports.to_keyboard, [KBD_SET_LEDS, 0x04, KBD_SET_LEDS]);
        // Timeout after 5 ticks without ACK returns to Idle cleanly.
        for _ in 0..5 {
            leds.on_tick(&mut c);
        }
        assert!(!leds.on_byte(&mut c, ps2::resp::ACK));
    }

    #[test]
    fn bat_ok_signals_reset_and_clears_partial_prefix() {
        let mut k = Keyboard::new();
        assert_eq!(k.feed(0xF0), None); // partial break prefix
        assert_eq!(k.feed(ps2::resp::BAT_OK), Some(Change::Reset));
        // Next make code is decoded as a press, not a stale break.
        assert!(matches!(k.feed(0x1C), Some(Change::Key { value: 1, .. })));
    }
}
