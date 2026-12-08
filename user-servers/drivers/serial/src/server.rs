//! The GIO-stream surface: the [`Uart16550`] model as a
//! [`CharDev`](crate::chardev::CharDev) — the whole adapter is glue
//! (the model already speaks the runtime's contract).
//!
//! Plus the composition's one decidable piece: which BAR the register
//! file lives in (the first live memory BAR — a PIO BAR decodes but
//! is unreachable from Mimoza ring 3, and the driver says so by
//! refusing, not by hanging).

use crate::chardev::{CharDev, CharInfo};
use pci::{BarInfo, BarSpace, ConfigWindow};

use crate::uart::Uart16550;

/// The serial driver over its register model.
pub struct SerialDev<I: crate::uart::UartIo> {
    uart: Uart16550<I>,
}

impl<I: crate::uart::UartIo> SerialDev<I> {
    pub fn new(uart: Uart16550<I>) -> Self {
        Self { uart }
    }
}

impl<I: crate::uart::UartIo> CharDev for SerialDev<I> {
    fn info(&self) -> CharInfo {
        self.uart.info()
    }

    fn read(&mut self, buf: &mut [u8]) -> usize {
        self.uart.drain(buf)
    }

    fn write(&mut self, buf: &[u8]) -> usize {
        // Push as many as the transmitter takes; report the count
        // (the caller retries the tail — the stream's contract).
        let mut n = 0;
        for &byte in buf {
            if !self.uart.putc_poll(byte) {
                break;
            }
            n += 1;
        }
        n
    }

    fn flush(&mut self) -> bool {
        self.uart.tx_quiet()
    }

    fn intr(&mut self, line: u64) {
        let _ = line; // one UART, one line — the manifest's routing
        self.uart.intr();
    }
}

/// Which BAR the register file lives in: the first **live memory**
/// BAR (a PIO BAR is unreachable from Mimoza ring 3 — IOPL 0, no I/O
/// bitmap — so it is a refusal, not a fallback). `None` — no memory
/// BAR is implemented and assigned.
pub fn register_bar(bars: &[Option<BarInfo>; 6]) -> Option<BarInfo> {
    bars.iter().flatten().find(|b| b.live() && b.space == BarSpace::Memory).copied()
}

/// Decodes the function's BARs through a mapped config window and
/// picks the register file's — the composition's pre-probe step,
/// pure enough to be host-tested over the scripted machine.
pub fn register_bar_of<W: ConfigWindow>(
    window: &mut W,
    bus: u8,
    device: u8,
    function: u8,
) -> Option<BarInfo> {
    let bars = pci::bar::bars(window, bus, device, function);
    register_bar(&bars)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::uart::{Uart16550, UartIo};
    use alloc::vec::Vec;
    use pci::access::{EcamImage, REG_BAR0};

    /// The scripted 16550 (the uart tests' machine, minimal here).
    struct ScriptUart {
        regs: [u8; 8],
        rx: Vec<u8>,
        tx: Vec<u8>,
    }

    impl ScriptUart {
        fn new() -> Self {
            Self { regs: [0; 8], rx: Vec::new(), tx: Vec::new() }
        }

        fn lsr(&self) -> u8 {
            let mut lsr = crate::uart::LSR_THRE | crate::uart::LSR_TEMT;
            if !self.rx.is_empty() {
                lsr |= crate::uart::LSR_DR;
                lsr &= !crate::uart::LSR_TEMT;
            }
            lsr
        }
    }

    impl UartIo for ScriptUart {
        fn r8(&mut self, reg: u8) -> u8 {
            match reg {
                crate::uart::REG_LSR => self.lsr(),
                crate::uart::REG_DATA if !self.rx.is_empty() => self.rx.remove(0),
                _ => self.regs[reg as usize],
            }
        }

        fn w8(&mut self, reg: u8, value: u8) {
            match reg {
                crate::uart::REG_DATA => self.tx.push(value),
                _ => self.regs[reg as usize] = value,
            }
        }
    }

    /// The driver over a scripted machine the test owns (the borrowed
    /// adapter — the blanket impl's whole point).
    fn serial(io: &mut ScriptUart) -> SerialDev<&mut ScriptUart> {
        SerialDev::new(Uart16550::new(io))
    }

    #[test]
    fn info_is_the_rings_capacity() {
        let mut io = ScriptUart::new();
        let dev = serial(&mut io);
        assert_eq!(dev.info(), CharInfo { rx_capacity: 256 });
    }

    #[test]
    fn read_drains_and_write_pushes_partial_counts() {
        let mut io = ScriptUart::new();
        let mut dev = serial(&mut io);
        // Nothing pending: a legal zero.
        let mut buf = [0u8; 4];
        assert_eq!(dev.read(&mut buf), 0);

        // The line delivers through the interrupt branch.
        dev.uart.io_mut().rx.extend_from_slice(b"hi");
        dev.intr(4);
        assert_eq!(dev.read(&mut buf), 2);
        assert_eq!(&buf[..2], b"hi");

        // Write: the scripted transmitter takes everything.
        assert_eq!(dev.write(b"abc"), 3);
        assert_eq!(dev.uart.io().tx, alloc::vec![b'a', b'b', b'c']);
        // Flush: the scripted line is idle.
        assert!(dev.flush());
    }

    #[test]
    fn the_register_bar_is_the_first_live_memory_bar() {
        let mut img = EcamImage::new();
        img.add_function(0, 4, 0, 0x1415, 0xC158, 0x0700_02);
        // BAR0: a dead I/O BAR (ports — unreachable, and not live
        // anyway once unassigned).
        img.set_bar(0, 4, 0, 0, 0xC050, 0x1, 16);
        // BAR1: the register file, 4 KiB of MMIO.
        img.set_bar(0, 4, 0, 1, 0xF000_1000, 0x0, 4096);
        // BAR2: an unassigned memory BAR (base 0 — not live).
        img.set_bar(0, 4, 0, 2, 0x0, 0x0, 8192);

        let bar = register_bar_of(&mut img, 0, 4, 0).expect("BAR1 decodes");
        assert_eq!(bar.index, 1);
        assert_eq!(bar.base, 0xF000_1000);
        assert_eq!(bar.size, 4096);
    }

    #[test]
    fn a_pio_only_function_has_no_register_file() {
        let mut img = EcamImage::new();
        img.add_function(0, 3, 0, 0x1B36, 0x0002, 0x0700_02);
        // QEMU's pci-serial shape: BAR0 is I/O — the driver refuses
        // (no ring-3 ports in Mimoza), it does not guess.
        img.set_bar(0, 3, 0, 0, 0xC050, 0x1, 8);
        assert!(register_bar_of(&mut img, 0, 3, 0).is_none());
    }

    #[test]
    fn an_absent_function_has_no_register_file() {
        let mut img = EcamImage::new();
        img.add_function(0, 4, 0, 0x1415, 0xC158, 0x0700_02);
        img.set_bar(0, 4, 0, 0, 0xF000_1000, 0x0, 4096);
        assert!(register_bar_of(&mut img, 0, 9, 0).is_none());
        assert!(register_bar_of(&mut img, 0, 4, 0).is_some(), "the real one still decodes");
    }

    #[test]
    fn the_bar_probe_restores_the_config_words() {
        let mut img = EcamImage::new();
        img.add_function(0, 4, 0, 0x1415, 0xC158, 0x0700_02);
        img.set_bar(0, 4, 0, 0, 0xF000_1000, 0x0, 4096);
        let before = img.read32(0, 4, 0, REG_BAR0);
        let _ = register_bar_of(&mut img, 0, 4, 0);
        assert_eq!(img.read32(0, 4, 0, REG_BAR0), before);
    }
}
