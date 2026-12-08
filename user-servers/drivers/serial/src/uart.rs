//! The 16550A register model — NetBSD `com(4)`'s, behind the
//! [`UartIo`] seam (one byte register at a time; the adapter owns the
//! stride and the address).
//!
//! ## The port's shape (what came from where)
//!
//! | NetBSD `com.c` | here |
//! |---|---|
//! | `bus_space_read_1(sc->sc_iot, sc->sc_ioh, com_data)` | [`UartIo::r8`] |
//! | `comattach`'s probe (scratch, then loopback) | [`Uart16550::probe`] |
//! | `comparam`'s divisor math | [`divisor`] |
//! | `comintr`'s drain loop | [`Uart16550::intr`] |
//! | `comsoft`'s ring | [`Ring`] (bounded, overflow drops) |
//! | `spl`/`mutex` | nothing — the single-threaded runtime |
//!
//! The receive ring is bounded and lossy on overflow (the overrun
//! counter says so — a serial line may drop, a driver may not lie).

use crate::chardev::CharInfo;

// ---------------------------------------------------------------------------
// The register file (the 16550A's eight, byte-wide)
// ---------------------------------------------------------------------------

/// RBR (read) / THR (write) / DLL with DLAB.
pub const REG_DATA: u8 = 0;
/// IER / DLM with DLAB.
pub const REG_IER: u8 = 1;
/// IIR (read) / FCR (write).
pub const REG_FIFO: u8 = 2;
/// LCR (the line control: DLAB, parity, stop bits, width).
pub const REG_LCR: u8 = 3;
/// MCR (the modem control: DTR, RTS, OUT2, loopback).
pub const REG_MCR: u8 = 4;
/// LSR (the line status).
pub const REG_LSR: u8 = 5;
/// MSR (the modem status).
pub const REG_MSR: u8 = 6;
/// SCR (the scratch — the probe's first witness).
pub const REG_SCR: u8 = 7;

/// LCR: the divisor latch access bit.
pub const LCR_DLAB: u8 = 0x80;
/// LCR: 8 data bits, no parity, one stop bit — the house line.
pub const LCR_8N1: u8 = 0x03;

/// IER: the received-data interrupt (the only one v1 arms).
pub const IER_RECV: u8 = 0x01;

/// FCR: enable the FIFOs.
pub const FCR_ENABLE: u8 = 0x01;
/// FCR: clear the receive FIFO.
pub const FCR_CLEAR_RX: u8 = 0x02;
/// FCR: clear the transmit FIFO.
pub const FCR_CLEAR_TX: u8 = 0x04;
/// FCR: the receive trigger — 14 bytes (the deepest the 16550A has).
pub const FCR_TRIGGER_14: u8 = 0xC0;

/// MCR: data terminal ready.
pub const MCR_DTR: u8 = 0x01;
/// MCR: request to send.
pub const MCR_RTS: u8 = 0x02;
/// MCR: OUT2 — the PC's "gate the interrupt line" bit.
pub const MCR_OUT2: u8 = 0x08;
/// MCR: the loopback (the probe's second witness).
pub const MCR_LOOP: u8 = 0x10;

/// LSR: a received byte is ready.
pub const LSR_DR: u8 = 0x01;
/// LSR: the receiver overran (a byte was lost).
pub const LSR_OE: u8 = 0x02;
/// LSR: the transmit holding register is empty (one byte fits).
pub const LSR_THRE: u8 = 0x20;
/// LSR: the transmitter is entirely empty (the flush's condition).
pub const LSR_TEMT: u8 = 0x40;

/// The baud divisor: `clock_hz / (baud * 16)` — the 16550's 16x
/// oversampling, rounded to nearest. The clock is the card's
/// (1.8432 MHz the ISA habit, a PCI card's own).
pub const fn divisor(clock_hz: u32, baud: u32) -> Option<u16> {
    if baud == 0 {
        return None;
    }
    // u64 math: the clocks and bauds fit u32, their products do not.
    let d = (clock_hz as u64 + baud as u64 * 8) / (baud as u64 * 16);
    if d == 0 || d > u16::MAX as u64 {
        return None;
    }
    Some(d as u16)
}

// ---------------------------------------------------------------------------
// The seam
// ---------------------------------------------------------------------------

/// One byte register of the UART — the adapter owns the stride and
/// the address (the MMIO register file / the scripted UART).
///
/// The read takes `&mut self` on purpose: reading the 16550's RBR
/// *is* a mutating operation architecturally (it pops the FIFO and
/// clears DR when the receiver empties) — the seam says so, and the
/// scripted machine behaves.
pub trait UartIo {
    /// Reads register `reg` (the 16550's number, 0..7).
    fn r8(&mut self, reg: u8) -> u8;
    /// Writes register `reg`.
    fn w8(&mut self, reg: u8, value: u8);
}

/// A borrowed adapter is the adapter (the model over `&mut io` — the
/// compositions' and the tests' shape).
impl<T: UartIo + ?Sized> UartIo for &mut T {
    fn r8(&mut self, reg: u8) -> u8 {
        (**self).r8(reg)
    }

    fn w8(&mut self, reg: u8, value: u8) {
        (**self).w8(reg, value)
    }
}

/// The mapped MMIO register file: `base` + `stride` (the 16550's
/// registers, byte-wide, at `reg * stride` — PCI cards ship stride 1
/// and 4 alike).
#[derive(Clone, Copy, Debug)]
pub struct MmioUart {
    /// The mapped window (the BAR frame, mapped by the composition
    /// root over the boot tranche's `ROLE_MMIO` grant).
    pub mmio: crate::mmio::Mmio,
    /// The register stride in bytes.
    pub stride: u8,
}

impl UartIo for MmioUart {
    fn r8(&mut self, reg: u8) -> u8 {
        self.mmio.r8(reg as u64 * self.stride as u64)
    }

    fn w8(&mut self, reg: u8, value: u8) {
        self.mmio.w8(reg as u64 * self.stride as u64, value)
    }
}

// ---------------------------------------------------------------------------
// The device
// ---------------------------------------------------------------------------

/// The receive ring: a bounded byte queue, overflow drops (and
/// counts — a serial line may lose a byte, the driver must not
/// pretend otherwise). The count is its own word: `u8` indices alone
/// cannot tell a full ring from an empty one.
pub struct Ring {
    buf: [u8; 256],
    read: u8,
    write: u8,
    count: u16,
    dropped: u32,
}

impl Ring {
    pub const fn new() -> Self {
        Self { buf: [0; 256], read: 0, write: 0, count: 0, dropped: 0 }
    }

    /// How many bytes are pending.
    pub const fn len(&self) -> usize {
        self.count as usize
    }

    /// The capacity the `INFO` reply reports.
    pub const fn capacity(&self) -> u32 {
        256
    }

    /// Pushes one byte (drops on overflow).
    pub fn push(&mut self, byte: u8) {
        if self.count == 256 {
            self.dropped += 1;
            return;
        }
        self.buf[self.write as usize] = byte;
        self.write = self.write.wrapping_add(1);
        self.count += 1;
    }

    /// Pops up to `buf.len()` pending bytes; returns how many.
    pub fn pop_into(&mut self, buf: &mut [u8]) -> usize {
        let n = buf.len().min(self.count as usize);
        for slot in &mut buf[..n] {
            *slot = self.buf[self.read as usize];
            self.read = self.read.wrapping_add(1);
        }
        self.count -= n as u16;
        n
    }

    /// The overflow counter (diagnostics; `LSR_OE`'s userspace twin).
    pub const fn dropped(&self) -> u32 {
        self.dropped
    }
}

/// The spin bound: a wedged line status must not hang the single
/// thread (the device's own answer, or its absence, decides).
const SPIN_MAX: u32 = 1 << 20;

/// The 16550A behind any [`UartIo`]: the probe, the bring-up, the
/// poll and interrupt paths, the ring.
pub struct Uart16550<I: UartIo> {
    io: I,
    ring: Ring,
}

impl<I: UartIo> Uart16550<I> {
    /// The device over its register file.
    pub fn new(io: I) -> Self {
        Self { io, ring: Ring::new() }
    }

    /// The register file back (the composition's probe/diagnostics).
    pub fn io(&self) -> &I {
        &self.io
    }

    pub fn io_mut(&mut self) -> &mut I {
        &mut self.io
    }

    /// The probe — `comattach`'s, both witnesses:
    ///
    /// 1. the scratch register keeps a byte (a UART without a working
    ///    SCR is not a 16550A);
    /// 2. the loopback returns one (MCR LOOP, a byte into THR, the
    ///    LSR says data-ready, RBR hands it back — the receiver and
    ///    the transmitter both live).
    ///
    /// The line is left in the loopback state's *absence* (MCR
    /// restored to zero): bring-up programs the real modem bits.
    pub fn probe(&mut self) -> bool {
        // 1. The scratch witness.
        self.io.w8(REG_SCR, 0x5A);
        if self.io.r8(REG_SCR) != 0x5A {
            return false;
        }
        self.io.w8(REG_SCR, 0xA5);
        if self.io.r8(REG_SCR) != 0xA5 {
            return false;
        }
        // 2. The loopback witness.
        self.io.w8(REG_MCR, MCR_LOOP);
        self.io.w8(REG_DATA, 0x77);
        let mut spins = 0;
        while self.io.r8(REG_LSR) & LSR_DR == 0 {
            spins += 1;
            if spins > SPIN_MAX {
                self.io.w8(REG_MCR, 0);
                return false;
            }
        }
        let back = self.io.r8(REG_DATA);
        self.io.w8(REG_MCR, 0);
        back == 0x77
    }

    /// Brings the line up: `divisor` at 8N1, the FIFOs enabled and
    /// drained, the receive interrupt armed, the modem lines driven.
    /// The receive-data interrupt is the only one v1 arms — the
    /// transmitter is polled (THRE is one status read away, and a
    /// TX-empty storm is the classic 16550 headache).
    pub fn bring_up(&mut self, div: u16) {
        // Quiet, first.
        self.io.w8(REG_IER, 0);
        // The divisor behind DLAB.
        self.io.w8(REG_LCR, LCR_DLAB);
        self.io.w8(REG_DATA, div as u8); // DLL
        self.io.w8(REG_IER, (div >> 8) as u8); // DLM
        self.io.w8(REG_LCR, LCR_8N1);
        // The FIFOs: enabled, both cleared, the deepest trigger.
        self.io.w8(REG_FIFO, FCR_ENABLE | FCR_CLEAR_RX | FCR_CLEAR_TX | FCR_TRIGGER_14);
        // The modem lines: DTR, RTS, and OUT2 (the PC's interrupt gate).
        self.io.w8(REG_MCR, MCR_DTR | MCR_RTS | MCR_OUT2);
        // Arm the receive-data interrupt.
        self.io.w8(REG_IER, IER_RECV);
    }

    /// The interrupt branch — `comintr`'s drain: the ring swallows
    /// the receiver's whole FIFO (the interrupt fired; draining one
    /// byte would re-fire per byte — the 16550's own FIFO exists so
    /// this loop is short). Returns how many bytes landed.
    pub fn intr(&mut self) -> usize {
        let mut n = 0;
        while self.io.r8(REG_LSR) & LSR_DR != 0 {
            self.ring.push(self.io.r8(REG_DATA));
            n += 1;
        }
        n
    }

    /// Pops up to `buf.len()` received bytes.
    pub fn drain(&mut self, buf: &mut [u8]) -> usize {
        self.ring.pop_into(buf)
    }

    /// Pushes one byte to the transmitter (poll THRE); `false` when
    /// the transmitter stayed full for the whole spin bound.
    pub fn putc_poll(&mut self, byte: u8) -> bool {
        let mut spins = 0;
        while self.io.r8(REG_LSR) & LSR_THRE == 0 {
            spins += 1;
            if spins > SPIN_MAX {
                return false;
            }
        }
        self.io.w8(REG_DATA, byte);
        true
    }

    /// The flush's condition: the transmitter is *entirely* empty
    /// (TEMT — the holding register and the shift register both).
    pub fn tx_quiet(&mut self) -> bool {
        let mut spins = 0;
        while self.io.r8(REG_LSR) & LSR_TEMT == 0 {
            spins += 1;
            if spins > SPIN_MAX {
                return false;
            }
        }
        true
    }

    /// The static description (the GIO-stream `INFO` answer).
    pub fn info(&self) -> CharInfo {
        CharInfo { rx_capacity: self.ring.capacity() }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    /// The scripted 16550: registers as memory, RBR pops on read (the
    /// architectural semantics the `&mut` seam exists for), THR
    /// transmits — and loops back while MCR says so. The divisor
    /// latch is honored: with DLAB set, the DATA/IER slots are the
    /// DLL/DLM, not the transmitter.
    struct ScriptUart {
        regs: [u8; 8],
        rx: Vec<u8>,
        tx: Vec<u8>,
    }

    impl ScriptUart {
        fn new() -> Self {
            Self { regs: [0; 8], rx: Vec::new(), tx: Vec::new() }
        }

        /// The line delivers bytes (the test's side of the world).
        fn deliver(&mut self, bytes: &[u8]) {
            self.rx.extend_from_slice(bytes);
        }

        fn lsr(&self) -> u8 {
            let mut lsr = LSR_THRE | LSR_TEMT;
            if !self.rx.is_empty() {
                lsr |= LSR_DR;
                lsr &= !LSR_TEMT;
            }
            lsr
        }

        fn dlab(&self) -> bool {
            self.regs[REG_LCR as usize] & LCR_DLAB != 0
        }
    }

    impl UartIo for ScriptUart {
        fn r8(&mut self, reg: u8) -> u8 {
            match reg {
                REG_LSR => self.lsr(),
                REG_DATA if !self.dlab() && !self.rx.is_empty() => self.rx.remove(0),
                _ => self.regs[reg as usize],
            }
        }

        fn w8(&mut self, reg: u8, value: u8) {
            match reg {
                REG_DATA if !self.dlab() => {
                    self.tx.push(value);
                    if self.regs[REG_MCR as usize] & MCR_LOOP != 0 {
                        self.rx.push(value);
                    }
                }
                _ => self.regs[reg as usize] = value,
            }
        }
    }

    #[test]
    fn the_divisor_is_the_16x_oversampling_math() {
        // The ISA habit: 1.8432 MHz, 9600 baud → 12.
        assert_eq!(divisor(1_843_200, 9600), Some(12));
        // 115200 → 1.
        assert_eq!(divisor(1_843_200, 115_200), Some(1));
        // A PCI card's 4x clock at 115200 → 4.
        assert_eq!(divisor(7_372_800, 115_200), Some(4));
        // Rounding: 1.8432 MHz at 14400 → 8 (7.97 rounds to 8).
        assert_eq!(divisor(1_843_200, 14_400), Some(8));
        // Impossible bauds refuse.
        assert_eq!(divisor(1_843_200, 0), None);
        assert_eq!(divisor(1_843_200, u32::MAX), None);
    }

    #[test]
    fn the_probe_accepts_a_live_uart_by_both_witnesses() {
        let mut io = ScriptUart::new();
        let mut uart = Uart16550::new(&mut io);
        assert!(uart.probe());
        // The loopback witness really exercised the round trip.
        assert_eq!(uart.io().tx, vec![0x77], "the probe byte went out");
        // The loopback was left off.
        assert_eq!(uart.io().regs[REG_MCR as usize] & MCR_LOOP, 0);
    }

    #[test]
    fn the_probe_refuses_a_scratchless_device() {
        // A device whose scratch forgets (every register reads 0): the
        // first witness refuses.
        struct Dead;
        impl UartIo for Dead {
            fn r8(&mut self, _reg: u8) -> u8 {
                0
            }
            fn w8(&mut self, _reg: u8, _value: u8) {}
        }
        let mut uart = Uart16550::new(Dead);
        assert!(!uart.probe());
    }

    #[test]
    fn the_probe_refuses_a_broken_loopback() {
        // A device whose scratch works but whose loopback loses the
        // byte (THR goes out, nothing comes back): the DR spin exhausts
        // and the second witness refuses — bounded, not hung.
        struct HalfDead(u8);
        impl UartIo for HalfDead {
            fn r8(&mut self, reg: u8) -> u8 {
                match reg {
                    REG_SCR => self.0,
                    _ => 0, // LSR never says DR
                }
            }
            fn w8(&mut self, reg: u8, value: u8) {
                if reg == REG_SCR {
                    self.0 = value;
                }
            }
        }
        // (The spin bound makes this test fast: 2^20 iterations of two
        // register reads.)
        let mut uart = Uart16550::new(HalfDead(0));
        assert!(!uart.probe());
    }

    #[test]
    fn the_bring_up_programs_the_documented_registers() {
        let mut io = ScriptUart::new();
        let mut uart = Uart16550::new(&mut io);
        uart.bring_up(12);
        let r = &uart.io().regs;
        // 8N1 with DLAB down, the divisor went through the latch
        // (DLL 12 / DLM 0 — the scripted registers hold the writes'
        // last values; the final IER write is the arm below).
        assert_eq!(r[REG_LCR as usize], LCR_8N1);
        assert_eq!(r[REG_DATA as usize], 12, "DLL was 12");
        // The receive-data interrupt is the only one armed.
        assert_eq!(r[REG_IER as usize], IER_RECV);
        // The FIFOs: enabled, both cleared, the deepest trigger.
        assert_eq!(
            r[REG_FIFO as usize],
            FCR_ENABLE | FCR_CLEAR_RX | FCR_CLEAR_TX | FCR_TRIGGER_14
        );
        // The modem lines: DTR, RTS, OUT2 — no loopback.
        assert_eq!(r[REG_MCR as usize], MCR_DTR | MCR_RTS | MCR_OUT2);
    }

    #[test]
    fn the_intr_drain_swallows_the_whole_receiver() {
        let mut io = ScriptUart::new();
        io.deliver(b"hello");
        let mut uart = Uart16550::new(&mut io);
        let n = uart.intr();
        assert_eq!(n, 5, "the whole FIFO drained in one interrupt");
        // The ring holds it; a second interrupt finds nothing.
        assert_eq!(uart.intr(), 0);
        let mut buf = [0u8; 8];
        assert_eq!(uart.drain(&mut buf), 5);
        assert_eq!(&buf[..5], b"hello");
        // The receiver is empty now.
        assert_eq!(uart.drain(&mut buf), 0);
    }

    #[test]
    fn the_intr_ring_overflows_by_dropping_and_counting() {
        let mut io = ScriptUart::new();
        // 300 bytes into a 256-byte ring: 44 must drop, loudly.
        io.deliver(&[b'x'; 300]);
        let mut uart = Uart16550::new(&mut io);
        assert_eq!(uart.intr(), 300);
        let mut buf = [0u8; 512];
        assert_eq!(uart.drain(&mut buf), 256, "the ring kept its whole self");
        assert!(uart.io().rx.is_empty());
        // (The dropped counter is the ring's own witness, below.)
    }

    #[test]
    fn the_ring_drops_and_counts_on_overflow() {
        let mut ring = Ring::new();
        for i in 0..300u16 {
            ring.push(i as u8);
        }
        assert_eq!(ring.len(), 256, "the ring is full, not over");
        assert_eq!(ring.dropped(), 44, "the overflow dropped and said so");
        let mut buf = [0u8; 100];
        assert_eq!(ring.pop_into(&mut buf), 100);
        assert_eq!(buf[0], 0);
        assert_eq!(buf[99], 99);
        assert_eq!(ring.len(), 156);
        // A drained ring is reusable (the indices wrap).
        for i in 0..10u8 {
            ring.push(i);
        }
        assert_eq!(ring.len(), 166);
    }

    #[test]
    fn putc_poll_waits_for_thre_and_transmits() {
        let mut io = ScriptUart::new();
        let mut uart = Uart16550::new(&mut io);
        assert!(uart.putc_poll(b'X'));
        assert_eq!(uart.io().tx, vec![b'X']);
        // An idle scripted line is entirely quiet.
        assert!(uart.tx_quiet());
    }

    #[test]
    fn the_info_answer_is_the_rings_capacity() {
        let io = ScriptUart::new();
        let uart = Uart16550::new(io);
        assert_eq!(uart.info(), CharInfo { rx_capacity: 256 });
    }
}
